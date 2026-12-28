# Detective 세션 (대화 하나) 의 감사 상태. 체크리스트 항목별 판정, 등록한 가설, 마무리 승인 여부
# 자유 탐색 대화가 공격면을 다 보기 전에 스스로 끝내지 않도록 마무리 툴 (finish_audit) 이 이 상태로 종료를 허락하거나 거부한다
# 대화 하나에 인스턴스 하나 (단위끼리 공유하지 않는다). 쓰는 쪽: DetectiveAgent 의 단위 실행, recon global pass 의 영역 배정
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable

from anthropic.lib.tools import ToolError

from jaa.agents.tools import LoggedAsyncTool, load_lines
from jaa.states.static_init import StaticInitializer

EVIDENCE_REF = re.compile(r"([^\s,;()`'\"]+):(\d+)")
EVIDENCE_QUOTE = r'"((?:\\"|[^"])+)"'
EVIDENCE_ITEM = re.compile(r"([^\s,;()`'\"]+):(\d+)\s+" + EVIDENCE_QUOTE)   # path:line "인용"
QUOTE_MIN = 10       # 인용문 최소 길이 (공백 정리 후)
QUOTE_WINDOW = 2     # 인용문을 찾는 범위: 인용한 줄 앞뒤 줄 수


class DetectiveKind(Enum):
    INVESTIGATION = "investigation"   # 영역 또는 저장소 전체의 map 없는 조사
    CHAIN = "chain"                   # 부품 (PoC 가 성공한 가설) 을 이어 더 큰 영향
    RECHECK = "recheck"               # detective, chain 가설의 실패 재검토
    AREA = "area"                     # 영역 배정 (고정 항목 없이 gap_finder 만)


class Verdict(Enum):
    CHECKED = "checked"
    NOT_APPLICABLE = "not_applicable"


# 세션 종류별 체크리스트. {항목 키: 모델에게 보이는 설명}
CHECKLISTS: dict[DetectiveKind, dict[str, str]] = {
    DetectiveKind.INVESTIGATION: {
        "authentication": "how callers are authenticated: login, sessions, tokens, API keys, device or OAuth flows, "
                          "and which entrypoints skip it",
        "authorization": "role and permission checks, and object binding: does every action on an object verify that "
                         "the caller may act on that object, not just on its parent or on a different object",
        "input_parsing": "parsing and use of request data: queries, templates, commands, expressions, "
                         "serialization formats",
        "file_handling": "uploads, downloads, archive extraction, path construction, files the server parses",
        "outbound_requests": "requests the server makes to URLs or hosts a user influences",
        "stored_reuse": "values a less privileged user stores that a more privileged path, a public path or a "
                        "background job reads back later",
        "admin_config": "administrative and configuration functions and who can reach them",
        "integrations_tasks": "webhooks, sockets, sync and device clients, scheduled and background tasks",
        "resource_limits": "work an attacker can make the server do: decompression, conversion, unbounded loops, "
                           "sizes and counts",
    },
    DetectiveKind.CHAIN: {
        "precondition_supply": "for each seed part, what it needs (an identifier, token, role, victim action, setting) "
                               "and whether another part or a response elsewhere supplies it",
        "impact_escalation": "what the capability a seed part gives enables next",
        "stored_reuse": "whether a seed part lets the attacker store something that another path reads back later",
        "privilege_boundary": "whether a chain crosses from a lower to a higher privilege or from one tenant or "
                              "owner to another",
    },
    DetectiveKind.RECHECK: {
        "failure_cause": "the recorded failure: what made the proof of concept fail or the review reject it",
        "alternative_route": "whether another route, input or precondition makes the hypothesis hold",
    },
    DetectiveKind.AREA: {},
}


@dataclass
class DetectiveSession:
    kind: DetectiveKind
    unit_key: str
    gap_finder: Callable[[], list[str]] | None = None    # 체크리스트 밖의 동적 빈틈 (예: 영역에 배정 안 된 entrypoint)
    items: dict[str, str] = field(init=False)
    verdicts: dict[str, tuple[Verdict, str]] = field(default_factory=dict)
    registered: list[int] = field(default_factory=list)  # 이 대화에서 등록한 hypothesis id
    gaps_shown: bool = False
    gaps_note: str = ""
    finished: bool = False

    def __post_init__(self) -> None:
        self.items = dict(CHECKLISTS[self.kind])

    # 단위 입력에 넣는 체크리스트 절
    def format_checklist(self) -> str:
        if not self.items:
            return ""
        lines = [f"- `{k}`: {v}" for k, v in self.items.items()]
        return ("## Coverage checklist (record a verdict for each with record_coverage before finish_audit)\n"
                + "\n".join(lines))

    # checked: path:line "인용" 하나 이상, 모든 위치에 인용. not_applicable: 이유. 같은 항목을 다시 기록하면 바꾼다
    def record_verdict(self, item: str, verdict: str, evidence: str) -> None:
        if self.finished:
            raise ToolError("the audit is already finished")
        if item not in self.items:
            raise ToolError(f"unknown checklist item {item!r}; items: {', '.join(self.items)}")
        try:
            v = Verdict(verdict)
        except ValueError:
            raise ToolError(f"verdict must be one of {[x.value for x in Verdict]}") from None
        if not evidence.strip():
            raise ToolError("evidence is empty")
        if v == Verdict.CHECKED:
            self.check_evidence(evidence)
        self.verdicts[item] = (v, evidence.strip())

    # 위치가 대상 저장소의 실제 줄이고, 인용문이 그 줄 앞뒤 QUOTE_WINDOW 줄 안에 있어야 한다
    # (위치가 존재하는 것만으로는 주장과 무관한 줄을 막지 못한다: threat 실험에서 코드 인용 23개 중 6개가 무관)
    @staticmethod
    def check_evidence(evidence: str) -> None:
        items = EVIDENCE_ITEM.findall(evidence)
        bare = EVIDENCE_REF.findall(re.sub(EVIDENCE_QUOTE, "", evidence))
        if not items or len(bare) != len(items):
            raise ToolError('give evidence as path:line "quote", each location followed by a short exact quote of '
                            'what that line says, e.g. app/auth.py:42 "if not user.is_admin:"')
        root = StaticInitializer.target_path.resolve()
        for path, line, quote in items:
            p = (root / path).resolve()
            if not p.is_relative_to(root) or not p.is_file():
                raise ToolError(f"evidence {path}:{line}: no such file in the target repository")
            lines = load_lines(p)
            n = int(line)
            if not 1 <= n <= len(lines):
                raise ToolError(f"evidence {path}:{line}: line out of range ({len(lines)} lines)")
            q = " ".join(quote.split())
            if len(q) < QUOTE_MIN:
                raise ToolError(f"evidence {path}:{line}: quote is too short; quote the words that show it")
            window = " ".join(" ".join(lines[max(0, n - 1 - QUOTE_WINDOW):n + QUOTE_WINDOW]).split())
            if q not in window and q.replace('\\"', '"') not in window:
                raise ToolError(f"evidence {path}:{line}: the quote does not appear within {QUOTE_WINDOW} lines of "
                                "that line; read it again and quote it exactly")

    def add_registered(self, hypothesis_id: int) -> None:
        self.registered.append(hypothesis_id)

    # 판정 없는 항목과 gap_finder 의 빈틈
    def find_gaps(self) -> list[str]:
        gaps = [f"no verdict for checklist item {k}" for k in self.items if k not in self.verdicts]
        if self.gap_finder is not None:
            gaps += self.gap_finder()
        return gaps

    # 빈틈이 없으면 승인. 있으면 첫 호출은 목록을 보여 주고 거부 (gaps_note 가 있어도), 이후 호출은 gaps_note 로 승인
    # 반환: 모델에게 돌려줄 문장
    def try_finish(self, gaps_note: str) -> str:
        if self.finished:
            return "The audit is already finished; do not call more tools."
        gaps = self.find_gaps()
        if gaps and not self.gaps_shown:
            self.gaps_shown = True
            return ("Not finished. Close these gaps by recording verdicts or new entries, then call finish_audit "
                    "again; explain in gaps_note only gaps that are not missing work.\n" + "\n".join(gaps))
        if gaps and not gaps_note.strip():
            return ("Not finished: these gaps remain. Close them, or call finish_audit with gaps_note explaining "
                    "each one.\n" + "\n".join(gaps))
        self.gaps_note = gaps_note.strip()
        self.finished = True
        return (f"Audit finished ({len(self.verdicts)}/{len(self.items)} checklist verdicts, "
                f"{len(self.registered)} hypotheses registered). Stop calling tools and write the final report.")

    # 로그와 측정용 사본 (LogStore kind="detective_session")
    def to_record(self) -> dict:
        return {
            "kind": self.kind.value,
            "unit_key": self.unit_key,
            "verdicts": {k: {"verdict": v.value, "evidence": e} for k, (v, e) in self.verdicts.items()},
            "missing": [k for k in self.items if k not in self.verdicts],
            "open_gaps": self.find_gaps() if not self.finished else [],
            "gaps_note": self.gaps_note,
            "registered": list(self.registered),
            "finished": self.finished,
        }


# 대화마다 새로 만든다. session 은 클로저로 고정 (동시에 도는 단위끼리 섞이지 않게)
def build_finish_tool(session: DetectiveSession) -> list[LoggedAsyncTool]:

    async def record_coverage(item: str, evidence: str, verdict: str = "checked") -> str:
        """Record your verdict for one item of the coverage checklist in the user message. Recording an item again replaces the earlier verdict.

        Args:
            item: Checklist item key, e.g. "authorization".
            verdict: "checked" (you examined this surface) or "not_applicable" (the area has no such surface).
            evidence: For "checked": what you examined and concluded, with one or more locations as path:line "quote", each followed by a short exact quote of what that line says. For "not_applicable": why the area has no such surface.
        """
        session.record_verdict(item, verdict, evidence)
        left = [k for k in session.items if k not in session.verdicts]
        return f"{item}: {verdict} recorded. " + (f"Items without a verdict: {', '.join(left)}" if left
                                                  else "Every checklist item has a verdict.")

    async def finish_audit(gaps_note: str = "") -> str:
        """Finish this audit. Refused while checklist items lack a verdict or other gaps remain: the first refusal lists them; close them and call again. Call it only when you have no more leads to follow.

        Args:
            gaps_note: Only for gaps that remain after you reviewed them: why each one is not missing work.
        """
        return session.try_finish(gaps_note)

    return [LoggedAsyncTool(record_coverage), LoggedAsyncTool(finish_audit)]
