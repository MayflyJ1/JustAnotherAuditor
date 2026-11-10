# Threat 에이전트. 프로젝트 위협 모델 (공격자 위치, 자산, 경계, 범위 밖 패턴) 을 threat_* 테이블에 기록
# 단위 = 프로젝트 하나 = 대화 1회 (threat:project). map 다음, recon 앞
# 입력: 보안 정책 문서, 대상의 문서, 설정 파일 목록, 운영자가 준 공개 advisory 파일 (--advisories)
# 운영자 문서 (대상 밖 정책 문서, advisory 파일) 는 run_dir/threat_inputs/ 에 사본을 두고 그 디렉터리만 읽는 툴로 준다
import re
import shutil
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

from agents.tools import MAX_FILE_BYTES, READ_TOOLS_ASYNC, LoggedAsyncTool, _grep_files, _read_lines, load_lines
from states.db.db import LiteConnector
from states.llm.client import FATAL_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult, describe_refusal
from states.logstore import LogStore
from states.security_policy import SecurityPolicy, format_policy_section
from states.static_init import StaticInitializer
from states.threat_model import write_threat_model_md

KEY_FORMAT = re.compile(r"[a-z][a-z0-9_]{1,39}")
IMPACT_FORMAT = re.compile(r"C:[NLH]/I:[NLH]/A:[NLH]")
EVIDENCE_REF = re.compile(r"([^\s,;()`'\"]+):(\d+)")
EVIDENCE_ITEM = re.compile(r"([^\s,;()`'\"]+):(\d+)\s+\"([^\"]+)\"")   # path:line "인용"
QUOTE_MIN = 10       # 인용문 최소 길이 (공백 정리 후)
QUOTE_WINDOW = 2     # 인용문을 찾는 범위: 인용한 줄 앞뒤 줄 수
# 설계 의도, 운영자 책임, 신뢰 가정을 적은 문장. finish_threat_model 이 대상 전체에서 찾아 검토시킨다
DESIGN_INTENT = re.compile(r"by design|operator'?s responsibility|responsibility of the operator|not (?:a|considered a) "
                           r"(?:security|vulnerab)|out of scope|security (?:boundary|model)|threat model"
                           r"|intended behaviou?r|trusted (?:operator|admin|user)s?\b|deliberately (?:allow|permit|skip|not)",
                           re.IGNORECASE)
DESIGN_MAX = 80      # finish_threat_model 이 보여 주는 설계 의도 줄 상한
ADVISORY_MAX = 40    # 인용되지 않은 advisory 줄 상한
AV_VALUES = ("N", "A", "L", "P")
PR_VALUES = ("N", "L", "H")
DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc")
CONFIG_NAMES = re.compile(r"(dockerfile|compose|\.ini$|\.cfg$|\.conf$|\.toml$|\.ya?ml$|settings|config|deploy"
                          r"|nginx|uwsgi|gunicorn|systemd|\.service$)", re.IGNORECASE)
SECURITY_NAMES = re.compile(r"(auth|security|permission|access|acl|protect|session|token|csrf|sandbox|policy)",
                            re.IGNORECASE)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
LIST_MAX = 300   # 단위 입력의 파일 목록 상한 (종류별)


class UnitKindThreat(Enum):
    PROJECT = "project"


@dataclass(frozen=True)
class UnitThreat(Unit):
    pass


# 대상 파일 목록 (상대 경로). 숨김, 의존성, 빌드 디렉터리와 exclude 제외
def list_target_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.startswith(".") and part not in (".github",) for part in rel.parts[:-1]):
            continue
        if p.is_file() and not StaticInitializer.is_excluded(rel.as_posix()):
            out.append(rel.as_posix())
    return out


class ThreatAgent:
    NODE = "threat_agent"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "threat_prompt.v1.md"
    MAX_ITERATIONS = 60
    MAX_TOKENS = 16000
    inputs_dir: Path | None = None   # run_dir/threat_inputs. 운영자 문서 사본
    design_shown = False             # finish_threat_model 이 설계 의도 줄을 보여 줬는지 (대화 1회 기준)
    finished = False                 # finish_threat_model 이 마무리를 받아들였는지

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("ThreatAgent is a non-instance class")

    # 운영자 문서 사본: 대상 밖 정책 문서 (html 이면 전처리 텍스트) 와 advisory 파일. 반환: 사본 이름 목록
    @classmethod
    def copy_operator_inputs(cls) -> list[str]:
        target = StaticInitializer.target_path.resolve()
        d = StaticInitializer.run_dir / "threat_inputs"
        d.mkdir(parents=True, exist_ok=True)
        cls.inputs_dir = d
        names = []
        for s in SecurityPolicy.sources:
            if not s.path.is_relative_to(target):
                name = s.path.name + (".txt" if s.is_html else "")
                (d / name).write_text(s.text, encoding="utf-8")
                names.append(name)
        if StaticInitializer.advisories_path is not None:
            name = StaticInitializer.advisories_path.name
            shutil.copyfile(StaticInitializer.advisories_path, d / name)
            names.append(name)
        return sorted(names)

    # evidence = path:line "인용" 하나 이상. 경로는 대상 파일 또는 운영자 문서 사본, 인용문은 그 줄 앞뒤 QUOTE_WINDOW 줄 안에 있어야 한다
    # (줄이 존재하는 것만으로는 주장과 무관한 줄을 막지 못한다. 1차 romm 실행: 코드 인용 23개 중 6개가 무관)
    @classmethod
    def check_evidence(cls, evidence: str) -> None:
        items = EVIDENCE_ITEM.findall(evidence)
        bare = EVIDENCE_REF.findall(re.sub(r'"[^"]*"', "", evidence))
        if not items or len(bare) != len(items):
            raise ToolError('give evidence as path:line "quote", each location followed by a short exact quote of '
                            'what that line says, e.g. backend/auth.py:42 "if not user.is_admin:"')
        roots = [StaticInitializer.target_path.resolve()] + ([cls.inputs_dir.resolve()] if cls.inputs_dir else [])
        for path, line, quote in items:
            p = next((c for r in roots if (c := (r / path).resolve()).is_relative_to(r) and c.is_file()), None)
            if p is None:
                raise ToolError(f"evidence {path}:{line}: no such file in the target or the operator documents")
            lines = load_lines(p)
            n = int(line)
            if not 1 <= n <= len(lines):
                raise ToolError(f"evidence {path}:{line}: line out of range")
            q = " ".join(quote.split())
            if len(q) < QUOTE_MIN:
                raise ToolError(f"evidence {path}:{line}: quote is too short; quote the words that support the entry")
            window = " ".join(" ".join(lines[max(0, n - 1 - QUOTE_WINDOW):n + QUOTE_WINDOW]).split())
            if q not in window:
                raise ToolError(f"evidence {path}:{line}: the quote does not appear within {QUOTE_WINDOW} lines of "
                                "that line; read it again and quote it exactly")

    # 인용된 모든 path:line (네 테이블의 evidence)
    @staticmethod
    def cited_refs() -> set[tuple[str, int]]:
        refs = set()
        for t in ("attacker", "asset", "boundary", "out_of_scope"):
            for (e,) in LiteConnector.query(f"SELECT evidence FROM threat_{t}"):
                refs |= {(p, int(l)) for p, l, _ in EVIDENCE_ITEM.findall(e)}
        return refs

    # 마무리 검사: 경계 없는 공격자, 가용성 경계 없는 공격자, 인용 안 된 advisory 줄
    @classmethod
    def find_gaps(cls) -> list[str]:
        gaps = []
        attackers = [r[0] for r in LiteConnector.query("SELECT key FROM threat_attacker ORDER BY key")]
        covered = {r[0] for r in LiteConnector.query("SELECT DISTINCT attacker_key FROM threat_boundary")}
        avail = {r[0] for r in LiteConnector.query(
            "SELECT DISTINCT b.attacker_key FROM threat_boundary b JOIN threat_asset a ON a.key = b.asset_key "
            "WHERE a.impact NOT LIKE '%A:N'")}
        gaps += [f"attacker {a} has no boundary" for a in attackers if a not in covered]
        gaps += [f"attacker {a} has no boundary to an asset with availability impact (A:L or A:H)"
                 for a in attackers if a not in avail]
        adv = StaticInitializer.advisories_path
        if adv is not None and cls.inputs_dir is not None:
            cited = {l for p, l in cls.cited_refs() if p == adv.name}
            lines = load_lines(cls.inputs_dir / adv.name)
            missing = [i for i, text in enumerate(lines, 1) if text.strip() and i not in cited]
            gaps += [f"{adv.name}:{i} not cited: {lines[i - 1].strip()[:160]}" for i in missing[:ADVISORY_MAX]]
            if len(missing) > ADVISORY_MAX:
                gaps.append(f"[{len(missing)} uncited advisory lines, showing first {ADVISORY_MAX}]")
        return gaps

    # 대상 전체 (코드, tests, docs) 에서 설계 의도 문장. 이미 인용한 줄은 뺀다
    @classmethod
    def find_design_statements(cls) -> list[str]:
        target = StaticInitializer.target_path.resolve()
        cited = cls.cited_refs()
        out, total = [], 0
        for rel in list_target_files(target):
            p = target / rel
            try:
                data = p.read_bytes()
            except OSError:
                continue
            if len(data) > MAX_FILE_BYTES or b"\0" in data[:1024]:
                continue
            for i, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
                if DESIGN_INTENT.search(line) and (rel, i) not in cited:
                    total += 1
                    if len(out) < DESIGN_MAX:
                        out.append(f"{rel}:{i}: {line.strip()[:200]}")
        if total > len(out):
            out.append(f"[{total} lines, showing first {DESIGN_MAX}; grep for the rest]")
        return out

    @staticmethod
    def check_key(key: str) -> None:
        if not KEY_FORMAT.fullmatch(key):
            raise ToolError(f"key must match {KEY_FORMAT.pattern}, got {key!r}")

    @staticmethod
    def check_text(**fields: str) -> None:
        for name, value in fields.items():
            if not value.strip():
                raise ToolError(f"{name} is empty")

    @staticmethod
    def count_recorded() -> dict[str, int]:
        return {t: LiteConnector.scalar(f"SELECT COUNT(*) FROM threat_{t}")
                for t in ("attacker", "asset", "boundary", "out_of_scope")}

    @classmethod
    def format_counts(cls) -> str:
        return ", ".join(f"{k} {v}" for k, v in cls.count_recorded().items())

    @classmethod
    def build_tools(cls, operator_docs: list[str]) -> list:

        async def record_attacker(key: str, descr: str, av: str, pr: str, evidence: str) -> str:
            """Record an attacker position: who can send input to the project and with which privileges. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "unauth_network", "registered_user".
                descr: Who this attacker is, how input reaches the project, and which accounts or roles the attacker has.
                av: CVSS 3.1 attack vector of this position: N, A, L or P.
                pr: CVSS 3.1 privileges required of this position: N, L or H.
                evidence: One or more locations, each as path:line "quote" with a short exact quote of what that line says, in target files or operator documents, e.g. backend/auth.py:42 "if not user.is_admin:".
            """
            cls.check_key(key)
            cls.check_text(descr=descr)
            if av not in AV_VALUES or pr not in PR_VALUES:
                raise ToolError(f"av must be one of {AV_VALUES} and pr one of {PR_VALUES}")
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_attacker (key, descr, av, pr, evidence) "
                                  "VALUES (?, ?, ?, ?, ?)", (key, descr.strip(), av, pr, evidence.strip()))
            return f"attacker {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_asset(key: str, descr: str, impact: str, evidence: str) -> str:
            """Record an asset: something whose compromise matters to the project's users or operators. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "host_code_execution", "unpublished_papers".
                descr: What the asset is and who owns it.
                impact: The highest CVSS 3.1 impact if this asset is compromised, as "C:x/I:x/A:x" with x in N, L, H.
                evidence: One or more locations, each as path:line "quote" with a short exact quote of what that line says, in target files or operator documents, e.g. backend/auth.py:42 "if not user.is_admin:".
            """
            cls.check_key(key)
            cls.check_text(descr=descr)
            if not IMPACT_FORMAT.fullmatch(impact):
                raise ToolError(f'impact must look like "C:H/I:L/A:N", got {impact!r}')
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_asset (key, descr, impact, evidence) "
                                  "VALUES (?, ?, ?, ?)", (key, descr.strip(), impact, evidence.strip()))
            return f"asset {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_boundary(key: str, attacker_key: str, asset_key: str, descr: str, access_paths: str,
                                  evidence: str) -> str:
            """Record a security boundary the project defends: an attacker position that must not reach an asset, and the mechanism meant to stop it. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "event_protection".
                attacker_key: Key of a recorded attacker position.
                asset_key: Key of a recorded asset.
                descr: What must not happen, which mechanism enforces it (with locations), and how the project rated past breaches of it if the advisories show that.
                access_paths: Every way input from this attacker position can reach the asset that you found: endpoints or route groups, integrations, uploaded or fetched files, background tasks, each with a location. Later stages check each of them, so list the less obvious ones too.
                evidence: One or more locations, each as path:line "quote" with a short exact quote of what that line says, in target files or operator documents, e.g. backend/auth.py:42 "if not user.is_admin:".
            """
            cls.check_key(key)
            cls.check_text(descr=descr, access_paths=access_paths)
            if not LiteConnector.scalar("SELECT COUNT(*) FROM threat_attacker WHERE key = ?", (attacker_key,)):
                raise ToolError(f"unknown attacker_key {attacker_key!r}; record it with record_attacker first")
            if not LiteConnector.scalar("SELECT COUNT(*) FROM threat_asset WHERE key = ?", (asset_key,)):
                raise ToolError(f"unknown asset_key {asset_key!r}; record it with record_asset first")
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_boundary (key, attacker_key, asset_key, descr, "
                                  "access_paths, evidence) VALUES (?, ?, ?, ?, ?, ?)",
                                  (key, attacker_key, asset_key, descr.strip(), access_paths.strip(), evidence.strip()))
            return f"boundary {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_out_of_scope(key: str, pattern: str, quote: str, evidence: str) -> str:
            """Record a kind of finding the project does not treat as a vulnerability, or a deployment assumption that findings must respect. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "trusted_admin_actions".
                pattern: The kind of finding, concretely enough to match a hypothesis against it.
                quote: The project's own words that say so, quoted exactly.
                evidence: The location of the quote as path:line "quote" (the quote, or its first line, exactly as it appears).
            """
            cls.check_key(key)
            cls.check_text(pattern=pattern, quote=quote)
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_out_of_scope (key, pattern, quote, evidence) "
                                  "VALUES (?, ?, ?, ?)", (key, pattern.strip(), quote.strip(), evidence.strip()))
            return f"out-of-scope pattern {key} recorded. Recorded so far: {cls.format_counts()}"

        async def finish_threat_model(gaps_note: str = "") -> str:
            """Finish the threat model. The first call lists statements of design intent, operator responsibility and trust assumptions found anywhere in the target (code, tests, documentation) and coverage gaps; review them, record what is relevant, then call again. A later call finishes when there are no gaps, or when gaps_note explains each remaining one.

            Args:
                gaps_note: Only when gaps remain after you reviewed them: why each listed gap is not a missing entry.
            """
            if cls.finished:
                return "The threat model is already finished; do not call more tools."
            gaps = cls.find_gaps()
            if not cls.design_shown:
                cls.design_shown = True
                design = cls.find_design_statements()
                return ("Not finished yet. Review these before finishing.\n\n"
                        "## Statements of design intent, operator responsibility or trust found in the target "
                        "(read the ones that may bound what counts as a vulnerability, and record out-of-scope "
                        "patterns, deployment assumptions or boundaries they support)\n"
                        + ("\n".join(design) or "(none)")
                        + "\n\n## Coverage gaps\n" + ("\n".join(gaps) or "(none)")
                        + "\n\nThen call finish_threat_model again.")
            if gaps and not gaps_note.strip():
                return ("Not finished: these gaps remain. Record the missing entries, or call again with gaps_note "
                        "explaining each one.\n" + "\n".join(gaps))
            cls.finished = True
            return f"Threat model finished ({cls.format_counts()}). Stop calling tools and write the final report."

        tools = READ_TOOLS_ASYNC + [LoggedAsyncTool(f) for f in (record_attacker, record_asset, record_boundary,
                                                                 record_out_of_scope, finish_threat_model)]
        if operator_docs:
            root = cls.inputs_dir.resolve()

            def resolve(path: str) -> Path:
                p = (root / path).resolve()
                if not p.is_relative_to(root):
                    raise ToolError(f"path outside the operator documents: {path}")
                return p

            async def read_operator_document(path: str, start: int = 1, end: int = 200) -> str:
                """Read lines of an operator document listed in the user message. Output lines are prefixed with their line number.

                Args:
                    path: Document name as listed in the user message.
                    start: First line to read (1-based, inclusive).
                    end: Last line to read (inclusive). At most 400 lines per call.
                """
                return _read_lines(resolve(path), path, start, end)

            async def grep_operator_documents(pattern: str, path_glob: str = "*") -> str:
                """Search the operator documents with a Python regular expression. Returns name:line: text for each match.

                Args:
                    pattern: Python regular expression, matched per line.
                    path_glob: Glob selecting documents, e.g. "advisories.json".
                """
                return _grep_files(root, (root,), pattern, path_glob, MAX_FILE_BYTES)

            tools += [LoggedAsyncTool(read_operator_document), LoggedAsyncTool(grep_operator_documents)]
        return tools

    @classmethod
    def summarize(cls, operator_docs: list[str]) -> str:
        target = StaticInitializer.target_path
        files = list_target_files(target)
        docs = [f for f in files if f.lower().endswith(DOC_SUFFIXES)]
        config = [f for f in files if CONFIG_NAMES.search(Path(f).name) and f not in docs]
        security = [f for f in files if SECURITY_NAMES.search(f) and f not in docs and f not in config]

        def listing(title: str, items: list[str]) -> str:
            more = f"\n[{len(items)} files, showing first {LIST_MAX}; use list_dir and grep for the rest]" \
                if len(items) > LIST_MAX else ""
            return f"## {title} ({len(items)})\n" + ("\n".join(items[:LIST_MAX]) or "(none)") + more

        sizes = [f"- {n} ({(cls.inputs_dir / n).stat().st_size} bytes)" for n in operator_docs]
        return "\n\n".join([
            f"# Threat unit threat:project\nTarget: {target.name} ({len(files)} files)",
            format_policy_section(target),
            "## Operator documents (read with read_operator_document and grep_operator_documents; cite as name:line)\n"
            + ("\n".join(sizes) if sizes else "(none)"),
            listing("Documentation files", docs),
            listing("Configuration and deployment files", config),
            listing("Files whose path suggests authentication, authorization or sandboxing", security),
        ])

    # 성공 = 공격자 위치, 자산, 경계가 하나 이상이고 finish_threat_model 이 마무리를 받아들임. 끝나면 threat_model.md. FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_async(cls) -> list[UnitResult]:
        unit = UnitThreat("threat:project", UnitKindThreat.PROJECT)
        cls.design_shown = cls.finished = False
        docs = cls.copy_operator_inputs()
        try:
            r = await LLMClient.run_tools_async(
                node=cls.NODE, task_key=unit.key, system=cls.PROMPT.read_text(encoding="utf-8"),
                messages=[{"role": "user", "content": cls.summarize(docs)}], tools=cls.build_tools(docs),
                max_tokens=cls.MAX_TOKENS, max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(asdict(result), kind="threat_unit")
            if exc.status in FATAL_STATUS:
                raise
            return [result]
        counts = cls.count_recorded()
        missing = [k for k in ("attacker", "asset", "boundary") if not counts[k]]
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      f"nothing recorded for: {', '.join(missing)}" if missing else "",
                                      "" if cls.finished else "ended without finish_threat_model") if x)
        result = UnitResult(unit.key, "failed" if missing or not cls.finished else "ok", r.stop_reason, r.iterations,
                            error, r.final.text)
        write_threat_model_md(StaticInitializer.run_dir / "threat_model.md")
        LogStore.put(asdict(result), kind="threat_unit")
        return [result]
