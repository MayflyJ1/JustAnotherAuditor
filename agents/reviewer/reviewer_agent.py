# Reviewer 에이전트. 성공 판정
# 단위 = review 큐 항목 하나 = 제출된 PoC 하나 (<hid>:<attempt>) 에 대한 대화 1회
# 실행, 판정 툴 (approve, reject). 판정은 이 대화에서 직접 실행한 뒤에만 (Hacker 의 실행 결과를 믿지 않음)
# ReviewerAgent (단위, summarize, run_unit, run_async). 입력은 제출된 poc 디렉터리와 README 뿐
import asyncio
import json
import os
import re
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

import agents.sandbox as sdbx
from agents.base_image import BaseImageManager
from agents.identifier.identifier_agent import CERTAINTY
from agents.sandbox import Sandbox
from agents.skills import build_skill_read_tools, format_skill_catalog
from agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool, _clip, build_poc_read_tools
from states.db.tbl_hypothesis import TblHypothesis
from states.db.tbl_queue import TblQueue
from states.llm.client import (FATAL_STATUS, PERMANENT_STATUS, REFUSAL, LLMClient, ProviderError, SessionStatus,
                               Unit, UnitResult, describe_refusal)
from states.logstore import LogStore
from states.cvss import calculate_cvss_score, format_cvss_vector, parse_cvss_vector
from states.poc_paths import format_poc_dir, get_exec_actor_dir, get_exec_dir, get_poc_dir
from states.security_policy import format_policy_section
from states.queue import QueueManager
from states.static_init import StaticInitializer
from states.threat_model import format_hypothesis_threat, format_threat_section

REJECT_CAUSES = ("review_poc", "review_hypothesis")
CWE_FORMAT = re.compile(r"CWE-[0-9]+")   # 형식만 검사 (목록 대조 없음)
# 판정 툴 반환 끝부분. 내부 라우팅 (requeued ...) 은 알리지 않는다: 모델이 그 문자열을 "판정이 받아들여지지 않음" 으로 읽을 수 있다
FINISHED = "Your review is finished; do not call more tools."
# 재시도 대화에 넣는 이전 시도 기록의 상한. 전체는 _clip (20KB)
NOTES_TOOLS = 80            # 시도당 툴 호출 목록 (최근 것)
NOTES_INPUT_CHARS = 150     # 툴 입력
NOTES_EXEC_CHARS = 3000     # 마지막 execute_poc 결과의 끝부분
NOTES_FINAL_CHARS = 2000    # 마지막 응답 텍스트


# 대화마다 새로 만든다. 대상 attempt 디렉터리, review 항목은 status 로 고정
def build_review_tools(status: SessionStatus) -> list[LoggedAsyncTool]:
    root = Path(status.attempt_dir).resolve()

    def check_open() -> None:
        if status.finished:
            raise ToolError("this conversation already ended with approve or reject")

    # false positive 를 막기 위해 approve, reject 모두 실제 실행을 요구
    def check_executed() -> None:
        if status.executed_seq is None:
            raise ToolError("run execute_poc before giving a verdict")

    async def execute_poc() -> str:
        """Build the submitted proof-of-concept directory with docker (the target repository is the build context named "target") and run the image yourself. Returns exit code and output of each step. Do not trust any earlier run.
        """
        check_open()
        seq = status.write_seq
        status.exec_seq += 1
        log_dir = get_exec_dir(status.hypothesis_id, status.attempt, status.exec_actor, status.exec_seq)
        result = await Sandbox.execute(root, StaticInitializer.target_path,
                                       f"{sdbx.IMAGE_PREFIX}-review-{status.hypothesis_id}-{status.attempt}", log_dir)
        status.executed_seq = seq
        status.last_exec_ref = (result.run or result.build).log_ref
        return Sandbox.format_result(result, Path(os.path.relpath(log_dir, root)).as_posix())

    # 벡터는 순서 자유로 받아 표준 순서로 저장, 점수는 코드가 계산
    async def approve(success_descr: str, cwe: str, cvss_vector: str) -> str:
        """Accept the proof of concept: your own run met the README's success condition and the result came from the target code. Ends the conversation's work.

        Args:
            success_descr: The output of your run that proves the attack, and why it can only come from the target.
            cwe: The most specific CWE for the verified weakness, as "CWE-<number>", e.g. "CWE-22".
            cvss_vector: CVSS 3.1 base vector from what you verified, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N". The score is computed from it.
        """
        check_open()
        check_executed()
        if not success_descr.strip():
            raise ToolError("success_descr is empty")
        if not CWE_FORMAT.fullmatch(cwe):
            raise ToolError(f'cwe must look like "CWE-<number>", got {cwe!r}')
        try:
            vector = format_cvss_vector(parse_cvss_vector(cvss_vector))
        except ValueError as exc:
            raise ToolError(f"invalid cvss_vector: {exc}") from None
        score = calculate_cvss_score(vector)
        try:
            QueueManager.route_success(status.queue_id, status.hypothesis_id, success_descr, status.attempt,
                                       format_poc_dir(status.hypothesis_id, status.attempt), status.last_exec_ref,
                                       cwe, vector, score)
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        status.finished = True
        return f"Verdict recorded (approve, CVSS {score}). {FINISHED}"

    async def reject(cause: str, fail_descr: str, certainty: str, cvss: float) -> str:
        """Reject the proof of concept. Ends the conversation's work.

        Args:
            cause: "review_poc" (a problem with the proof of concept: it does not reproduce, its success condition does not prove the hypothesis, or it produces the result without the target code) or "review_hypothesis" (the proof of concept works as intended but no real security impact follows, e.g. intended behavior or an action only privileged users can take).
            fail_descr: What you ran, what you saw, and why it fails, specific enough for the next attempt.
            certainty: Re-estimated certainty of the hypothesis: "high", "medium" or "low".
            cvss: Re-estimated CVSS 3.1 base score, 0.0 to 10.0.
        """
        check_open()
        check_executed()
        if cause not in REJECT_CAUSES:
            raise ToolError(f"cause must be one of {REJECT_CAUSES}")
        if certainty not in CERTAINTY:
            raise ToolError(f"certainty must be one of {CERTAINTY}")
        if not 0 <= cvss <= 10:
            raise ToolError("cvss must be between 0.0 and 10.0")
        if not fail_descr.strip():
            raise ToolError("fail_descr is empty")
        try:
            QueueManager.route_failure(status.queue_id, status.hypothesis_id, cause, fail_descr, status.attempt,
                                       format_poc_dir(status.hypothesis_id, status.attempt), status.last_exec_ref,
                                       certainty, cvss)
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        status.finished = True
        return f"Verdict recorded (reject, {cause}). {FINISHED}"

    return [LoggedAsyncTool(f) for f in (execute_poc, approve, reject)]


class UnitKindReviewer(Enum):
    POC = "poc"


# task_key 는 review:<hypothesis_id>:<attempt>. 같은 항목을 재시도하면 같은 키 (Identifier 와 같은 방식)
@dataclass(frozen=True)
class UnitReviewer(Unit):
    queue_id: int
    hypothesis_id: int
    attempt: int


class ReviewerAgent:
    NODE = "reviewer"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "reviewer_prompt.v1.md"
    MAX_ITERATIONS = 30
    MAX_TOKENS = 16000

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("ReviewerAgent is a non-instance class")

    @classmethod
    def to_unit(cls, row: TblQueue) -> UnitReviewer:
        hid, attempt = (int(x) for x in row.item_key.split(":"))
        return UnitReviewer(f"review:{hid}:{attempt}", UnitKindReviewer.POC, row.id, hid, attempt)

    # 프롬프트는 호출 시점에 읽는다. 연결된 skill 이 있으면 끝에 목차
    @classmethod
    def read_system_prompt(cls) -> str:
        prompt = cls.PROMPT.read_text(encoding="utf-8")
        catalog = format_skill_catalog(StaticInitializer.skills, cls.NODE)
        return f"{prompt}\n\n{catalog}" if catalog else prompt

    # 제출된 PoC 디렉터리 (attempt<a>/poc/)
    @classmethod
    def attempt_dir(cls, unit: UnitReviewer) -> Path:
        return get_poc_dir(unit.hypothesis_id, unit.attempt)

    # 단위 입력: 제출된 디렉터리의 파일 목록, README 전문 (20KB 상한), 보안 정책 문서, 위협 모델과 가설의 공격자, 자산 주장 (있을 때)
    @classmethod
    def summarize(cls, unit: UnitReviewer) -> str:
        d = cls.attempt_dir(unit)
        files = sorted(f.relative_to(d).as_posix() for f in d.rglob("*") if f.is_file())
        readme = d / "README.md"
        network = "none (the run step has no network access)" if Sandbox.network_none else "allowed"
        return "\n\n".join([
            f"# Review unit {unit.key}\n"
            f"Submitted proof of concept: {format_poc_dir(unit.hypothesis_id, unit.attempt)}/. read_poc_file, "
            "list_poc_dir and grep_poc paths are relative to this directory.\n"
            "The target repository is the docker build context named \"target\" "
            "(the Dockerfile copies it with `COPY --from=target . /target`).\n"
            f"Run step network: {network}",
            "## Files\n" + ("\n".join(files) if files else "(none)"),
            *([s] if (s := BaseImageManager.format_reviewer_section(d / "Dockerfile")) else []),
            "## README.md (written by the proof-of-concept author; claims, not evidence)\n"
            + (_clip(readme.read_text(encoding="utf-8", errors="replace")) if readme.is_file() else "(missing)"),
            format_policy_section(StaticInitializer.target_path),
            *([t] if (t := format_threat_section()) else []),
            *([c] if (c := format_hypothesis_threat(
                unit.hypothesis_id, "Attacker position and asset claimed by the hypothesis stage (claims, not evidence)"))
              else []),
            *([notes] if (notes := cls._format_earlier_attempts(unit)) else []),
        ])

    # 같은 항목을 다시 꺼낸 대화 (큐 attempts >= 1) 에 이전 시도의 기록: 끝난 이유, 호출한 툴, 마지막 실행 결과, 마지막 응답
    # 같은 task_key 의 로그만 읽는다 (Hacker 로그, hypothesis, failure 는 넣지 않는다). 시도는 reviewer_unit 로그로 나눈다
    @classmethod
    def _format_earlier_attempts(cls, unit: UnitReviewer) -> str:
        if LogStore.root is None or TblQueue.select(unit.queue_id).attempts == 0:
            return ""
        attempts, tools = [], []
        for f in sorted(LogStore.root.glob("*.json")):
            kind = f.stem.split("_", 1)[1]
            if kind not in ("tool", "reviewer_unit"):
                continue
            e = json.loads(f.read_text(encoding="utf-8"))
            if kind == "tool" and e.get("task_key") == unit.key:
                tools.append(e)
            elif kind == "reviewer_unit" and e.get("key") == unit.key:
                attempts.append((e, tools))
                tools = []
        if not attempts:
            return ""
        parts = ["## Notes from earlier review attempts on this submission (they ended without a verdict)"]
        for i, (r, ts) in enumerate(attempts, 1):
            lines = [f"### Attempt {i}: ended with {r['stop_reason']} after {r['iterations']} requests",
                     "Tools called (most recent last):"]
            lines += [f"- {t['tool']} {json.dumps(t.get('input'), ensure_ascii=False)[:NOTES_INPUT_CHARS]}"
                      + (" (error)" if "error" in t else "") for t in ts[-NOTES_TOOLS:]]
            runs = [t["output"] for t in ts if t["tool"] == "execute_poc" and "output" in t]
            if runs:
                lines += ["Last execute_poc result (tail):", runs[-1][-NOTES_EXEC_CHARS:]]
            lines += ["Last response:", (r.get("final_text") or "(none)")[:NOTES_FINAL_CHARS]]
            parts.append("\n".join(lines))
        return _clip("\n\n".join(parts))

    # target 읽기 (query_map 제외, 지도 의존 배제), 제출된 attempt 디렉터리와 이 대화의 실행 로그만 읽기, 실행과 판정
    @classmethod
    def build_tools(cls, status: SessionStatus) -> list:
        logs = get_exec_actor_dir(status.hypothesis_id, status.attempt, status.exec_actor)
        return ([t for t in READ_TOOLS_ASYNC if t.name != "query_map"]
                + build_poc_read_tools(status.attempt_dir, extra_roots=[logs]) + build_review_tools(status)
                + build_skill_read_tools(StaticInitializer.skills, StaticInitializer.skills_path, cls.NODE))

    # 성공: approve 또는 reject 가 커밋됨. 큐는 그 툴이 이미 처리했으므로 건드리지 않는다 (HackerAgent.run_unit 과 같은 규칙)
    # 실패: 판정 없이 끝남. 큐 항목 재시도, 재시도 상한 (또는 PERMANENT) 으로 failed 가 되면 hypothesis 를 abandoned 로
    #   (판정받지 못한 PoC 는 디렉터리와 로그로 남는다. cli 출력을 다듬을 때 다시 볼 것)
    @classmethod
    async def run_unit(cls, row: TblQueue) -> UnitResult:
        unit = cls.to_unit(row)
        # 실행 로그는 review<k> (k = 이 항목의 시도 번호). 재시도 대화끼리 로그가 섞이지 않는다
        status = SessionStatus(unit.hypothesis_id, unit.attempt, cls.attempt_dir(unit), row.id,
                               exec_actor=f"review{TblQueue.select(row.id).attempts + 1}")
        permanent = False
        try:
            r = await LLMClient.run_tools_async(
                node=cls.NODE, task_key=unit.key, system=cls.read_system_prompt(),
                messages=[{"role": "user", "content": cls.summarize(unit)}], tools=cls.build_tools(status),
                max_tokens=cls.MAX_TOKENS, max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            if exc.status in FATAL_STATUS:
                result.status = "ok" if status.finished else "failed"
                LogStore.put(asdict(result), kind="reviewer_unit")
                raise
            permanent = exc.status in PERMANENT_STATUS
        else:
            result = UnitResult(unit.key, "failed", r.stop_reason, r.iterations, final_text=r.final.text)
            if r.stop_reason == REFUSAL:             # 같은 입력이면 다시 거절되므로 재시도하지 않는다
                result.error = describe_refusal(r)
                permanent = True

        if status.finished:
            result.status = "ok"
        else:
            if result.stop_reason == "end_turn":
                result.error = "ended without approve or reject"
            QueueManager.fail(row.id, result.stop_reason, permanent)
            h = TblHypothesis.select(unit.hypothesis_id)
            if h.status == "open" and TblQueue.select(row.id).status == "failed":
                h.status = "abandoned"
                h.upsert()
        LogStore.put(asdict(result), kind="reviewer_unit")
        return result

    # review 큐가 빌 때까지 workers 개가 동시에 꺼내 처리 (단독 실행용. Lv2 실행은 AgentOrchestrator)
    @classmethod
    async def run_async(cls, workers: int) -> list[UnitResult]:
        results: list[UnitResult] = []

        async def work() -> None:
            while (row := QueueManager.pop("review")) is not None:
                results.append(await cls.run_unit(row))

        # FATAL_STATUS 로 worker 하나가 raise 하면 TaskGroup 이 나머지를 취소. 진행 중이던 항목은 running 으로 남는다
        try:
            async with asyncio.TaskGroup() as tg:
                for _ in range(workers):
                    tg.create_task(work())
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        return results
