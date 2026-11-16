# Hacker 에이전트
# 코드 상에서: hacker 큐 항목 하나 = 대화 1회 = attempt 디렉터리 하나 (<poc_currdir>/hypothesis<h>/attempt<a>/, states/poc_paths)
# 6-1b: attempt 할당, PoC 쓰기 툴. 읽기 툴은 agents/tools.py 의 build_poc_read_tools (Reviewer 와 공용)
# 실행, 종료 툴 (submit_poc, give_up). 실패 처리는 QueueManager.route_failure (Reviewer reject 와 공용)
# HackerAgent (단위, summarize, run_unit, run_async)
import asyncio
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

import jaa.agents.sandbox as sdbx
from jaa.agents.auditor.auditor_agent import CONTROLS_SQL
from jaa.agents.base_image import BaseImageManager
from jaa.agents.detective.chain_tools import select_parts
from jaa.agents.identifier.identifier_agent import CERTAINTY, ROUTE_SQL
from jaa.agents.prompts import read_prompt
from jaa.agents.recon.recon_agent import ReconAgent
from jaa.agents.sandbox import Sandbox
from jaa.agents.skills import build_skill_read_tools, format_skill_catalog
from jaa.agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool, build_poc_read_tools
from jaa.states.db.db import LiteConnector
from jaa.states.db.tbl_hypothesis import TblHypothesis
from jaa.states.db.tbl_queue import TblQueue
from jaa.states.llm.client import (FATAL_STATUS, PERMANENT_STATUS, REFUSAL, LLMClient, ProviderError, SessionStatus,
                               Unit, UnitResult, describe_refusal)
from jaa.states.logstore import LogStore
from jaa.states.poc_paths import (format_poc_dir, get_attempt_dir, get_exec_dir, get_hypothesis_dir, get_poc_dir,
                              parse_attempt_name)
from jaa.states.queue import QueueManager
from jaa.states.static_init import StaticInitializer

MAX_POC_FILE_BYTES = 1_000_000   # write_poc_file 파일당 상한 (UTF-8 기준)
REQUIRED_FILES = ("Dockerfile", "run.sh", "README.md")     # submit_poc 조건
GIVE_UP_CAUSES = ("env_error", "poc_error", "condition_unmet")
# 종료 툴 반환 끝부분. 내부 라우팅 (requeued ...) 은 알리지 않는다 (Reviewer 와 같은 이유)
FINISHED = "Your work on this hypothesis is finished; do not call more tools."


# <poc_currdir>/hypothesis<h>/ 아래 attempt<n> 디렉터리의 최댓값 + 1. 처음이면 1. 이전 attempt 는 안 지음 (다음 대화가 읽어야)
# 같은 hypothesis 를 두 worker 가 동시에 처리하지 않으므로 (uq_queue_active) 겹치면 덮어쓰지 않고 예외
# 반환: (attempt, PoC 디렉터리 attempt<a>/poc/). 실행 로그는 첫 execute_poc 때 attempt<a>/logs/ 에 생긴다
def allocate_poc_dir(hypothesis_id: int) -> tuple[int, Path]:
    base = get_hypothesis_dir(hypothesis_id)
    used = [n for d in base.glob("*") if d.is_dir() and (n := parse_attempt_name(d.name)) is not None] \
        if base.is_dir() else []
    attempt = max(used, default=0) + 1
    get_attempt_dir(hypothesis_id, attempt).mkdir(parents=True, exist_ok=False)
    path = get_poc_dir(hypothesis_id, attempt)
    path.mkdir()
    return attempt, path


# 대화마다 새로 만든다. 쓰기 범위 (attempt 디렉터리) 는 클로저로 고정 (동시에 도는 단위끼리 섞이지 않게)
def build_poc_tools(status: SessionStatus) -> list[LoggedAsyncTool]:
    root = Path(status.attempt_dir).resolve()

    def check_open() -> None:
        if status.finished:
            raise ToolError("this conversation already ended with submit_poc or give_up")

    async def write_poc_file(name: str, content: str) -> str:
        """Write a file of the proof of concept in the current attempt directory. Subdirectories are created; an existing file is overwritten.

        Args:
            name: File path relative to the attempt directory, e.g. "Dockerfile" or "src/poc.py".
            content: Full file content.
        """
        check_open()
        if not name or Path(name).is_absolute():
            raise ToolError(f"invalid file name: {name!r}")
        p = (root / name).resolve()
        if p == root or not p.is_relative_to(root):
            raise ToolError(f"path outside attempt directory: {name}")
        if p.is_dir():
            raise ToolError(f"is a directory: {name}")
        data = content.encode("utf-8")
        if len(data) > MAX_POC_FILE_BYTES:
            raise ToolError(f"{len(data)} bytes exceeds MAX_POC_FILE_BYTES ({MAX_POC_FILE_BYTES})")
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        except (FileExistsError, NotADirectoryError):
            raise ToolError(f"a path component is a file: {name}") from None
        status.write_seq += 1
        return f"wrote {name} ({len(data)} bytes)"

    async def execute_poc() -> str:
        """Build the attempt directory with docker (the target repository is available as the build context named "target") and run the image. Returns exit code and output of each step.
        """
        check_open()
        seq = status.write_seq                # 실행 중에 쓴 파일은 이 실행에 반영됐다고 보지 않는다
        status.exec_seq += 1
        log_dir = get_exec_dir(status.hypothesis_id, status.attempt, status.exec_actor, status.exec_seq)
        result = await Sandbox.execute(root, StaticInitializer.target_path,
                                       f"{sdbx.IMAGE_PREFIX}-{status.hypothesis_id}-{status.attempt}", log_dir)
        status.executed_seq = seq
        status.last_exec_ref = (result.run or result.build).log_ref
        status.last_build_ok = result.build.exit_code == 0
        return Sandbox.format_result(result, log_dir.relative_to(StaticInitializer.poc_currdir).as_posix())

    async def submit_poc(summary: str) -> str:
        """Submit the proof of concept for review. Requires Dockerfile, run.sh and README.md, and an execute_poc run after the last file write. Ends the conversation's work.

        Args:
            summary: What the proof of concept shows and which output proves it.
        """
        check_open()
        missing = [n for n in REQUIRED_FILES if not (root / n).is_file()]
        if missing:
            raise ToolError(f"missing files: {', '.join(missing)}")
        if status.executed_seq != status.write_seq:
            raise ToolError("files changed since the last execute_poc (or never executed); run execute_poc first")
        key = f"{status.hypothesis_id}:{status.attempt}"
        with LiteConnector.transaction():
            QueueManager.finish(status.queue_id)
            QueueManager.enqueue("review", "poc", key)
        status.finished = True
        # 실행에 성공한 PoC 의 설치 부분을 base 후보로 (실패해도 submit 은 그대로)
        if status.last_build_ok:
            try:
                await BaseImageManager.register(root / "Dockerfile", format_poc_dir(status.hypothesis_id, status.attempt))
            except Exception as exc:  # noqa: BLE001
                LogStore.put({"source": key, "error": repr(exc)}, kind="base_image")
        return f"Proof of concept submitted for review. {FINISHED}"

    async def give_up(cause: str, fail_descr: str, certainty: str, cvss: float) -> str:
        """Stop trying and report why the proof of concept failed. Ends the conversation's work.

        Args:
            cause: "env_error" (the environment could not be built or the server would not start), "poc_error" (the proof of concept kept failing with errors) or "condition_unmet" (environment and proof of concept work, but the attack does not succeed).
            fail_descr: What was tried and why it failed, specific enough for the next attempt.
            certainty: Re-estimated certainty of the hypothesis: "high", "medium" or "low".
            cvss: Re-estimated CVSS 3.1 base score, 0.0 to 10.0.
        """
        check_open()
        if cause not in GIVE_UP_CAUSES:
            raise ToolError(f"cause must be one of {GIVE_UP_CAUSES}")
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
        return f"give_up recorded ({cause}). {FINISHED}"

    return [LoggedAsyncTool(f) for f in (write_poc_file, execute_poc, submit_poc, give_up)]


class UnitKindHacker(Enum):
    HYPOTHESIS = "hyp"


# task_key 는 hacker:<hypothesis_id>:<attempt>. attempt 는 대화 시작 전에 할당하므로 키에 넣는다
@dataclass(frozen=True)
class UnitHacker(Unit):
    queue_id: int
    hypothesis_id: int
    attempt: int


class HackerAgent:
    NODE = "hacker"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "hacker_prompt.v1.md"
    MAX_ITERATIONS = 100     # 쓰기, 빌드, 실행, 수정이 한 대화에 들어가서 Identifier 의 30 과 별개
    MAX_TOKENS = 16000
    MAX_ENV_ERRORS = 20      # summarize 에 넣는 다른 계보의 env_error 수 (최근 것부터)

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("HackerAgent is a non-instance class")

    @classmethod
    def to_unit(cls, row: TblQueue, attempt: int) -> UnitHacker:
        hid = int(row.item_key)
        return UnitHacker(f"hacker:{hid}:{attempt}", UnitKindHacker.HYPOTHESIS, row.id, hid, attempt)

    # 프롬프트는 호출 시점에 읽는다. 연결된 skill 이 있으면 끝에 목차
    @classmethod
    def read_system_prompt(cls) -> str:
        prompt = read_prompt(cls.PROMPT)
        catalog = format_skill_catalog(StaticInitializer.skills, cls.NODE)
        return f"{prompt}\n\n{catalog}" if catalog else prompt

    # 단위 입력: hypothesis 와 경로, 계보의 failure 전부, 이전 attempt, 다른 계보의 env_error
    @classmethod
    def summarize(cls, unit: UnitHacker) -> str:
        table = ReconAgent._format_table
        hid = unit.hypothesis_id
        network = ("none (the run step has no network access)" if Sandbox.network_none
                   else "allowed")
        return "\n\n".join([
            f"# Hacker unit {unit.key}\n"
            f"Attempt {unit.attempt}. Write the proof of concept under {format_poc_dir(hid, unit.attempt)}/ "
            "with write_poc_file.\n"
            "The target repository is the docker build context named \"target\": "
            "copy it in the Dockerfile with `COPY --from=target . /target`.\n"
            f"Run step network: {network}",
            *([s] if (s := BaseImageManager.format_hacker_section()) else []),
            table("Hypothesis", f"""
                SELECT h.id, h.root_id, h.origin, h.descr, h.certainty, h.cvss, h.taint_path_id, {ROUTE_SQL},
                       h.control_id, h.missing_check, h.location
                FROM hypothesis h LEFT JOIN taint_paths tp ON tp.id = h.taint_path_id WHERE h.id = ?""", (hid,)),
            *cls._format_target(hid),
            table("Failures of this hypothesis lineage (poc_dir is readable with read_poc_file)", """
                SELECT f.hypothesis_id, f.failure_cause, f.fail_descr, f.attempt, f.poc_dir, h.descr AS hypothesis
                FROM failure f JOIN hypothesis h ON h.id = f.hypothesis_id
                WHERE h.root_id = (SELECT root_id FROM hypothesis WHERE id = ?) ORDER BY f.id""", (hid,)),
            cls._format_previous_attempts(unit),
            table("Environment errors from other hypotheses on this target (most recent)", """
                SELECT * FROM (
                    SELECT f.id, f.hypothesis_id, f.fail_descr, f.poc_dir
                    FROM failure f JOIN hypothesis h ON h.id = f.hypothesis_id
                    WHERE f.failure_cause = 'env_error'
                      AND h.root_id != (SELECT root_id FROM hypothesis WHERE id = ?)
                    ORDER BY f.id DESC LIMIT ?) ORDER BY id""", (hid, cls.MAX_ENV_ERRORS)),
        ])

    # taint path 가설: 경로 노드. control 가설: 대상 핸들러의 control 기록과 같은 묶음의 다른 기록
    # detective / chain 가설: 지도 경로가 없다. 핵심 위치와 영역 (단계는 가설 설명에)
    @classmethod
    def _format_target(cls, hid: int) -> list[str]:
        table = ReconAgent._format_table
        h = TblHypothesis.select(hid)
        control_id = h.control_id
        if h.taint_path_id is None and control_id is None:
            out = [f"## Target\nThis hypothesis was found by reading the code directly; it has no path in the code map. "
                   f"Follow the steps in its description. Core location: {h.location}",
                   table("Area it was found in", "SELECT id, name, descr, paths FROM area WHERE id = ?", (h.area_id,))
                   if h.area_id is not None else "## Area it was found in\n(whole repository)"]
            if h.origin == "chain":
                parts = {p["id"]: p for p in select_parts()}
                steps = LiteConnector.query("SELECT seq, part_id, location, effect FROM chain_step "
                                            "WHERE hypothesis_id = ? ORDER BY seq", (hid,))
                lines = ["seq\tpart_id\tlocation\teffect\tpart proof-of-concept directory (read_poc_file)"] + [
                    f"{r['seq']}\t{r['part_id'] or '-'}\t{r['location']}\t{r['effect']}\t"
                    f"{parts[r['part_id']]['poc_dir'] if r['part_id'] in parts else '-'}" for r in steps]
                out.append(f"## Chain steps ({len(steps)})\n" + "\n".join(lines))
            return out
        if control_id is None:
            return [table("Path nodes", """
                SELECT n.seq, coalesce(fn.qualname, '<module>') AS function, f.path || ':' || n.line AS location,
                       n.snippet
                FROM taint_path_nodes n JOIN files f ON f.id = n.file_id LEFT JOIN functions fn ON fn.id = n.function_id
                WHERE n.path_id = (SELECT taint_path_id FROM hypothesis WHERE id = ?) ORDER BY n.seq""", (hid,))]
        return [
            table("Target handler and its recorded controls",
                  CONTROLS_SQL.format(extra="c.checks, c.note", where="c.id = ?"), (control_id,)),
            table("Other handlers audited with it (compare: a handler here may have the check the target lacks)",
                  CONTROLS_SQL.format(extra="c.checks, c.note",
                                      where="c.group_key = (SELECT group_key FROM control WHERE id = ?) AND c.id != ?"),
                  (control_id, control_id)),
        ]

    # 같은 hypothesis 의 이전 attempt 디렉터리와 파일 목록. 현재 attempt 는 제외
    @classmethod
    def _format_previous_attempts(cls, unit: UnitHacker) -> str:
        base = get_hypothesis_dir(unit.hypothesis_id)
        nums = sorted(n for d in base.glob("*") if d.is_dir() and (n := parse_attempt_name(d.name)) is not None
                      and n != unit.attempt) if base.is_dir() else []
        lines = []
        for n in nums:
            d = get_poc_dir(unit.hypothesis_id, n)
            files = sorted(f.relative_to(d).as_posix() for f in d.rglob("*") if f.is_file())
            lines.append(f"{format_poc_dir(unit.hypothesis_id, n)}/: {', '.join(files) if files else '(empty)'}")
        return ("## Previous attempts of this hypothesis (readable with read_poc_file)\n"
                + ("\n".join(lines) if lines else "(none)"))

    # 공용 읽기 툴, poc 루트 전체 읽기, 이 대화의 쓰기, 실행, 종료 툴
    @classmethod
    def build_tools(cls, status: SessionStatus) -> list:
        return (READ_TOOLS_ASYNC + build_poc_read_tools(StaticInitializer.poc_currdir) + build_poc_tools(status)
                + build_skill_read_tools(StaticInitializer.skills, StaticInitializer.skills_path, cls.NODE))

    # 성공: submit_poc 또는 give_up 이 커밋됨. 큐는 그 툴이 이미 처리했으므로 건드리지 않음
    #   (커밋 뒤 max_iterations, max_tokens, ProviderError 로 끝나도 성공. fail 을 부르면 done 항목이 pending 으로 되살아난다)
    # 실패: 종료 툴 없이 끝남. 큐 항목 재시도, 재시도 상한으로 failed 가 되면 hypothesis 를 abandoned 로
    # PERMANENT_STATUS 는 재시도 없이 failed. FATAL_STATUS 는 로그를 남기고 다시 raise (실행 전체 중단)
    @classmethod
    async def run_unit(cls, row: TblQueue) -> UnitResult:
        attempt, path = allocate_poc_dir(int(row.item_key))
        unit = cls.to_unit(row, attempt)
        status = SessionStatus(unit.hypothesis_id, attempt, path, row.id)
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
                LogStore.put(asdict(result), kind="hacker_unit")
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
                result.error = "ended without submit_poc or give_up"
            QueueManager.fail(row.id, result.stop_reason, permanent)
            h = TblHypothesis.select(unit.hypothesis_id)
            if h.status == "open" and TblQueue.select(row.id).status == "failed":
                h.status = "abandoned"
                h.upsert()
        LogStore.put(asdict(result), kind="hacker_unit")
        return result

    # hacker 큐가 빌 때까지 workers 개가 동시에 꺼내 처리 (단독 실행용. Lv2 실행은 AgentOrchestrator)
    # 실패한 항목 (pending 으로 돌아감) 과 give_up(env_error, poc_error) 으로 다시 들어온 항목도 같은 실행 안에서 처리
    @classmethod
    async def run_async(cls, workers: int) -> list[UnitResult]:
        results: list[UnitResult] = []

        async def work() -> None:
            while (row := QueueManager.pop("hacker")) is not None:
                results.append(await cls.run_unit(row))

        # FATAL_STATUS 로 worker 하나가 raise 하면 TaskGroup 이 나머지를 취소. 진행 중이던 항목은 running 으로 남는다
        try:
            async with asyncio.TaskGroup() as tg:
                for _ in range(workers):
                    tg.create_task(work())
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        return results
