# Reporter 에이전트. Lv2 가 끝난 뒤 success 를 root cause 별로 묶고 (묶기), 묶음마다 리포트 초안을 쓴다 (쓰기)
# 판정을 바꾸지 않는다 (success 를 지우거나 reject 하지 않음)
# 묶기 대상 (select_report_items), 묶기 툴 (add_report_group, remove_report_group), 남은 항목 (find_ungrouped)
# ReporterAgent 묶기 대화 (summarize_group, run_group_async), 실패 시 1:1 대체 (fallback_groups)
# 쓰기 대화 (report 큐, write_report, flag_suspect), 코드 머리말, index.md, run_async (전체 흐름)
import asyncio
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from anthropic.lib.tools import ToolError

from jaa.agents.auditor.auditor_agent import CONTROLS_SQL
from jaa.agents.prompts import read_prompt
from jaa.agents.recon.recon_agent import ReconAgent
from jaa.agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool, build_poc_read_tools
from jaa.states.db.db import LiteConnector
from jaa.states.db.tbl_report_group import TblReportGroup
from jaa.states.db.tbl_report_member import TblReportMember
from jaa.states.llm.client import (FATAL_STATUS, PERMANENT_STATUS, REFUSAL, LLMClient, ProviderError, UnitResult,
                               describe_refusal)
from jaa.states.db.tbl_queue import TblQueue
from jaa.states.logstore import LogStore
from jaa.states.poc_paths import decode_poc_dir
from jaa.states.queue import QueueManager
from jaa.states.security_policy import format_policy_section
from jaa.states.static_init import StaticInitializer

FALLBACK_ROOT_CAUSE = "(not grouped: grouping conversation failed)"
HEADER_END = "<!-- end of AutoCVE header: the facts above come from the database -->"
# success 의 종류, sink, 진입점. taint path success 는 경로의 entrypoint 와 sink, control success 는
# 핸들러의 라우트와 def 위치, 빠진 검사. s 는 success 별칭
SUCCESS_COLUMNS = """
    CASE WHEN s.control_id IS NOT NULL THEN 'control' WHEN s.taint_path_id IS NOT NULL THEN 'taint_path'
         ELSE s.origin END AS kind, s.location,
    sf.path || ':' || sk.line AS sink, coalesce(e.route, ce.route) AS entry_route,
    coalesce(ef.path || ':' || e.line, cf.path || ':' || cfn.start_line) AS entry, s.missing_check"""
SUCCESS_JOINS = """
    LEFT JOIN taint_paths tp ON tp.id = s.taint_path_id
    LEFT JOIN sinkable sk ON sk.id = tp.sinkable_id LEFT JOIN files sf ON sf.id = sk.file_id
    LEFT JOIN entrypoints e ON e.id = tp.entrypoint_id LEFT JOIN files ef ON ef.id = e.file_id
    LEFT JOIN control c ON c.id = s.control_id LEFT JOIN entrypoints ce ON ce.id = c.entrypoint_id
    LEFT JOIN functions cfn ON cfn.id = ce.function_id LEFT JOIN files cf ON cf.id = cfn.file_id"""
_SUCCESS_ROWS = f"""
    SELECT s.id, s.hypothesis_id, s.taint_path_id, s.control_id, s.cwe, s.cvss_vector, s.cvss, s.poc_dir, s.descr,
           s.success_descr, {SUCCESS_COLUMNS}, m.suspect_reason
    FROM report_member m JOIN success s ON s.id = m.ref_id {SUCCESS_JOINS}
    WHERE m.group_id = ? AND m.kind = 'success' ORDER BY s.cvss DESC, s.id"""
_MERGED_ROWS = """
    SELECT h.id, h.sink, h.descr, h.duplicate_of, h.control_id FROM report_member m JOIN merged_hypothesis h ON h.id = m.ref_id
    WHERE m.group_id = ? AND m.kind = 'merged' ORDER BY h.id"""


# 대상이 git 저장소의 최상위일 때만 HEAD 커밋. 상위 디렉터리의 저장소 (테스트 대상이 이 저장소 안에 있는 경우) 커밋은 쓰지 않는다
def get_target_commit(target: Path) -> str:
    target = Path(target).resolve()
    try:
        top = subprocess.run(["git", "-C", str(target), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
        if top.returncode != 0 or Path(top.stdout.strip()).resolve() != target:
            return "unknown"
        head = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], capture_output=True, text=True)
    except FileNotFoundError:
        return "unknown"
    return head.stdout.strip() if head.returncode == 0 else "unknown"


def get_report_dir() -> Path:
    if StaticInitializer.run_dir is None:
        raise RuntimeError("run_dir is not initialized")
    return StaticInitializer.run_dir / "report"


# 쓰기 대화 1회의 메모리 상태. body: 마지막 write_report 본문 (None 이면 아직 안 씀)
@dataclass
class ReportState:
    body: str | None = None


# 묶기 대상: success 전부, merged 초안 중 가리키는 가설 (duplicate_of) 이 success 인 것
#   가리킨 가설이 superseded 여도 같은 계보 (root_id) 의 가설이 success 면 포함. success 와 연결 없는 merged 는 제외
#   리포트 본문에서 merged 경로는 확인된 경로가 아니라 추가로 가능한 경로로만 제시한다
# 반환: (success id 목록, {merged id: 가리키는 success id 집합})
def select_report_items() -> tuple[list[int], dict[int, set[int]]]:
    success = LiteConnector.query("SELECT id, hypothesis_id, root_id FROM success ORDER BY id")
    by_hyp = {r["hypothesis_id"]: r["id"] for r in success}
    by_root: dict[int, set[int]] = {}
    for r in success:
        by_root.setdefault(r["root_id"], set()).add(r["id"])
    root_of = {r["id"]: r["root_id"] for r in LiteConnector.query("SELECT id, root_id FROM hypothesis")}
    merged: dict[int, set[int]] = {}
    for r in LiteConnector.query("SELECT id, duplicate_of FROM merged_hypothesis WHERE status = 'merged' ORDER BY id"):
        targets: set[int] = set()
        for h in (int(x) for x in r["duplicate_of"].split(",")):
            if h in by_hyp:
                targets.add(by_hyp[h])
            targets |= by_root.get(root_of.get(h), set())
        if targets:
            merged[r["id"]] = targets
    return [r["id"] for r in success], merged


# 아직 어느 묶음에도 없는 대상. 반환: (success id 목록, merged id 목록)
def find_ungrouped() -> tuple[list[int], list[int]]:
    success, merged = select_report_items()
    grouped = {(r["kind"], r["ref_id"]) for r in LiteConnector.query("SELECT kind, ref_id FROM report_member")}
    return ([i for i in success if ("success", i) not in grouped],
            [i for i in sorted(merged) if ("merged", i) not in grouped])


def _format_ungrouped() -> str:
    success, merged = find_ungrouped()
    if not success and not merged:
        return "All items are grouped."
    return f"Ungrouped: success {success}, merged {merged}."


# 묶기 대화의 쓰기 툴. 검사를 통과한 호출만 한 트랜잭션으로 기록한다 (거부된 호출은 DB 를 바꾸지 않는다)
def build_group_tools() -> list[LoggedAsyncTool]:

    async def add_report_group(success_ids: list[int], merged_ids: list[int], root_cause: str) -> str:
        """Group successes that share one root cause, together with merged drafts that point to them. Every success must end up in exactly one group.

        Args:
            success_ids: Ids of success rows with the same root cause (at least one).
            merged_ids: Ids of merged drafts for this group. Each must be grouped with one of the successes its duplicate_of points to. May be empty.
            root_cause: The shared defect: where it is (file:line) and what is wrong.
        """
        if not success_ids:
            raise ToolError("a group needs at least one success")
        if not root_cause.strip():
            raise ToolError("root_cause is empty")
        if len(set(success_ids)) != len(success_ids) or len(set(merged_ids)) != len(merged_ids):
            raise ToolError("duplicate ids in one call")
        success, merged = select_report_items()
        unknown = [i for i in success_ids if i not in success]
        if unknown:
            raise ToolError(f"unknown success ids: {unknown}")
        for m in merged_ids:
            if m not in merged:
                raise ToolError(f"merged {m} is not a report item (it does not point to a success)")
        grouped = {(r["kind"], r["ref_id"]) for r in LiteConnector.query("SELECT kind, ref_id FROM report_member")}
        taken = ([f"success {i}" for i in success_ids if ("success", i) in grouped]
                 + [f"merged {m}" for m in merged_ids if ("merged", m) in grouped])
        if taken:
            raise ToolError(f"already grouped: {', '.join(taken)} (remove that group first to regroup)")
        for m in merged_ids:
            if not merged[m] & set(success_ids):
                raise ToolError(f"merged {m} must be grouped with one of success {sorted(merged[m])}")
        with LiteConnector.transaction():
            g = TblReportGroup.create(root_cause.strip(), None)
            for i in success_ids:
                TblReportMember(g.id, "success", i, None).insert()
            for m in merged_ids:
                TblReportMember(g.id, "merged", m, None).insert()
        return (f"report group {g.id} added ({len(success_ids)} success, {len(merged_ids)} merged). "
                f"{_format_ungrouped()}")

    async def remove_report_group(group_id: int) -> str:
        """Remove a group you added by mistake. Its successes and merged drafts become ungrouped again.

        Args:
            group_id: Id returned by add_report_group.
        """
        if not LiteConnector.query("SELECT 1 FROM report_group WHERE id = ?", (group_id,)):
            raise ToolError(f"no report group {group_id}")
        with LiteConnector.transaction():
            LiteConnector.execute("DELETE FROM report_member WHERE group_id = ?", (group_id,))
            TblReportGroup.delete(group_id)
        return f"report group {group_id} removed. {_format_ungrouped()}"

    return [LoggedAsyncTool(add_report_group), LoggedAsyncTool(remove_report_group)]


class ReporterAgent:
    NODE = "reporter"
    GROUP_PROMPT = Path(__file__).resolve().parent / "prompts" / "reporter_group_prompt.v1.md"
    MAX_ITERATIONS = 30
    MAX_TOKENS = 16000
    MAX_GROUP_ATTEMPTS = 3     # 묶기 대화 시도 상한. 넘으면 남은 success 를 1:1 로
    stage = ""                 # run_async 진행 단계 (grouping | writing, cli 상태 줄)

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("ReporterAgent is a non-instance class")

    # 프롬프트는 호출 시점에 읽는다
    @classmethod
    def read_group_prompt(cls) -> str:
        return read_prompt(cls.GROUP_PROMPT)

    # 묶기 단위 입력: success 표, 대상 merged 표 (가리키는 success 포함), 재시도면 이미 기록된 묶음과 남은 항목
    @classmethod
    def summarize_group(cls, attempt: int) -> str:
        table = ReconAgent._format_table
        success, merged = select_report_items()
        parts = [
            f"# Reporter grouping (attempt {attempt})\n"
            f"{len(success)} successes and {len(merged)} merged drafts to record in report groups.",
            table("Successes", f"""
                SELECT s.id, s.hypothesis_id, s.origin, s.cwe, s.cvss_vector, s.cvss, {SUCCESS_COLUMNS},
                       s.poc_dir, s.descr
                FROM success s {SUCCESS_JOINS}
                ORDER BY s.id"""),
        ]
        rows = {r["id"]: r for r in LiteConnector.query(
            "SELECT id, sink, descr FROM merged_hypothesis WHERE status = 'merged' ORDER BY id")}
        lines = ["id\tsink\tpoints_to_success\tdescr"] + [
            f"{m}\t{rows[m]['sink']}\t{','.join(map(str, sorted(t)))}\t{rows[m]['descr']}" for m, t in merged.items()]
        parts.append(f"## Merged drafts ({len(merged)})\n" + ("\n".join(lines) if merged else "(none)"))
        if attempt > 1:
            parts.append(table("Groups already recorded by an earlier attempt", """
                SELECT g.id, g.root_cause, group_concat(m.kind || ' ' || m.ref_id, ', ') AS members
                FROM report_group g JOIN report_member m ON m.group_id = g.id GROUP BY g.id ORDER BY g.id"""))
            parts.append(_format_ungrouped())
        return "\n\n".join(parts)

    # 공용 읽기, poc 루트 전체 읽기 (실행 로그 포함), 묶기 툴
    @classmethod
    def build_group_tools_all(cls) -> list:
        return READ_TOOLS_ASYNC + build_poc_read_tools(StaticInitializer.poc_currdir) + build_group_tools()

    # 성공 = 남은 항목 없음 (stop_reason 과 무관). 실패하면 앞 시도의 묶음을 두고 다음 대화가 남은 항목만
    # MAX_GROUP_ATTEMPTS 회 뒤에도 남으면 1:1 대체. FATAL_STATUS 는 로그를 남기고 raise (만든 묶음은 남는다)
    @classmethod
    async def run_group_async(cls) -> UnitResult:
        if not select_report_items()[0]:
            return UnitResult("report:group", "ok", "no_success", 0)
        result = None
        for attempt in range(1, cls.MAX_GROUP_ATTEMPTS + 1):
            key = f"report:group:{attempt}"
            permanent = False
            try:
                r = await LLMClient.run_tools_async(
                    node=cls.NODE, task_key=key, system=cls.read_group_prompt(),
                    messages=[{"role": "user", "content": cls.summarize_group(attempt)}],
                    tools=cls.build_group_tools_all(), max_tokens=cls.MAX_TOKENS, max_iterations=cls.MAX_ITERATIONS)
            except ProviderError as exc:
                result = UnitResult(key, "failed", "provider_error", exc.iterations, str(exc))
                if exc.status in FATAL_STATUS:
                    LogStore.put(asdict(result), kind="reporter_unit")
                    raise
                permanent = exc.status in PERMANENT_STATUS
            else:
                result = UnitResult(key, "failed", r.stop_reason, r.iterations, final_text=r.final.text)
                if r.stop_reason == REFUSAL:         # 같은 입력이면 다시 거절되므로 재시도하지 않는다
                    result.error = describe_refusal(r)
                    permanent = True
            success, merged = find_ungrouped()
            if not success and not merged:
                result.status = "ok"
                LogStore.put(asdict(result), kind="reporter_unit")
                return result
            result.error = "; ".join(x for x in (result.error, f"ungrouped after the conversation: success {success}, "
                                                                 f"merged {merged}") if x)
            if permanent or attempt == cls.MAX_GROUP_ATTEMPTS:
                break
            LogStore.put(asdict(result), kind="reporter_unit")
        n = cls.fallback_groups()
        result.error += f"; fallback: {n} single-success groups"
        LogStore.put(asdict(result), kind="reporter_unit")
        return result

    # 남은 success 하나 = 묶음 하나. 남은 merged 는 가리키는 success 중 가장 작은 id 의 묶음에. 반환: 만든 묶음 수
    @classmethod
    def fallback_groups(cls) -> int:
        success, merged_left = find_ungrouped()
        targets = select_report_items()[1]
        with LiteConnector.transaction():
            for i in success:
                g = TblReportGroup.create(FALLBACK_ROOT_CAUSE, None)
                TblReportMember(g.id, "success", i, None).insert()
            for m in merged_left:
                gid = LiteConnector.scalar("SELECT group_id FROM report_member WHERE kind = 'success' AND ref_id = ?",
                                           (min(targets[m]),))
                TblReportMember(gid, "merged", m, None).insert()
        return len(success)

    # ---- 쓰기 ----
    WRITE_PROMPT = Path(__file__).resolve().parent / "prompts" / "reporter_write_prompt.v1.md"

    @classmethod
    def read_write_prompt(cls) -> str:
        return read_prompt(cls.WRITE_PROMPT)

    # 쓰기 단위 입력: 대상, 언어, root cause, 구성 success (경로 노드 포함), merged, 보안 정책 전문
    @classmethod
    def summarize_report(cls, group_id: int) -> str:
        table = ReconAgent._format_table
        target = StaticInitializer.target_path
        g = TblReportGroup.select(group_id)
        parts = [
            f"# Report unit for group {group_id}\n"
            f"Target: {target.name if target else 'unknown'} (commit: {get_target_commit(target) if target else 'unknown'})\n"
            f"Write the report in this language: {StaticInitializer.report_lang}\n"
            f"Root cause recorded at grouping: {g.root_cause}",
            table("Successes in this group (confirmed by the reviewer)", _SUCCESS_ROWS, (group_id,)),
        ]
        for r in LiteConnector.query(_SUCCESS_ROWS, (group_id,)):
            if r["control_id"] is not None:
                parts.append(table(f"Control record of success {r['id']} (the handler's access controls, recorded "
                                   "before testing)", CONTROLS_SQL.format(extra="c.checks, c.note", where="c.id = ?"),
                                   (r["control_id"],)) + f"\nMissing check claimed: {r['missing_check']}")
                continue
            if r["taint_path_id"] is None:      # detective / chain: 지도 경로 없음. 단계는 가설 설명 (descr) 에
                continue
            parts.append(table(f"Path nodes of success {r['id']}", """
                SELECT n.seq, coalesce(fn.qualname, '<module>') || ' ' || f.path || ':' || n.line AS location, n.snippet
                FROM taint_path_nodes n JOIN files f ON f.id = n.file_id LEFT JOIN functions fn ON fn.id = n.function_id
                WHERE n.path_id = ? ORDER BY n.seq""", (r["taint_path_id"],)))
        parts.append(table("Merged drafts in this group (not executed: possible additional paths)", _MERGED_ROWS,
                           (group_id,)))
        parts.append(format_policy_section(target))
        return "\n\n".join(parts)

    # 코드 머리말: DB 의 사실 정보. 대표 값은 CVSS 가 가장 높은 success
    @classmethod
    def format_report_header(cls, group_id: int) -> str:
        target = StaticInitializer.target_path
        g = TblReportGroup.select(group_id)
        succ = LiteConnector.query(_SUCCESS_ROWS, (group_id,))
        merged = LiteConnector.query(_MERGED_ROWS, (group_id,))
        top = succ[0]
        lines = [f"<!-- AutoCVE report group {group_id} -->",
                 f"- CWE: {top['cwe']}",
                 f"- CVSS {top['cvss']} ({top['cvss_vector']})",
                 f"- Target: {target.name if target else 'unknown'} (commit: "
                 f"{get_target_commit(target) if target else 'unknown'})",
                 f"- Root cause recorded at grouping: {g.root_cause}",
                 "- Confirmed paths (reviewer ran the proof of concept):"]
        for r in succ:
            where = (f"endpoint {r['entry_route'] or '-'} {r['entry'] or '-'}, missing check {r['missing_check']}"
                     if r["control_id"] is not None else
                     f"entry {r['entry_route'] or '-'} {r['entry'] or '-'} -> sink {r['sink'] or '-'}"
                     if r["taint_path_id"] is not None else f"{r['kind']} finding at {r['location']} (no map path)")
            lines.append(f"  - success {r['id']} (hypothesis {r['hypothesis_id']}): {r['cwe']}, CVSS {r['cvss']} "
                         f"({r['cvss_vector']}), {where}, PoC poc/{decode_poc_dir(r['poc_dir'])}/"
                         + (f" SUSPECT: {r['suspect_reason']}" if r["suspect_reason"] else ""))
        if merged:
            lines.append("- Merged drafts, each a possible additional path (not executed):")
            lines += [f"  - merged {m['id']}: {'sink ' if m['control_id'] is None else ''}{m['sink']}" for m in merged]
        return "\n".join(lines) + "\n" + HEADER_END + "\n"

    # 머리말 + 마지막 본문을 파일에 쓰고 report_path 기록. 본문이 없으면 아무것도 안 한다
    @classmethod
    def refresh_report(cls, group_id: int, state: ReportState) -> None:
        if state.body is None:
            return
        d = get_report_dir()
        d.mkdir(parents=True, exist_ok=True)
        (d / f"group{group_id}.md").write_text(cls.format_report_header(group_id) + state.body, encoding="utf-8")
        g = TblReportGroup.select(group_id)
        g.report_path = f"report/group{group_id}.md"
        g.upsert()

    @classmethod
    def build_report_tools(cls, group_id: int, state: ReportState) -> list[LoggedAsyncTool]:

        async def write_report(content: str) -> str:
            """Write the report body in markdown. The header with the facts from the database is added by the system above your body. Calling it again replaces the body.

            Args:
                content: The full report body, starting with a "# " title line.
            """
            if not content.strip():
                raise ToolError("content is empty")
            state.body = content
            cls.refresh_report(group_id, state)
            return f"report written to report/group{group_id}.md"

        async def flag_suspect(success_id: int, reason: str) -> str:
            """Mark a success of this group whose confirmation looks doubtful to you. It stays a success; the mark is shown in the report header and the index. Explain it in the body too.

            Args:
                success_id: Id of a success in this group.
                reason: Why the confirmation looks doubtful.
            """
            if not reason.strip():
                raise ToolError("reason is empty")
            if not LiteConnector.query("SELECT 1 FROM report_member WHERE group_id = ? AND kind = 'success' "
                                       "AND ref_id = ?", (group_id, success_id)):
                raise ToolError(f"success {success_id} is not in this group")
            LiteConnector.execute("UPDATE report_member SET suspect_reason = ? WHERE kind = 'success' AND ref_id = ?",
                                  (reason.strip(), success_id))
            return f"success {success_id} marked as suspect"

        return [LoggedAsyncTool(write_report), LoggedAsyncTool(flag_suspect)]

    @classmethod
    def build_write_tools_all(cls, group_id: int, state: ReportState) -> list:
        return (READ_TOOLS_ASYNC + build_poc_read_tools(StaticInitializer.poc_currdir)
                + cls.build_report_tools(group_id, state))

    # 성공 = write_report 가 한 번 이상 커밋됨. 끝에 머리말을 다시 쓴다 (flag_suspect 가 쓰기 뒤에 올 수 있다)
    # 실패는 큐 재시도 (QueueManager.fail). FATAL 은 로그를 남기고 raise
    @classmethod
    async def run_report_unit(cls, row: TblQueue) -> UnitResult:
        group_id = int(row.item_key)
        key = f"report:{group_id}"
        state = ReportState()
        permanent = False
        try:
            r = await LLMClient.run_tools_async(
                node=cls.NODE, task_key=key, system=cls.read_write_prompt(),
                messages=[{"role": "user", "content": cls.summarize_report(group_id)}],
                tools=cls.build_write_tools_all(group_id, state), max_tokens=cls.MAX_TOKENS,
                max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(key, "failed", "provider_error", exc.iterations, str(exc))
            if exc.status in FATAL_STATUS:
                cls.refresh_report(group_id, state)
                LogStore.put(asdict(result), kind="reporter_unit")
                raise
            permanent = exc.status in PERMANENT_STATUS
        else:
            result = UnitResult(key, "failed", r.stop_reason, r.iterations, final_text=r.final.text)
            if r.stop_reason == REFUSAL:             # 같은 입력이면 다시 거절되므로 재시도하지 않는다
                result.error = describe_refusal(r)
                permanent = True
        if state.body is not None:
            cls.refresh_report(group_id, state)
            result.status = "ok"
            QueueManager.finish(row.id)
        else:
            result.error = result.error or "ended without write_report"
            QueueManager.fail(row.id, result.stop_reason, permanent)
        LogStore.put(asdict(result), kind="reporter_unit")
        return result

    # report 큐가 빌 때까지 workers 개가 처리. 큐가 비면 worker 는 끝난다 (Lv2 루프 밖이라 polling 없음)
    @classmethod
    async def run_reports_async(cls, workers: int) -> list[UnitResult]:
        results: list[UnitResult] = []

        async def work() -> None:
            while (row := QueueManager.pop("report")) is not None:
                results.append(await cls.run_report_unit(row))

        try:
            async with asyncio.TaskGroup() as tg:
                for _ in range(workers):
                    tg.create_task(work())
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        return results

    # 묶음별 요약 (index.md 와 cli 출력이 같이 쓴다). 제목은 본문의 첫 "# " 줄, 없으면 root_cause
    # 대표 CWE, CVSS 는 CVSS 가 가장 높은 success. written: 리포트가 있는지
    @classmethod
    def summarize_groups(cls) -> list[dict]:
        d = get_report_dir()
        out = []
        for g in LiteConnector.query("SELECT id, root_cause, report_path FROM report_group ORDER BY id"):
            succ = LiteConnector.query(_SUCCESS_ROWS, (g["id"],))
            title = g["root_cause"]
            if g["report_path"]:
                body = (d / Path(g["report_path"]).name).read_text(encoding="utf-8").split(HEADER_END + "\n", 1)[-1]
                title = next((ln[2:].strip() for ln in body.splitlines() if ln.startswith("# ")), g["root_cause"])
            out.append({"id": g["id"], "root_cause": g["root_cause"], "title": title,
                        "file": Path(g["report_path"]).name if g["report_path"] else None,
                        "cwe": succ[0]["cwe"], "cvss": succ[0]["cvss"], "success": len(succ),
                        "merged": len(LiteConnector.query(_MERGED_ROWS, (g["id"],))),
                        "suspect": sum(1 for r in succ if r["suspect_reason"])})
        return out

    # index.md: 묶음마다 한 줄. 리포트가 없는 묶음은 report not written
    @classmethod
    def write_report_index(cls) -> Path:
        target = StaticInitializer.target_path
        groups = cls.summarize_groups()
        lines = ["# AutoCVE report index", "",
                 f"Target: {target.name if target else 'unknown'} (commit: "
                 f"{get_target_commit(target) if target else 'unknown'})",
                 f"Groups: {len(groups)} (success {sum(g['success'] for g in groups)}, "
                 f"merged {sum(g['merged'] for g in groups)})", ""]
        for g in groups:
            facts = (f"{g['cwe']} | CVSS {g['cvss']} | success {g['success']}, merged {g['merged']}, "
                     f"suspect {g['suspect']}")
            if g["file"]:
                lines.append(f"- [{g['file']}]({g['file']}): {g['title']} | {facts}")
            else:
                lines.append(f"- group {g['id']}: report not written | {g['root_cause']} | {facts}")
        d = get_report_dir()
        d.mkdir(parents=True, exist_ok=True)
        p = d / "index.md"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    # 전체 흐름: 이전 Reporter 결과 정리 -> 묶기 -> report 큐 -> 쓰기 -> index
    # 반환: {"group": 묶기 결과, "write": 쓰기 단위 결과 (시도마다)}
    @classmethod
    async def run_async(cls, workers: int) -> dict:
        with LiteConnector.transaction():
            LiteConnector.execute("DELETE FROM report_member")
            LiteConnector.execute("DELETE FROM report_group")
            LiteConnector.execute("DELETE FROM queue WHERE name = 'report'")
        d = get_report_dir()
        if d.is_dir():
            for f in d.glob("*.md"):
                f.unlink()
        cls.stage = "grouping"
        group = await cls.run_group_async()
        cls.stage = "writing"
        for g in LiteConnector.query("SELECT id FROM report_group ORDER BY id"):
            QueueManager.enqueue("report", "group", str(g["id"]))
        write = await cls.run_reports_async(workers)
        if LiteConnector.scalar("SELECT COUNT(*) FROM report_group"):
            cls.write_report_index()
        return {"group": group, "write": write}

