import asyncio
import re
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

from jaa.agents.prompts import read_prompt
from jaa.agents.recon.recon_agent import ReconAgent
from jaa.agents.skills import build_skill_read_tools, format_skill_catalog
from jaa.agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool
from jaa.states.db.db import LiteConnector
from jaa.states.db.tbl_control import TblControl
from jaa.states.db.tbl_entrypoints import format_route_label_sql
from jaa.states.llm.client import FATAL_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult, describe_refusal
from jaa.states.logstore import LogStore
from jaa.states.static_init import StaticInitializer

GROUP_MAX = 8
ALL_HANDLER_ROUTES = 3   # 전체 핸들러 목록에 보이는 핸들러당 route 수
SEGMENT = re.compile(r"/*([A-Za-z0-9]+)")
# control 열 값 범위
AUTH_REQUIREMENTS = ("public", "login", "role", "unknown")
OPERATIONS = ("create", "read", "update", "delete", "list", "export", "admin", "other")
OWNERSHIP_CHECKS = ("yes", "no", "not_applicable", "unknown")

# control 행 + 핸들러 + 라우트 (Identifier, Hacker 입력). 추가 열은 {extra}, 조건은 {where}
CONTROLS_SQL = """
    SELECT c.id AS control_id, fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line AS location,
           (SELECT group_concat(""" + format_route_label_sql("e2") + """, '; ') FROM entrypoints e2
            WHERE e2.function_id = fn.id AND e2.kind LIKE 'http_route:%') AS routes,
           c.auth_requirement, c.resource, c.operation, c.ownership_check, {extra}
    FROM control c JOIN entrypoints e ON e.id = c.entrypoint_id JOIN functions fn ON fn.id = e.function_id
    JOIN files f ON f.id = fn.file_id
    WHERE {where} ORDER BY f.path, fn.start_line"""


class UnitKindAuditor(Enum):
    PEER = "peer"
    PATH = "path"
    MODULE = "mod"


@dataclass(frozen=True)
class UnitAuditor(Unit):
    function_ids: tuple[int, ...] = ()       # 이 단위가 기록할 핸들러
    ref_function_ids: tuple[int, ...] = ()   # 같은 peer group 이지만 앞 그룹에 배정된 핸들러 (비교용)


# n 개를 GROUP_MAX 이하로, 크기 차이 1 이하로 나눔
def split_balanced(ids: list[int]) -> list[list[int]]:
    parts = -(-len(ids) // GROUP_MAX)
    size, extra = divmod(len(ids), parts)
    out, start = [], 0
    for i in range(parts):
        end = start + size + (1 if i < extra else 0)
        out.append(ids[start:end])
        start = end
    return out


def find_unrecorded(unit: UnitAuditor) -> list[int]:
    marks = ",".join("?" * len(unit.function_ids))
    done = {r[0] for r in LiteConnector.query(
        f"SELECT e.function_id FROM control c JOIN entrypoints e ON e.id = c.entrypoint_id WHERE e.function_id IN ({marks})",
        unit.function_ids)}
    return [f for f in unit.function_ids if f not in done]


def _route_entrypoint(function_id: int) -> int:
    return LiteConnector.scalar(
        "SELECT MIN(id) FROM entrypoints WHERE function_id = ? AND kind LIKE 'http_route:%'", (function_id,))


class AuditorAgent:
    NODE = "auditor_agent"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "auditor_prompt.v1.md"
    MAX_ITERATIONS = 30
    MAX_TOKENS = 16000
    units_total = 0          # run_async 진행 수 (cli 상태 줄)
    units_done = 0

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("AuditorAgent is a non-instance class")

    # 단위마다 만드는 쓰기 툴. 이 단위의 핸들러만. 단위끼리 핸들러가 겹치지 않아 동시 실행에도 덮어쓰기가 안전
    @classmethod
    def build_tools(cls, unit: UnitAuditor) -> list:

        async def record_control(function_id: int, auth_requirement: str, resource: str, operation: str, checks: str,
                                 ownership_check: str, note: str = "") -> str:
            """Record the access-control facts of one route handler in this unit. Call it once per handler; calling it again for the same handler replaces the earlier record.

            Args:
                function_id: Handler function id from "Handlers in this unit".
                auth_requirement: Who can reach the handler: public, login, role, or unknown.
                resource: What the handler acts on (for example "note", "uploaded file", "app config").
                operation: create, read, update, delete, list, export, admin, or other.
                checks: The authentication and authorization checks applied to this handler, each with its location (path:line) and defense id when the map has one. Write "none" if there is none.
                ownership_check: yes, no, not_applicable, or unknown.
                note: Differences in protection from other handlers, and anything you could not verify. May be empty.
            """
            if function_id not in unit.function_ids:
                raise ToolError(f"function {function_id} is not a handler in this unit {list(unit.function_ids)}")
            for name, value, allowed in (("auth_requirement", auth_requirement, AUTH_REQUIREMENTS),
                                         ("operation", operation, OPERATIONS),
                                         ("ownership_check", ownership_check, OWNERSHIP_CHECKS)):
                if value not in allowed:
                    raise ToolError(f"{name} must be one of {', '.join(allowed)}, got {value!r}")
            for name, value in (("resource", resource), ("checks", checks)):
                if not value.strip():
                    raise ToolError(f"{name} is empty")
            ep = _route_entrypoint(function_id)
            old = LiteConnector.query("SELECT id FROM control WHERE entrypoint_id = ?", (ep,))
            values = (ep, auth_requirement, resource.strip(), operation, checks.strip(), ownership_check, unit.key,
                      note.strip() or None, "llm")
            if old:
                row = TblControl(old[0][0], *values)
                row.upsert()
            else:
                row = TblControl.create(*values)
            left = find_unrecorded(unit)
            return (f"control id={row.id} {'updated' if old else 'recorded'} for function {function_id}. "
                    + (f"remaining in this unit: {', '.join(map(str, left))}" if left
                       else "all handlers in this unit are recorded."))

        return (READ_TOOLS_ASYNC + [LoggedAsyncTool(record_control)]
                + build_skill_read_tools(StaticInitializer.skills, StaticInitializer.skills_path, cls.NODE))

    # 단위 입력: 이 단위의 핸들러, 참고 peer, 데코레이터 후보, 호출, 지도의 방어와 peer group, 앱 전체 핸들러 요약표
    @classmethod
    def summarize(cls, unit: UnitAuditor) -> str:
        table = ReconAgent._format_table
        fids = unit.function_ids
        marks = ",".join("?" * len(fids))
        handler_sql = """
            SELECT fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line || '-' || fn.end_line AS span,
                   group_concat(""" + format_route_label_sql("e") + """, '; ') AS routes
            FROM functions fn JOIN files f ON f.id = fn.file_id JOIN entrypoints e ON e.function_id = fn.id
            WHERE fn.id IN ({}) AND e.kind LIKE 'http_route:%' GROUP BY fn.id ORDER BY fn.id"""
        parts = [
            f"# Auditor unit {unit.key}\nRecord every handler below with record_control ({len(fids)} handlers).",
            table("Handlers in this unit", handler_sql.format(marks), fids),
        ]
        if unit.ref_function_ids:
            parts.append(table("Peer handlers recorded by other units (compare only, do not record)",
                               handler_sql.format(",".join("?" * len(unit.ref_function_ids))), unit.ref_function_ids))
        # 데코레이터는 핸들러 안의 호출이 아니라 def 위 줄의 바깥 호출로 지도에 남는다
        parts += [
            table("Calls just above the handlers (decorator candidates)", f"""
                SELECT fn.id AS function_id, fn.qualname, c.line, c.callee_name, c.caller_qualname
                FROM functions fn JOIN calls c ON c.file_id = fn.file_id AND c.line < fn.start_line
                     AND c.line > coalesce((SELECT MAX(p.end_line) FROM functions p WHERE p.file_id = fn.file_id
                                            AND p.end_line < fn.start_line), 0)
                     AND c.caller_id IS NOT fn.id
                WHERE fn.id IN ({marks}) ORDER BY fn.id, c.line""", fids),
            table("Calls made by these handlers", f"""
                SELECT c.caller_id AS function_id, c.line, c.callee_name, fn.id AS callee_function_id,
                       fn.qualname AS callee_qualname, cf.path || ':' || fn.start_line AS callee_location
                FROM calls c LEFT JOIN functions fn ON fn.id = c.callee_id LEFT JOIN files cf ON cf.id = fn.file_id
                WHERE c.caller_id IN ({marks}) ORDER BY c.caller_id, c.line""", fids),
            table("Defenses applied in these handlers (map clues, verify in code)", f"""
                SELECT ds.function_id, d.id AS defense_id, d.kind, d.descr, f.path || ':' || ds.line AS location,
                       d.source AS defense_source, ds.source AS site_source
                FROM defense_sites ds JOIN defense d ON d.id = ds.defense_id JOIN files f ON f.id = ds.file_id
                WHERE ds.function_id IN ({marks}) ORDER BY ds.function_id, ds.line""", fids),
            table("Peer groups of these handlers (map clues)", f"""
                SELECT g.id AS group_id, g.label, g.reason,
                       (SELECT group_concat(p2.function_id, ',') FROM peers p2 WHERE p2.group_id = g.id) AS members
                FROM peer_groups g WHERE g.id IN (SELECT group_id FROM peers WHERE function_id IN ({marks}))
                ORDER BY g.id""", fids),
        ]
        # 비교용 전체 목록은 모든 단위 입력에 들어가므로 짧게
        unit_of = {f: u.key for u in cls.select_units() for f in u.function_ids}
        routes: dict[int, list[str]] = {}
        for r in LiteConnector.query("""
                SELECT DISTINCT function_id, route FROM entrypoints WHERE kind LIKE 'http_route:%'
                ORDER BY function_id, route"""):
            routes.setdefault(r["function_id"], []).append(r["route"])
        rows = LiteConnector.query("""
            SELECT fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line AS location
            FROM functions fn JOIN files f ON f.id = fn.file_id
            WHERE fn.id IN (SELECT function_id FROM entrypoints WHERE kind LIKE 'http_route:%')
            ORDER BY f.path, fn.start_line""")

        def show_routes(fid: int) -> str:
            rs = routes.get(fid, [])
            more = len(rs) - ALL_HANDLER_ROUTES
            return "; ".join(rs[:ALL_HANDLER_ROUTES]) + (f" (+{more} more)" if more > 0 else "")
        lines = ["function_id\tqualname\tlocation\troutes\tunit"] + [
            f"{r['function_id']}\t{r['qualname']}\t{r['location']}\t{show_routes(r['function_id'])}\t"
            f"{unit_of.get(r['function_id'])}" for r in rows]
        parts.append(f"## All route handlers in the application ({len(rows)}; first {ALL_HANDLER_ROUTES} routes "
                     "each, query_map has the rest and the map defenses)\n" + "\n".join(lines))
        return "\n\n".join(parts)

    # 성공 = 단위의 핸들러를 모두 기록. ProviderError 는 실패로 기록하고 다음 단위로. FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_unit_async(cls, unit: UnitAuditor, system: str) -> UnitResult:
        try:
            r = await LLMClient.run_tools_async(node=cls.NODE, task_key=unit.key, system=system,
                                                messages=[{"role": "user", "content": cls.summarize(unit)}],
                                                tools=cls.build_tools(unit), max_tokens=cls.MAX_TOKENS,
                                                max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(asdict(result), kind="auditor_unit")
            if exc.status in FATAL_STATUS:
                raise
            return result
        left = find_unrecorded(unit)
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      f"not recorded: {left}" if left else "") if x)
        result = UnitResult(unit.key, "failed" if left else "ok", r.stop_reason, r.iterations, error, r.final.text)
        LogStore.put(asdict(result), kind="auditor_unit")
        return result

    # 단위들을 workers 개씩 동시에. worker 수는 AgentOrchestrator.WORKERS["auditor"]
    # only_unrecorded: 기록이 빠진 핸들러가 있는 단위만 (--resume --reaudit, 실패한 단위 다시 감사)
    @classmethod
    async def run_async(cls, workers: int, only_unrecorded: bool = False) -> list[UnitResult]:
        system = read_prompt(cls.PROMPT)
        catalog = format_skill_catalog(StaticInitializer.skills, cls.NODE)    # 연결된 skill 목차
        if catalog:
            system = f"{system}\n\n{catalog}"
        pending = cls.select_unrecorded_units() if only_unrecorded else cls.select_units()
        cls.units_total, cls.units_done = len(pending), 0
        results: list[UnitResult] = []

        async def work() -> None:
            while pending:
                results.append(await cls.run_unit_async(pending.pop(0), system))
                cls.units_done += 1

        try:
            async with asyncio.TaskGroup() as tg:
                for _ in range(min(workers, len(pending))):
                    tg.create_task(work())
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        return results

    # 같은 지도면 select_units 는 같은 단위를 만든다. 그중 control 기록이 빠진 핸들러가 있는 것
    @classmethod
    def select_unrecorded_units(cls) -> list[UnitAuditor]:
        return [u for u in cls.select_units() if find_unrecorded(u)]

    @classmethod
    def select_units(cls) -> list[UnitAuditor]:
        rows = LiteConnector.query(
            "SELECT e.function_id, f.file_id, MIN(e.route) AS route FROM entrypoints e JOIN functions f ON f.id = e.function_id "
            "WHERE e.kind LIKE 'http_route:%' GROUP BY e.function_id ORDER BY e.function_id")
        handler = {r["function_id"]: r for r in rows}
        assigned: set[int] = set()
        units: list[UnitAuditor] = []

        def add(kind: UnitKindAuditor, name: str, ids: list[int], refs: tuple[int, ...] = ()) -> None:
            parts = split_balanced(sorted(ids))
            for i, part in enumerate(parts, 1):
                key = f"auditor:{kind.value}:{name}" + (f":{i}" if len(parts) > 1 else "")
                units.append(UnitAuditor(key, kind, tuple(part), refs))
            assigned.update(ids)

        groups: dict[int, list[int]] = {}
        for r in LiteConnector.query("SELECT group_id, function_id FROM peers ORDER BY group_id, function_id"):
            if r["function_id"] in handler:
                groups.setdefault(r["group_id"], []).append(r["function_id"])
        for gid, members in groups.items():
            fresh = [f for f in members if f not in assigned]
            if len(members) >= 2 and fresh:
                add(UnitKindAuditor.PEER, str(gid), fresh, tuple(f for f in members if f in assigned))

        by_segment: dict[str, list[int]] = {}
        for f, r in handler.items():
            m = SEGMENT.match(r["route"])
            if f not in assigned and m:
                by_segment.setdefault(m.group(1), []).append(f)
        for seg in sorted(by_segment):
            if len(by_segment[seg]) >= 2:
                add(UnitKindAuditor.PATH, seg, by_segment[seg])

        by_file: dict[int, list[int]] = {}
        for f, r in handler.items():
            if f not in assigned:
                by_file.setdefault(r["file_id"], []).append(f)
        for file_id in sorted(by_file):
            add(UnitKindAuditor.MODULE, str(file_id), by_file[file_id])
        return units
