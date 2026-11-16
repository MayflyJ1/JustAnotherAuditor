# Recon 에이전트 LLM 재검수 패스
# 단위 = LLMClient.run_tools() 1회 (대화 1회)
#   fn:<function_id> / mod:<file_id>: entrypoint 함수 (모듈 레벨이면 파일) 마다 defense 식별, taint path 보강. 동시에 실행
#   global: peers 그룹화 1회. 모든 단위가 끝난 뒤 (단위가 더한 entrypoint 와 핸들러별 방어를 참고)
#   areas: detective 조사 단위가 맡을 공격면 영역 배정 1회 (--area-source recon). global 다음. run_areas_async
# 쓰기 툴은 같은 행이 이미 있으면 새로 넣지 않고 기존 id 를 돌려준다 (동시에 도는 단위끼리 중복 방지)
# --exclude-dir 디렉터리와 --exclude-file 패턴에 맞는 파일은 codeql 추출에서 빠져 지도에 없다. 쓰기 툴도 그 경로를 받지 않는다
import asyncio
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from enum import Enum

from anthropic.lib.tools import ToolError

from jaa.agents.detective.area_tools import build_area_tool, find_recon_area_gaps
from jaa.agents.detective.detective_session import DetectiveKind, DetectiveSession, build_finish_tool
from jaa.agents.prompts import read_prompt
from jaa.agents.tools import READ_TOOLS, READ_TOOLS_ASYNC, log_tool, make_async, resolve_target
from jaa.states.db.db import LiteConnector
from jaa.states.db.db_build import SNIPPET_MAX, route_hash
from jaa.states.db.tbl_defense import TblDefense
from jaa.states.db.tbl_defense_sites import TblDefenseSites
from jaa.states.db.tbl_entrypoints import TblEntrypoints, format_route_label_sql
from jaa.states.db.tbl_files import TblFiles
from jaa.states.db.tbl_functions import TblFunctions
from jaa.states.db.tbl_peer_groups import TblPeerGroups
from jaa.states.db.tbl_peers import TblPeers
from jaa.states.db.tbl_sinkable import TblSinkable
from jaa.states.db.tbl_taint_path_nodes import TblTaintPathNodes
from jaa.states.db.tbl_taint_paths import TblTaintPaths
from jaa.states.llm.client import FATAL_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult, describe_refusal
from jaa.states.logstore import LogStore
from jaa.states.poc_paths import translate_poc_columns
from jaa.states.static_init import StaticInitializer

LIST_MAX = 200   # 요약의 목록별 최대 행 수


# 쓰기 툴 공통: path -> file_id, (path, line) -> function_id. 규칙은 db_build 와 같음
def _file_id(path: str) -> int:
    if StaticInitializer.is_excluded(path):
        raise ToolError(f"path is excluded (--exclude-dir or --exclude-file): {path}")
    try:
        return TblFiles.select(path).id
    except ValueError:
        raise ToolError(f"unknown file in map: {path}") from None


def _function_id(file_id: int, line: int) -> int | None:
    fn = TblFunctions.find_enclosing(file_id, line)
    return fn.id if fn else None


# 완전 중복 확인. 툴 본문은 await 없이 끝나 확인과 삽입 사이에 다른 대화가 끼어들지 않음
# sql로 각각 primary key가 전부 일치하는 Row가 있는지 확인. 있으면 row 반환, 없으면 none
def _existing(sql: str, params: tuple) -> int | None:
    row = LiteConnector.query(sql + " LIMIT 1", params)
    return row[0][0] if row else None


# ---- 쓰기 툴. source='llm' 고정 ----

@log_tool
def add_defense(kind: str, descr: str, path: str = "", line: int = 0) -> str:
    """Register a defense: a function or API that validates, sanitizes, escapes or restricts input.

    Args:
        kind: Short category, e.g. "path_check", "auth", "escaping", "allowlist".
        descr: For a project function, its qualified name. For a library API, the API name (e.g. "os.path.realpath").
        path: File of the project function's definition. Empty for a library API.
        line: Definition line of the project function. 0 for a library API.
    """
    fid = _file_id(path) if path else None
    if (old := _existing("SELECT id FROM defense WHERE descr = ? AND file_id IS ?", (descr, fid))) is not None:
        return f"already in map: defense id={old}"
    if fid is not None:
        d = TblDefense.create(fid, _function_id(fid, line), kind, descr, line, "llm")
    else:
        d = TblDefense.create(None, None, kind, descr, None, "llm")
    return f"defense id={d.id}"


@log_tool
def add_defense_site(defense_id: int, path: str, line: int) -> str:
    """Register a place where a registered defense is applied (called or checked).

    Args:
        defense_id: id from the defense table.
        path: File containing the application site.
        line: Line of the application site.
    """
    try:
        TblDefense.select(defense_id)
    except ValueError:
        raise ToolError(f"unknown defense id {defense_id}") from None
    fid = _file_id(path)
    if (old := _existing("SELECT id FROM defense_sites WHERE defense_id = ? AND file_id = ? AND line = ?",
                         (defense_id, fid, line))) is not None:
        return f"already in map: defense_site id={old}"
    s = TblDefenseSites.create(defense_id, fid, _function_id(fid, line), line, "llm")
    return f"defense_site id={s.id}"


@log_tool
def add_peer_group(label: str, reason: str, function_ids: list[int]) -> str:
    """Group functions that do the same kind of job (e.g. several routes serving files), so a defense present in one but missing in another can be found later.

    Args:
        label: Short name of the group.
        reason: Why these functions are peers.
        function_ids: ids from the functions table. At least two.
    """
    ids = sorted(set(function_ids))
    if len(ids) < 2:
        raise ToolError("a peer group needs at least two distinct functions")
    for i in ids:
        try:
            TblFunctions.select(i)
        except ValueError:
            raise ToolError(f"unknown function id {i}") from None
    members = ",".join(map(str, ids))
    if (old := _existing("SELECT group_id FROM (SELECT group_id, group_concat(function_id) AS m FROM "
                         "(SELECT * FROM peers ORDER BY group_id, function_id) GROUP BY group_id) WHERE m = ?",
                         (members,))) is not None:
        return f"already in map: peer_group id={old} members={len(ids)}"
    with LiteConnector.transaction():
        g = TblPeerGroups.create(label, reason, "llm")
        for i in ids:
            TblPeers(g.id, i).insert()
    return f"peer_group id={g.id} members={len(ids)}"


@log_tool
def add_entrypoint(kind: str, path: str, line: int, route: str = "") -> str:
    """Register a place where user input enters the program that the map is missing.

    Args:
        kind: Short category, e.g. "http_route:get", "cli_arg", "websocket".
        path: File of the entrypoint.
        line: Line of the entrypoint (for a handler, its def line).
        route: Route or command name if any.
    """
    fid = _file_id(path)
    if (old := _existing("SELECT id FROM entrypoints WHERE file_id = ? AND line = ? AND kind = ?",
                         (fid, line, kind))) is not None:
        return f"already in map: entrypoint id={old}"
    e = TblEntrypoints.create(fid, _function_id(fid, line), kind, route, line, "llm")
    return f"entrypoint id={e.id}"


@log_tool
def add_sinkable(kind: str, callee_name: str, sink_poss: str, path: str, line: int) -> str:
    """Register an operation that could be dangerous with attacker-controlled data and that the map is missing. Not a vulnerability verdict.

    Args:
        kind: Category, e.g. "filesystem_access", "command_execution", "code_execution", "deserialization".
        callee_name: Last name of the called function, e.g. "run".
        sink_poss: API-style name, e.g. "subprocess.run" or "*.execute" for a method on a local object.
        path: File of the operation.
        line: Line of the dangerous argument.
    """
    fid = _file_id(path)
    if (old := _existing("SELECT id FROM sinkable WHERE file_id = ? AND line = ?", (fid, line))) is not None:
        return f"already in map: sinkable id={old}"
    s = TblSinkable.create(fid, _function_id(fid, line), kind, callee_name, sink_poss, line, "llm")
    return f"sinkable id={s.id}"


@log_tool
def add_taint_path(entrypoint_id: int, sinkable_id: int, steps: list[str]) -> str:
    """Register a data flow from an entrypoint to a sinkable that the map is missing, by reading the code.

    Args:
        entrypoint_id: id from the entrypoints table where the flow starts.
        sinkable_id: id from the sinkable table where the flow ends.
        steps: Ordered "path:line" locations the data passes through, from the entrypoint to the sinkable.
    """
    for tbl, i in ((TblEntrypoints, entrypoint_id), (TblSinkable, sinkable_id)):
        try:
            tbl.select(i)
        except ValueError:
            raise ToolError(f"unknown {tbl.__name__} id {i}") from None
    if not steps:
        raise ToolError("steps is empty")
    # 연속으로 같은 함수인 step 은 한 노드 (db_build 와 같은 규칙)
    nodes = []
    for step in steps:
        path, sep, line = step.rpartition(":")
        if not sep or not line.isdigit():
            raise ToolError(f"step must be path:line, got {step!r}")
        fid = _file_id(path)
        func = _function_id(fid, int(line))
        if nodes and nodes[-1][1] == fid and nodes[-1][2] == func:
            continue
        src = resolve_target(path).read_text(encoding="utf-8", errors="replace").splitlines()
        snippet = src[int(line) - 1].strip()[:SNIPPET_MAX] if 0 < int(line) <= len(src) else ""
        nodes.append((path, fid, func, int(line), snippet))
    rhash = route_hash([TblFunctions.select(f).qualname if f is not None else f"<module:{p}>"
                        for p, _, f, _, _ in nodes])
    if (old := _existing("SELECT id FROM taint_paths WHERE entrypoint_id = ? AND sinkable_id = ? AND route_hash = ?",
                         (entrypoint_id, sinkable_id, rhash))) is not None:
        return f"already in map: taint_path id={old}"
    with LiteConnector.transaction():
        tp = TblTaintPaths.create(rhash, entrypoint_id, sinkable_id, "llm")
        for seq, (_, fid, func, line, snippet) in enumerate(nodes):
            TblTaintPathNodes(tp.id, seq, fid, func, line, snippet).insert()
    return f"taint_path id={tp.id} nodes={len(nodes)}"


GLOBAL_TOOLS = READ_TOOLS + [add_peer_group]
UNIT_TOOLS = READ_TOOLS + [add_defense, add_defense_site, add_entrypoint, add_sinkable, add_taint_path]
# run_async 용 비동기판. 본문은 동기 원본을 그대로 호출 (큰 저장소에서 grep 이 0.5초 가량 이벤트 루프를 막는다)
GLOBAL_TOOLS_ASYNC = READ_TOOLS_ASYNC + [make_async(add_peer_group)]
UNIT_TOOLS_ASYNC = READ_TOOLS_ASYNC + [make_async(t) for t in (add_defense, add_defense_site, add_entrypoint,
                                                               add_sinkable, add_taint_path)]

class UnitKindRecon(Enum):
    GLOBAL = "global" # 제외되지 않은 entrypoint 전체를 한 번에 보고 peers 묶어 생성하는 unit. run당 1회 수행
    AREAS = "areas"   # detective 조사 단위가 맡을 공격면 영역 배정. run당 1회, global 다음 (--area-source recon)
    FUNCTION = "fn"   # entrypoint가 들어 있는 함수 하나. 그 함수 안의 entrypoint 행을 모두 맡음.
    MODULE = "mod"    # 함수 밖(모듈 레벨)에 있는 entrypoint들. 파일 하나가 한 unit.

@dataclass(frozen=True)
class UnitRecon(Unit):
    kind: UnitKindRecon
    function_id: int | None = None
    file_id: int | None = None
    entrypoint_ids: tuple[int, ...] = ()


class ReconAgent:
    NODE = "recon_agent"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "recon_prompt.v1.md"
    units_total = 0          # run_async 진행 수 (cli 상태 줄)
    units_done = 0
    MAX_ITERATIONS = 30
    AREAS_MAX_ITERATIONS = 40
    MAX_TOKENS = 16000

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("ReconAgent is a non-instance class")

    # global 1개 + entrypoint 함수(모듈 레벨이면 파일) 별 단위
    @classmethod
    def select_units(cls) -> list[UnitRecon]:
        rows = LiteConnector.query(
            "SELECT e.id, e.file_id, e.function_id FROM entrypoints e ORDER BY e.file_id, e.function_id, e.id")
        groups: dict[tuple, list[int]] = {}
        for r in rows:
            key = (UnitKindRecon.FUNCTION, r["function_id"], r["file_id"]) if r["function_id"] is not None \
                else (UnitKindRecon.MODULE, None, r["file_id"])
            groups.setdefault(key, []).append(r["id"])
        if not groups:
            return []
        units = [UnitRecon("recon:global", UnitKindRecon.GLOBAL)]
        for (kind, fn, file_id), eps in groups.items():
            key = f"recon:fn:{fn}" if kind == UnitKindRecon.FUNCTION else f"recon:mod:{file_id}"
            units.append(UnitRecon(key, kind, fn, file_id, tuple(eps)))
        return units

    @staticmethod
    def _format_table(title: str, sql: str, params: tuple = ()) -> str:
        rows = LiteConnector.query(sql, params)
        if not rows:
            return f"## {title}\n(none)"
        cols = rows[0].keys()
        lines = ["\t".join(cols)] + ["\t".join("NULL" if v is None else str(v) for v in r)
                                     for r in translate_poc_columns(cols, rows[:LIST_MAX])]
        if len(rows) > LIST_MAX:
            lines.append(f"[{len(rows)} rows, showing first {LIST_MAX}]")
        return f"## {title} ({len(rows)})\n" + "\n".join(lines)

    # summarize: agent별로 unit 시작 시 모델에게 주는 첫 user 메세지를 DB에서 뽑아 만드는 함수. 앞으로 agent마다 하나씩 있게 개발.
    # 단위 입력으로 주는 지도 요약
    @classmethod
    def summarize(cls, unit: UnitRecon) -> str:
        if unit.kind == UnitKindRecon.GLOBAL:
            ep_ids = sorted(i for u in cls.select_units() for i in u.entrypoint_ids)
            marks = ",".join("?" * len(ep_ids))
            return "\n\n".join([
                f"# Recon global pass\nExcluded directories: {', '.join(StaticInitializer.exclude) or '(none)'}",
                cls._format_table("Entrypoints", f"""
                    SELECT e.id, e.kind, e.route, e.guard, f.path || ':' || e.line AS location, fn.id AS function_id,
                           fn.qualname
                    FROM entrypoints e JOIN files f ON f.id = e.file_id
                    LEFT JOIN functions fn ON fn.id = e.function_id
                    WHERE e.id IN ({marks}) ORDER BY f.path, e.line""", tuple(ep_ids)),
                cls._format_table("Route handlers", f"""
                    SELECT fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line || '-' || fn.end_line AS span,
                           group_concat({format_route_label_sql("e")}, '; ') AS routes
                    FROM entrypoints e JOIN functions fn ON fn.id = e.function_id JOIN files f ON f.id = fn.file_id
                    WHERE e.id IN ({marks}) AND e.kind LIKE 'http_route:%'
                    GROUP BY fn.id ORDER BY f.path, fn.start_line""", tuple(ep_ids)),
                # 단위들이 등록한 방어까지 포함. 같은 일을 하는데 방어가 다른 핸들러를 묶는 근거
                cls._format_table("Defense sites in route handlers", f"""
                    SELECT fn.id AS function_id, fn.qualname, d.id AS defense_id, d.kind, d.descr,
                           f.path || ':' || ds.line AS location, ds.source
                    FROM defense_sites ds JOIN defense d ON d.id = ds.defense_id
                    JOIN functions fn ON fn.id = ds.function_id JOIN files f ON f.id = ds.file_id
                    WHERE ds.function_id IN (SELECT function_id FROM entrypoints
                                             WHERE id IN ({marks}) AND kind LIKE 'http_route:%')
                    ORDER BY f.path, fn.start_line, ds.line""", tuple(ep_ids)),
            ])

        marks = ",".join("?" * len(unit.entrypoint_ids))
        eps = tuple(unit.entrypoint_ids)
        if unit.kind == UnitKindRecon.FUNCTION:
            fn = TblFunctions.select(unit.function_id)
            path = LiteConnector.scalar("SELECT path FROM files WHERE id = ?", (fn.file_id,))
            head = f"# Recon unit {unit.key}\nFunction: id={fn.id} {fn.qualname} at {path}:{fn.start_line}-{fn.end_line}"
            scope_sql, scope = "{a}.function_id = ?", (fn.id,)
            calls_sql, calls_params = "c.caller_id = ?", (fn.id,)
            # source 가 모듈 레벨 (예: flask request import) 이어도 이 함수를 지나는 경로는 보여준다
            tp_sql = (f"tp.entrypoint_id IN ({marks}) OR EXISTS (SELECT 1 FROM taint_path_nodes x "
                      "WHERE x.path_id = tp.id AND x.function_id = ?)")
            tp_params = eps + (fn.id,)
        else:
            path = LiteConnector.scalar("SELECT path FROM files WHERE id = ?", (unit.file_id,))
            head = f"# Recon unit {unit.key}\nModule level of {path}"
            scope_sql, scope = "{a}.file_id = ? AND {a}.function_id IS NULL", (unit.file_id,)
            calls_sql, calls_params = "c.file_id = ? AND c.caller_kind = 'module'", (unit.file_id,)
            tp_sql, tp_params = f"tp.entrypoint_id IN ({marks})", eps
        return "\n\n".join([
            head,
            cls._format_table("Entrypoints", f"""
                SELECT e.id, e.kind, e.route, e.guard, f.path || ':' || e.line AS location, e.source
                FROM entrypoints e JOIN files f ON f.id = e.file_id WHERE e.id IN ({marks}) ORDER BY e.line""", eps),
            cls._format_table("Calls made here", f"""
                SELECT c.line, c.callee_name, fn.id AS callee_function_id, fn.qualname AS callee_qualname,
                       cf.path || ':' || fn.start_line AS callee_location
                FROM calls c LEFT JOIN functions fn ON fn.id = c.callee_id LEFT JOIN files cf ON cf.id = fn.file_id
                WHERE {calls_sql} ORDER BY c.line""", calls_params),
            cls._format_table("Sinkable here", f"""
                SELECT s.id, s.kind, s.sink_poss, f.path || ':' || s.line AS location, s.source
                FROM sinkable s JOIN files f ON f.id = s.file_id WHERE {scope_sql.format(a="s")} ORDER BY s.line""", scope),
            cls._format_table("Taint paths from these entrypoints or through this function", f"""
                SELECT tp.id, tp.entrypoint_id, tp.sinkable_id, s.kind AS sink_kind, s.sink_poss,
                       sf.path || ':' || s.line AS sink_location,
                       (SELECT group_concat(coalesce(fn.qualname, '<module>') || '@' || nf.path || ':' || n.line, ' -> ')
                        FROM (SELECT * FROM taint_path_nodes WHERE path_id = tp.id ORDER BY seq) n
                        JOIN files nf ON nf.id = n.file_id LEFT JOIN functions fn ON fn.id = n.function_id) AS route
                FROM taint_paths tp JOIN sinkable s ON s.id = tp.sinkable_id JOIN files sf ON sf.id = s.file_id
                WHERE {tp_sql} ORDER BY tp.id""", tp_params),
            cls._format_table("Defense sites here", f"""
                SELECT ds.id, ds.defense_id, d.kind, d.descr, f.path || ':' || ds.line AS location
                FROM defense_sites ds JOIN defense d ON d.id = ds.defense_id JOIN files f ON f.id = ds.file_id
                WHERE {scope_sql.format(a="ds")} ORDER BY ds.line""", scope),
        ])

    # 영역 배정 단위 입력: 디렉터리별 entrypoint (개수, 종류, route 예시), sink 를 담은 파일, peer group
    # 큰 저장소에서도 표가 잘리지 않도록 행이 아니라 디렉터리로 묶는다
    @classmethod
    def summarize_areas(cls) -> str:
        eps: dict[str, list] = defaultdict(list)
        for r in LiteConnector.query("SELECT f.path, e.kind, e.route FROM entrypoints e JOIN files f ON f.id = e.file_id "
                                     "ORDER BY f.path, e.line"):
            eps[str(PurePosixPath(r["path"]).parent)].append((r["kind"], r["route"]))
        ep_lines = ["directory\tentrypoints\tkinds\troutes (first 3)"] + [
            f"{d}\t{len(v)}\t{', '.join(sorted({k for k, _ in v}))}\t{'; '.join(r for _, r in v[:3] if r)}"
            for d, v in sorted(eps.items())]
        sinks: dict[str, set] = defaultdict(set)
        for r in LiteConnector.query("SELECT f.path, s.kind FROM sinkable s JOIN files f ON f.id = s.file_id"):
            sinks[r["path"]].add(r["kind"])
        sink_dirs: dict[str, list] = defaultdict(list)
        for path, kinds in sinks.items():
            sink_dirs[str(PurePosixPath(path).parent)].append(kinds)
        sink_lines = ["directory\tfiles with sinks\tsink kinds"] + [
            f"{d}\t{len(v)}\t{', '.join(sorted(set().union(*v)))}" for d, v in sorted(sink_dirs.items())]
        return "\n\n".join([
            f"# Recon area pass\nExcluded directories: {', '.join(StaticInitializer.exclude) or '(none)'}",
            f"## Entrypoints by directory ({sum(map(len, eps.values()))} entrypoints, {len(eps)} directories)\n"
            + "\n".join(ep_lines),
            f"## Files with sinks by directory ({len(sinks)} files)\n" + "\n".join(sink_lines),
            cls._format_table("Peer groups", "SELECT id, label, reason FROM peer_groups ORDER BY id"),
        ])

    # 영역 배정 단위 1회. 성공 = 대화가 end_turn 이고 finish_audit 이 받아들여짐 (빈틈 없음 또는 gaps_note)
    # 대화의 감사 상태는 detective_session 로그로. FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_areas_async(cls) -> UnitResult:
        key = "recon:areas"
        session = DetectiveSession(DetectiveKind.AREA, key, gap_finder=find_recon_area_gaps)
        tools = (READ_TOOLS_ASYNC + [build_area_tool("recon", find_recon_area_gaps)]
                 + [t for t in build_finish_tool(session) if t.name == "finish_audit"])
        try:
            r = await LLMClient.run_tools_async(node=cls.NODE, task_key=key,
                                                system=read_prompt(cls.PROMPT),
                                                messages=[{"role": "user", "content": cls.summarize_areas()}],
                                                tools=tools, max_tokens=cls.MAX_TOKENS,
                                                max_iterations=cls.AREAS_MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(session.to_record(), kind="detective_session")
            LogStore.put(asdict(result), kind="recon_unit")
            if exc.status in FATAL_STATUS:
                raise
            return result
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      "" if session.finished else "ended without finish_audit") if x)
        status = "ok" if r.stop_reason == "end_turn" and session.finished else "failed"
        result = UnitResult(key, status, r.stop_reason, r.iterations, error, r.final.text)
        LogStore.put(session.to_record(), kind="detective_session")
        LogStore.put(asdict(result), kind="recon_unit")
        return result

    # 실패: end_turn 이외의 종료 (max_iterations, max_tokens, refusal 등) 또는 ProviderError
    # FATAL_STATUS (401, 402) 는 단위 로그를 남기고 다시 raise (남은 단위 실행 중단)
    @classmethod
    def run_unit(cls, unit: UnitRecon, system: str) -> UnitResult:
        tools = GLOBAL_TOOLS if unit.kind == UnitKindRecon.GLOBAL else UNIT_TOOLS
        try:
            r = LLMClient.run_tools(node=cls.NODE, task_key=unit.key, system=system,
                                    messages=[{"role": "user", "content": cls.summarize(unit)}],
                                    tools=tools, max_tokens=cls.MAX_TOKENS, max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            return cls._finish_unit(unit, exc=exc)
        return cls._finish_unit(unit, r=r)

    # run_unit 의 비동기판 (run_async 용). 종료 처리는 같다
    @classmethod
    async def run_unit_async(cls, unit: UnitRecon, system: str) -> UnitResult:
        tools = GLOBAL_TOOLS_ASYNC if unit.kind == UnitKindRecon.GLOBAL else UNIT_TOOLS_ASYNC
        try:
            r = await LLMClient.run_tools_async(node=cls.NODE, task_key=unit.key, system=system,
                                                messages=[{"role": "user", "content": cls.summarize(unit)}],
                                                tools=tools, max_tokens=cls.MAX_TOKENS,
                                                max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            return cls._finish_unit(unit, exc=exc)
        return cls._finish_unit(unit, r=r)

    @classmethod
    def _finish_unit(cls, unit: UnitRecon, r=None, exc: ProviderError | None = None) -> UnitResult:
        if exc is not None:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            if exc.status in FATAL_STATUS:
                LogStore.put(asdict(result), kind="recon_unit")
                raise exc
        else:
            status = "ok" if r.stop_reason == "end_turn" else "failed"
            result = UnitResult(unit.key, status, r.stop_reason, r.iterations, final_text=r.final.text)
            if r.stop_reason == REFUSAL:             # recon 은 재시도가 없다. 사유만 남긴다
                result.error = describe_refusal(r)
        LogStore.put(asdict(result), kind="recon_unit")
        return result

    # 단위 하나가 실패해도 다음 단위로 진행 (FATAL_STATUS 제외). 단위들 다음에 전역 패스
    # 동기 순차 실행. cli 는 run_async 를 쓴다 (나중에 쓰일 수 있어 남김)
    @classmethod
    def run(cls) -> list[UnitResult]:
        system = read_prompt(cls.PROMPT)
        units = cls.select_units()
        return [cls.run_unit(u, system) for u in units[1:] + units[:1]]

    # 단위들을 workers 개씩 동시에, 모두 끝나면 전역 패스 (단위가 더한 entrypoint 와 핸들러별 방어를 입력으로)
    # 단위 실패는 다음으로 진행. FATAL_STATUS 면 TaskGroup 이 나머지를 취소하고 전역 패스 없이 raise
    # worker 수는 AgentOrchestrator.WORKERS["recon"] (한 곳)
    @classmethod
    async def run_async(cls, workers: int) -> list[UnitResult]:
        system = read_prompt(cls.PROMPT)
        units = cls.select_units()
        cls.units_total, cls.units_done = len(units), 0      # cli 상태 줄용 진행 수
        if not units:
            return []
        pending = units[1:]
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
        results.append(await cls.run_unit_async(units[0], system))
        cls.units_done += 1
        return results
