# Identifier 에이전트
# 단위 = identifier 큐 항목 하나 = LLMClient.run_tools_async() 1회 (대화 1회)
#   sink:<function_id | file<id>>: 고가치 sink 를 담은 함수에서 거꾸로 호출자를 따라 공격자 입력을 찾는다 (taint path 유무와 무관)
#   tp:<route_hash> 
#   peers:<group_id>
#   defense:<defense_id>: 방어에 막히지 않는 경로를 hypothesis 로 등록
#   control:<group_key>: Auditor 묶음 하나의 통제 사실로 인가, 업무 로직 가설
#   recheck:<hypothesis_id>: condition_unmet 으로 돌아온 가설을 고쳐 새로 등록하거나 폐기
# 결과 판정과 DB 반영 (큐 done / fail, recheck 폐기) 은 run_unit 이 맡는다
import asyncio
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

from agents.auditor.auditor_agent import CONTROLS_SQL
from agents.recon.recon_agent import ReconAgent, add_entrypoint, add_taint_path
from agents.skills import build_skill_read_tools, format_skill_catalog
from agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool, make_async
from states.db.db import LiteConnector
from states.db.db_build import route_hash
from states.db.tbl_hypothesis import TblHypothesis
from states.db.tbl_hypothesis_counter import TblHypothesisCounter
from states.db.tbl_merged_hypothesis import TblMergedHypothesis
from states.db.tbl_queue import TblQueue
from states.db.tbl_taint_paths import TblTaintPaths
from states.llm.client import (FATAL_STATUS, PERMANENT_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult,
                               describe_refusal)
from states.logstore import LogStore
from states.queue import SINK_KINDS, QueueManager
from states.static_init import StaticInitializer
from states.threat_model import find_asset, find_attacker, format_threat_section, has_threat_model

CERTAINTY = ("high", "medium", "low")
OTHER = "other"   # 위협 모델에 없는 공격자 위치, 자산
# control 가설의 빠진 검사 종류. (control_id, 이 값) 이 중복 확인 키
MISSING_CHECKS = ("authentication", "role", "ownership", "business_logic", "other")

# 단위 정보가 필요 없는 툴은 인스턴스 하나를 모든 단위가 공유
ADD_TAINT_PATH = make_async(add_taint_path)
ADD_ENTRYPOINT = make_async(add_entrypoint)   # sink 단위: 공격자 입력이 들어오는 곳이 지도에 없을 때 (파일 처리, task 등)

# 경로 노드를 "qualname@path:line -> ..." 로. tp 는 바깥 쿼리의 taint_paths 별칭
ROUTE_SQL = """(SELECT group_concat(coalesce(fn.qualname, '<module>') || '@' || nf.path || ':' || n.line, ' -> ')
    FROM (SELECT * FROM taint_path_nodes WHERE path_id = tp.id ORDER BY seq) n
    JOIN files nf ON nf.id = n.file_id LEFT JOIN functions fn ON fn.id = n.function_id) AS route"""

# taint path 목록 공통 컬럼. 조건은 {where}
PATHS_SQL = f"""
    SELECT tp.id, tp.source, e.kind AS entrypoint_kind, e.route AS http_route,
           ef.path || ':' || e.line AS entrypoint_location, s.kind AS sink_kind, s.sink_poss,
           sf.path || ':' || s.line AS sink_location, {ROUTE_SQL}
    FROM taint_paths tp LEFT JOIN entrypoints e ON e.id = tp.entrypoint_id LEFT JOIN files ef ON ef.id = e.file_id
    LEFT JOIN sinkable s ON s.id = tp.sinkable_id LEFT JOIN files sf ON sf.id = s.file_id
    WHERE {{where}} ORDER BY tp.id"""

SITES_SQL = """
    SELECT ds.id, ds.defense_id, d.kind, d.descr, f.path || ':' || ds.line AS location, fn.qualname AS in_function
    FROM defense_sites ds JOIN defense d ON d.id = ds.defense_id JOIN files f ON f.id = ds.file_id
    LEFT JOIN functions fn ON fn.id = ds.function_id
    WHERE {where} ORDER BY f.path, ds.line"""


class UnitKindIdentifier(Enum):
    TAINT_PATH = "tp"        # route_hash 가 같은 taint_path 묶음
    PEERS = "peers"          # peer group 하나
    DEFENSE = "defense"      # defense 한 개
    CONTROL = "control"      # Auditor 묶음 하나 (control.group_key)
    RECHECK = "recheck"      # condition_unmet 으로 돌아온 hypothesis
    SINK = "sink"            # 고가치 sink 를 담은 함수 하나 (함수 밖이면 file<file_id>)


@dataclass(frozen=True)
class UnitIdentifier(Unit):
    kind: UnitKindIdentifier
    queue_id: int
    item_key: str            # route_hash, peer_group id, defense id, control group_key, 재검토할 hypothesis id


QUEUE_KIND = {"taint_path": UnitKindIdentifier.TAINT_PATH, "peer_group": UnitKindIdentifier.PEERS,
              "defense": UnitKindIdentifier.DEFENSE, "control": UnitKindIdentifier.CONTROL,
              "recheck": UnitKindIdentifier.RECHECK, "sink": UnitKindIdentifier.SINK}
ORIGIN = {UnitKindIdentifier.TAINT_PATH: "taint_path", UnitKindIdentifier.PEERS: "peers",
          UnitKindIdentifier.DEFENSE: "defense", UnitKindIdentifier.CONTROL: "control",
          UnitKindIdentifier.RECHECK: "recheck", UnitKindIdentifier.SINK: "sink"}
CALLER_DEPTH = 6     # sink 단위 입력의 역호출 그래프 단계 수
CALLER_MAX = 50      # 단계당 호출 지점 상한



class IdentifierAgent:
    NODE = "identifier"
    SINK_NODE = "identifier_sink"     # sink 단위만 다른 모델로 (routing). skill 목차는 NODE 것을 같이 쓴다
    PROMPT = Path(__file__).resolve().parent / "prompts" / "identifier_prompt.v1.md"
    MAX_ITERATIONS = 30
    SINK_MAX_ITERATIONS = 50
    MAX_TOKENS = 16000

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("IdentifierAgent is a non-instance class")

    @classmethod
    def to_unit(cls, row: TblQueue) -> UnitIdentifier:
        kind = QUEUE_KIND[row.item_kind]
        return UnitIdentifier(f"identifier:{kind.value}:{row.item_key}", kind, row.id, row.item_key)

    # 프롬프트는 호출 시점에 읽는다. 연결된 skill 이 있으면 끝에 목차
    @classmethod
    def read_system_prompt(cls) -> str:
        prompt = cls.PROMPT.read_text(encoding="utf-8")
        catalog = format_skill_catalog(StaticInitializer.skills, cls.NODE)
        return f"{prompt}\n\n{catalog}" if catalog else prompt

    # 단위 입력으로 주는 지도 요약
    @classmethod
    def summarize(cls, unit: UnitIdentifier) -> str:
        table = ReconAgent._format_table
        head = f"# Identifier unit {unit.key}"
        if unit.kind == UnitKindIdentifier.TAINT_PATH:
            on_path = ("SELECT n.function_id FROM taint_path_nodes n JOIN taint_paths tp ON tp.id = n.path_id "
                       "WHERE tp.route_hash = ?")
            return "\n\n".join([
                f"{head}\nroute_hash: {unit.item_key}",
                table("Taint paths", PATHS_SQL.format(where="tp.route_hash = ?"), (unit.item_key,)),
                table("Path nodes", """
                    SELECT n.path_id, n.seq, coalesce(fn.qualname, '<module>') AS function,
                           f.path || ':' || n.line AS location, n.snippet
                    FROM taint_path_nodes n JOIN taint_paths tp ON tp.id = n.path_id JOIN files f ON f.id = n.file_id
                    LEFT JOIN functions fn ON fn.id = n.function_id
                    WHERE tp.route_hash = ? ORDER BY n.path_id, n.seq""", (unit.item_key,)),
                table("Defense sites in functions on these paths",
                      SITES_SQL.format(where=f"ds.function_id IN ({on_path})"), (unit.item_key,)),
            ])

        if unit.kind == UnitKindIdentifier.PEERS:
            gid = int(unit.item_key)
            group = LiteConnector.query("SELECT label, reason FROM peer_groups WHERE id = ?", (gid,))
            label, reason = (group[0]["label"], group[0]["reason"]) if group else ("(missing)", "")
            members = "SELECT function_id FROM peers WHERE group_id = ?"
            return "\n\n".join([
                f"{head}\nPeer group {gid}: {label}\nReason: {reason}",
                table("Members", """
                    SELECT fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line || '-' || fn.end_line AS span
                    FROM peers p JOIN functions fn ON fn.id = p.function_id JOIN files f ON f.id = fn.file_id
                    WHERE p.group_id = ? ORDER BY fn.id""", (gid,)),
                table("Defense sites in members", SITES_SQL.format(where=f"ds.function_id IN ({members})"), (gid,)),
                table("Taint paths through members", PATHS_SQL.format(
                    where=f"EXISTS (SELECT 1 FROM taint_path_nodes x WHERE x.path_id = tp.id AND x.function_id IN ({members}))"),
                    (gid,)),
            ])

        if unit.kind == UnitKindIdentifier.DEFENSE:
            did = int(unit.item_key)
            site_fns = "SELECT function_id FROM defense_sites WHERE defense_id = ?"
            return "\n\n".join([
                head,
                table("Defense", """
                    SELECT d.id, d.kind, d.descr, f.path || ':' || d.line AS location, fn.qualname AS function, d.source
                    FROM defense d LEFT JOIN files f ON f.id = d.file_id LEFT JOIN functions fn ON fn.id = d.function_id
                    WHERE d.id = ?""", (did,)),
                table("Application sites", SITES_SQL.format(where="ds.defense_id = ?"), (did,)),
                table("Taint paths through functions with an application site", PATHS_SQL.format(
                    where=f"EXISTS (SELECT 1 FROM taint_path_nodes x WHERE x.path_id = tp.id AND x.function_id IN ({site_fns}))"),
                    (did,)),
            ])

        if unit.kind == UnitKindIdentifier.SINK:
            return cls.summarize_sink(unit, head)

        if unit.kind == UnitKindIdentifier.CONTROL:
            group = unit.item_key
            handlers = ("SELECT e.function_id FROM control c JOIN entrypoints e ON e.id = c.entrypoint_id "
                        "WHERE c.group_key = ?")
            return "\n\n".join([
                f"{head}\nAuditor group: {group}",
                table("Recorded controls in this unit",
                      CONTROLS_SQL.format(extra="c.checks, c.note", where="c.group_key = ?"), (group,)),
                table("Recorded controls of the other route handlers",
                      CONTROLS_SQL.format(extra="c.group_key", where="c.group_key != ?"), (group,)),
                table("Defense sites in these handlers", SITES_SQL.format(where=f"ds.function_id IN ({handlers})"),
                      (group,)),
                table("Peer groups of these handlers", f"""
                    SELECT g.id AS group_id, g.label, g.reason,
                           (SELECT group_concat(p2.function_id, ',') FROM peers p2 WHERE p2.group_id = g.id) AS members
                    FROM peer_groups g WHERE g.id IN (SELECT group_id FROM peers WHERE function_id IN ({handlers}))
                    ORDER BY g.id""", (group,)),
                table("Taint paths through these handlers", PATHS_SQL.format(
                    where=f"EXISTS (SELECT 1 FROM taint_path_nodes x WHERE x.path_id = tp.id AND x.function_id IN ({handlers}))"),
                    (group,)),
            ])

        # control 가설이면 taint path 대신 control 행과 라우트
        hid = int(unit.item_key)
        return "\n\n".join([
            head,
            table("Hypothesis under recheck", f"""
                SELECT h.id, h.root_id, h.origin, h.descr, h.certainty, h.cvss, h.attacker_key, h.asset_key,
                       h.scope_check, h.taint_path_id, {ROUTE_SQL},
                       h.control_id, h.missing_check,
                       (SELECT group_concat(e2.route, '; ') FROM entrypoints e2
                        WHERE e2.function_id = ce.function_id AND e2.kind LIKE 'http_route:%') AS control_routes,
                       c.auth_requirement, c.checks, c.ownership_check, c.note AS control_note
                FROM hypothesis h LEFT JOIN taint_paths tp ON tp.id = h.taint_path_id
                LEFT JOIN control c ON c.id = h.control_id LEFT JOIN entrypoints ce ON ce.id = c.entrypoint_id
                WHERE h.id = ?""", (hid,)),
            table("Failures of this hypothesis lineage", """
                SELECT f.hypothesis_id, f.failure_cause, f.fail_descr, f.attempt, f.poc_dir, h.descr AS hypothesis
                FROM failure f JOIN hypothesis h ON h.id = f.hypothesis_id
                WHERE h.root_id = (SELECT root_id FROM hypothesis WHERE id = ?) ORDER BY f.id""", (hid,)),
        ])

    # sink 단위 입력: 이 함수의 고가치 sink, 역호출 그래프 (CALLER_DEPTH 단계, 단계당 CALLER_MAX), sink 로 들어오는 taint path,
    # 같은 sink 의 기존 가설, 함수와 호출자의 방어 위치
    # 호출은 callee_id (이름이 함수 하나로 풀린 경우) 와, 풀리지 않은 호출 중 이름이 같은 것 (name match) 을 함께 따른다
    @classmethod
    def summarize_sink(cls, unit: UnitIdentifier, head: str) -> str:
        table = ReconAgent._format_table
        kinds = ", ".join(f"'{k}'" for k in SINK_KINDS)
        key = unit.item_key
        if key.startswith("file"):
            where, params = f"s.function_id IS NULL AND s.file_id = ? AND s.kind IN ({kinds})", (int(key[4:]),)
            fid = None
        else:
            fid = int(key)
            where, params = f"s.function_id = ? AND s.kind IN ({kinds})", (fid,)
        sink_ids = [r["id"] for r in LiteConnector.query(f"SELECT s.id FROM sinkable s WHERE {where}", params)]
        marks = ",".join("?" * len(sink_ids)) or "NULL"
        parts = [
            f"{head}\nWork backwards from these sinks to every input an attacker controls.",
            table("Sinks in this unit", f"""
                SELECT s.id AS sinkable_id, s.kind, s.callee_name, s.sink_poss, f.path || ':' || s.line AS location,
                       coalesce(fn.qualname, '<module>') AS in_function, s.source
                FROM sinkable s JOIN files f ON f.id = s.file_id LEFT JOIN functions fn ON fn.id = s.function_id
                WHERE {where} ORDER BY s.line""", params),
        ]
        if fid is not None:
            parts.append(table("Function containing the sinks", """
                SELECT fn.id AS function_id, fn.qualname, f.path || ':' || fn.start_line || '-' || fn.end_line AS span,
                       (SELECT group_concat(e.kind || ' ' || e.route, '; ') FROM entrypoints e
                        WHERE e.function_id = fn.id) AS entrypoints
                FROM functions fn JOIN files f ON f.id = fn.file_id WHERE fn.id = ?""", (fid,)))
            callers, chain_fns = cls.find_callers(fid)
            parts.append(callers)
        else:
            chain_fns = []
        parts += [
            table("Taint paths into these sinks", PATHS_SQL.format(where=f"tp.sinkable_id IN ({marks})"),
                  tuple(sink_ids)),
            table("Hypotheses already registered on these sinks", f"""
                SELECT h.id, h.status, h.origin, substr(h.descr, 1, 300) AS descr FROM hypothesis h
                JOIN taint_paths tp ON tp.id = h.taint_path_id WHERE tp.sinkable_id IN ({marks}) ORDER BY h.id""",
                  tuple(sink_ids)),
        ]
        fns = ([fid] if fid is not None else []) + chain_fns
        if fns:
            parts.append(table("Defense sites in the function and its callers",
                               SITES_SQL.format(where=f"ds.function_id IN ({','.join('?' * len(fns))})"), tuple(fns)))
        return "\n\n".join(parts)

    # 역호출 그래프 표와 그 안의 호출자 함수 id. 단계마다 바로 아래 단계 함수들을 부르는 호출 지점
    @staticmethod
    def find_callers(fid: int) -> tuple[str, list[int]]:
        lines = ["depth\tcalls\tcaller_function_id\tcaller\tcall_site\tresolution\tcaller_entrypoints"]
        seen, level, chain = {fid}, [fid], []
        notes = []
        for depth in range(1, CALLER_DEPTH + 1):
            marks = ",".join("?" * len(level))
            rows = LiteConnector.query(f"""
                SELECT c.caller_id, c.caller_qualname, f.path || ':' || c.line AS call_site, t.qualname AS callee,
                       CASE WHEN c.callee_id IS NOT NULL THEN 'resolved'
                            ELSE 'name match (' || (SELECT COUNT(*) FROM functions x WHERE x.name = t.name)
                                 || ' functions share the name)' END AS resolution,
                       (SELECT group_concat(e.kind || ' ' || e.route, '; ') FROM entrypoints e
                        WHERE e.function_id = c.caller_id) AS entrypoints
                FROM functions t JOIN calls c ON c.callee_id = t.id
                     OR (c.callee_id IS NULL AND c.callee_name = t.name)
                JOIN files f ON f.id = c.file_id
                WHERE t.id IN ({marks}) ORDER BY c.callee_id IS NULL, f.path, c.line""", level)
            if not rows:
                break
            if len(rows) > CALLER_MAX:
                notes.append(f"depth {depth}: {len(rows)} call sites, showing first {CALLER_MAX}")
            nxt = []
            for r in rows[:CALLER_MAX]:
                lines.append("\t".join("NULL" if v is None else str(v) for v in (
                    depth, r["callee"], r["caller_id"], r["caller_qualname"], r["call_site"], r["resolution"],
                    r["entrypoints"])))
                if r["caller_id"] is not None and r["caller_id"] not in seen:
                    seen.add(r["caller_id"])
                    nxt.append(r["caller_id"])
            chain += nxt
            level = nxt
            if not level:
                break
        title = (f"## Callers, up to {CALLER_DEPTH} levels up ({len(lines) - 1} call sites; caller_entrypoints marks "
                 "callers that are entrypoints; name matches may be wrong, and calls through framework dispatch, "
                 "callbacks, tasks or sockets do not appear, so use query_map and grep for those)")
        return "\n".join([title, *lines, *notes]), chain

    # 단위 입력 = 지도 요약 + 위협 모델 절 (있을 때)
    @classmethod
    def format_input(cls, unit: UnitIdentifier) -> str:
        section = format_threat_section()
        return f"{cls.summarize(unit)}\n\n{section}" if section else cls.summarize(unit)

    # 같은 sink 위치 (파일, 줄) 를 겨누는 open / success 가설. sinkable 행이 달라도 위치가 같으면 같은 sink
    # exclude_root: recheck 에서 자기 계보 제외. 반환: ("path:line", 충돌 목록). sink 가 없는 경로면 ("", [])
    @staticmethod
    def find_sink_conflicts(sinkable_id: int | None, exclude_root: int | None) -> tuple[str, list[dict]]:
        if sinkable_id is None:
            return "", []
        loc = LiteConnector.query("SELECT s.file_id, s.line, f.path || ':' || s.line AS sink FROM sinkable s "
                                  "JOIN files f ON f.id = s.file_id WHERE s.id = ?", (sinkable_id,))
        if not loc:
            return "", []
        rows = LiteConnector.query("""
            SELECT h.id, h.status, h.origin, h.descr FROM hypothesis h
            JOIN taint_paths tp ON tp.id = h.taint_path_id JOIN sinkable s ON s.id = tp.sinkable_id
            WHERE s.file_id = ? AND s.line = ? AND h.status IN ('open', 'success') AND h.root_id IS NOT ?
            ORDER BY h.id""", (loc[0]["file_id"], loc[0]["line"], exclude_root))
        return loc[0]["sink"], [dict(r) for r in rows]

    # 같은 control 행에서 같은 종류의 검사가 빠졌다고 주장하는 open / success 가설 (control 가설끼리만)
    @staticmethod
    def find_control_conflicts(control_id: int, missing_check: str, exclude_root: int | None) -> list[dict]:
        rows = LiteConnector.query("""
            SELECT id, status, origin, descr FROM hypothesis
            WHERE control_id = ? AND missing_check = ? AND status IN ('open', 'success') AND root_id IS NOT ?
            ORDER BY id""", (control_id, missing_check, exclude_root))
        return [dict(r) for r in rows]

    # unit마다 쓰기 툴을 새로 만든다. origin 과 재검토 대상은 클로저로 고정 (동시에 도는 단위끼리 섞이지 않게)
    # control 단위는 add_control_hypothesis 만. recheck 는 재검토 대상의 종류 (taint path / control) 에 맞는 등록 툴
    @classmethod
    def build_tools(cls, unit: UnitIdentifier) -> list:
        origin = ORIGIN[unit.kind]
        target = int(unit.item_key) if unit.kind == UnitKindIdentifier.RECHECK else None

        refused: dict[tuple, list[int]] = {}   # 중복 키 -> 이 대화에서 거부해 기록한 merged_hypothesis id

        def check_common(descr: str, certainty: str, cvss: float) -> None:
            if certainty not in CERTAINTY:
                raise ToolError(f"certainty must be one of {CERTAINTY}")
            if not 0 <= cvss <= 10:
                raise ToolError("cvss must be between 0.0 and 10.0")
            if not descr.strip():
                raise ToolError("descr is empty")

        # 위협 모델은 분류용. 등록을 막지 않도록 기록에 없는 공격자, 자산은 OTHER 로 받는다 (오타만 되돌려 보냄). 없으면 NULL
        def check_threat(attacker_key: str, asset_key: str, scope_check: str) -> tuple[str | None, str | None, str | None]:
            if not has_threat_model():
                return None, None, None
            if attacker_key != OTHER and find_attacker(attacker_key) is None:
                raise ToolError(f"unknown attacker_key {attacker_key!r}; use a recorded key, or {OTHER!r} if none fits "
                                "and describe the attacker in descr")
            if asset_key != OTHER and find_asset(asset_key) is None:
                raise ToolError(f"unknown asset_key {asset_key!r}; use a recorded key, or {OTHER!r} if none fits "
                                "and describe the asset in descr")
            if not scope_check.strip():
                raise ToolError("scope_check is empty")
            return attacker_key, asset_key, scope_check.strip()

        # recheck 이면 (계보 root, 재검토 대상), 아니면 (None, None)
        def find_lineage() -> tuple[int | None, TblHypothesis | None]:
            if target is None:
                return None, None
            old = TblHypothesis.select(target)
            if old.status not in ("open", "superseded"):
                raise ToolError(f"hypothesis {target} is already {old.status}")
            return old.root_id, old

        # 등록 공통: 충돌이 있고 distinct 가 성립하지 않으면 merged 로 기록하고 거부. 아니면 가설, 카운터, hacker 큐
        # 확인부터 삽입까지 await 가 없어 동시에 도는 다른 대화가 끼어들지 않는다
        def register(key: tuple, what: str, sink: str, conflicts: list[dict], root: int | None,
                     old: TblHypothesis | None, rhash: str, taint_path_id: int | None, control_id: int | None,
                     missing_check: str | None, descr: str, certainty: str, cvss: float, distinct_from: list[int],
                     distinct_reason: str, threat: tuple[str | None, str | None, str | None]) -> str:
            if conflicts and not ({c["id"] for c in conflicts} <= set(distinct_from) and distinct_reason.strip()):
                attempt = TblQueue.select(unit.queue_id).attempts + 1
                row = TblMergedHypothesis.create(unit.key, attempt, taint_path_id, sink, descr, certainty, cvss,
                                                 ",".join(str(c["id"]) for c in conflicts), control_id, missing_check)
                refused.setdefault(key, []).append(row.id)
                listing = "\n".join(f"  id={c['id']} status={c['status']} origin={c['origin']}: {c['descr'][:300]}"
                                     for c in conflicts)
                raise ToolError(
                    f"Hypotheses already target this {what} ({sink}):\n{listing}\n"
                    "If yours has the same root cause as one of them, do not register it. If its root cause differs "
                    "from all of them, call the tool again with distinct_from set to all of these ids and "
                    "distinct_reason explaining the difference.")
            with LiteConnector.transaction():
                h = TblHypothesis.create(root, rhash, taint_path_id, origin, descr, certainty, cvss, "open",
                                         control_id, missing_check, *threat)
                if root is None:
                    TblHypothesisCounter(h.id, 0, 0).insert()
                else:
                    old.status = "superseded"
                    old.upsert()
                QueueManager.enqueue("hacker", "hypothesis", str(h.id))
                if conflicts:
                    TblMergedHypothesis.mark_distinct(refused.pop(key, []), h.id)
            return f"hypothesis id={h.id} root_id={h.root_id}"

        async def add_hypothesis(taint_path_id: int, descr: str, certainty: str, cvss: float, attacker_key: str = "",
                                 asset_key: str = "", scope_check: str = "", distinct_from: list[int] = [],
                                 distinct_reason: str = "") -> str:
            """Register a vulnerability hypothesis: a taint path along which attacker input is predicted to get past every defense and break confidentiality, integrity or availability. It is sent on to build a proof of concept. If open or successful hypotheses already target the same sink, the call is refused and lists them.

            Args:
                taint_path_id: id from the taint_paths table. Register a missing path with add_taint_path first.
                descr: The hypothesis: which input, which sink, why the defenses on the way do not stop it, and the impact.
                certainty: "high", "medium" or "low".
                cvss: Predicted CVSS 3.1 base score, 0.0 to 10.0.
                attacker_key: With a threat model: key of the attacker position that sends the input, or "other" if none fits (then describe the attacker in descr).
                asset_key: With a threat model: key of the asset the attack reaches, or "other" if none fits (then describe the asset in descr).
                scope_check: With a threat model: how the hypothesis relates to its out-of-scope patterns (none applies and why, or which one it resembles and what differs).
                distinct_from: Only after a refusal: ids of every listed hypothesis that yours differs from in root cause.
                distinct_reason: Only with distinct_from: how your root cause differs from each of them.
            """
            try:
                tp = TblTaintPaths.select(taint_path_id)
            except ValueError:
                raise ToolError(f"unknown taint_path id {taint_path_id}") from None
            check_common(descr, certainty, cvss)
            threat = check_threat(attacker_key, asset_key, scope_check)
            root, old = find_lineage()
            # 등록 시점 중복 확인: 같은 sink 위치의 open / success 가설 (recheck 는 자기 계보 제외)
            sink, conflicts = cls.find_sink_conflicts(tp.sinkable_id, root)
            return register(("tp", tp.id), "sink", sink, conflicts, root, old, tp.route_hash, tp.id, None, None,
                            descr, certainty, cvss, distinct_from, distinct_reason, threat)

        async def add_control_hypothesis(control_id: int, missing_check: str, descr: str, certainty: str, cvss: float,
                                         attacker_key: str = "", asset_key: str = "", scope_check: str = "",
                                         distinct_from: list[int] = [], distinct_reason: str = "") -> str:
            """Register an authorization or business-logic hypothesis: a route handler that a request from a less privileged attacker is predicted to reach and act on, because a check is missing or can be bypassed. It is sent on to build a proof of concept. If open or successful hypotheses already claim the same missing check on the same handler, the call is refused and lists them.

            Args:
                control_id: id of the handler's control record (control table) in this unit.
                missing_check: The kind of check that is missing or bypassable: authentication, role, ownership, business_logic, or other.
                descr: The hypothesis: endpoint, attacker, missing check, impact, preconditions and an example request.
                certainty: "high", "medium" or "low".
                cvss: Predicted CVSS 3.1 base score, 0.0 to 10.0.
                attacker_key: With a threat model: key of the attacker position that sends the input, or "other" if none fits (then describe the attacker in descr).
                asset_key: With a threat model: key of the asset the attack reaches, or "other" if none fits (then describe the asset in descr).
                scope_check: With a threat model: how the hypothesis relates to its out-of-scope patterns (none applies and why, or which one it resembles and what differs).
                distinct_from: Only after a refusal: ids of every listed hypothesis that yours differs from in root cause.
                distinct_reason: Only with distinct_from: how your root cause differs from each of them.
            """
            row = LiteConnector.query("""
                SELECT c.group_key, e.function_id, e.route FROM control c JOIN entrypoints e ON e.id = c.entrypoint_id
                WHERE c.id = ?""", (control_id,))
            if not row or (unit.kind == UnitKindIdentifier.CONTROL and row[0]["group_key"] != unit.item_key):
                raise ToolError(f"control {control_id} is not in this unit; use a control_id from "
                                "\"Recorded controls in this unit\"")
            if missing_check not in MISSING_CHECKS:
                raise ToolError(f"missing_check must be one of {', '.join(MISSING_CHECKS)}, got {missing_check!r}")
            check_common(descr, certainty, cvss)
            threat = check_threat(attacker_key, asset_key, scope_check)
            root, old = find_lineage()
            conflicts = cls.find_control_conflicts(control_id, missing_check, root)
            return register(("control", control_id, missing_check), "missing check on this handler",
                            f"{row[0]['route']} ({missing_check})", conflicts, root, old,
                            route_hash([f"control:{row[0]['function_id']}"]), None, control_id, missing_check,
                            descr, certainty, cvss, distinct_from, distinct_reason, threat)

        if unit.kind == UnitKindIdentifier.CONTROL or (
                target is not None and TblHypothesis.select(target).control_id is not None):
            tools = READ_TOOLS_ASYNC + [LoggedAsyncTool(add_control_hypothesis)]
        elif unit.kind == UnitKindIdentifier.SINK:
            tools = READ_TOOLS_ASYNC + [ADD_ENTRYPOINT, ADD_TAINT_PATH, LoggedAsyncTool(add_hypothesis)]
        else:
            tools = READ_TOOLS_ASYNC + [ADD_TAINT_PATH, LoggedAsyncTool(add_hypothesis)]
        if target is not None:
            async def abandon_hypothesis(reason: str) -> str:
                """Give up the hypothesis under recheck because the failures show it is wrong. Use the registration tool instead if a corrected hypothesis is still worth trying.

                Args:
                    reason: Why the hypothesis does not hold.
                """
                old = TblHypothesis.select(target)
                if old.status != "open":
                    raise ToolError(f"hypothesis {target} is already {old.status}")
                old.status = "abandoned"
                old.upsert()
                return f"hypothesis id={target} abandoned"

            tools.append(LoggedAsyncTool(abandon_hypothesis))
        return tools + build_skill_read_tools(StaticInitializer.skills, StaticInitializer.skills_path, cls.NODE)

    # 실패: ProviderError, end_turn 이외 종료, recheck 인데 재검토 대상이 아직 open
    # 실패하면 큐 항목 재시도. recheck 항목이 재시도 상한으로 failed 가 되면 가설을 abandoned 로
    # PERMANENT_STATUS 는 재시도 없이 failed. FATAL_STATUS 는 항목을 running 으로 둔 채 다시 raise (실행 전체 중단)
    @classmethod
    async def run_unit(cls, row: TblQueue) -> UnitResult:
        unit = cls.to_unit(row)
        permanent = False
        try:
            sink = unit.kind == UnitKindIdentifier.SINK
            r = await LLMClient.run_tools_async(
                node=cls.SINK_NODE if sink else cls.NODE, task_key=unit.key, system=cls.read_system_prompt(),
                messages=[{"role": "user", "content": cls.format_input(unit)}], tools=cls.build_tools(unit),
                max_tokens=cls.MAX_TOKENS, max_iterations=cls.SINK_MAX_ITERATIONS if sink else cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            if exc.status in FATAL_STATUS:
                LogStore.put(asdict(result), kind="identifier_unit")
                raise
            permanent = exc.status in PERMANENT_STATUS
        else:
            status = "ok" if r.stop_reason == "end_turn" else "failed"
            result = UnitResult(unit.key, status, r.stop_reason, r.iterations, final_text=r.final.text)
            if r.stop_reason == REFUSAL:             # 같은 입력이면 다시 거절되므로 재시도하지 않는다
                result.error = describe_refusal(r)
                permanent = True

        target = TblHypothesis.select(int(unit.item_key)) if unit.kind == UnitKindIdentifier.RECHECK else None
        if result.status == "ok" and target is not None and target.status == "open":
            result.status = "failed"
            result.error = "recheck ended without add_hypothesis or abandon_hypothesis"

        if result.status == "ok":
            QueueManager.finish(row.id)
        else:
            QueueManager.fail(row.id, result.stop_reason, permanent)
            if target is not None and target.status == "open" and TblQueue.select(row.id).status == "failed":
                target.status = "abandoned"
                target.upsert()
        LogStore.put(asdict(result), kind="identifier_unit")
        return result

    # identifier 큐가 빌 때까지 workers 개가 동시에 꺼내 처리 (단독 실행용. Lv2 실행은 AgentOrchestrator). 
    # 실패한 항목은 run_unit 이 pending 으로 되돌리므로 같은 실행 안에서 재시도됨 (MAX_ATTEMPTS 까지)
    @classmethod
    async def run_async(cls, workers: int) -> list[UnitResult]:
        results: list[UnitResult] = []

        async def work() -> None:
            while (row := QueueManager.pop("identifier")) is not None:
                results.append(await cls.run_unit(row))

        # FATAL_STATUS 로 worker 하나가 raise 하면 TaskGroup 이 나머지를 취소. 진행 중이던 항목은 running 으로 남는다
        try:
            async with asyncio.TaskGroup() as tg:
                for _ in range(workers):
                    tg.create_task(work())
        except* ProviderError as eg:
            raise eg.exceptions[0] from None
        return results
