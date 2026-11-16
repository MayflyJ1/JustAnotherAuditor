# Detective 에이전트. 지도 없이 코드를 직접 읽는 긴 대화로 조사하고 (identifier, auditor 와 같은 층위), 부품을 이어 체인을 만든다
#   계획 세션 (--area-source detective): 공격면 영역을 area 테이블에 source='detective' 로. run_plan_async
#   detective 큐 단위 (run_unit): area:<id> 영역 하나 조사, repository:all 저장소 전체 조사 (영역이 없을 때),
#   recheck:<hypothesis_id> detective / chain 가설의 실패 재검토
#   chain:<회차>:<area id | all> 체인 단계. 시드 부품을 이어 더 큰 영향 (chain_tools)
# 툴: 읽기 (read_file, grep, list_dir. 지도를 쓰지 않으므로 query_map 은 없다), 등록, record_coverage, finish_audit
# 지도는 등록 시점 중복 검사에만 쓴다 (anchor 는 붙이지 않는다: 탐사 방법이 달라 지도의 경로와 대응하지 않음)
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from anthropic.lib.tools import ToolError

from jaa.agents.detective.area_tools import (build_area_tool, find_detective_area_gaps, is_covered, list_code_files,
                                         split_lines)
from jaa.agents.detective.chain_tools import (CATALOG_TEXT_MAX, SEED_TEXT_MAX, find_part_area, format_parts,
                                          list_chain_areas, select_part, select_parts, select_seeds)
from jaa.agents.detective.detective_session import DetectiveKind, DetectiveSession, build_finish_tool
from jaa.agents.identifier.identifier_agent import CERTAINTY, MISSING_CHECKS
from jaa.agents.prompts import read_prompt
from jaa.agents.tools import READ_TOOLS_ASYNC, LoggedAsyncTool, load_lines
from jaa.states.db.db import LiteConnector
from jaa.states.db.db_build import route_hash
from jaa.states.db.tbl_area import TblArea
from jaa.states.db.tbl_chain_step import TblChainStep
from jaa.states.db.tbl_functions import TblFunctions
from jaa.states.db.tbl_hypothesis import TblHypothesis
from jaa.states.db.tbl_hypothesis_counter import TblHypothesisCounter
from jaa.states.db.tbl_merged_hypothesis import TblMergedHypothesis
from jaa.states.db.tbl_queue import TblQueue
from jaa.states.llm.client import (FATAL_STATUS, PERMANENT_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult,
                               describe_refusal)
from jaa.states.logstore import LogStore
from jaa.states.queue import QueueManager
from jaa.states.security_policy import format_policy_section
from jaa.states.static_init import StaticInitializer

PLAN_DIR_DEPTH = 2       # 계획 세션 입력의 디렉터리 묶음 깊이
PLAN_LIST_MAX = 300      # 계획 세션 입력의 목록 상한
DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc")
AREA_FILES_MAX = 400     # 조사 단위 입력의 영역 파일 목록 상한
HYPOTHESIS_KINDS = ("flow", "access_control")   # 등록 툴의 가설 종류. 중복 검사에서 지도와 맞추는 방법이 다르다


class UnitKindDetective(Enum):
    AREA = "area"                # area 행 하나 조사
    REPOSITORY = "repository"    # 저장소 전체 조사 (영역이 없을 때)
    RECHECK = "recheck"          # detective / chain 가설의 실패 재검토
    CHAIN = "chain"              # 체인 단계 회차 하나의 영역 하나 (item_key "<회차>:<area id | all>")


@dataclass(frozen=True)
class UnitDetective(Unit):
    kind: UnitKindDetective
    queue_id: int
    item_key: str        # area id, "all", 재검토할 hypothesis id


SESSION_KIND = {UnitKindDetective.AREA: DetectiveKind.INVESTIGATION,
                UnitKindDetective.REPOSITORY: DetectiveKind.INVESTIGATION,
                UnitKindDetective.RECHECK: DetectiveKind.RECHECK,
                UnitKindDetective.CHAIN: DetectiveKind.CHAIN}


# "path:line" -> (상대 경로, 줄). 대상 저장소의 실제 파일과 줄이어야 한다
def parse_location(location: str) -> tuple[str, int]:
    path, sep, line = location.strip().rpartition(":")
    if not sep or not line.isdigit():
        raise ToolError(f"location must be path:line, got {location!r}")
    root = StaticInitializer.target_path.resolve()
    p = (root / path).resolve()
    if not p.is_relative_to(root) or not p.is_file():
        raise ToolError(f"location {location}: no such file in the target repository")
    if not 1 <= int(line) <= len(load_lines(p)):
        raise ToolError(f"location {location}: line out of range")
    return p.relative_to(root).as_posix(), int(line)


class DetectiveAgent:
    NODE = "detective"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "detective_prompt.v1.md"
    PLAN_MAX_ITERATIONS = 40
    MAX_ITERATIONS = 100            # 조사, 체인 단위
    RECHECK_MAX_ITERATIONS = 40
    MAX_TOKENS = 16000

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("DetectiveAgent is a non-instance class")

    # 지도를 쓰지 않는 읽기 툴
    @staticmethod
    def build_read_tools() -> list:
        return [t for t in READ_TOOLS_ASYNC if t.name != "query_map"]

    # 계획 세션 입력: 디렉터리별 코드 파일 수와 확장자, 최상위 항목, 문서 파일. 지도는 쓰지 않는다
    @classmethod
    def summarize_plan(cls) -> str:
        root = StaticInitializer.target_path.resolve()
        files = list_code_files()
        dirs: dict[str, Counter] = defaultdict(Counter)
        for f in files:
            parts = PurePosixPath(f).parts
            d = str(PurePosixPath(*parts[:PLAN_DIR_DEPTH])) if len(parts) > PLAN_DIR_DEPTH else str(PurePosixPath(f).parent)
            dirs[d][PurePosixPath(f).suffix] += 1
        dir_lines = ["directory\tcode files\tby suffix"] + [
            f"{d}\t{sum(c.values())}\t{', '.join(f'{s} {n}' for s, n in c.most_common())}"
            for d, c in sorted(dirs.items())[:PLAN_LIST_MAX]]
        top = sorted(p.name + ("/" if p.is_dir() else "") for p in root.iterdir() if not p.name.startswith("."))
        docs = [p.relative_to(root).as_posix() for p in sorted(root.rglob("*"))
                if p.suffix.lower() in DOC_SUFFIXES and p.is_file() and len(p.relative_to(root).parts) <= 3
                and not any(x.startswith(".") or x == "node_modules" for x in p.relative_to(root).parts[:-1])]
        return "\n\n".join([
            f"# Detective planning session\nTarget: {root.name}\n"
            f"Excluded directories: {', '.join(StaticInitializer.exclude) or '(none)'}",
            "## Top level\n" + "\n".join(top),
            f"## Code files by directory ({len(files)} files)\n" + "\n".join(dir_lines),
            f"## Documentation files ({len(docs)})\n" + ("\n".join(docs[:PLAN_LIST_MAX]) or "(none)"),
        ])

    # 계획 세션 1회. 성공 = end_turn 이고 finish_audit 이 받아들여짐. 감사 상태는 detective_session 로그로
    # FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_plan_async(cls) -> UnitResult:
        key = "detective:plan"
        session = DetectiveSession(DetectiveKind.AREA, key, gap_finder=find_detective_area_gaps)
        tools = (cls.build_read_tools() + [build_area_tool("detective", find_detective_area_gaps)]
                 + [t for t in build_finish_tool(session) if t.name == "finish_audit"])
        try:
            r = await LLMClient.run_tools_async(node=cls.NODE, task_key=key,
                                                system=read_prompt(cls.PROMPT),
                                                messages=[{"role": "user", "content": cls.summarize_plan()}],
                                                tools=tools, max_tokens=cls.MAX_TOKENS,
                                                max_iterations=cls.PLAN_MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(session.to_record(), kind="detective_session")
            LogStore.put(asdict(result), kind="detective_unit")
            if exc.status in FATAL_STATUS:
                raise
            return result
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      "" if session.finished else "ended without finish_audit") if x)
        status = "ok" if r.stop_reason == "end_turn" and session.finished else "failed"
        result = UnitResult(key, status, r.stop_reason, r.iterations, error, r.final.text)
        LogStore.put(session.to_record(), kind="detective_session")
        LogStore.put(asdict(result), kind="detective_unit")
        return result

    @classmethod
    def to_unit(cls, row: TblQueue) -> UnitDetective:
        kind = UnitKindDetective(row.item_kind)
        return UnitDetective(f"detective:{kind.value}:{row.item_key}", kind, row.id, row.item_key)

    # ---- 단위 입력 ----

    # 조사: 맡은 영역, 전체 영역과 touch_points, 영역 안 코드 파일, 보안 정책, 체크리스트
    # 재검토: 가설, 계보의 실패, 가설의 영역, 체크리스트
    @classmethod
    def summarize(cls, unit: UnitDetective, session: DetectiveSession) -> str:
        if unit.kind == UnitKindDetective.RECHECK:
            return cls.summarize_recheck(unit, session)
        if unit.kind == UnitKindDetective.CHAIN:
            return cls.summarize_chain(unit, session)
        files = list_code_files()
        if unit.kind == UnitKindDetective.AREA:
            area = TblArea.select(int(unit.item_key))
            files = [f for f in files if is_covered(f, split_lines(area.paths))]
            head = (f"# Detective investigation: area {area.id} \"{area.name}\"\n{area.descr}\n\n"
                    f"## This area\nPaths:\n" + "\n".join(split_lines(area.paths)) + "\nInput reaches it through:\n"
                    + "\n".join(split_lines(area.entry_kinds)) + "\nTouch points with other areas:\n"
                    + ("\n".join(split_lines(area.touch_points)) or "(none recorded)"))
            others = LiteConnector.query("SELECT id, name, descr, touch_points FROM area WHERE source = ? AND id != ? "
                                         "ORDER BY id", (area.source, area.id))
            other = ("## Other areas (audited by other sessions; follow flows into them only as far as this area's "
                     "flaws need)\n" + "\n".join(
                         f"- area {r['id']} \"{r['name']}\": {r['descr']}"
                         + "".join(f"\n  touch point: {t}" for t in split_lines(r["touch_points"])) for r in others)
                     if others else "## Other areas\n(none)")
        else:
            head = "# Detective investigation: whole repository\nNo areas were recorded, so this session covers the whole repository."
            other = ""
        listing = (f"## Code files in scope ({len(files)})\n" + "\n".join(files[:AREA_FILES_MAX])
                   + (f"\n[{len(files)} files, showing first {AREA_FILES_MAX}; use list_dir for the rest]"
                      if len(files) > AREA_FILES_MAX else ""))
        return "\n\n".join(x for x in (head, other, listing, format_policy_section(StaticInitializer.target_path),
                                         session.format_checklist()) if x)

    # 체인: 회차와 영역, 이 영역의 시드 부품, 전체 부품, 영역 정보와 다른 영역의 touch_points, 체크리스트
    @classmethod
    def summarize_chain(cls, unit: UnitDetective, session: DetectiveSession) -> str:
        chain_pass, key = unit.item_key.split(":")
        areas = list_chain_areas()
        seeds = [p for p in select_seeds(int(chain_pass)) if find_part_area(p, areas) == key]
        parts = select_parts()
        if key == "all":
            scope = ("## Scope\nParts whose location is in no investigated area, or the whole repository when no "
                     "areas were recorded.")
        else:
            area = TblArea.select(int(key))
            scope = (f"## Area {area.id} \"{area.name}\"\n{area.descr}\nPaths:\n" + "\n".join(split_lines(area.paths))
                     + "\nTouch points:\n" + ("\n".join(split_lines(area.touch_points)) or "(none recorded)"))
        others = LiteConnector.query(
            f"SELECT id, name, touch_points FROM area WHERE id IN ({','.join('?' * len(areas))}) ORDER BY id",
            [i for i, _ in areas]) if areas else []
        other = "## Areas and their touch points\n" + ("\n".join(
            f"- area {r['id']} \"{r['name']}\"" + "".join(f"\n  touch point: {t}" for t in split_lines(r["touch_points"]))
            for r in others) or "(none)")
        return "\n\n".join([
            f"# Detective chain session: pass {chain_pass}, "
            + (f"area {key}" if key != "all" else "parts outside the areas")
            + ("\nPass 2: the seeds are parts that pass 1 chains produced." if chain_pass == "2" else ""),
            scope,
            format_parts("Seed parts (start your chains from these)", seeds, SEED_TEXT_MAX),
            format_parts("All parts (proved behaviors you can combine with the seeds; texts are cut short, read_part "
                         "gives the full record)", parts, CATALOG_TEXT_MAX),
            other,
            session.format_checklist(),
        ])

    @classmethod
    def summarize_recheck(cls, unit: UnitDetective, session: DetectiveSession) -> str:
        hid = int(unit.item_key)
        h = TblHypothesis.select(hid)
        area = TblArea.select(h.area_id) if h.area_id is not None else None
        fails = LiteConnector.query("""
            SELECT f.hypothesis_id, f.failure_cause, f.fail_descr, f.attempt, f.poc_dir FROM failure f
            JOIN hypothesis x ON x.id = f.hypothesis_id WHERE x.root_id = ? ORDER BY f.id""", (h.root_id,))
        fail_text = "\n\n".join(f"### hypothesis {r['hypothesis_id']}, attempt {r['attempt']}: {r['failure_cause']}\n"
                                 f"{r['fail_descr']}" for r in fails) or "(none)"
        steps = LiteConnector.query("SELECT seq, part_id, location, effect FROM chain_step WHERE hypothesis_id = ? "
                                    "ORDER BY seq", (hid,))
        step_text = ("## Chain steps\n" + "\n".join(
            f"{r['seq']}. " + (f"part {r['part_id']} " if r["part_id"] is not None else "") + f"{r['location']}: "
            f"{r['effect']}" for r in steps)) if steps else ""
        return "\n\n".join(x for x in [
            f"# Detective recheck: hypothesis {hid}\nOrigin: {h.origin}. Location: {h.location}. "
            f"Certainty {h.certainty}, CVSS {h.cvss}.",
            "## Hypothesis under recheck\n" + h.descr,
            step_text,
            "## Failures of this hypothesis lineage\n" + fail_text,
            (f"## Area {area.id} \"{area.name}\"\n{area.descr}\nPaths:\n" + "\n".join(split_lines(area.paths)))
            if area else "## Area\n(whole repository)",
            session.format_checklist(),
        ] if x)

    # ---- 등록 시점 중복 검사 (지도와 맞춰 보기만, anchor 는 붙이지 않는다) ----

    # flow: 위치의 sinkable 을 겨누는 가설 (origin 무관). access_control: 위치를 담은 함수의 control 에 같은 빠진 검사.
    # 둘 다 같은 위치의 detective / chain 가설. exclude_root: 재검토 중인 계보. 반환: 충돌 목록
    @staticmethod
    def find_conflicts(kind: str, path: str, line: int, missing_check: str | None,
                       exclude_root: int | None) -> list[dict]:
        rows = []
        fid = LiteConnector.scalar("SELECT id FROM files WHERE path = ?", (path,))
        if fid is not None and kind == "flow":
            rows += LiteConnector.query("""
                SELECT h.id, h.status, h.origin, h.descr FROM hypothesis h
                JOIN taint_paths tp ON tp.id = h.taint_path_id JOIN sinkable s ON s.id = tp.sinkable_id
                WHERE s.file_id = ? AND s.line = ? AND h.status IN ('open', 'success') AND h.root_id IS NOT ?""",
                                        (fid, line, exclude_root))
        if fid is not None and kind == "access_control":
            fn = TblFunctions.find_enclosing(fid, line)
            if fn is not None:
                rows += LiteConnector.query("""
                    SELECT h.id, h.status, h.origin, h.descr FROM hypothesis h
                    JOIN control c ON c.id = h.control_id JOIN entrypoints e ON e.id = c.entrypoint_id
                    WHERE e.function_id = ? AND h.missing_check = ? AND h.status IN ('open', 'success')
                      AND h.root_id IS NOT ?""", (fn.id, missing_check, exclude_root))
        rows += LiteConnector.query("""
            SELECT id, status, origin, descr FROM hypothesis WHERE origin IN ('detective', 'chain') AND location = ?
              AND status IN ('open', 'success') AND root_id IS NOT ?""", (f"{path}:{line}", exclude_root))
        seen, out = set(), []
        for r in rows:
            if r["id"] not in seen:
                seen.add(r["id"])
                out.append(dict(r))
        return sorted(out, key=lambda r: r["id"])

    # ---- 툴 ----

    # 단위마다 새로 만든다. 단위, 세션, 재검토 대상은 클로저로 고정
    @classmethod
    def build_tools(cls, unit: UnitDetective, session: DetectiveSession) -> list:
        target = int(unit.item_key) if unit.kind == UnitKindDetective.RECHECK else None
        area_id = int(unit.item_key) if unit.kind == UnitKindDetective.AREA else None
        refused: dict[str, list[int]] = {}    # 위치 -> 이 대화에서 거부해 기록한 merged_hypothesis id

        async def add_detective_hypothesis(kind: str, location: str, descr: str, certainty: str, cvss: float,
                                           missing_check: str = "", distinct_from: list[int] = [],
                                           distinct_reason: str = "") -> str:
            """Register a vulnerability hypothesis you found by reading the code. It is sent on to build a proof of concept. If open or successful hypotheses already target the same place, the call is refused and lists them.

            Args:
                kind: "flow" (attacker input reaches a dangerous operation: injection, file access, outbound request, decoding, resource exhaustion, ...) or "access_control" (a request performs an action the attacker should not be allowed to: missing or bypassable authentication, role, ownership or business-rule check).
                location: The core location as path:line: for "flow" the dangerous operation, for "access_control" a line inside the handler or service function that performs the action.
                descr: The hypothesis, with the fields described in the system prompt (attacker, entry, steps with path:line, why defenses fail, impact, preconditions, example request).
                certainty: "high", "medium" or "low".
                cvss: Predicted CVSS 3.1 base score, 0.0 to 10.0.
                missing_check: For "access_control" only: authentication, role, ownership, business_logic, or other.
                distinct_from: Only after a refusal: ids of every listed hypothesis that yours differs from in root cause.
                distinct_reason: Only with distinct_from: how your root cause differs from each of them.
            """
            if kind not in HYPOTHESIS_KINDS:
                raise ToolError(f"kind must be one of {HYPOTHESIS_KINDS}")
            if kind == "access_control" and missing_check not in MISSING_CHECKS:
                raise ToolError(f"missing_check must be one of {', '.join(MISSING_CHECKS)} for access_control")
            if certainty not in CERTAINTY:
                raise ToolError(f"certainty must be one of {CERTAINTY}")
            if not 0 <= cvss <= 10:
                raise ToolError("cvss must be between 0.0 and 10.0")
            if not descr.strip():
                raise ToolError("descr is empty")
            path, line = parse_location(location)
            loc = f"{path}:{line}"
            root, old = None, None
            if target is not None:
                old = TblHypothesis.select(target)
                if old.status != "open":
                    raise ToolError(f"hypothesis {target} is already {old.status}; the recheck is done")
                root = old.root_id
            conflicts = cls.find_conflicts(kind, path, line, missing_check or None, root)
            if conflicts and not ({c["id"] for c in conflicts} <= set(distinct_from) and distinct_reason.strip()):
                attempt = TblQueue.select(unit.queue_id).attempts + 1
                row = TblMergedHypothesis.create(unit.key, attempt, None, loc, descr, certainty, cvss,
                                                 ",".join(str(c["id"]) for c in conflicts), location=loc)
                refused.setdefault(loc, []).append(row.id)
                listing = "\n".join(f"  id={c['id']} status={c['status']} origin={c['origin']}: {c['descr'][:300]}"
                                     for c in conflicts)
                raise ToolError(
                    f"Hypotheses already target this place ({loc}):\n{listing}\n"
                    "If yours has the same root cause as one of them, do not register it. If its root cause differs "
                    "from all of them, call the tool again with distinct_from set to all of these ids and "
                    "distinct_reason explaining the difference.")
            origin = old.origin if old is not None else "detective"
            h_area = old.area_id if old is not None else area_id
            with LiteConnector.transaction():
                h = TblHypothesis.create(root, route_hash(["detective", loc]), None, origin, descr, certainty, cvss,
                                         "open", None, None, loc, h_area, old.chain_pass if old else None)
                if root is None:
                    TblHypothesisCounter(h.id, 0, 0).insert()
                else:
                    old.status = "superseded"
                    old.upsert()
                QueueManager.enqueue("hacker", "hypothesis", str(h.id))
                if conflicts:
                    TblMergedHypothesis.mark_distinct(refused.pop(loc, []), h.id)
            session.add_registered(h.id)
            return f"hypothesis id={h.id} root_id={h.root_id}"

        chain_pass = int(unit.item_key.split(":")[0]) if unit.kind == UnitKindDetective.CHAIN else None
        chain_area = unit.item_key.split(":")[1] if unit.kind == UnitKindDetective.CHAIN else None

        async def add_chain_hypothesis(steps: list[dict], descr: str, certainty: str, cvss: float) -> str:
            """Register a chain: an attack that combines proved parts (and code you read) into one with a larger or a different impact. It is sent on to build a proof of concept that runs all steps.

            Args:
                steps: The steps in order, at least two, each an object {"part_id": <id of a part or null>, "location": "path:line", "effect": "<what the attacker gains at this step, which the next step uses>"}. At least one step must use a part.
                descr: The chain, with the fields described in the system prompt (attacker, steps, why it works, impact, preconditions, example requests).
                certainty: "high", "medium" or "low".
                cvss: Predicted CVSS 3.1 base score of the whole chain, 0.0 to 10.0.
            """
            if certainty not in CERTAINTY:
                raise ToolError(f"certainty must be one of {CERTAINTY}")
            if not 0 <= cvss <= 10:
                raise ToolError("cvss must be between 0.0 and 10.0")
            if not descr.strip():
                raise ToolError("descr is empty")
            if len(steps) < 2:
                raise ToolError("a chain needs at least two steps")
            part_ids = {p["id"] for p in select_parts()}
            parsed = []
            for i, st in enumerate(steps, 1):
                if not isinstance(st, dict) or not str(st.get("effect", "")).strip():
                    raise ToolError(f"step {i}: give part_id, location and a non-empty effect")
                pid = st.get("part_id")
                if pid is not None and pid not in part_ids:
                    raise ToolError(f"step {i}: {pid} is not a part (a hypothesis whose proof of concept worked)")
                path, line = parse_location(str(st.get("location", "")))
                parsed.append((pid, f"{path}:{line}", str(st["effect"]).strip()))
            used = sorted({pid for pid, _, _ in parsed if pid is not None})
            if not used:
                raise ToolError("at least one step must use a part")
            final = parsed[-1][1]
            root, old = None, None
            if target is not None:
                old = TblHypothesis.select(target)
                if old.status != "open":
                    raise ToolError(f"hypothesis {target} is already {old.status}; the recheck is done")
                root = old.root_id
            same = [dict(r) for r in LiteConnector.query("""
                SELECT h.id, h.status, h.descr, (SELECT group_concat(part_id) FROM (SELECT DISTINCT part_id FROM chain_step
                    WHERE hypothesis_id = h.id AND part_id IS NOT NULL ORDER BY part_id)) AS parts
                FROM hypothesis h WHERE h.origin = 'chain' AND h.location = ? AND h.status IN ('open', 'success')
                  AND h.root_id IS NOT ?""", (final, root)) if r["parts"] == ",".join(map(str, used))]
            if same:
                listing = "\n".join(f"  id={c['id']} status={c['status']}: {c['descr'][:300]}" for c in same)
                raise ToolError(f"A chain with the same parts and final location ({final}) is already registered:\n"
                                f"{listing}\nDo not register it again; combine other parts or end elsewhere.")
            h_pass = old.chain_pass if old is not None else chain_pass
            h_area = old.area_id if old is not None else (int(chain_area) if chain_area not in (None, "all") else None)
            with LiteConnector.transaction():
                h = TblHypothesis.create(root, route_hash(["chain", final, *map(str, used)]), None, "chain", descr,
                                         certainty, cvss, "open", None, None, final, h_area, h_pass)
                for seq, (pid, loc, effect) in enumerate(parsed, 1):
                    TblChainStep(h.id, seq, pid, loc, effect).insert()
                if root is None:
                    TblHypothesisCounter(h.id, 0, 0).insert()
                else:
                    old.status = "superseded"
                    old.upsert()
                QueueManager.enqueue("hacker", "hypothesis", str(h.id))
            session.add_registered(h.id)
            return f"chain hypothesis id={h.id} root_id={h.root_id} ({len(parsed)} steps, parts {used})"

        async def read_part(part_id: int) -> str:
            """Read the full record of a part: the hypothesis, what its proof of concept showed, its preconditions and its proof-of-concept directory.

            Args:
                part_id: id from the parts table.
            """
            p = select_part(part_id)
            if p is None:
                raise ToolError(f"{part_id} is not a part")
            return (f"part {p['id']} ({p['state']}, origin {p['origin']}, CVSS {p['cvss']}) at {p['location']}\n"
                    f"proof-of-concept directory: {p['poc_dir']}\n\n## Hypothesis\n{p['descr']}\n\n"
                    f"## What the proof of concept showed\n{p['proved']}")

        is_chain = unit.kind == UnitKindDetective.CHAIN or (
            target is not None and TblHypothesis.select(target).origin == "chain")
        register = add_chain_hypothesis if is_chain else add_detective_hypothesis
        tools = cls.build_read_tools() + [LoggedAsyncTool(register)] + build_finish_tool(session)
        if is_chain:
            tools.append(LoggedAsyncTool(read_part))
        if target is not None:
            async def abandon_hypothesis(reason: str) -> str:
                """Give up the hypothesis under recheck because the failures show it is wrong. Use the registration tool instead if a corrected hypothesis is still worth trying.

                Args:
                    reason: Why the hypothesis does not hold.
                """
                old = TblHypothesis.select(target)
                if old.status != "open":
                    raise ToolError(f"hypothesis {target} is already {old.status}")
                if not reason.strip():
                    raise ToolError("reason is empty")
                old.status = "abandoned"
                old.upsert()
                return f"hypothesis id={target} abandoned"

            tools.append(LoggedAsyncTool(abandon_hypothesis))
        return tools

    # ---- 실행 ----

    # 성공: 조사는 end_turn 이고 finish_audit 이 받아들여짐. 재검토는 end_turn 이고 대상이 open 으로 남지 않음 (새 가설 또는 폐기,
    #   identifier recheck 와 같은 규칙. finish_audit 은 기록만: 대체 가설을 낸 뒤 재시도되면 같은 계보에 중복이 생긴다)
    # 시작할 때 재검토 대상이 이미 open 이 아니면 (이전 시도가 처리) 대화 없이 끝낸다
    # 실패하면 큐 항목 재시도. 재검토 항목이 재시도 상한으로 failed 가 되면 대상을 abandoned 로
    # PERMANENT_STATUS 는 재시도 없이 failed. FATAL_STATUS 는 항목을 running 으로 둔 채 다시 raise
    @classmethod
    async def run_unit(cls, row: TblQueue) -> UnitResult:
        unit = cls.to_unit(row)
        session = DetectiveSession(SESSION_KIND[unit.kind], unit.key)
        recheck = unit.kind == UnitKindDetective.RECHECK
        if recheck and TblHypothesis.select(int(unit.item_key)).status != "open":
            QueueManager.finish(row.id)
            result = UnitResult(unit.key, "ok", "skipped", 0, "hypothesis under recheck is no longer open")
            LogStore.put(asdict(result), kind="detective_unit")
            return result
        permanent = False
        try:
            r = await LLMClient.run_tools_async(
                node=cls.NODE, task_key=unit.key, system=read_prompt(cls.PROMPT),
                messages=[{"role": "user", "content": cls.summarize(unit, session)}],
                tools=cls.build_tools(unit, session), max_tokens=cls.MAX_TOKENS,
                max_iterations=cls.RECHECK_MAX_ITERATIONS if recheck else cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            if exc.status in FATAL_STATUS:
                LogStore.put(session.to_record(), kind="detective_session")
                LogStore.put(asdict(result), kind="detective_unit")
                raise
            permanent = exc.status in PERMANENT_STATUS
        else:
            errors = [describe_refusal(r) if r.stop_reason == REFUSAL else ""]
            result = UnitResult(unit.key, "ok" if r.stop_reason == "end_turn" else "failed", r.stop_reason,
                                r.iterations, final_text=r.final.text)
            permanent = r.stop_reason == REFUSAL
            if recheck:
                if TblHypothesis.select(int(unit.item_key)).status == "open":
                    errors.append("recheck ended without a replacement hypothesis or abandon_hypothesis")
                    result.status = "failed"
            elif not session.finished:
                errors.append("ended without finish_audit")
                result.status = "failed"
            result.error = "; ".join(e for e in errors if e)
        if result.status == "ok":
            QueueManager.finish(row.id)
        else:
            QueueManager.fail(row.id, result.stop_reason, permanent)
            if recheck and TblQueue.select(row.id).status == "failed":
                target = TblHypothesis.select(int(unit.item_key))
                if target.status == "open":
                    target.status = "abandoned"
                    target.upsert()
        LogStore.put(session.to_record(), kind="detective_session")
        LogStore.put(asdict(result), kind="detective_unit")
        return result
