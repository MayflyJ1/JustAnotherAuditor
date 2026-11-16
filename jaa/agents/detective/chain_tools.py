# 체인 단계. 부품 (PoC 가 성공한 가설: success 가 있거나 review_hypothesis 로 reject 된 것) 을 이어 더 큰 영향을 찾는다
# 2회: 1회차는 모든 부품을 시드로, 2회차는 1회차 체인 가설 중 PoC 가 성공해 새로 부품이 된 것을 시드로. 새 부품이 없으면 2회차 생략
# 시드는 위치로 detective 조사 영역에 나눈다. 시드가 없는 영역은 단위를 만들지 않고, 어느 영역에도 들지 않는 시드는 저장소 전체 단위 하나에
# 회차 상태는 detective 큐의 chain 항목 (item_key "<회차>:<area id | all>") 에서 다시 계산한다 (resume 에서도 같은 판정)
# --resume --chain (조사 없이 체인만): 1회차를 source 출처의 영역으로 시작한다. 이후 회차는 그 영역을 그대로 쓴다
import re

from jaa.agents.detective.area_tools import is_covered, split_lines
from jaa.states.db.db import LiteConnector
from jaa.states.db.tbl_queue import TblQueue
from jaa.states.poc_paths import decode_poc_dir

CHAIN_PASSES = 2
# 표의 (전제, 영향, 증명 내용) 길이 상한. 전체 부품 표는 매 요청에 실리므로 짧게 하고 증명 내용은 뺀다
# (romm 부품 132개에 전제 200, 증명 300 자면 69k자. 증명 앞부분은 "The PoC builds and reproduces..." 같은 상투 문장이 많다)
SEED_TEXT_MAX = (200, 200, 300)
CATALOG_TEXT_MAX = (60, 100, 0)
PRECONDITION = re.compile(r"^\s*Preconditions:\s*(.+)$", re.M)
IMPACT = re.compile(r"^\s*Impact:\s*(.+)$", re.M)

# 부품: 가설, 상태, 위치 (detective / chain 은 location, taint path 는 sink, control 은 핸들러 def), 증명 내용, PoC 디렉터리
PARTS_SQL = """
    SELECT h.id, h.origin, h.descr, h.cvss, h.chain_pass, h.area_id,
           CASE WHEN s.id IS NOT NULL THEN 'confirmed' ELSE 'works, no impact alone' END AS state,
           coalesce(h.location, sf.path || ':' || sk.line, cf.path || ':' || cfn.start_line) AS location,
           coalesce(s.success_descr, rf.fail_descr) AS proved, coalesce(s.poc_dir, rf.poc_dir) AS poc_dir
    FROM hypothesis h
    LEFT JOIN success s ON s.hypothesis_id = h.id
    LEFT JOIN (SELECT f.hypothesis_id, f.fail_descr, f.poc_dir FROM failure f
               WHERE f.id IN (SELECT MAX(id) FROM failure WHERE failure_cause = 'review_hypothesis'
                              GROUP BY hypothesis_id)) rf ON rf.hypothesis_id = h.id
    LEFT JOIN taint_paths tp ON tp.id = h.taint_path_id
    LEFT JOIN sinkable sk ON sk.id = tp.sinkable_id LEFT JOIN files sf ON sf.id = sk.file_id
    LEFT JOIN control c ON c.id = h.control_id LEFT JOIN entrypoints ce ON ce.id = c.entrypoint_id
    LEFT JOIN functions cfn ON cfn.id = ce.function_id LEFT JOIN files cf ON cf.id = cfn.file_id
    WHERE s.id IS NOT NULL OR rf.hypothesis_id IS NOT NULL
    ORDER BY h.id"""


def select_parts() -> list[dict]:
    parts = []
    for r in LiteConnector.query(PARTS_SQL):
        d = dict(r)
        d["poc_dir"] = decode_poc_dir(d["poc_dir"]) if d["poc_dir"] else None
        m = PRECONDITION.search(d["descr"])
        d["preconditions"] = m[1].strip() if m else ""
        m = IMPACT.search(d["descr"])
        d["impact"] = m[1].strip() if m else ""
        parts.append(d)
    return parts


def select_part(part_id: int) -> dict | None:
    return next((p for p in select_parts() if p["id"] == part_id), None)


# 이 실행에서 detective 조사가 돈 영역 (detective 큐의 area 항목). 저장소 전체 조사였으면 []
def list_investigated_areas() -> list[tuple[int, list[str]]]:
    ids = [int(r[0]) for r in LiteConnector.query(
        "SELECT DISTINCT item_key FROM queue WHERE name = 'detective' AND item_kind = 'area' ORDER BY id")]
    rows = {r["id"]: split_lines(r["paths"]) for r in LiteConnector.query(
        f"SELECT id, paths FROM area WHERE id IN ({','.join('?' * len(ids))})", ids)} if ids else {}
    return [(i, rows[i]) for i in ids if i in rows]


def has_investigation() -> bool:
    return bool(LiteConnector.scalar(
        "SELECT COUNT(*) FROM queue WHERE name = 'detective' AND item_kind IN ('area', 'repository')"))


# 체인이 시드를 나누는 영역: 조사가 돈 영역, 조사 없이 시작한 체인이면 1회차 단위가 가리키는 영역의 출처 전체
def list_chain_areas() -> list[tuple[int, list[str]]]:
    areas = list_investigated_areas()
    if areas:
        return areas
    keys = [r[0].split(":")[1] for r in LiteConnector.query(
        "SELECT item_key FROM queue WHERE name = 'detective' AND item_kind = 'chain'")]
    ids = [int(k) for k in keys if k != "all"]
    source = LiteConnector.scalar("SELECT source FROM area WHERE id = ?", (ids[0],)) if ids else None
    return select_source_areas(source) if source else []


def select_source_areas(source: str) -> list[tuple[int, list[str]]]:
    return [(r["id"], split_lines(r["paths"])) for r in LiteConnector.query(
        "SELECT id, paths FROM area WHERE source = ? ORDER BY id", (source,))]


# 부품 위치의 영역. 어느 영역에도 들지 않으면 "all"
def find_part_area(part: dict, areas: list[tuple[int, list[str]]]) -> str:
    path = (part["location"] or "").rpartition(":")[0]
    return next((str(i) for i, paths in areas if path and is_covered(path, paths)), "all")


def loaded_passes() -> set[int]:
    return {int(r[0].split(":")[0]) for r in LiteConnector.query(
        "SELECT item_key FROM queue WHERE name = 'detective' AND item_kind = 'chain'")}


# 회차의 시드: 1회차는 모든 부품, 2회차는 1회차 체인 가설에서 나온 부품
def select_seeds(chain_pass: int) -> list[dict]:
    parts = select_parts()
    if chain_pass == 1:
        return parts
    return [p for p in parts if p["origin"] == "chain" and p["chain_pass"] == chain_pass - 1]


# 정지 상태에서 부른다 (orchestrator). 다음 회차가 있으면 그 단위를 적재하고 단위 수를, 없으면 0
# detective 조사도 체인 항목도 없는 실행 (이전 실행 resume 등) 에서는 체인 단계를 열지 않는다
# source: --resume --chain 의 시작. 조사 없이 1회차를 그 출처의 영역으로 적재한다 (이미 회차가 있으면 이어서)
def plan_chain_pass(source: str | None = None) -> int:
    done = loaded_passes()
    if source is None and not has_investigation() and not done:
        return 0
    chain_pass = max(done, default=0) + 1
    if chain_pass > CHAIN_PASSES:
        return 0
    seeds = select_seeds(chain_pass)
    if not seeds:
        return 0
    areas = list_chain_areas() if done or source is None else (list_investigated_areas() or select_source_areas(source))
    keys = sorted({find_part_area(p, areas) for p in seeds}, key=lambda k: (k == "all", int(k) if k != "all" else 0))
    with LiteConnector.transaction():
        for k in keys:
            TblQueue.create("detective", "chain", f"{chain_pass}:{k}")
    return len(keys)


# 단위 입력의 부품 표. limits = (전제, 영향, 증명 내용) 길이 상한, 0 이면 그 열을 뺀다 (전문은 read_part)
def format_parts(title: str, parts: list[dict], limits: tuple[int, int, int]) -> str:
    if not parts:
        return f"## {title}\n(none)"
    cols = [(n, k, m) for (n, k), m in zip((("preconditions", "preconditions"), ("impact", "impact"),
                                            ("proved", "proved")), limits) if m]
    lines = ["part_id\tstate\torigin\tcvss\tlocation\t" + "\t".join(n for n, _, _ in cols)]
    for p in parts:
        texts = [" ".join((p[k] or "").split())[:m] for _, k, m in cols]
        lines.append(f"{p['id']}\t{p['state']}\t{p['origin']}\t{p['cvss']}\t{p['location']}\t" + "\t".join(texts))
    return f"## {title} ({len(parts)})\n" + "\n".join(lines)
