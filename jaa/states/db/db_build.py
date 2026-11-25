# db 구축. sqlite 의 create 관련 함수는 모두 여기에
import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from jaa.states.db.db import LiteConnector
from jaa.states.static_init import StaticInitializer

SNIPPET_MAX = 200

# Lv2, Lv3 테이블은 여기에 추가
SCHEMA = """
CREATE TABLE files(
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE
);
CREATE TABLE functions(
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id),
    name TEXT NOT NULL,
    qualname TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL
);
CREATE TABLE calls(
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id),
    caller_kind TEXT NOT NULL CHECK (caller_kind IN ('function', 'class', 'module')),
    caller_id INTEGER REFERENCES functions(id),
    caller_qualname TEXT NOT NULL,
    callee_id INTEGER REFERENCES functions(id),
    callee_name TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE TABLE entrypoints(
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id),
    function_id INTEGER REFERENCES functions(id),
    kind TEXT NOT NULL,
    route TEXT NOT NULL,
    guard TEXT NOT NULL DEFAULT '',   -- 라우트 등록에 선언된 접근 요건 (권한 상수 등). 정적으로 못 찾으면 ''
    line INTEGER NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE sinkable(
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id),
    function_id INTEGER REFERENCES functions(id),
    kind TEXT NOT NULL,
    callee_name TEXT NOT NULL,
    sink_poss TEXT NOT NULL,
    line INTEGER NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE defense(
    id INTEGER PRIMARY KEY,
    file_id INTEGER REFERENCES files(id),
    function_id INTEGER REFERENCES functions(id),
    kind TEXT NOT NULL,
    descr TEXT NOT NULL,
    line INTEGER,
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE defense_sites(
    id INTEGER PRIMARY KEY,
    defense_id INTEGER NOT NULL REFERENCES defense(id),
    file_id INTEGER NOT NULL REFERENCES files(id),
    function_id INTEGER REFERENCES functions(id),
    line INTEGER NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE peer_groups(
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    reason TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE peers(
    group_id INTEGER NOT NULL REFERENCES peer_groups(id),
    function_id INTEGER NOT NULL REFERENCES functions(id),
    PRIMARY KEY (group_id, function_id)
);
CREATE TABLE taint_paths(
    id INTEGER PRIMARY KEY,
    route_hash TEXT NOT NULL,
    entrypoint_id INTEGER REFERENCES entrypoints(id),
    sinkable_id INTEGER REFERENCES sinkable(id),
    source TEXT NOT NULL CHECK (source IN ('codeql', 'llm'))
);
CREATE TABLE taint_path_nodes(
    path_id INTEGER NOT NULL REFERENCES taint_paths(id),
    seq INTEGER NOT NULL,
    file_id INTEGER NOT NULL REFERENCES files(id),
    function_id INTEGER REFERENCES functions(id),
    line INTEGER NOT NULL,
    snippet TEXT NOT NULL,
    PRIMARY KEY (path_id, seq)
);
CREATE TABLE budget_log(
    id INTEGER PRIMARY KEY,
    node TEXT NOT NULL,
    task_key TEXT NOT NULL,
    model TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    usd REAL NOT NULL,
    wall_time REAL NOT NULL,
    log_ref TEXT
);
CREATE INDEX idx_functions_file_start ON functions(file_id, start_line);
CREATE INDEX idx_functions_name ON functions(name);
CREATE INDEX idx_calls_callee_name ON calls(callee_name);
CREATE INDEX idx_entrypoints_file_line ON entrypoints(file_id, line);
CREATE INDEX idx_sinkable_file_line_kind ON sinkable(file_id, line, kind);
CREATE INDEX idx_budget_log_task_key ON budget_log(task_key);

-- Lv1 Auditor 가 기록한 라우트 핸들러별 통제 사실. 판단 없이 사실만. 가설은 control_id 로 가리킨다
CREATE TABLE control(
    id INTEGER PRIMARY KEY,
    entrypoint_id INTEGER NOT NULL REFERENCES entrypoints(id),
    auth_requirement TEXT NOT NULL,
    resource TEXT NOT NULL,
    operation TEXT NOT NULL,
    checks TEXT NOT NULL,
    ownership_check TEXT NOT NULL,
    group_key TEXT NOT NULL,
    note TEXT,
    source TEXT NOT NULL
);
-- Detective 조사 단위가 맡는 공격면 영역. recon global pass (source='recon') 또는 detective 계획 세션 (source='detective')
-- paths, entry_kinds, touch_points 는 줄바꿈 구분 목록. touch_points 는 다른 영역과 데이터나 권한을 주고받는 지점
CREATE TABLE area(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('recon', 'detective')),
    paths TEXT NOT NULL,
    entry_kinds TEXT NOT NULL,
    touch_points TEXT NOT NULL,
    descr TEXT NOT NULL,
    UNIQUE (source, name)
);
-- Lv2
-- root_id: 가설 계보의 첫 hypothesis id. 최초 가설은 TblHypothesis.create() 가 INSERT 와 같은 SAVEPOINT 안에서 자기 id 로 채운다
CREATE TABLE hypothesis(
    id INTEGER PRIMARY KEY,
    root_id INTEGER REFERENCES hypothesis(id),
    route_hash TEXT NOT NULL,
    taint_path_id INTEGER REFERENCES taint_paths(id),
    origin TEXT NOT NULL CHECK (origin IN ('taint_path', 'peers', 'defense', 'recheck', 'control', 'detective',
                                           'chain')),
    descr TEXT NOT NULL,
    certainty TEXT NOT NULL CHECK (certainty IN ('high', 'medium', 'low')),
    cvss REAL NOT NULL CHECK (cvss BETWEEN 0 AND 10),
    status TEXT NOT NULL CHECK (status IN ('open', 'success', 'abandoned', 'superseded')),
    control_id INTEGER REFERENCES control(id),   -- taint_path_id 와 control_id 중 하나 (detective, chain 은 없을 수 있음)
    missing_check TEXT,         -- control 가설의 빠진 검사 종류 (중복 확인 키). 값 범위는 등록 툴이 검사
    location TEXT,              -- detective, chain 가설의 핵심 위치 path:line (지도와 맞지 않으면 anchor 없이 이것만)
    area_id INTEGER REFERENCES area(id),   -- detective, chain 가설을 만든 영역 (저장소 전체 세션이면 NULL)
    chain_pass INTEGER CHECK (chain_pass IN (1, 2)),   -- chain 가설의 체인 단계 회차
    CHECK ((taint_path_id IS NULL) != (control_id IS NULL)
           OR (origin IN ('detective', 'chain') AND taint_path_id IS NULL AND control_id IS NULL)),
    CHECK (origin NOT IN ('detective', 'chain') OR location IS NOT NULL),
    CHECK ((origin = 'chain') = (chain_pass IS NOT NULL)),
    CHECK ((control_id IS NULL) = (missing_check IS NULL))
);
-- chain 가설의 단계. part_id 는 그 단계가 쓰는 부품 (PoC 가 성공한 가설), 코드만 근거인 단계면 NULL
CREATE TABLE chain_step(
    hypothesis_id INTEGER NOT NULL REFERENCES hypothesis(id),
    seq INTEGER NOT NULL,
    part_id INTEGER REFERENCES hypothesis(id),
    location TEXT NOT NULL,
    effect TEXT NOT NULL,       -- 이 단계에서 공격자가 얻는 것 (다음 단계의 전제)
    PRIMARY KEY (hypothesis_id, seq)
);
-- 계보 하나에 행 하나
CREATE TABLE hypothesis_counter(
    root_id INTEGER PRIMARY KEY REFERENCES hypothesis(id),
    failed_hacker INTEGER NOT NULL DEFAULT 0,
    failed_identifier INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE failure(
    id INTEGER PRIMARY KEY,
    hypothesis_id INTEGER NOT NULL REFERENCES hypothesis(id),
    route_hash TEXT NOT NULL,
    hyp_descr TEXT NOT NULL,
    failure_cause TEXT NOT NULL CHECK (failure_cause IN ('env_error', 'poc_error', 'condition_unmet',
                                                         'review_poc', 'review_hypothesis')),
    fail_descr TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    poc_dir TEXT NOT NULL,
    log_ref TEXT
);
-- 성공 시점 hypothesis 와 카운터의 복사본
CREATE TABLE success(
    id INTEGER PRIMARY KEY,
    hypothesis_id INTEGER NOT NULL UNIQUE REFERENCES hypothesis(id),
    root_id INTEGER NOT NULL,
    route_hash TEXT NOT NULL,
    taint_path_id INTEGER,
    origin TEXT NOT NULL,
    descr TEXT NOT NULL,
    certainty TEXT NOT NULL,
    cvss REAL NOT NULL,
    failed_hacker INTEGER NOT NULL,
    failed_identifier INTEGER NOT NULL,
    success_descr TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    poc_dir TEXT NOT NULL,
    log_ref TEXT,
    cwe TEXT NOT NULL,          -- Reviewer approve. "CWE-<번호>"
    cvss_vector TEXT NOT NULL,  -- CVSS 3.1 base 벡터 (표준 순서). cvss 는 이 벡터에서 계산한 점수
    control_id INTEGER,         -- hypothesis 와 같이 taint_path_id 와 control_id 중 하나 (detective, chain 은 없을 수 있음)
    missing_check TEXT,         -- control 가설의 빠진 검사 종류 (중복 확인 키). 값 범위는 등록 툴이 검사
    location TEXT,              -- hypothesis 의 같은 열 복사본
    area_id INTEGER,
    chain_pass INTEGER,
    CHECK ((taint_path_id IS NULL) != (control_id IS NULL)
           OR (taint_path_id IS NULL AND control_id IS NULL AND location IS NOT NULL)),
    CHECK ((control_id IS NULL) = (missing_check IS NULL))
);
-- add_hypothesis 가 같은 sink 위치의 기존 가설과 충돌해 거부한 초안 (등록 시점 중복 확인)
-- merged: 거부된 채 남음 (duplicate_of 에 합쳐짐). distinct: 같은 대화가 distinct_from 으로 별개 등록 (registered_id)
CREATE TABLE merged_hypothesis(
    id INTEGER PRIMARY KEY,
    unit_key TEXT NOT NULL,
    queue_attempt INTEGER NOT NULL,
    taint_path_id INTEGER REFERENCES taint_paths(id),
    sink TEXT NOT NULL,
    descr TEXT NOT NULL,
    certainty TEXT NOT NULL,
    cvss REAL NOT NULL,
    duplicate_of TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('merged', 'distinct')),
    registered_id INTEGER REFERENCES hypothesis(id),
    control_id INTEGER REFERENCES control(id),   -- taint_path_id 와 control_id 중 하나 (detective, chain 은 없을 수 있음)
    missing_check TEXT,         -- control 가설의 빠진 검사 종류 (중복 확인 키). 값 범위는 등록 툴이 검사
    location TEXT,              -- detective, chain 초안의 핵심 위치
    CHECK ((taint_path_id IS NULL) != (control_id IS NULL)
           OR (taint_path_id IS NULL AND control_id IS NULL AND location IS NOT NULL)),
    CHECK ((control_id IS NULL) = (missing_check IS NULL))
);
-- 재삽입은 새 행. item_key 는 route_hash, id, 또는 review 큐의 "<hypothesis_id>:<attempt>"
-- detective 큐: area (area id), repository (저장소 전체, item_key 'all'), chain ("<회차>:<area id | all>"), recheck (hypothesis id)
CREATE TABLE queue(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL CHECK (name IN ('identifier', 'hacker', 'review', 'report', 'detective')),
    item_kind TEXT NOT NULL CHECK (item_kind IN ('taint_path', 'peer_group', 'defense', 'recheck',
                                                 'hypothesis', 'poc', 'group', 'control', 'area', 'repository',
                                                 'chain')),
    item_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_iter_streak INTEGER NOT NULL DEFAULT 0,
    enqueued_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Reporter 의 root cause 묶음. report_path 는 리포트를 쓴 뒤 채운다
CREATE TABLE report_group(
    id INTEGER PRIMARY KEY,
    root_cause TEXT NOT NULL,
    report_path TEXT
);
-- 묶음 구성원. ref_id 는 kind 에 따라 success.id 또는 merged_hypothesis.id. (kind, ref_id) 가 키라 한 항목은 한 묶음에만
CREATE TABLE report_member(
    group_id INTEGER NOT NULL REFERENCES report_group(id),
    kind TEXT NOT NULL CHECK (kind IN ('success', 'merged')),
    ref_id INTEGER NOT NULL,
    suspect_reason TEXT,
    PRIMARY KEY (kind, ref_id)
);
CREATE INDEX idx_hypothesis_root ON hypothesis(root_id);
CREATE INDEX idx_failure_hypothesis ON failure(hypothesis_id);
CREATE INDEX idx_queue_name_status ON queue(name, status);
-- 같은 항목이 동시에 두 번 대기하거나 실행되지 않게
CREATE UNIQUE INDEX uq_queue_active ON queue(name, item_kind, item_key) WHERE status IN ('pending', 'running');
"""


# 이전 스키마의 db (--resume, --report-only) 를 지금 SCHEMA 에 맞춘다. 이미 맞으면 아무것도 하지 않는다
# 없는 테이블은 만들고, CHECK 나 열이 바뀐 테이블은 다시 만들어 같은 이름의 열을 옮긴다 (CHECK 는 ALTER 로 못 바꿈)
NEW_TABLES = ("area", "chain_step")
# 다시 만들 테이블과, 지금 정의에만 있는 문자열 (sqlite_master.sql 에 없으면 이전 정의)
REBUILD_MARKERS = {"hypothesis": "chain_pass", "success": "chain_pass", "merged_hypothesis": "location",
                   "queue": "'detective'", "entrypoints": "guard"}


def _table_ddl(name: str) -> str:
    return re.search(rf"CREATE TABLE {name}\(.*?\n\);", SCHEMA, re.S)[0]


# SCHEMA 의 정의로 새 테이블을 만들어 같은 이름의 열을 옮기고 바꿔 끼운다. 인덱스도 SCHEMA 대로 다시
# 다른 테이블이 이 테이블을 참조하므로 foreign_keys 를 끈다 (트랜잭션 밖에서만 바뀐다). 끝나면 위반 검사
def _rebuild_table(name: str) -> None:
    old_cols = [r["name"] for r in LiteConnector.query(f"SELECT name FROM pragma_table_info('{name}')")]
    LiteConnector.execute("PRAGMA foreign_keys=OFF")
    try:
        with LiteConnector.transaction():
            LiteConnector.execute(_table_ddl(name).replace(f"CREATE TABLE {name}(", f"CREATE TABLE {name}__new(", 1))
            new_cols = [r["name"] for r in LiteConnector.query(f"SELECT name FROM pragma_table_info('{name}__new')")]
            common = ", ".join(c for c in new_cols if c in old_cols)
            LiteConnector.execute(f"INSERT INTO {name}__new ({common}) SELECT {common} FROM {name}")
            LiteConnector.execute(f"DROP TABLE {name}")
            LiteConnector.execute(f"ALTER TABLE {name}__new RENAME TO {name}")
            for ddl in re.findall(rf"CREATE (?:UNIQUE )?INDEX \w+ ON {name}\(.*?;", SCHEMA):
                LiteConnector.execute(ddl)
            if bad := LiteConnector.query(f"SELECT * FROM pragma_foreign_key_check('{name}')"):
                raise RuntimeError(f"foreign key violations after rebuilding {name}: {len(bad)}")
    finally:
        LiteConnector.execute("PRAGMA foreign_keys=ON")


def upgrade_schema() -> None:
    for name in NEW_TABLES:
        if not LiteConnector.scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = ?", (name,)):
            LiteConnector.executescript(_table_ddl(name))
    for name, marker in REBUILD_MARKERS.items():
        if marker not in LiteConnector.scalar("SELECT sql FROM sqlite_master WHERE type='table' AND name = ?",
                                              (name,)):
            _rebuild_table(name)


# 이미 기존 테이블 있으면 모두 DROP 하고 SCHEMA 로 다시 만들기
# transaction() 안에서 호출할 것. DROP 순서에 따른 외래키 위반은 COMMIT 시점으로 미룬다
def create_tables() -> None:
    LiteConnector.execute("PRAGMA defer_foreign_keys=ON")
    names = [r["name"] for r in LiteConnector.query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    for name in names:
        LiteConnector.execute(f'DROP TABLE "{name}"')
    LiteConnector.executescript(SCHEMA)


def _read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# 4절 route_hash. recon 의 add_taint_path 도 같은 함수 사용
def route_hash(names: list[str]) -> str:
    return hashlib.sha256("|".join(names).encode()).hexdigest()[:16]


class _Map:
    # 적재 중 id 매핑용 메모리 인덱스
    def __init__(self) -> None:
        self.file_ids: dict[str, int] = {}
        self.funcs_by_file: dict[int, list[tuple[int, int, int]]] = {}  # file_id -> [(start, end, id)]
        self.func_by_key: dict[tuple[int, str, int], list[int]] = {}  # (file_id, qualname, start) -> ids
        self.func_by_name: dict[str, list[int]] = {}
        self.func_by_start: dict[tuple[int, int], list[int]] = {}  # (file_id, start) -> ids
        self.qualname: dict[int, str] = {}
        self.name: dict[int, str] = {}

    def find_file_id(self, path: str) -> int:
        fid = self.file_ids.get(path)
        if fid is None:
            fid = len(self.file_ids) + 1
            self.file_ids[path] = fid
        return fid

    # 같은 파일에서 line 을 포함하는 함수 중 span 이 가장 좁은 것
    def find_enclosing(self, file_id: int, line: int) -> Optional[int]:
        best = None
        for start, end, fid in self.funcs_by_file.get(file_id, ()):
            if start <= line <= end and (best is None or end - start < best[0]):
                best = (end - start, fid)
        return None if best is None else best[1]


def _fetch_one(ids: Optional[list[int]]) -> Optional[int]:
    # 정확히 하나일 때만 연결, 0개 또는 여러 개면 NULL
    return ids[0] if ids and len(ids) == 1 else None


def parse_codeql(codeql_out: Path) -> dict:
    m = _Map()
    stats: dict = {}

    # files 는 모든 입력의 경로 합집합. 아래에서 file_id() 로 채우고 마지막에 넣는다
    # functions
    func_rows = []
    for r in _read_csv(codeql_out / "functions.csv"):
        fid = len(func_rows) + 1
        file_id = m.find_file_id(r["path"])
        start, end = int(r["start_line"]), int(r["end_line"])
        func_rows.append((fid, file_id, r["name"], r["qualname"], start, end))
        m.funcs_by_file.setdefault(file_id, []).append((start, end, fid))
        m.func_by_key.setdefault((file_id, r["qualname"], start), []).append(fid)
        m.func_by_name.setdefault(r["name"], []).append(fid)
        m.func_by_start.setdefault((file_id, start), []).append(fid)
        m.qualname[fid] = r["qualname"]
        m.name[fid] = r["name"]

    # calls
    call_rows = []
    for r in _read_csv(codeql_out / "calls.csv"):
        file_id = m.find_file_id(r["path"])
        caller_id = None
        if r["caller_kind"] == "function":
            caller_id = _fetch_one(m.func_by_key.get(
                (file_id, r["caller_qualname"], int(r["caller_start_line"]))))
        callee_id = _fetch_one(m.func_by_name.get(r["callee_name"]))
        call_rows.append((len(call_rows) + 1, file_id, r["caller_kind"], caller_id,
                          r["caller_qualname"], callee_id, r["callee_name"], int(r["line"])))

    calls_by_name: dict[str, list[tuple]] = {}
    for c in call_rows:
        calls_by_name.setdefault(c[6], []).append(c)

    # entrypoints
    ep_rows = []
    ep_by_line: dict[tuple[int, int], list[int]] = {}
    route_ep_by_func: dict[int, list[int]] = {}
    for r in _read_csv(codeql_out / "entrypoints.csv"):
        eid = len(ep_rows) + 1
        file_id, line = m.find_file_id(r["path"]), int(r["line"])
        func_id = m.find_enclosing(file_id, line)
        # guard 열이 없는 산출물 (언어 분리 전 codeql 결과를 --reuse-codeql) 은 ''
        ep_rows.append((eid, file_id, func_id, r["kind"], r["route"], r.get("guard") or "", line, "codeql"))
        ep_by_line.setdefault((file_id, line), []).append(eid)
        if r["kind"].startswith("http_route:") and func_id is not None:
            route_ep_by_func.setdefault(func_id, []).append(eid)

    # sinkable
    sink_rows = []
    sink_by_key: dict[tuple[int, int, str], list[int]] = {}
    for r in _read_csv(codeql_out / "sinkable.csv"):
        sid = len(sink_rows) + 1
        file_id, line = m.find_file_id(r["path"]), int(r["line"])
        sink_rows.append((sid, file_id, m.find_enclosing(file_id, line), r["kind"],
                          r["callee_name"], r["sink_poss"], line, "codeql"))
        sink_by_key.setdefault((file_id, line, r["kind"]), []).append(sid)

    # defense / defense_sites
    def_rows = []
    site_rows = []
    site_defense: dict[tuple[str, str], int] = {}
    for r in _read_csv(codeql_out / "defense.csv"):
        file_id, line = m.find_file_id(r["path"]), int(r["line"])
        if r["role"] == "site":
            did = site_defense.get((r["kind"], r["descr"]))
            if did is None:
                did = len(def_rows) + 1
                site_defense[(r["kind"], r["descr"])] = did
                def_rows.append((did, None, None, r["kind"], r["descr"], None, "codeql"))
            site_rows.append((len(site_rows) + 1, did, file_id,
                              m.find_enclosing(file_id, line), line, "codeql"))
        else:
            did = len(def_rows) + 1
            cands = [f for f in m.func_by_start.get((file_id, line), ())
                     if m.qualname[f] == r["descr"]]
            func_id = _fetch_one(cands)
            def_rows.append((did, file_id, func_id, r["kind"], r["descr"], line, "codeql"))
            # 적용 지점: callee_name = 그 함수의 name 인 모든 호출
            name = m.name[func_id] if func_id is not None else r["descr"].rsplit(".", 1)[-1]
            for c in calls_by_name.get(name, ()):
                site_rows.append((len(site_rows) + 1, did, c[1], c[3], c[7], "codeql"))

    # taint_paths / taint_path_nodes
    target = StaticInitializer.target_path
    lines_cache: dict[str, list[str]] = {}

    def read_snippet(path: str, line: int) -> str:
        if path not in lines_cache:
            p = target / path if target is not None else None
            try:
                lines_cache[path] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except (OSError, AttributeError):
                lines_cache[path] = []
        src = lines_cache[path]
        return src[line - 1].strip()[:SNIPPET_MAX] if 0 < line <= len(src) else ""

    sarif = json.loads((codeql_out / "taintpaths.sarif").read_text(encoding="utf-8"))
    tp_rows = []
    node_rows = []
    seen: set[tuple[str, Optional[int], Optional[int]]] = set()
    n_results = n_flows = no_ep = no_sink = 0
    for res in sarif["runs"][0].get("results", []):
        n_results += 1
        kind_m = re.search(r"reaches (\S+) sink", res["message"]["text"])
        kind = kind_m.group(1) if kind_m else ""
        sloc = res["locations"][0]["physicalLocation"]
        sink_file = m.find_file_id(sloc["artifactLocation"]["uri"])
        sink_ids = sink_by_key.get((sink_file, sloc["region"]["startLine"], kind), [])
        if not sink_ids:
            no_sink += 1
        flows = [[s["location"]["physicalLocation"] for s in cf["threadFlows"][0]["locations"]]
                 for cf in res.get("codeFlows", [])]
        # problem 쿼리 (--taintpaths-query, 경로 그래프 없음): $@ 로 링크한 source 와 sink 두 단계
        if not flows and res.get("relatedLocations"):
            flows = [[res["relatedLocations"][0]["physicalLocation"], sloc]]
        for flow in flows:
            n_flows += 1
            steps = [(loc["artifactLocation"]["uri"], loc["region"]["startLine"]) for loc in flow]
            # 연속으로 같은 함수인 step 은 한 행으로
            nodes = []
            for path, line in steps:
                file_id = m.find_file_id(path)
                func_id = m.find_enclosing(file_id, line)
                if nodes and nodes[-1][1] == file_id and nodes[-1][2] == func_id:
                    continue
                nodes.append((path, file_id, func_id, line))
            rhash = route_hash([m.qualname[f] if f is not None else f"<module:{p}>"
                                 for p, _, f, _ in nodes])

            src_file, src_line = m.find_file_id(steps[0][0]), steps[0][1]
            ep_ids = ep_by_line.get((src_file, src_line), [])
            if not ep_ids:
                src_func = m.find_enclosing(src_file, src_line)
                ep_ids = route_ep_by_func.get(src_func, []) if src_func is not None else []
            if not ep_ids:
                no_ep += 1

            for ep in ep_ids or [None]:
                for sk in sink_ids or [None]:
                    if (rhash, ep, sk) in seen:
                        continue
                    seen.add((rhash, ep, sk))
                    pid = len(tp_rows) + 1
                    tp_rows.append((pid, rhash, ep, sk, "codeql"))
                    for seq, (path, file_id, func_id, line) in enumerate(nodes):
                        node_rows.append((pid, seq, file_id, func_id, line, read_snippet(path, line)))

    LiteConnector.executemany("INSERT INTO files(id, path) VALUES (?,?)",
                              [(i, p) for p, i in m.file_ids.items()])
    LiteConnector.executemany("INSERT INTO functions VALUES (?,?,?,?,?,?)", func_rows)
    LiteConnector.executemany("INSERT INTO calls VALUES (?,?,?,?,?,?,?,?)", call_rows)
    LiteConnector.executemany("INSERT INTO entrypoints VALUES (?,?,?,?,?,?,?,?)", ep_rows)
    LiteConnector.executemany("INSERT INTO sinkable VALUES (?,?,?,?,?,?,?,?)", sink_rows)
    LiteConnector.executemany("INSERT INTO defense VALUES (?,?,?,?,?,?,?)", def_rows)
    LiteConnector.executemany("INSERT INTO defense_sites VALUES (?,?,?,?,?,?)", site_rows)
    LiteConnector.executemany("INSERT INTO taint_paths VALUES (?,?,?,?,?)", tp_rows)
    LiteConnector.executemany("INSERT INTO taint_path_nodes VALUES (?,?,?,?,?,?)", node_rows)

    stats["sarif"] = {"results": n_results, "code_flows": n_flows,
                      "no_entrypoint": no_ep, "no_sinkable": no_sink}
    return stats


# NULL 비율 출력 대상: (테이블, 컬럼)
_NULL_COLUMNS = [
    ("calls", "caller_id"), ("calls", "callee_id"),
    ("entrypoints", "function_id"), ("sinkable", "function_id"),
    ("defense", "function_id"), ("defense_sites", "function_id"),
    ("taint_paths", "entrypoint_id"), ("taint_paths", "sinkable_id"),
    ("taint_path_nodes", "function_id"),
]


# cli 에서 호출하는 api. 실패 시 DROP 까지 롤백되어 기존 db 가 남는다
def build_db(codeql_out: Path) -> dict:
    codeql_out = Path(codeql_out)
    with LiteConnector.transaction():
        create_tables()
        stats = parse_codeql(codeql_out)

    tables = [r["name"] for r in LiteConnector.query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    stats["rows"] = {t: LiteConnector.scalar(f'SELECT COUNT(*) FROM "{t}"') for t in tables}
    stats["null_ratio"] = {}
    for t, c in _NULL_COLUMNS:
        total = stats["rows"][t]
        nulls = LiteConnector.scalar(f'SELECT COUNT(*) FROM "{t}" WHERE "{c}" IS NULL')
        stats["null_ratio"][f"{t}.{c}"] = round(nulls / total, 3) if total else 0.0

    for t, n in stats["rows"].items():
        print(f"{t:<18} {n}")
    for k, v in stats["null_ratio"].items():
        print(f"NULL {k:<30} {v}")
    print(f"sarif {stats['sarif']}")
    return stats
