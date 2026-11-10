# 상태는 모두 SQLite queue 테이블에
# 모든 비 LLM 함수는 동기, 단일 SQL 문 단위. asyncio worker 는 한 스레드에서 돌림
from states.db.db import LiteConnector
from states.db.tbl_failure import TblFailure
from states.db.tbl_hypothesis import TblHypothesis
from states.db.tbl_hypothesis_counter import TblHypothesisCounter
from states.db.tbl_queue import TblQueue
from states.db.tbl_success import TblSuccess

HACKER_CAUSES = ("env_error", "poc_error", "review_poc")                 # 다시 hacker 큐로
IDENTIFIER_CAUSES = ("condition_unmet", "review_hypothesis")             # identifier 큐 recheck 로
# sink 단위 (sink 에서 거꾸로) 대상 종류. 코드, 명령 실행, 역직렬화, 템플릿, 파일 쓰기, 요청 (SSRF), xpath, ldap, 디코딩
# filesystem_access 는 수가 많아 (romm 325) 제외. sinkable.kind 는 codeql 이름과 recon (llm) 이 쓴 이름이 섞여 있다
SINK_KINDS = ("code_execution", "command_execution", "deserialization", "template_construction", "filesystem_write",
              "http_client_request", "outgoing_http_request", "xpath_execution", "ldap_filter", "ldap_basedn",
              "decoding")
# 단위 키: sink 를 담은 함수 id, 함수 밖 (모듈 수준) 이면 file<file_id>
SINK_UNITS_SQL = f"""
    SELECT coalesce(CAST(function_id AS TEXT), 'file' || file_id) AS item_key FROM sinkable
    WHERE kind IN ({", ".join(f"'{k}'" for k in SINK_KINDS)}) GROUP BY item_key ORDER BY MIN(id)"""

# 큐 항목 상태는 다음과 같음
# pending: 아직 시도 안 함
# running: 시도 중. worker 가 pop() 후 finish() 또는 fail() 까지
# done: 성공적으로 끝남
# failed: 실패. 사유에 따라 큐에 재삽입, 혹은 아예 제외
class QueueManager:
    MAX_ATTEMPTS = 5   # LLM 단위 실패 재시도 상한
    MAX_ITER_STREAK = 2   # max_iterations 연속 실패 상한. 같은 이유의 반복 재시도 차단
    MAX_FAILED_HACKER = 5       # 계보 카운터가 이 값이 되는 순간 abandoned
    MAX_FAILED_IDENTIFIER = 5

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("QueueManager is a non-instance class")

    # recon이 만든 Map에서 identifier 큐 초기 항목 적재. 종류별 개수 반환 함수
    # taint_path: route_hash 묶음 하나, peer_group: 그룹 하나, defense: 방어 하나가 한 항목
    # extensive=False: site 가 하나도 없는 name_heuristic 방어 제외
    @classmethod
    def load_identifier(cls, extensive: bool = False) -> dict[str, int]:
        if LiteConnector.scalar("SELECT COUNT(*) FROM queue WHERE name = 'identifier'"):
            raise RuntimeError("identifier queue already loaded")
        taint = [r["route_hash"] for r in LiteConnector.query(
                "SELECT route_hash FROM taint_paths GROUP BY route_hash ORDER BY MIN(id)")]
        peers = [r["id"] for r in LiteConnector.query(
                "SELECT DISTINCT g.id FROM peer_groups g JOIN peers p ON p.group_id = g.id ORDER BY g.id")]
        control = [r["group_key"] for r in LiteConnector.query(      # Auditor 묶음 하나 = 단위 하나
                "SELECT group_key FROM control GROUP BY group_key ORDER BY MIN(id)")]
        defense = [r["id"] for r in LiteConnector.query(
                "SELECT d.id, d.kind, EXISTS (SELECT 1 FROM defense_sites s WHERE s.defense_id = d.id) AS has_site "
                "FROM defense d ORDER BY d.id")
            if extensive or r["kind"] != "name_heuristic" or r["has_site"]]
        sinks = [r["item_key"] for r in LiteConnector.query(SINK_UNITS_SQL)]

        with LiteConnector.transaction():
            for h in taint:
                TblQueue.create("identifier", "taint_path", h)
            for g in peers:
                TblQueue.create("identifier", "peer_group", str(g))
            for d in defense:
                TblQueue.create("identifier", "defense", str(d))
            for g in control:
                TblQueue.create("identifier", "control", g)
            for k in sinks:
                TblQueue.create("identifier", "sink", k)
        return {"taint_path": len(taint), "peer_group": len(peers), "defense": len(defense), "control": len(control),
                "sink": len(sinks)}

    # --resume --add-sink-units: sink 단위가 없던 실행에 sink 단위를 추가. 이미 적재된 단위 (상태 무관) 는 건너뛴다
    @classmethod
    def load_sink_units(cls) -> int:
        loaded = {r["item_key"] for r in LiteConnector.query(
            "SELECT item_key FROM queue WHERE name = 'identifier' AND item_kind = 'sink'")}
        keys = [r["item_key"] for r in LiteConnector.query(SINK_UNITS_SQL) if r["item_key"] not in loaded]
        with LiteConnector.transaction():
            for k in keys:
                TblQueue.create("identifier", "sink", k)
        return len(keys)

    # --resume --reaudit: 다시 감사해 새로 생긴 control 묶음만 identifier 큐에 추가. 이미 적재된 묶음 (상태 무관) 은 건너뛴다
    @classmethod
    def load_new_controls(cls) -> int:
        keys = [r["group_key"] for r in LiteConnector.query(
                "SELECT group_key FROM control WHERE group_key NOT IN "
                "(SELECT item_key FROM queue WHERE name = 'identifier' AND item_kind = 'control') "
                "GROUP BY group_key ORDER BY MIN(id)")]
        with LiteConnector.transaction():
            for g in keys:
                TblQueue.create("identifier", "control", g)
        return len(keys)

    # 같은 항목이 이미 pending / running 이면 IntegrityError (uq_queue_active)
    @classmethod
    def enqueue(cls, name: str, item_kind: str, item_key: str) -> TblQueue:
        return TblQueue.create(name, item_kind, item_key)

    @classmethod
    def pop(cls, name: str) -> TblQueue | None:
        return TblQueue.pop(name)

    @classmethod
    def finish(cls, id: int) -> None:
        TblQueue.set_status(id, "done")

    # LLM 단위 실패. MAX_ATTEMPTS 번째 또는 max_iterations MAX_ITER_STREAK 회 연속이면 failed, 아니면 같은 위치로 pending
    # reason: UnitResult.stop_reason. permanent: 재시도해도 같은 결과인 오류라 바로 failed
    @classmethod
    def fail(cls, id: int, reason: str, permanent: bool = False) -> None:
        TblQueue.retry(id, cls.MAX_ATTEMPTS, reason == "max_iterations", cls.MAX_ITER_STREAK, permanent)

    @classmethod
    def recover(cls) -> int:
        return TblQueue.recover()

    # Hacker give_up, Reviewer reject 의 공용 실패 처리. 
    # 한 트랜잭션: failure insert, hypothesis certainty/cvss 갱신, 계보 카운터, 상한 검사, 현재 큐 항목 done, 다음 큐 삽입
    # 현재 항목을 먼저 done 으로 바꾸므로 같은 hypothesis 를 hacker 큐에 다시 넣어도 uq_queue_active 에 걸리지 않는다
    # poc_dir: poc 루트 기준 "hypothesis<h>/attempt<a>/poc" (DB 에는 "<h>/<a>", TblFailure 가 번역). 반환: requeued hacker | requeued identifier recheck | abandoned
    @classmethod
    def route_failure(cls, queue_id: int, hypothesis_id: int, cause: str, fail_descr: str, attempt: int, poc_dir: str, log_ref: str | None, certainty: str, cvss: float) -> str:
        if cause not in HACKER_CAUSES + IDENTIFIER_CAUSES:
            raise ValueError(f"unknown failure cause: {cause}")
        with LiteConnector.transaction():
            h = TblHypothesis.select(hypothesis_id)
            if h.status != "open":
                raise ValueError(f"hypothesis {hypothesis_id} is {h.status}")
            TblFailure.create(h.id, h.route_hash, h.descr, cause, fail_descr, attempt, poc_dir, log_ref)
            counter = TblHypothesisCounter.select(h.root_id)
            if cause in HACKER_CAUSES:
                counter.failed_hacker += 1
            else:
                counter.failed_identifier += 1
                counter.failed_hacker = 0
            counter.upsert()
            h.certainty, h.cvss = certainty, cvss
            if counter.failed_hacker >= cls.MAX_FAILED_HACKER or counter.failed_identifier >= cls.MAX_FAILED_IDENTIFIER:
                h.status = "abandoned"
            h.upsert()
            TblQueue.set_status(queue_id, "done")
            if h.status == "abandoned":
                return "abandoned"
            if cause in HACKER_CAUSES:
                TblQueue.create("hacker", "hypothesis", str(h.id))
                return "requeued hacker"
            TblQueue.create("identifier", "recheck", str(h.id))
            return "requeued identifier recheck"

    # Reviewer approve 의 성공 처리. 
    # 한 트랜잭션: success insert (hypothesis, 계보 카운터의 복사본), hypothesis status=success, 현재 review 항목 done. 다음 큐 없음
    # cwe, cvss_vector, cvss: Reviewer 가 산정한 값 (cvss 는 벡터에서 계산한 점수). hypothesis.cvss 도 갱신 (reject 와 같은 규칙)
    @classmethod
    def route_success(cls, queue_id: int, hypothesis_id: int, success_descr: str, attempt: int, poc_dir: str,
                      log_ref: str | None, cwe: str, cvss_vector: str, cvss: float) -> str:
        with LiteConnector.transaction():
            h = TblHypothesis.select(hypothesis_id)
            if h.status != "open":
                raise ValueError(f"hypothesis {hypothesis_id} is {h.status}")
            c = TblHypothesisCounter.select(h.root_id)
            h.cvss = cvss
            TblSuccess.create(h.id, h.root_id, h.route_hash, h.taint_path_id, h.origin, h.descr, h.certainty, h.cvss,
                              c.failed_hacker, c.failed_identifier, success_descr, attempt, poc_dir, log_ref,
                              cwe, cvss_vector, h.control_id, h.missing_check)
            h.status = "success"
            h.upsert()
            TblQueue.set_status(queue_id, "done")
            return "success"
