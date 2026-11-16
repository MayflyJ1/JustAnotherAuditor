# queue table wrapper
from jaa.states.db.db import LiteConnector


class TblQueue:
    id: int
    name: str
    item_kind: str
    item_key: str
    status: str
    attempts: int
    max_iter_streak: int
    enqueued_at: str

    def __init__(self, id: int, name: str, item_kind: str, item_key: str, status: str, attempts: int,
                 max_iter_streak: int, enqueued_at: str) -> None:
        self.id = id
        self.name = name
        self.item_kind = item_kind
        self.item_key = item_key
        self.status = status
        self.attempts = attempts
        self.max_iter_streak = max_iter_streak
        self.enqueued_at = enqueued_at

    @classmethod
    def select(cls, id: int) -> TblQueue:
        row = LiteConnector.query(
            "SELECT id, name, item_kind, item_key, status, attempts, max_iter_streak, enqueued_at FROM queue WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no queue row with id={id}")
        return TblQueue(*row[0])

    # enqueued_at 은 DB 기본값 (CURRENT_TIMESTAMP)
    # name: agent 종류
    # item_kind: unit 종류. taint_path, peer_group, defense, recheck, hypothesis, poc처럼 UnitKind로 들어가는 것들
    # item_key: item_kind가 가리키는 대상의 식별자
    @classmethod
    def create(cls, name: str, item_kind: str, item_key: str, status: str = "pending", attempts: int = 0,
               max_iter_streak: int = 0) -> TblQueue:
        row = LiteConnector.query(
            "INSERT INTO queue (name, item_kind, item_key, status, attempts, max_iter_streak) VALUES (?, ?, ?, ?, ?, ?) "
            "RETURNING id, name, item_kind, item_key, status, attempts, max_iter_streak, enqueued_at",
            (name, item_kind, item_key, status, attempts, max_iter_streak)
        )
        if len(row) != 1:
            raise RuntimeError(f"queue insert returned {len(row)} rows")
        return TblQueue(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO queue (id, name, item_kind, item_key, status, attempts, max_iter_streak, enqueued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.name, self.item_kind, self.item_key, self.status, self.attempts, self.max_iter_streak, self.enqueued_at)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO queue (id, name, item_kind, item_key, status, attempts, max_iter_streak, enqueued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET name = excluded.name, item_kind = excluded.item_kind, item_key = excluded.item_key, status = excluded.status, attempts = excluded.attempts, max_iter_streak = excluded.max_iter_streak, enqueued_at = excluded.enqueued_at",
            (self.id, self.name, self.item_kind, self.item_key, self.status, self.attempts, self.max_iter_streak, self.enqueued_at)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM queue WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM queue WHERE id IS ? AND name IS ? AND item_kind IS ? AND item_key IS ? AND status IS ? AND attempts IS ? AND max_iter_streak IS ? AND enqueued_at IS ?",
            (self.id, self.name, self.item_kind, self.item_key, self.status, self.attempts, self.max_iter_streak, self.enqueued_at)
        )
        return affected

    # ---- Lv2 큐 전용 쿼리 ----

    # 큐별 꺼내는 순서. identifier: taint_path > peer_group > defense > recheck, 같은 종류는 들어온 순서
    # hacker: certainty high > medium > low, cvss 내림차순, 들어온 순서. review: 들어온 순서
    ORDER = {
        "identifier": ("SELECT q.id FROM queue q WHERE q.name = 'identifier' AND q.status = 'pending' "
                       "ORDER BY CASE q.item_kind WHEN 'taint_path' THEN 0 WHEN 'peer_group' THEN 1 "
                       "WHEN 'defense' THEN 2 WHEN 'control' THEN 3 ELSE 4 END, q.id LIMIT 1"),
        "hacker": ("SELECT q.id FROM queue q JOIN hypothesis h ON h.id = CAST(q.item_key AS INTEGER) "
                   "WHERE q.name = 'hacker' AND q.status = 'pending' "
                   "ORDER BY CASE h.certainty WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, h.cvss DESC, q.id "
                   "LIMIT 1"),
        # detective: 재검토 먼저 (짧고, 계보 하나의 PoC 진행을 막고 있다), 그다음 조사 단위
        "detective": ("SELECT q.id FROM queue q WHERE q.name = 'detective' AND q.status = 'pending' "
                      "ORDER BY CASE q.item_kind WHEN 'recheck' THEN 0 ELSE 1 END, q.id LIMIT 1"),
        "review": "SELECT q.id FROM queue q WHERE q.name = 'review' AND q.status = 'pending' ORDER BY q.id LIMIT 1",
        "report": "SELECT q.id FROM queue q WHERE q.name = 'report' AND q.status = 'pending' ORDER BY q.id LIMIT 1",
    }

    # 다음 항목을 running 으로 바꾸며 꺼낸다. 한 문장이라 두 worker 가 같은 항목을 꺼내지 않는다. 비면 None
    @classmethod
    def pop(cls, name: str) -> TblQueue | None:
        row = LiteConnector.query(
            f"UPDATE queue SET status = 'running' WHERE id = ({cls.ORDER[name]}) "
            "RETURNING id, name, item_kind, item_key, status, attempts, max_iter_streak, enqueued_at"
        )
        return TblQueue(*row[0]) if row else None

    @classmethod
    def set_status(cls, id: int, status: str) -> int:
        affected = LiteConnector.execute(
            "UPDATE queue SET status = ? WHERE id = ?",
            (status, id)
        )
        return affected

    # attempts + 1. max_iterations 실패면 max_iter_streak + 1, 다른 이유면 0
    # permanent, attempts 상한, max_iterations 연속 상한 중 하나면 failed, 아니면 pending (같은 행이라 큐 안 위치 유지)
    @classmethod
    def retry(cls, id: int, max_attempts: int, is_max_iterations: bool, max_iter_streak: int,
              permanent: bool = False) -> int:
        affected = LiteConnector.execute(
            "UPDATE queue SET attempts = attempts + 1, "
            "max_iter_streak = CASE WHEN ? THEN max_iter_streak + 1 ELSE 0 END, "
            "status = CASE WHEN ? OR attempts + 1 >= ? OR (? AND max_iter_streak + 1 >= ?) THEN 'failed' "
            "ELSE 'pending' END WHERE id = ?",
            (is_max_iterations, permanent, max_attempts, is_max_iterations, max_iter_streak, id)
        )
        return affected

    # 재시작 시 running 으로 남은 항목을 pending 으로
    @classmethod
    def recover(cls) -> int:
        affected = LiteConnector.execute(
            "UPDATE queue SET status = 'pending' WHERE status = 'running'"
        )
        return affected
