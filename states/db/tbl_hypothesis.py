# hypothesis table wrapper
from states.db.db import LiteConnector


class TblHypothesis:
    id: int
    root_id: int | None
    route_hash: str
    taint_path_id: int | None
    control_id: int | None
    missing_check: str | None
    origin: str
    descr: str
    certainty: str
    cvss: float
    status: str
    attacker_key: str | None
    asset_key: str | None
    scope_check: str | None

    def __init__(self, id: int, root_id: int | None, route_hash: str, taint_path_id: int | None, origin: str, descr: str, certainty: str, cvss: float, status: str, control_id: int | None = None, missing_check: str | None = None, attacker_key: str | None = None, asset_key: str | None = None, scope_check: str | None = None) -> None:
        self.id = id
        self.root_id = root_id
        self.route_hash = route_hash
        self.taint_path_id = taint_path_id
        self.control_id = control_id
        self.missing_check = missing_check
        self.origin = origin
        self.descr = descr
        self.certainty = certainty
        self.cvss = cvss
        self.status = status
        self.attacker_key = attacker_key
        self.asset_key = asset_key
        self.scope_check = scope_check

    @classmethod
    def select(cls, id: int) -> TblHypothesis:
        row = LiteConnector.query(
            "SELECT id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, status, control_id, missing_check, attacker_key, asset_key, scope_check FROM hypothesis WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no hypothesis row with id={id}")
        return TblHypothesis(*row[0])

    # root_id 가 None 이면 최초 가설: 자기 id 로 채운다. INSERT 와 UPDATE 를 SAVEPOINT 하나로 묶어
    # 어느 단계에서 실패해도 root_id NULL 행이 남지 않는다. 바깥 transaction() 안에서도 호출 가능 (중첩 지점)
    @classmethod
    def create(cls, root_id: int | None, route_hash: str, taint_path_id: int | None, origin: str, descr: str, certainty: str, cvss: float, status: str, control_id: int | None = None, missing_check: str | None = None, attacker_key: str | None = None, asset_key: str | None = None, scope_check: str | None = None) -> TblHypothesis:
        LiteConnector.execute("SAVEPOINT hypothesis_create")
        try:
            row = LiteConnector.query(
                "INSERT INTO hypothesis (root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, status, control_id, missing_check, attacker_key, asset_key, scope_check) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "RETURNING id",
                (root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, status, control_id, missing_check, attacker_key, asset_key, scope_check)
            )
            if len(row) != 1:
                raise RuntimeError(f"hypothesis insert returned {len(row)} rows")
            id = row[0][0]
            if root_id is None:
                affected = LiteConnector.execute(
                    "UPDATE hypothesis SET root_id = ? WHERE id = ?",
                    (id, id)
                )
                if affected != 1:
                    raise RuntimeError(f"hypothesis root_id update affected {affected} rows")
            obj = cls.select(id)
        except BaseException:
            LiteConnector.execute("ROLLBACK TO hypothesis_create")
            LiteConnector.execute("RELEASE hypothesis_create")
            raise
        LiteConnector.execute("RELEASE hypothesis_create")
        return obj

    def insert(self) -> int:
        if self.root_id is None:  # create() 를 거치지 않는 경로. root_id NULL 행 금지
            raise ValueError("hypothesis insert requires root_id")
        affected = LiteConnector.execute(
            "INSERT INTO hypothesis (id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, status, control_id, missing_check, attacker_key, asset_key, scope_check) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.status, self.control_id, self.missing_check, self.attacker_key, self.asset_key, self.scope_check)
        )
        return affected

    def upsert(self) -> int:
        if self.root_id is None:  # create() 를 거치지 않는 경로. root_id NULL 행 금지
            raise ValueError("hypothesis upsert requires root_id")
        affected = LiteConnector.execute(
            "INSERT INTO hypothesis (id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, status, control_id, missing_check, attacker_key, asset_key, scope_check) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET root_id = excluded.root_id, route_hash = excluded.route_hash, taint_path_id = excluded.taint_path_id, origin = excluded.origin, descr = excluded.descr, certainty = excluded.certainty, cvss = excluded.cvss, status = excluded.status, control_id = excluded.control_id, missing_check = excluded.missing_check, attacker_key = excluded.attacker_key, asset_key = excluded.asset_key, scope_check = excluded.scope_check",
            (self.id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.status, self.control_id, self.missing_check, self.attacker_key, self.asset_key, self.scope_check)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM hypothesis WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM hypothesis WHERE id IS ? AND root_id IS ? AND route_hash IS ? AND taint_path_id IS ? AND origin IS ? AND descr IS ? AND certainty IS ? AND cvss IS ? AND status IS ? AND control_id IS ? AND missing_check IS ? AND attacker_key IS ? AND asset_key IS ? AND scope_check IS ?",
            (self.id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.status, self.control_id, self.missing_check, self.attacker_key, self.asset_key, self.scope_check)
        )
        return affected
