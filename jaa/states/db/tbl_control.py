# control table wrapper (Lv1 Auditor 가 기록한 라우트 핸들러별 통제 사실)
from jaa.states.db.db import LiteConnector

COLUMNS = ("id, entrypoint_id, auth_requirement, resource, operation, checks, ownership_check, group_key, note, "
           "source")


class TblControl:
    id: int
    entrypoint_id: int
    auth_requirement: str
    resource: str
    operation: str
    checks: str
    ownership_check: str
    group_key: str
    note: str | None
    source: str

    def __init__(self, id: int, entrypoint_id: int, auth_requirement: str, resource: str, operation: str, checks: str, ownership_check: str, group_key: str, note: str | None, source: str) -> None:
        self.id = id
        self.entrypoint_id = entrypoint_id
        self.auth_requirement = auth_requirement
        self.resource = resource
        self.operation = operation
        self.checks = checks
        self.ownership_check = ownership_check
        self.group_key = group_key
        self.note = note
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblControl:
        row = LiteConnector.query(f"SELECT {COLUMNS} FROM control WHERE id = ?", (id,))
        if len(row) == 0:
            raise ValueError(f"no control row with id={id}")
        return TblControl(*row[0])

    @classmethod
    def create(cls, entrypoint_id: int, auth_requirement: str, resource: str, operation: str, checks: str, ownership_check: str, group_key: str, note: str | None, source: str) -> TblControl:
        row = LiteConnector.query(
            "INSERT INTO control (entrypoint_id, auth_requirement, resource, operation, checks, ownership_check, group_key, note, source) "
            f"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}",
            (entrypoint_id, auth_requirement, resource, operation, checks, ownership_check, group_key, note, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"control insert returned {len(row)} rows")
        return TblControl(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO control ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.entrypoint_id, self.auth_requirement, self.resource, self.operation, self.checks, self.ownership_check, self.group_key, self.note, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO control ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET entrypoint_id = excluded.entrypoint_id, auth_requirement = excluded.auth_requirement, resource = excluded.resource, operation = excluded.operation, checks = excluded.checks, ownership_check = excluded.ownership_check, group_key = excluded.group_key, note = excluded.note, source = excluded.source",
            (self.id, self.entrypoint_id, self.auth_requirement, self.resource, self.operation, self.checks, self.ownership_check, self.group_key, self.note, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM control WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM control WHERE id IS ? AND entrypoint_id IS ? AND auth_requirement IS ? AND resource IS ? AND operation IS ? AND checks IS ? AND ownership_check IS ? AND group_key IS ? AND note IS ? AND source IS ?",
            (self.id, self.entrypoint_id, self.auth_requirement, self.resource, self.operation, self.checks, self.ownership_check, self.group_key, self.note, self.source)
        )
        return affected
