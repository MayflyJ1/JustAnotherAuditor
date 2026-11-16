# calls table wrapper
from jaa.states.db.db import LiteConnector


class TblCalls:
    id: int
    file_id: int
    caller_kind: str
    caller_id: int | None
    caller_qualname: str
    callee_id: int | None
    callee_name: str
    line: int

    def __init__(self, id: int, file_id: int, caller_kind: str, caller_id: int | None, caller_qualname: str, callee_id: int | None, callee_name: str, line: int) -> None:
        self.id = id
        self.file_id = file_id
        self.caller_kind = caller_kind
        self.caller_id = caller_id
        self.caller_qualname = caller_qualname
        self.callee_id = callee_id
        self.callee_name = callee_name
        self.line = line

    @classmethod
    def select(cls, id: int) -> TblCalls:
        row = LiteConnector.query(
            "SELECT id, file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line FROM calls WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no calls row with id={id}")
        return TblCalls(*row[0])

    # 새 행 생성. id 는 sqlite auto increment
    @classmethod
    def create(cls, file_id: int, caller_kind: str, caller_id: int | None, caller_qualname: str, callee_id: int | None, callee_name: str, line: int) -> TblCalls:
        row = LiteConnector.query(
            "INSERT INTO calls (file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line",
            (file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line)
        )
        if len(row) != 1:
            raise RuntimeError(f"calls insert returned {len(row)} rows")
        return TblCalls(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO calls (id, file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.file_id, self.caller_kind, self.caller_id, self.caller_qualname, self.callee_id, self.callee_name, self.line)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO calls (id, file_id, caller_kind, caller_id, caller_qualname, callee_id, callee_name, line) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, caller_kind = excluded.caller_kind, caller_id = excluded.caller_id, caller_qualname = excluded.caller_qualname, callee_id = excluded.callee_id, callee_name = excluded.callee_name, line = excluded.line",
            (self.id, self.file_id, self.caller_kind, self.caller_id, self.caller_qualname, self.callee_id, self.callee_name, self.line)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM calls WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM calls WHERE id IS ? AND file_id IS ? AND caller_kind IS ? AND caller_id IS ? AND caller_qualname IS ? AND callee_id IS ? AND callee_name IS ? AND line IS ?",
            (self.id, self.file_id, self.caller_kind, self.caller_id, self.caller_qualname, self.callee_id, self.callee_name, self.line)
        )
        return affected
