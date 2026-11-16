# sinkable table wrapper
from jaa.states.db.db import LiteConnector


class TblSinkable:
    id: int
    file_id: int
    function_id: int | None
    kind: str
    callee_name: str
    sink_poss: str
    line: int
    source: str

    def __init__(self, id: int, file_id: int, function_id: int | None, kind: str, callee_name: str, sink_poss: str, line: int, source: str) -> None:
        self.id = id
        self.file_id = file_id
        self.function_id = function_id
        self.kind = kind
        self.callee_name = callee_name
        self.sink_poss = sink_poss
        self.line = line
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblSinkable:
        row = LiteConnector.query(
            "SELECT id, file_id, function_id, kind, callee_name, sink_poss, line, source FROM sinkable WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no sinkable row with id={id}")
        return TblSinkable(*row[0])

    @classmethod
    def create(cls, file_id: int, function_id: int | None, kind: str, callee_name: str, sink_poss: str, line: int, source: str) -> TblSinkable:
        row = LiteConnector.query(
            "INSERT INTO sinkable (file_id, function_id, kind, callee_name, sink_poss, line, source) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, file_id, function_id, kind, callee_name, sink_poss, line, source",
            (file_id, function_id, kind, callee_name, sink_poss, line, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"sinkable insert returned {len(row)} rows")
        return TblSinkable(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO sinkable (id, file_id, function_id, kind, callee_name, sink_poss, line, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.file_id, self.function_id, self.kind, self.callee_name, self.sink_poss, self.line, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO sinkable (id, file_id, function_id, kind, callee_name, sink_poss, line, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, function_id = excluded.function_id, kind = excluded.kind, callee_name = excluded.callee_name, sink_poss = excluded.sink_poss, line = excluded.line, source = excluded.source",
            (self.id, self.file_id, self.function_id, self.kind, self.callee_name, self.sink_poss, self.line, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM sinkable WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM sinkable WHERE id IS ? AND file_id IS ? AND function_id IS ? AND kind IS ? AND callee_name IS ? AND sink_poss IS ? AND line IS ? AND source IS ?",
            (self.id, self.file_id, self.function_id, self.kind, self.callee_name, self.sink_poss, self.line, self.source)
        )
        return affected
