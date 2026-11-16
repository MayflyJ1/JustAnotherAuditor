# defense table wrapper
from jaa.states.db.db import LiteConnector


class TblDefense:
    id: int
    file_id: int | None
    function_id: int | None
    kind: str
    descr: str
    line: int | None
    source: str

    def __init__(self, id: int, file_id: int | None, function_id: int | None, kind: str, descr: str, line: int | None, source: str) -> None:
        self.id = id
        self.file_id = file_id
        self.function_id = function_id
        self.kind = kind
        self.descr = descr
        self.line = line
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblDefense:
        row = LiteConnector.query(
            "SELECT id, file_id, function_id, kind, descr, line, source FROM defense WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no defense row with id={id}")
        return TblDefense(*row[0])

    @classmethod
    def create(cls, file_id: int | None, function_id: int | None, kind: str, descr: str, line: int | None, source: str) -> TblDefense:
        row = LiteConnector.query(
            "INSERT INTO defense (file_id, function_id, kind, descr, line, source) VALUES (?, ?, ?, ?, ?, ?) "
            "RETURNING id, file_id, function_id, kind, descr, line, source",
            (file_id, function_id, kind, descr, line, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"defense insert returned {len(row)} rows")
        return TblDefense(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO defense (id, file_id, function_id, kind, descr, line, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.file_id, self.function_id, self.kind, self.descr, self.line, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO defense (id, file_id, function_id, kind, descr, line, source) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, function_id = excluded.function_id, kind = excluded.kind, descr = excluded.descr, line = excluded.line, source = excluded.source",
            (self.id, self.file_id, self.function_id, self.kind, self.descr, self.line, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM defense WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM defense WHERE id IS ? AND file_id IS ? AND function_id IS ? AND kind IS ? AND descr IS ? AND line IS ? AND source IS ?",
            (self.id, self.file_id, self.function_id, self.kind, self.descr, self.line, self.source)
        )
        return affected
