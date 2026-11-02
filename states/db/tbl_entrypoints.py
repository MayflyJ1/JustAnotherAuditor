# entrypoints table wrapper
from states.db.db import LiteConnector


class TblEntrypoints:
    id: int
    file_id: int
    function_id: int | None
    kind: str
    route: str
    line: int
    source: str

    def __init__(self, id: int, file_id: int, function_id: int | None, kind: str, route: str, line: int, source: str) -> None:
        self.id = id
        self.file_id = file_id
        self.function_id = function_id
        self.kind = kind
        self.route = route
        self.line = line
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblEntrypoints:
        row = LiteConnector.query(
            "SELECT id, file_id, function_id, kind, route, line, source FROM entrypoints WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no entrypoints row with id={id}")
        return TblEntrypoints(*row[0])

    # 새 행 생성. id 는 sqlite auto increment
    @classmethod
    def create(cls, file_id: int, function_id: int | None, kind: str, route: str, line: int, source: str) -> TblEntrypoints:
        row = LiteConnector.query(
            "INSERT INTO entrypoints (file_id, function_id, kind, route, line, source) VALUES (?, ?, ?, ?, ?, ?) "
            "RETURNING id, file_id, function_id, kind, route, line, source",
            (file_id, function_id, kind, route, line, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"entrypoints insert returned {len(row)} rows")
        return TblEntrypoints(*row[0])

    # 반환이 1이 아니면 비정상
    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO entrypoints (id, file_id, function_id, kind, route, line, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.file_id, self.function_id, self.kind, self.route, self.line, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO entrypoints (id, file_id, function_id, kind, route, line, source) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, function_id = excluded.function_id, kind = excluded.kind, route = excluded.route, line = excluded.line, source = excluded.source",
            (self.id, self.file_id, self.function_id, self.kind, self.route, self.line, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM entrypoints WHERE id = ?",
            (id,)
        )
        return affected

    # 모든 컬럼이 일치할 때만. NULL 비교를 위해 IS
    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM entrypoints WHERE id IS ? AND file_id IS ? AND function_id IS ? AND kind IS ? AND route IS ? AND line IS ? AND source IS ?",
            (self.id, self.file_id, self.function_id, self.kind, self.route, self.line, self.source)
        )
        return affected
