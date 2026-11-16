# functions table wrapper
from jaa.states.db.db import LiteConnector


class TblFunctions:
    id: int
    file_id: int
    name: str
    qualname: str
    start_line: int
    end_line: int

    def __init__(self, id: int, file_id: int, name: str, qualname: str, start_line: int, end_line: int) -> None:
        self.id = id
        self.file_id = file_id
        self.name = name
        self.qualname = qualname
        self.start_line = start_line
        self.end_line = end_line

    @classmethod
    def select(cls, id: int) -> TblFunctions:
        row = LiteConnector.query(
            "SELECT id, file_id, name, qualname, start_line, end_line FROM functions WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no functions row with id={id}")
        return TblFunctions(*row[0])

    @classmethod
    def create(cls, file_id: int, name: str, qualname: str, start_line: int, end_line: int) -> TblFunctions:
        row = LiteConnector.query(
            "INSERT INTO functions (file_id, name, qualname, start_line, end_line) VALUES (?, ?, ?, ?, ?) "
            "RETURNING id, file_id, name, qualname, start_line, end_line",
            (file_id, name, qualname, start_line, end_line)
        )
        if len(row) != 1:
            raise RuntimeError(f"functions insert returned {len(row)} rows")
        return TblFunctions(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO functions (id, file_id, name, qualname, start_line, end_line) VALUES (?, ?, ?, ?, ?, ?)",
            (self.id, self.file_id, self.name, self.qualname, self.start_line, self.end_line)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO functions (id, file_id, name, qualname, start_line, end_line) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET file_id = excluded.file_id, name = excluded.name, qualname = excluded.qualname, start_line = excluded.start_line, end_line = excluded.end_line",
            (self.id, self.file_id, self.name, self.qualname, self.start_line, self.end_line)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM functions WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM functions WHERE id IS ? AND file_id IS ? AND name IS ? AND qualname IS ? AND start_line IS ? AND end_line IS ?",
            (self.id, self.file_id, self.name, self.qualname, self.start_line, self.end_line)
        )
        return affected

    # line 을 포함하는 함수 중 span 이 가장 좁은 것 (function_id 매핑). 없으면 None
    @classmethod
    def find_enclosing(cls, file_id: int, line: int) -> TblFunctions | None:
        row = LiteConnector.query(
            "SELECT id, file_id, name, qualname, start_line, end_line FROM functions "
            "WHERE file_id = ? AND start_line <= ? AND end_line >= ? "
            "ORDER BY end_line - start_line, id LIMIT 1",
            (file_id, line, line)
        )
        return TblFunctions(*row[0]) if row else None
