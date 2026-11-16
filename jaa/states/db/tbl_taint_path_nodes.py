# taint_path_nodes table wrapper
from jaa.states.db.db import LiteConnector


class TblTaintPathNodes:
    path_id: int
    seq: int
    file_id: int
    function_id: int | None
    line: int
    snippet: str

    def __init__(self, path_id: int, seq: int, file_id: int, function_id: int | None, line: int, snippet: str) -> None:
        self.path_id = path_id
        self.seq = seq
        self.file_id = file_id
        self.function_id = function_id
        self.line = line
        self.snippet = snippet

    @classmethod
    def select(cls, path_id: int, seq: int) -> TblTaintPathNodes:
        row = LiteConnector.query(
            "SELECT path_id, seq, file_id, function_id, line, snippet FROM taint_path_nodes WHERE path_id = ? AND seq = ?",
            (path_id, seq)
        )
        if len(row) == 0:
            raise ValueError(f"no taint_path_nodes row with path_id={path_id} seq={seq}")
        return TblTaintPathNodes(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO taint_path_nodes (path_id, seq, file_id, function_id, line, snippet) VALUES (?, ?, ?, ?, ?, ?)",
            (self.path_id, self.seq, self.file_id, self.function_id, self.line, self.snippet)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO taint_path_nodes (path_id, seq, file_id, function_id, line, snippet) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(path_id, seq) DO UPDATE SET file_id = excluded.file_id, function_id = excluded.function_id, line = excluded.line, snippet = excluded.snippet",
            (self.path_id, self.seq, self.file_id, self.function_id, self.line, self.snippet)
        )
        return affected

    @classmethod
    def delete(cls, path_id: int, seq: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM taint_path_nodes WHERE path_id = ? AND seq = ?",
            (path_id, seq)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM taint_path_nodes WHERE path_id IS ? AND seq IS ? AND file_id IS ? AND function_id IS ? AND line IS ? AND snippet IS ?",
            (self.path_id, self.seq, self.file_id, self.function_id, self.line, self.snippet)
        )
        return affected
