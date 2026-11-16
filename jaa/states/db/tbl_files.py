# files table wrapper
from jaa.states.db.db import LiteConnector

class TblFiles:
    id: int
    path: str

    def __init__(self, id: int, path: str) -> None:
        self.id = id
        self.path = path

    @classmethod
    def select(cls, path: str) -> TblFiles:
        row = LiteConnector.query(
            "SELECT * FROM files WHERE path = ?",
            (path,)
        )
        if len(row) == 0:
            raise ValueError(f"no file with path {path}")
        return TblFiles(row[0]["id"], row[0]["path"])

    # 새 행 생성. id를 sqlite auto increment 맡기는 경우 용도
    @classmethod
    def create(cls, path: str) -> TblFiles:
        row = LiteConnector.query(
            "INSERT INTO files (path) VALUES (?) RETURNING id, path",
            (path,)
        )
        if len(row) != 1:
            raise RuntimeError(f"files insert returned {len(row)} rows")
        return TblFiles(row[0]["id"], row[0]["path"])

    # id 를 명시한 insert. 반환이 1이 아니면 비정상
    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO files (id, path) VALUES (?, ?)",
            (self.id, self.path)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO files (id, path) VALUES (?, ?) "
            "ON CONFLICT(id) DO UPDATE SET path = excluded.path",
            (self.id, self.path)
        )
        return affected

    @classmethod
    def delete(cls, path: str) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM files WHERE path = ?",
            (path,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM files WHERE id = ? and path = ?",
            (self.id, self.path)
        )
        return affected