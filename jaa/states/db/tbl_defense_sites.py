# defense_sites table wrapper
from jaa.states.db.db import LiteConnector


class TblDefenseSites:
    id: int
    defense_id: int
    file_id: int
    function_id: int | None
    line: int
    source: str

    def __init__(self, id: int, defense_id: int, file_id: int, function_id: int | None, line: int, source: str) -> None:
        self.id = id
        self.defense_id = defense_id
        self.file_id = file_id
        self.function_id = function_id
        self.line = line
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblDefenseSites:
        row = LiteConnector.query(
            "SELECT id, defense_id, file_id, function_id, line, source FROM defense_sites WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no defense_sites row with id={id}")
        return TblDefenseSites(*row[0])

    @classmethod
    def create(cls, defense_id: int, file_id: int, function_id: int | None, line: int, source: str) -> TblDefenseSites:
        row = LiteConnector.query(
            "INSERT INTO defense_sites (defense_id, file_id, function_id, line, source) VALUES (?, ?, ?, ?, ?) "
            "RETURNING id, defense_id, file_id, function_id, line, source",
            (defense_id, file_id, function_id, line, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"defense_sites insert returned {len(row)} rows")
        return TblDefenseSites(*row[0])

    # 반환이 1이 아니면 비정상
    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO defense_sites (id, defense_id, file_id, function_id, line, source) VALUES (?, ?, ?, ?, ?, ?)",
            (self.id, self.defense_id, self.file_id, self.function_id, self.line, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO defense_sites (id, defense_id, file_id, function_id, line, source) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET defense_id = excluded.defense_id, file_id = excluded.file_id, function_id = excluded.function_id, line = excluded.line, source = excluded.source",
            (self.id, self.defense_id, self.file_id, self.function_id, self.line, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM defense_sites WHERE id = ?",
            (id,)
        )
        return affected

    # 모든 컬럼이 일치할 때만. NULL 비교를 위해 IS
    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM defense_sites WHERE id IS ? AND defense_id IS ? AND file_id IS ? AND function_id IS ? AND line IS ? AND source IS ?",
            (self.id, self.defense_id, self.file_id, self.function_id, self.line, self.source)
        )
        return affected
