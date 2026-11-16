# peers table wrapper
from jaa.states.db.db import LiteConnector


class TblPeers:
    group_id: int
    function_id: int

    def __init__(self, group_id: int, function_id: int) -> None:
        self.group_id = group_id
        self.function_id = function_id

    @classmethod
    def select(cls, group_id: int, function_id: int) -> TblPeers:
        row = LiteConnector.query(
            "SELECT group_id, function_id FROM peers WHERE group_id = ? AND function_id = ?",
            (group_id, function_id)
        )
        if len(row) == 0:
            raise ValueError(f"no peers row with group_id={group_id} function_id={function_id}")
        return TblPeers(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO peers (group_id, function_id) VALUES (?, ?)",
            (self.group_id, self.function_id)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO peers (group_id, function_id) VALUES (?, ?) "
            "ON CONFLICT(group_id, function_id) DO UPDATE SET group_id = excluded.group_id",
            (self.group_id, self.function_id)
        )
        return affected

    @classmethod
    def delete(cls, group_id: int, function_id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM peers WHERE group_id = ? AND function_id = ?",
            (group_id, function_id)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM peers WHERE group_id IS ? AND function_id IS ?",
            (self.group_id, self.function_id)
        )
        return affected
