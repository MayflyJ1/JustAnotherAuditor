# hypothesis_counter table wrapper
from jaa.states.db.db import LiteConnector


class TblHypothesisCounter:
    root_id: int
    failed_hacker: int
    failed_identifier: int

    def __init__(self, root_id: int, failed_hacker: int, failed_identifier: int) -> None:
        self.root_id = root_id
        self.failed_hacker = failed_hacker
        self.failed_identifier = failed_identifier

    @classmethod
    def select(cls, root_id: int) -> TblHypothesisCounter:
        row = LiteConnector.query(
            "SELECT root_id, failed_hacker, failed_identifier FROM hypothesis_counter WHERE root_id = ?",
            (root_id,)
        )
        if len(row) == 0:
            raise ValueError(f"no hypothesis_counter row with root_id={root_id}")
        return TblHypothesisCounter(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO hypothesis_counter (root_id, failed_hacker, failed_identifier) VALUES (?, ?, ?)",
            (self.root_id, self.failed_hacker, self.failed_identifier)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO hypothesis_counter (root_id, failed_hacker, failed_identifier) VALUES (?, ?, ?) "
            "ON CONFLICT(root_id) DO UPDATE SET failed_hacker = excluded.failed_hacker, failed_identifier = excluded.failed_identifier",
            (self.root_id, self.failed_hacker, self.failed_identifier)
        )
        return affected

    @classmethod
    def delete(cls, root_id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM hypothesis_counter WHERE root_id = ?",
            (root_id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM hypothesis_counter WHERE root_id IS ? AND failed_hacker IS ? AND failed_identifier IS ?",
            (self.root_id, self.failed_hacker, self.failed_identifier)
        )
        return affected
