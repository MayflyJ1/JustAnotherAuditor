# peer_groups table wrapper
from jaa.states.db.db import LiteConnector


class TblPeerGroups:
    id: int
    label: str
    reason: str
    source: str

    def __init__(self, id: int, label: str, reason: str, source: str) -> None:
        self.id = id
        self.label = label
        self.reason = reason
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblPeerGroups:
        row = LiteConnector.query(
            "SELECT id, label, reason, source FROM peer_groups WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no peer_groups row with id={id}")
        return TblPeerGroups(*row[0])

    @classmethod
    def create(cls, label: str, reason: str, source: str) -> TblPeerGroups:
        row = LiteConnector.query(
            "INSERT INTO peer_groups (label, reason, source) VALUES (?, ?, ?) "
            "RETURNING id, label, reason, source",
            (label, reason, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"peer_groups insert returned {len(row)} rows")
        return TblPeerGroups(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO peer_groups (id, label, reason, source) VALUES (?, ?, ?, ?)",
            (self.id, self.label, self.reason, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO peer_groups (id, label, reason, source) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET label = excluded.label, reason = excluded.reason, source = excluded.source",
            (self.id, self.label, self.reason, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM peer_groups WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM peer_groups WHERE id IS ? AND label IS ? AND reason IS ? AND source IS ?",
            (self.id, self.label, self.reason, self.source)
        )
        return affected
