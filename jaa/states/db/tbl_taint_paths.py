# taint_paths table wrapper
from jaa.states.db.db import LiteConnector


class TblTaintPaths:
    id: int
    route_hash: str
    entrypoint_id: int | None
    sinkable_id: int | None
    source: str

    def __init__(self, id: int, route_hash: str, entrypoint_id: int | None, sinkable_id: int | None, source: str) -> None:
        self.id = id
        self.route_hash = route_hash
        self.entrypoint_id = entrypoint_id
        self.sinkable_id = sinkable_id
        self.source = source

    @classmethod
    def select(cls, id: int) -> TblTaintPaths:
        row = LiteConnector.query(
            "SELECT id, route_hash, entrypoint_id, sinkable_id, source FROM taint_paths WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no taint_paths row with id={id}")
        return TblTaintPaths(*row[0])

    @classmethod
    def create(cls, route_hash: str, entrypoint_id: int | None, sinkable_id: int | None, source: str) -> TblTaintPaths:
        row = LiteConnector.query(
            "INSERT INTO taint_paths (route_hash, entrypoint_id, sinkable_id, source) VALUES (?, ?, ?, ?) "
            "RETURNING id, route_hash, entrypoint_id, sinkable_id, source",
            (route_hash, entrypoint_id, sinkable_id, source)
        )
        if len(row) != 1:
            raise RuntimeError(f"taint_paths insert returned {len(row)} rows")
        return TblTaintPaths(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO taint_paths (id, route_hash, entrypoint_id, sinkable_id, source) VALUES (?, ?, ?, ?, ?)",
            (self.id, self.route_hash, self.entrypoint_id, self.sinkable_id, self.source)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO taint_paths (id, route_hash, entrypoint_id, sinkable_id, source) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET route_hash = excluded.route_hash, entrypoint_id = excluded.entrypoint_id, sinkable_id = excluded.sinkable_id, source = excluded.source",
            (self.id, self.route_hash, self.entrypoint_id, self.sinkable_id, self.source)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM taint_paths WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM taint_paths WHERE id IS ? AND route_hash IS ? AND entrypoint_id IS ? AND sinkable_id IS ? AND source IS ?",
            (self.id, self.route_hash, self.entrypoint_id, self.sinkable_id, self.source)
        )
        return affected
