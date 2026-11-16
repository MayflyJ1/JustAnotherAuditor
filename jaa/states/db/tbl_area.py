# area table wrapper (Detective 조사 단위가 맡는 공격면 영역. recon 또는 detective 계획 세션이 기록)
# paths, entry_kinds, touch_points 는 줄바꿈 구분 목록
from jaa.states.db.db import LiteConnector

COLUMNS = "id, name, source, paths, entry_kinds, touch_points, descr"


class TblArea:
    id: int
    name: str
    source: str
    paths: str
    entry_kinds: str
    touch_points: str
    descr: str

    def __init__(self, id: int, name: str, source: str, paths: str, entry_kinds: str, touch_points: str, descr: str) -> None:
        self.id = id
        self.name = name
        self.source = source
        self.paths = paths
        self.entry_kinds = entry_kinds
        self.touch_points = touch_points
        self.descr = descr

    @classmethod
    def select(cls, id: int) -> TblArea:
        row = LiteConnector.query(f"SELECT {COLUMNS} FROM area WHERE id = ?", (id,))
        if len(row) == 0:
            raise ValueError(f"no area row with id={id}")
        return TblArea(*row[0])

    @classmethod
    def create(cls, name: str, source: str, paths: str, entry_kinds: str, touch_points: str, descr: str) -> TblArea:
        row = LiteConnector.query(
            "INSERT INTO area (name, source, paths, entry_kinds, touch_points, descr) "
            f"VALUES (?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}",
            (name, source, paths, entry_kinds, touch_points, descr)
        )
        if len(row) != 1:
            raise RuntimeError(f"area insert returned {len(row)} rows")
        return TblArea(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO area ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.name, self.source, self.paths, self.entry_kinds, self.touch_points, self.descr)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO area ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET name = excluded.name, source = excluded.source, paths = excluded.paths, entry_kinds = excluded.entry_kinds, touch_points = excluded.touch_points, descr = excluded.descr",
            (self.id, self.name, self.source, self.paths, self.entry_kinds, self.touch_points, self.descr)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM area WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM area WHERE id IS ? AND name IS ? AND source IS ? AND paths IS ? AND entry_kinds IS ? AND touch_points IS ? AND descr IS ?",
            (self.id, self.name, self.source, self.paths, self.entry_kinds, self.touch_points, self.descr)
        )
        return affected
