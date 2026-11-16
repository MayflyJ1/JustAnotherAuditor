# report_group table wrapper
from jaa.states.db.db import LiteConnector


class TblReportGroup:
    id: int
    root_cause: str
    report_path: str | None

    def __init__(self, id: int, root_cause: str, report_path: str | None) -> None:
        self.id = id
        self.root_cause = root_cause
        self.report_path = report_path

    @classmethod
    def select(cls, id: int) -> TblReportGroup:
        row = LiteConnector.query(
            "SELECT id, root_cause, report_path FROM report_group WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no report_group row with id={id}")
        return TblReportGroup(*row[0])

    @classmethod
    def create(cls, root_cause: str, report_path: str | None) -> TblReportGroup:
        row = LiteConnector.query(
            "INSERT INTO report_group (root_cause, report_path) VALUES (?, ?) RETURNING id, root_cause, report_path",
            (root_cause, report_path)
        )
        if len(row) != 1:
            raise RuntimeError(f"report_group insert returned {len(row)} rows")
        return TblReportGroup(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO report_group (id, root_cause, report_path) VALUES (?, ?, ?)",
            (self.id, self.root_cause, self.report_path)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO report_group (id, root_cause, report_path) VALUES (?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET root_cause = excluded.root_cause, report_path = excluded.report_path",
            (self.id, self.root_cause, self.report_path)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM report_group WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM report_group WHERE id IS ? AND root_cause IS ? AND report_path IS ?",
            (self.id, self.root_cause, self.report_path)
        )
        return affected
