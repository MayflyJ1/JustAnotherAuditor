# report_member table wrapper
from jaa.states.db.db import LiteConnector


class TblReportMember:
    group_id: int
    kind: str
    ref_id: int
    suspect_reason: str | None

    def __init__(self, group_id: int, kind: str, ref_id: int, suspect_reason: str | None) -> None:
        self.group_id = group_id
        self.kind = kind
        self.ref_id = ref_id
        self.suspect_reason = suspect_reason

    @classmethod
    def select(cls, kind: str, ref_id: int) -> TblReportMember:
        row = LiteConnector.query(
            "SELECT group_id, kind, ref_id, suspect_reason FROM report_member WHERE kind = ? AND ref_id = ?",
            (kind, ref_id)
        )
        if len(row) == 0:
            raise ValueError(f"no report_member row with kind={kind} ref_id={ref_id}")
        return TblReportMember(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO report_member (group_id, kind, ref_id, suspect_reason) VALUES (?, ?, ?, ?)",
            (self.group_id, self.kind, self.ref_id, self.suspect_reason)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO report_member (group_id, kind, ref_id, suspect_reason) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(kind, ref_id) DO UPDATE SET group_id = excluded.group_id, "
            "suspect_reason = excluded.suspect_reason",
            (self.group_id, self.kind, self.ref_id, self.suspect_reason)
        )
        return affected

    @classmethod
    def delete(cls, kind: str, ref_id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM report_member WHERE kind = ? AND ref_id = ?",
            (kind, ref_id)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM report_member WHERE group_id IS ? AND kind IS ? AND ref_id IS ? AND suspect_reason IS ?",
            (self.group_id, self.kind, self.ref_id, self.suspect_reason)
        )
        return affected
