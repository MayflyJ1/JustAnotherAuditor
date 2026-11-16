# merged_hypothesis table wrapper
from jaa.states.db.db import LiteConnector

COLUMNS = ("id, unit_key, queue_attempt, taint_path_id, sink, descr, certainty, cvss, duplicate_of, status, "
           "registered_id, control_id, missing_check, location")


class TblMergedHypothesis:
    id: int
    unit_key: str
    queue_attempt: int
    taint_path_id: int | None
    sink: str
    descr: str
    certainty: str
    cvss: float
    duplicate_of: str
    status: str
    registered_id: int | None
    control_id: int | None
    missing_check: str | None
    location: str | None

    def __init__(self, id: int, unit_key: str, queue_attempt: int, taint_path_id: int | None, sink: str, descr: str, certainty: str, cvss: float, duplicate_of: str, status: str, registered_id: int | None, control_id: int | None = None, missing_check: str | None = None, location: str | None = None) -> None:
        self.id = id
        self.unit_key = unit_key
        self.queue_attempt = queue_attempt
        self.taint_path_id = taint_path_id
        self.sink = sink
        self.descr = descr
        self.certainty = certainty
        self.cvss = cvss
        self.duplicate_of = duplicate_of
        self.status = status
        self.registered_id = registered_id
        self.control_id = control_id
        self.missing_check = missing_check
        self.location = location

    @classmethod
    def select(cls, id: int) -> TblMergedHypothesis:
        row = LiteConnector.query(f"SELECT {COLUMNS} FROM merged_hypothesis WHERE id = ?", (id,))
        if len(row) == 0:
            raise ValueError(f"no merged_hypothesis row with id={id}")
        return TblMergedHypothesis(*row[0])

    @classmethod
    def create(cls, unit_key: str, queue_attempt: int, taint_path_id: int | None, sink: str, descr: str, certainty: str, cvss: float, duplicate_of: str, control_id: int | None = None, missing_check: str | None = None, location: str | None = None) -> TblMergedHypothesis:
        row = LiteConnector.query(
            "INSERT INTO merged_hypothesis (unit_key, queue_attempt, taint_path_id, sink, descr, certainty, cvss, duplicate_of, status, control_id, missing_check, location) "
            f"VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'merged', ?, ?, ?) RETURNING {COLUMNS}",
            (unit_key, queue_attempt, taint_path_id, sink, descr, certainty, cvss, duplicate_of, control_id, missing_check, location)
        )
        if len(row) != 1:
            raise RuntimeError(f"merged_hypothesis insert returned {len(row)} rows")
        return TblMergedHypothesis(*row[0])

    # 같은 대화가 별개 가설로 등록하면 그 대화에서 거부됐던 초안들을 distinct 로
    @classmethod
    def mark_distinct(cls, ids: list[int], registered_id: int) -> int:
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        return LiteConnector.execute(
            f"UPDATE merged_hypothesis SET status = 'distinct', registered_id = ? WHERE id IN ({marks})",
            (registered_id, *ids)
        )
