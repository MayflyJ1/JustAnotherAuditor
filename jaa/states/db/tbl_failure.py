# failure table wrapper
# poc_dir: 객체는 "hypothesis<h>/attempt<a>/poc", DB 는 "<h>/<a>" (states/poc_paths 가 번역)
from jaa.states.db.db import LiteConnector
from jaa.states.poc_paths import decode_poc_dir, encode_poc_dir


class TblFailure:
    id: int
    hypothesis_id: int
    route_hash: str
    hyp_descr: str
    failure_cause: str
    fail_descr: str
    attempt: int
    poc_dir: str
    log_ref: str | None

    def __init__(self, id: int, hypothesis_id: int, route_hash: str, hyp_descr: str, failure_cause: str, fail_descr: str, attempt: int, poc_dir: str, log_ref: str | None) -> None:
        self.id = id
        self.hypothesis_id = hypothesis_id
        self.route_hash = route_hash
        self.hyp_descr = hyp_descr
        self.failure_cause = failure_cause
        self.fail_descr = fail_descr
        self.attempt = attempt
        self.poc_dir = poc_dir
        self.log_ref = log_ref

    @classmethod
    def _from_row(cls, row) -> TblFailure:
        obj = TblFailure(*row)
        obj.poc_dir = decode_poc_dir(obj.poc_dir)
        return obj

    @classmethod
    def select(cls, id: int) -> TblFailure:
        row = LiteConnector.query(
            "SELECT id, hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, poc_dir, log_ref FROM failure WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no failure row with id={id}")
        return TblFailure._from_row(row[0])

    @classmethod
    def create(cls, hypothesis_id: int, route_hash: str, hyp_descr: str, failure_cause: str, fail_descr: str, attempt: int, poc_dir: str, log_ref: str | None) -> TblFailure:
        row = LiteConnector.query(
            "INSERT INTO failure (hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, poc_dir, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, poc_dir, log_ref",
            (hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, encode_poc_dir(poc_dir), log_ref)
        )
        if len(row) != 1:
            raise RuntimeError(f"failure insert returned {len(row)} rows")
        return TblFailure._from_row(row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO failure (id, hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, poc_dir, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.hypothesis_id, self.route_hash, self.hyp_descr, self.failure_cause, self.fail_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO failure (id, hypothesis_id, route_hash, hyp_descr, failure_cause, fail_descr, attempt, poc_dir, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET hypothesis_id = excluded.hypothesis_id, route_hash = excluded.route_hash, hyp_descr = excluded.hyp_descr, failure_cause = excluded.failure_cause, fail_descr = excluded.fail_descr, attempt = excluded.attempt, poc_dir = excluded.poc_dir, log_ref = excluded.log_ref",
            (self.id, self.hypothesis_id, self.route_hash, self.hyp_descr, self.failure_cause, self.fail_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM failure WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM failure WHERE id IS ? AND hypothesis_id IS ? AND route_hash IS ? AND hyp_descr IS ? AND failure_cause IS ? AND fail_descr IS ? AND attempt IS ? AND poc_dir IS ? AND log_ref IS ?",
            (self.id, self.hypothesis_id, self.route_hash, self.hyp_descr, self.failure_cause, self.fail_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref)
        )
        return affected
