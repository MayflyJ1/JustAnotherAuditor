# success table wrapper
# poc_dir: 객체는 "hypothesis<h>/attempt<a>/poc", DB 는 "<h>/<a>" (states/poc_paths 가 번역)
from jaa.states.db.db import LiteConnector
from jaa.states.poc_paths import decode_poc_dir, encode_poc_dir


class TblSuccess:
    id: int
    hypothesis_id: int
    root_id: int
    route_hash: str
    taint_path_id: int | None
    origin: str
    descr: str
    certainty: str
    cvss: float
    failed_hacker: int
    failed_identifier: int
    success_descr: str
    attempt: int
    poc_dir: str
    log_ref: str | None
    cwe: str
    cvss_vector: str
    control_id: int | None
    missing_check: str | None
    location: str | None
    area_id: int | None
    chain_pass: int | None

    def __init__(self, id: int, hypothesis_id: int, root_id: int, route_hash: str, taint_path_id: int | None, origin: str, descr: str, certainty: str, cvss: float, failed_hacker: int, failed_identifier: int, success_descr: str, attempt: int, poc_dir: str, log_ref: str | None, cwe: str, cvss_vector: str, control_id: int | None = None, missing_check: str | None = None, location: str | None = None, area_id: int | None = None, chain_pass: int | None = None) -> None:
        self.id = id
        self.hypothesis_id = hypothesis_id
        self.root_id = root_id
        self.route_hash = route_hash
        self.taint_path_id = taint_path_id
        self.origin = origin
        self.descr = descr
        self.certainty = certainty
        self.cvss = cvss
        self.failed_hacker = failed_hacker
        self.failed_identifier = failed_identifier
        self.success_descr = success_descr
        self.attempt = attempt
        self.poc_dir = poc_dir
        self.log_ref = log_ref
        self.cwe = cwe
        self.cvss_vector = cvss_vector
        self.control_id = control_id
        self.missing_check = missing_check
        self.location = location
        self.area_id = area_id
        self.chain_pass = chain_pass

    @classmethod
    def _from_row(cls, row) -> TblSuccess:
        obj = TblSuccess(*row)
        obj.poc_dir = decode_poc_dir(obj.poc_dir)
        return obj

    @classmethod
    def select(cls, id: int) -> TblSuccess:
        row = LiteConnector.query(
            "SELECT id, hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, poc_dir, log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass FROM success WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no success row with id={id}")
        return TblSuccess._from_row(row[0])

    @classmethod
    def create(cls, hypothesis_id: int, root_id: int, route_hash: str, taint_path_id: int | None, origin: str, descr: str, certainty: str, cvss: float, failed_hacker: int, failed_identifier: int, success_descr: str, attempt: int, poc_dir: str, log_ref: str | None, cwe: str, cvss_vector: str, control_id: int | None = None, missing_check: str | None = None, location: str | None = None, area_id: int | None = None, chain_pass: int | None = None) -> TblSuccess:
        row = LiteConnector.query(
            "INSERT INTO success (hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, poc_dir, log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, poc_dir, log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass",
            (hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, encode_poc_dir(poc_dir), log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass)
        )
        if len(row) != 1:
            raise RuntimeError(f"success insert returned {len(row)} rows")
        return TblSuccess._from_row(row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO success (id, hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, poc_dir, log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.hypothesis_id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.failed_hacker, self.failed_identifier, self.success_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref, self.cwe, self.cvss_vector, self.control_id, self.missing_check, self.location, self.area_id, self.chain_pass)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO success (id, hypothesis_id, root_id, route_hash, taint_path_id, origin, descr, certainty, cvss, failed_hacker, failed_identifier, success_descr, attempt, poc_dir, log_ref, cwe, cvss_vector, control_id, missing_check, location, area_id, chain_pass) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET hypothesis_id = excluded.hypothesis_id, root_id = excluded.root_id, route_hash = excluded.route_hash, taint_path_id = excluded.taint_path_id, origin = excluded.origin, descr = excluded.descr, certainty = excluded.certainty, cvss = excluded.cvss, failed_hacker = excluded.failed_hacker, failed_identifier = excluded.failed_identifier, success_descr = excluded.success_descr, attempt = excluded.attempt, poc_dir = excluded.poc_dir, log_ref = excluded.log_ref, cwe = excluded.cwe, cvss_vector = excluded.cvss_vector, control_id = excluded.control_id, missing_check = excluded.missing_check, location = excluded.location, area_id = excluded.area_id, chain_pass = excluded.chain_pass",
            (self.id, self.hypothesis_id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.failed_hacker, self.failed_identifier, self.success_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref, self.cwe, self.cvss_vector, self.control_id, self.missing_check, self.location, self.area_id, self.chain_pass)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM success WHERE id = ?",
            (id,)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM success WHERE id IS ? AND hypothesis_id IS ? AND root_id IS ? AND route_hash IS ? AND taint_path_id IS ? AND origin IS ? AND descr IS ? AND certainty IS ? AND cvss IS ? AND failed_hacker IS ? AND failed_identifier IS ? AND success_descr IS ? AND attempt IS ? AND poc_dir IS ? AND log_ref IS ? AND cwe IS ? AND cvss_vector IS ? AND control_id IS ? AND missing_check IS ? AND location IS ? AND area_id IS ? AND chain_pass IS ?",
            (self.id, self.hypothesis_id, self.root_id, self.route_hash, self.taint_path_id, self.origin, self.descr, self.certainty, self.cvss, self.failed_hacker, self.failed_identifier, self.success_descr, self.attempt, encode_poc_dir(self.poc_dir), self.log_ref, self.cwe, self.cvss_vector, self.control_id, self.missing_check, self.location, self.area_id, self.chain_pass)
        )
        return affected
