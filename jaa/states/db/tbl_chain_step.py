# chain_step table wrapper (chain 가설의 단계. part_id 는 그 단계가 쓰는 부품 가설, 코드만 근거면 None)
from jaa.states.db.db import LiteConnector

COLUMNS = "hypothesis_id, seq, part_id, location, effect"


class TblChainStep:
    hypothesis_id: int
    seq: int
    part_id: int | None
    location: str
    effect: str

    def __init__(self, hypothesis_id: int, seq: int, part_id: int | None, location: str, effect: str) -> None:
        self.hypothesis_id = hypothesis_id
        self.seq = seq
        self.part_id = part_id
        self.location = location
        self.effect = effect

    @classmethod
    def select(cls, hypothesis_id: int, seq: int) -> TblChainStep:
        row = LiteConnector.query(
            f"SELECT {COLUMNS} FROM chain_step WHERE hypothesis_id = ? AND seq = ?",
            (hypothesis_id, seq)
        )
        if len(row) == 0:
            raise ValueError(f"no chain_step row with hypothesis_id={hypothesis_id} seq={seq}")
        return TblChainStep(*row[0])

    def insert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO chain_step ({COLUMNS}) VALUES (?, ?, ?, ?, ?)",
            (self.hypothesis_id, self.seq, self.part_id, self.location, self.effect)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            f"INSERT INTO chain_step ({COLUMNS}) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(hypothesis_id, seq) DO UPDATE SET part_id = excluded.part_id, location = excluded.location, effect = excluded.effect",
            (self.hypothesis_id, self.seq, self.part_id, self.location, self.effect)
        )
        return affected

    @classmethod
    def delete(cls, hypothesis_id: int, seq: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM chain_step WHERE hypothesis_id = ? AND seq = ?",
            (hypothesis_id, seq)
        )
        return affected

    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM chain_step WHERE hypothesis_id IS ? AND seq IS ? AND part_id IS ? AND location IS ? AND effect IS ?",
            (self.hypothesis_id, self.seq, self.part_id, self.location, self.effect)
        )
        return affected
