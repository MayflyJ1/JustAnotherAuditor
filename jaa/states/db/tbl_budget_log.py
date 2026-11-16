# budget_log table wrapper
from jaa.states.db.db import LiteConnector


class TblBudgetLog:
    id: int
    node: str
    task_key: str
    model: str
    input_tokens: int
    output_tokens: int
    usd: float
    wall_time: float
    log_ref: str | None

    def __init__(self, id: int, node: str, task_key: str, model: str, input_tokens: int, output_tokens: int, usd: float, wall_time: float, log_ref: str | None) -> None:
        self.id = id
        self.node = node
        self.task_key = task_key
        self.model = model
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.usd = usd
        self.wall_time = wall_time
        self.log_ref = log_ref

    @classmethod
    def select(cls, id: int) -> TblBudgetLog:
        row = LiteConnector.query(
            "SELECT id, node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref FROM budget_log WHERE id = ?",
            (id,)
        )
        if len(row) == 0:
            raise ValueError(f"no budget_log row with id={id}")
        return TblBudgetLog(*row[0])

    # 새 행 생성. id 는 sqlite auto increment
    @classmethod
    def create(cls, node: str, task_key: str, model: str, input_tokens: int, output_tokens: int, usd: float, wall_time: float, log_ref: str | None) -> TblBudgetLog:
        row = LiteConnector.query(
            "INSERT INTO budget_log (node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "RETURNING id, node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref",
            (node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref)
        )
        if len(row) != 1:
            raise RuntimeError(f"budget_log insert returned {len(row)} rows")
        return TblBudgetLog(*row[0])

    # 반환이 1이 아니면 비정상
    def insert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO budget_log (id, node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.id, self.node, self.task_key, self.model, self.input_tokens, self.output_tokens, self.usd, self.wall_time, self.log_ref)
        )
        return affected

    def upsert(self) -> int:
        affected = LiteConnector.execute(
            "INSERT INTO budget_log (id, node, task_key, model, input_tokens, output_tokens, usd, wall_time, log_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET node = excluded.node, task_key = excluded.task_key, model = excluded.model, input_tokens = excluded.input_tokens, output_tokens = excluded.output_tokens, usd = excluded.usd, wall_time = excluded.wall_time, log_ref = excluded.log_ref",
            (self.id, self.node, self.task_key, self.model, self.input_tokens, self.output_tokens, self.usd, self.wall_time, self.log_ref)
        )
        return affected

    @classmethod
    def delete(cls, id: int) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM budget_log WHERE id = ?",
            (id,)
        )
        return affected

    # 모든 컬럼이 일치할 때만. NULL 비교를 위해 IS
    def delete_self(self) -> int:
        affected = LiteConnector.execute(
            "DELETE FROM budget_log WHERE id IS ? AND node IS ? AND task_key IS ? AND model IS ? AND input_tokens IS ? AND output_tokens IS ? AND usd IS ? AND wall_time IS ? AND log_ref IS ?",
            (self.id, self.node, self.task_key, self.model, self.input_tokens, self.output_tokens, self.usd, self.wall_time, self.log_ref)
        )
        return affected
