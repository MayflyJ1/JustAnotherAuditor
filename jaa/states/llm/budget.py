# LLM 예산 전역 클래스. 초기화는 StaticInitializer 에서만
# task는 
from jaa.states.db.tbl_budget_log import TblBudgetLog
from jaa.states.db.db import LiteConnector
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from jaa.states.llm.client import LLMResponse
from jaa.states.misc.error import DetailedError
from pathlib import Path
import yaml
import datetime

class BudgetLedger:
    per_task_tokens: dict[str, int] = {}   # node -> task_key 당 토큰 한도. "default" 필수
    per_run_usd: float | None = None
    prices_updated: datetime.date | None = None
    price_table: dict[str, dict[str, float]] = {}

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("BudgetLedger is a non-instance class")

    @classmethod
    def init(cls, yaml_path: Path) -> type["BudgetLedger"]:
        path = Path(yaml_path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {yaml_path}")
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        per_task = dict(config["budgets"]["per_task_tokens"])
        if "default" not in per_task:
            raise KeyError("budgets.per_task_tokens.default")
        cls.per_task_tokens = per_task
        cls.per_run_usd = config["budgets"]["per_run_usd"]
        cls.prices_updated = config["prices"]["prices_updated"]
        cls.price_table = config["prices"]["price_table"]
        return cls

    @classmethod
    def get_task_limit(cls, node: str) -> int:
        return cls.per_task_tokens.get(node, cls.per_task_tokens["default"])

    @classmethod
    def sum_task_used(cls, key: str) -> int:
        return LiteConnector.scalar(
            "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM budget_log WHERE task_key = ?",
            (key,))

    # 호출 전 검사 (LLMClient before_call hook)
    @classmethod
    def check(cls, node: str, key: str) -> None:
        if cls.per_run_usd is not None and cls.sum_usd() > cls.per_run_usd:
            raise RunBudgetExceededError(f"{cls.sum_usd():.4f} > {cls.per_run_usd}")
        used, limit = cls.sum_task_used(key), cls.get_task_limit(node)
        if used >= limit:
            raise BudgetExhaustedError(key, f"node={node} used={used} limit={limit}")

    # 호출 후 기록 (LLMClient on_response hook). 이미 일어난 호출이므로 한도와 무관하게 항상 기록
    # 캐시 입력 토큰은 가격표에 캐시 단가가 없어 입력 단가로 계산 (과대 추정)
    @classmethod
    def spend(cls, resp: "LLMResponse", node: str, key: str, wall: float = 0.0,
              log_ref: str | None = None) -> None:
        prices = cls.price_table.get(resp.model)
        if prices is None:
            raise ZeroPriceError(resp.model)
        input_price = prices.get("input")
        if not input_price:
            raise ZeroPriceError(resp.model)
        output_price = prices.get("output")
        if not output_price:
            raise ZeroPriceError(resp.model)
        usd = (input_price * resp.total_input_tokens + output_price * resp.output_tokens) / 1_000_000

        TblBudgetLog.create(node, key, resp.model, resp.total_input_tokens, resp.output_tokens,
                            usd, wall, log_ref)

    @classmethod
    def sum_usd(cls) -> float:
        return LiteConnector.scalar("SELECT COALESCE(SUM(usd), 0.0) FROM budget_log")

    @classmethod
    def sum_tokens(cls) -> int:
        return LiteConnector.scalar(
            "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM budget_log")

class ZeroPriceError(DetailedError):
    default_message = "Cannot find the model in the price table or the price is 0"

class BudgetExhaustedError(DetailedError):
    default_message = "This task has exhausted its budget"

class RunBudgetExceededError(DetailedError):
    default_message = "Budget per run exceeded"
