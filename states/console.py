# cli 출력. 상태 줄과 오류는 stderr, 머리 부분, 단계 결과 줄, 최종 요약은 stdout
# 상태 줄 1초마다 갱신
# 출력이 터미널인지는 구분하지 않음
# 스레드 없이 asyncio task 로 다시 그린다 (run_with_status). 동기 구간 (codeql, db 구축) 은 시작 줄만
import asyncio
import contextlib
import shutil
import sys
import time
from typing import Awaitable, Callable, TypeVar

STATUS_SEC = 1.0
CLEAR = "\r\x1b[K"
T = TypeVar("T")


def format_duration(sec: float) -> str:
    s = int(sec)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {s % 3600 // 60}m {s % 60:02d}s"


def format_count(n: int) -> str:
    return f"{n:,}"


def format_tokens(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def get_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns


# 왼쪽 내용과 오른쪽 경과 시간을 폭 - 1 (줄바꿈 방지) 에 맞춘다. 넘치면 왼쪽 가운데를 "..." 로 줄인다
# truncate=False (결과 줄): 넘쳐도 자르지 않고 두 칸 띄워 잇는다 (결과는 남아야 해서. 줄임은 제자리 갱신하는 상태 줄에만)
def fit(left: str, right: str, width: int, truncate: bool = True) -> str:
    avail = width - 1
    if len(left) + 1 + len(right) <= avail:
        return left + " " * (avail - len(left) - len(right)) + right
    if not truncate:
        return left + "  " + right
    keep = max(avail - len(right) - 1 - 3, 0)
    head, tail = keep - keep // 2, keep // 2
    return left[:head] + "..." + (left[-tail:] if tail else "") + " " + right


class Console:
    verbose: bool = False
    _status: str = ""
    tokens: dict[str, int] = {"input": 0, "cache": 0, "output": 0}

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("Console is a non-instance class")

    @classmethod
    def reset(cls) -> None:
        cls.verbose = False
        cls._status = ""
        cls.tokens = {"input": 0, "cache": 0, "output": 0}

    # 같은 내용이면 다시 쓰지 않는다
    @classmethod
    def status(cls, text: str) -> None:
        if text == cls._status:
            return
        sys.stderr.write(CLEAR + text)
        sys.stderr.flush()
        cls._status = text

    @classmethod
    def clear_status(cls) -> None:
        if cls._status:
            sys.stderr.write(CLEAR)
            sys.stderr.flush()
            cls._status = ""

    @classmethod
    def line(cls, text: str = "") -> None:
        cls.clear_status()
        print(text, flush=True)

    # --verbose 일 때만
    @classmethod
    def detail(cls, text: str) -> None:
        if cls.verbose:
            cls.line(text)

    @classmethod
    def error(cls, text: str) -> None:
        cls.clear_status()
        print(text, file=sys.stderr, flush=True)

    # LLMClient on_response hook 에서 응답마다 (input 은 캐시 포함 전체)
    @classmethod
    def add_usage(cls, resp) -> None:
        cls.tokens["input"] += resp.total_input_tokens
        cls.tokens["cache"] += resp.cache_read_tokens
        cls.tokens["output"] += resp.output_tokens


# coro 를 기다리는 동안 STATUS_SEC 마다 prefix + render() 와 경과 시간 (started 기준, time.monotonic) 을 상태 줄에
async def run_with_status(coro: Awaitable[T], render: Callable[[], str], prefix: str, started: float) -> T:
    async def draw() -> None:
        while True:
            Console.status(fit(prefix + render(), format_duration(time.monotonic() - started), get_width()))
            await asyncio.sleep(STATUS_SEC)

    task = asyncio.create_task(draw())
    try:
        return await coro
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        Console.clear_status()
