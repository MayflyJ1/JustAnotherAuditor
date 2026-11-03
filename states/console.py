# cli 출력. 상태 줄과 오류는 stderr, 머리 부분, 단계 결과 줄, 최종 요약은 stdout
# 상태 줄 1초마다 갱신
# 출력이 터미널인지는 구분하지 않음
# 스레드 없이 asyncio task 로 다시 그린다 (run_with_status). 동기 구간 (codeql, db 구축) 은 시작 줄만
import asyncio
import contextlib
import logging
import os
import sys
import time
from pathlib import Path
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


# COLUMNS, stdout, stderr, 제어 터미널 (/dev/tty) 순. tee 로 stdout, stderr 가 파이프여도 실제 터미널 폭. 모두 없으면 80
def get_width() -> int:
    env = os.environ.get("COLUMNS", "")
    if env.isdigit() and int(env) > 0:
        return int(env)
    for stream in (sys.__stdout__, sys.__stderr__):
        try:
            return os.get_terminal_size(stream.fileno()).columns
        except (AttributeError, ValueError, OSError):
            pass
    try:
        with open("/dev/tty") as tty:
            return os.get_terminal_size(tty.fileno()).columns
    except OSError:
        return 80


# 결과 줄: 왼쪽 내용과 오른쪽 경과 시간을 폭 - 1 (줄바꿈 방지) 에 맞춘다. 넘치면 자르지 않고 두 칸 띄워 잇는다
def fit(left: str, right: str, width: int) -> str:
    avail = width - 1
    if len(left) + 1 + len(right) <= avail:
        return left + " " * (avail - len(left) - len(right)) + right
    return left + "  " + right


# 상태 줄: variants 는 render 가 준 형식 (자세한 것부터). 가운데를 자르지 않는다 (가운데 수가 안 보이게 된다)
# 넘치면 경과 시간을 먼저 빼고, 그다음 짧은 형식. 그래도 넘치면 끝을 자른다 (줄바꿈되면 제자리 갱신이 윗줄을 못 지운다)
def fit_status(prefix: str, variants: list[str], right: str, width: int) -> str:
    avail = width - 1
    if len(prefix + variants[0]) + 1 + len(right) <= avail:
        return fit(prefix + variants[0], right, width)
    for v in variants:
        if len(prefix + v) <= avail:
            return prefix + v
    return (prefix + variants[-1])[:avail]


# 서드파티 logger (asyncio, anthropic 등) 출력. 처리기가 없으면 Python 이 stderr 로 내보내 상태 줄 사이에 traceback 이 섞인다
# 파일에는 항상, 화면 (stderr) 에는 --verbose 일 때만. 반환: 처리기를 떼는 함수
class ConsoleLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            Console.error(self.format(record))
        except Exception:
            self.handleError(record)


def install_logging(path: Path, verbose: bool) -> Callable[[], None]:
    root = logging.getLogger()
    handlers: list[logging.Handler] = [logging.FileHandler(path, encoding="utf-8", delay=True)]   # 기록이 있을 때만 파일 생성
    if verbose:
        handlers.append(ConsoleLogHandler())
    for h in handlers:
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(h)

    def restore() -> None:
        for h in handlers:
            root.removeHandler(h)
            h.close()
    return restore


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
# render 는 형식 목록 (자세한 것부터. fit_status)
async def run_with_status(coro: Awaitable[T], render: Callable[[], list[str]], prefix: str, started: float) -> T:
    async def draw() -> None:
        while True:
            Console.status(fit_status(prefix, render(), format_duration(time.monotonic() - started), get_width()))
            await asyncio.sleep(STATUS_SEC)

    task = asyncio.create_task(draw())
    try:
        return await coro
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        Console.clear_status()
