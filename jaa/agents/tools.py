# 에이전트 공용 툴들
# 파일 툴은 target 하위만 (poc 읽기 툴은 호출한 쪽이 정한 root 하위만), query_map 은 SELECT 만. 모든 실행은 로그로.
import asyncio
import functools
import os
import re
import sqlite3
from pathlib import Path
from typing import Callable

from anthropic.lib.tools import BetaAsyncFunctionTool, BetaFunctionTool, ToolError

from jaa.agents.recon.codeql.run import LANGUAGE_SUFFIXES

from jaa.states.llm.client import CURRENT_TASK_KEY
from jaa.states.logstore import LogStore
from jaa.states.poc_paths import translate_poc_columns
from jaa.states.static_init import StaticInitializer

MAX_LINES = 400             # read_file 1회 최대 줄 수
MAX_BYTES = 20_000          # 툴 출력 최대 byte
MAX_MATCHES = 200           # grep 최대 매칭 수
MAX_ENTRIES = 500           # list_dir 최대 항목 수
MAX_ROWS = 200              # query_map 최대 행 수
MAX_FILE_BYTES = 2_000_000  # grep 대상 파일 크기 상한
TARGET_CACHE_FILES = 20_000 # 대상 저장소 파일 내용 캐시 상한 (파일 수)
TARGET_CACHE_GLOBS = 4_096  # 대상 저장소 glob 결과 캐시 상한 (패턴 수)
# 파일 전체와 줄 단위에서 뜻이 달라지는 토큰. 패턴에 있으면 grep 의 파일 단위 사전 검사를 하지 않는다
# (splitlines 는 \u2028, \x0c 등에서도 나누지만 정규식의 ^, $ 는 \n 만 줄 경계로 본다)
PER_LINE_TOKENS = ("^", "$", "\\A", "\\Z", "(?=", "(?!", "(?<")

_ALLOWED_SQL = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION,
                sqlite3.SQLITE_RECURSIVE}


# 툴 호출 로그. BetaFunctionTool.call() 단위로 남겨 SDK 의 인자 검증 실패 (함수 실행 전) 까지 기록
# input 은 모델이 보낸 그대로. 예외는 기록 후 그대로 전파 (runner 가 is_error tool_result 로 바꾼다). task_key 는 진행 중인 대화 (대화 밖이면 None)
def _format_error(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}"
    if exc.__cause__ is not None:  # 인자 검증 실패: pydantic 상세
        text += f" ({exc.__cause__})"
    return text

# BetaFunctionTool의 call 래핑, 로깅 기능을 추가함
# Tool을 LLM이 호출할 수 있게 만들어주는 클래스
class LoggedTool(BetaFunctionTool):
    def call(self, input: object):
        entry = {"tool": self.name, "task_key": CURRENT_TASK_KEY.get(), "input": input}
        try:
            out = super().call(input)
        except Exception as exc:
            entry["error"] = _format_error(exc)
            LogStore.put(entry, kind="tool")
            raise
        entry["output"] = out
        LogStore.put(entry, kind="tool")
        return out


# 비동기 tool_runner 용 (Lv2). 기록 방식은 LoggedTool과 동일
class LoggedAsyncTool(BetaAsyncFunctionTool):
    async def call(self, input: object):
        entry = {"tool": self.name, "task_key": CURRENT_TASK_KEY.get(), "input": input}
        try:
            out = await super().call(input)
        except Exception as exc:
            entry["error"] = _format_error(exc)
            LogStore.put(entry, kind="tool")
            raise
        entry["output"] = out
        LogStore.put(entry, kind="tool")
        return out


# @beta_tool 대신 사용. 스키마 생성은 BetaFunctionTool 과 같음
def log_tool(fn: Callable) -> LoggedTool:
    return LoggedTool(fn)


# async def 툴용. @beta_async_tool 대신 사용
def log_async_tool(fn: Callable) -> LoggedAsyncTool:
    return LoggedAsyncTool(fn)


# 동기 툴의 비동기판. import 시 1회 생성. wraps 로 시그니처, docstring 을 복사해 스키마와 인자 검증이 원본과 같다
# in_thread=False: 본문을 루프 스레드에서 그대로 호출해 실행 중 루프를 막는다 (LiteConnector 공유 연결을 쓰는 db 쓰기 툴)
# in_thread=True: asyncio.to_thread 로 기본 스레드 풀에서 (파일과 자기 연결만 쓰는 읽기 툴). 툴 로그는 LoggedAsyncTool.call 이 루프 스레드에서 남긴다
def make_async(tool: LoggedTool, in_thread: bool = False) -> LoggedAsyncTool:
    fn = tool.func

    @functools.wraps(fn)
    async def afn(*args, **kwargs):
        if in_thread:
            return await asyncio.to_thread(fn, *args, **kwargs)
        return fn(*args, **kwargs)

    return LoggedAsyncTool(afn)


def _clip(text: str) -> str:
    data = text.encode("utf-8")
    if len(data) <= MAX_BYTES:
        return text
    return data[:MAX_BYTES].decode("utf-8", errors="ignore") + f"\n[truncated at {MAX_BYTES} bytes]"


# root 기준 상대 경로 -> 절대 경로. resolve 후 root (와 extra 의 디렉터리) 밖이면 거부 (../, 절대 경로, 심볼릭 링크 포함)
def _resolve_under(root: Path, path: str, label: str, extra: tuple[Path, ...] = ()) -> Path:
    p = (root / path).resolve()
    if not any(p.is_relative_to(r) for r in (root, *extra)):
        raise ToolError(f"path outside {label}: {path}")
    return p


def resolve_target(path: str) -> Path:
    root = StaticInitializer.target_path
    if root is None:
        raise ToolError("target not initialized")
    return _resolve_under(root, path, "target")


def load_lines(p: Path) -> list[str]:
    return p.read_text(encoding="utf-8", errors="replace").splitlines()


# 대상 저장소 파일 내용 캐시: (전체 문자열, 줄 목록). grep 마다 같은 파일 수백 개를 다시 읽고 디코딩하는 비용 절감
@functools.lru_cache(maxsize=TARGET_CACHE_FILES)
def _load_content_cached(p: Path, mtime_ns: int, size: int) -> tuple[str, tuple[str, ...]]:
    text = p.read_text(encoding="utf-8", errors="replace")
    return text, tuple(text.splitlines())


def load_target_content(p: Path) -> tuple[str, tuple[str, ...]]:
    st = p.stat()
    return _load_content_cached(p, st.st_mtime_ns, st.st_size)


def load_target_lines(p: Path) -> tuple[str, ...]:
    return load_target_content(p)[1]


# read_file, read_poc_file 본문. 줄 번호를 붙여 start..end (최대 MAX_LINES 줄)
# cached: 대상 저장소 파일만 (poc 파일은 실행 중에 바뀌므로)
def _read_lines(p: Path, path: str, start: int, end: int, cached: bool = False) -> str:
    if not p.is_file():
        raise ToolError(f"not a file: {path}")
    start = max(1, start)
    end = min(end, start + MAX_LINES - 1)
    lines = load_target_lines(p) if cached else load_lines(p)
    if start > len(lines):
        raise ToolError(f"{path} has {len(lines)} lines")
    body = "\n".join(f"{i}\t{lines[i - 1]}" for i in range(start, min(end, len(lines)) + 1))
    return _clip(f"{path} ({len(lines)} lines)\n{body}")


# list_dir, list_poc_dir 본문
def _list_entries(p: Path, path: str) -> str:
    if not p.is_dir():
        raise ToolError(f"not a directory: {path}")
    names = sorted(c.name + ("/" if c.is_dir() else "") for c in p.iterdir())
    out = names[:MAX_ENTRIES]
    if len(names) > MAX_ENTRIES:
        out.append(f"[{len(names)} entries, showing first {MAX_ENTRIES}]")
    return _clip("\n".join(out) if out else "(empty)")


@log_tool
def read_file(path: str, start: int = 1, end: int = 200) -> str:
    """Read lines of a source file in the target repository. Output lines are prefixed with their line number.

    Args:
        path: File path relative to the target repository root.
        start: First line to read (1-based, inclusive).
        end: Last line to read (inclusive). At most 400 lines per call.
    """
    return _read_lines(resolve_target(path), path, start, end, cached=True)


@log_tool
def grep(pattern: str, path_glob: str = "", path: str = "") -> str:
    """Search files in the target repository with a Python regular expression. Returns path:line: text for each match.

    Args:
        pattern: Python regular expression, matched per line.
        path_glob: Glob relative to the target root selecting files to search, e.g. "gradio/**/*.py". Empty (the default) searches the source files of the target's language.
        path: Instead of path_glob: one file to search, or a directory whose source files to search.
    """
    root = StaticInitializer.target_path
    if root is None:
        raise ToolError("target not initialized")
    if path and path_glob:
        raise ToolError("give path_glob or path, not both")
    # 기본: 대상 언어의 확장자마다 **/*<ext>. 언어가 정해지기 전이면 python
    suffixes = LANGUAGE_SUFFIXES[StaticInitializer.language or "python"]
    if path:
        p = resolve_target(path)
        if not p.exists():
            raise ToolError(f"no such file or directory: {path}")
        globs = path if p.is_file() else tuple(f"{path.rstrip('/')}/**/*{s}" for s in suffixes)
    else:
        globs = path_glob or tuple(f"**/*{s}" for s in suffixes)
    return _grep_files(root, (root,), pattern, globs, MAX_FILE_BYTES, cached=True)


# grep, grep_poc 본문. root 기준 glob (여러 개면 합집합) 중 resolve 결과가 allowed 안에 있는 파일만
# max_file_bytes=None 이면 크기 제한 없음. cached: 대상 저장소 파일만 (poc 파일은 실행 중에 바뀌므로)
def _grep_files(root: Path, allowed: tuple[Path, ...], pattern: str, path_glob: str | tuple[str, ...],
                max_file_bytes: int | None, cached: bool = False) -> str:
    try:
        rx = re.compile(pattern)
    except re.error as exc:
        raise ToolError(f"invalid regex: {exc}") from None
    # 절대 경로 glob에 NotImplementedError. 컨테이너 경로 사용하는 경우 등.
    if isinstance(path_glob, str) and Path(path_glob).is_absolute():
        raise ToolError(f"path_glob must be relative to the root; absolute paths, such as files inside "
                        f"the PoC container or the language's standard library, cannot be searched: {path_glob}")
    files = _list_target_files(root, allowed, path_glob, max_file_bytes) if cached else \
        _list_files(root, allowed, path_glob, max_file_bytes)
    # 사전 검사: 파일 전체에 매치가 없으면 줄 단위 검사 생략. 줄 단위 매치는 전체 문자열에서도 매치되므로 결과 동일
    prefilter = cached and not any(t in pattern for t in PER_LINE_TOKENS)
    out, total = [], 0
    for rel, rf in files:
        if cached:
            text, lines = load_target_content(rf)
            if prefilter and rx.search(text) is None:
                continue
        else:
            lines = load_lines(rf)
        for i, line in enumerate(lines, 1):
            if rx.search(line):
                total += 1
                if len(out) < MAX_MATCHES:
                    out.append(f"{rel}:{i}: {line.strip()}")
    if total > len(out):
        out.append(f"[{total} matches, showing first {MAX_MATCHES}]")
    return _clip("\n".join(out) if out else "no matches")


# grep 대상 파일: root 기준 glob 중 resolve 결과가 allowed 안에 있고 크기 상한 이하인 파일. (root 기준 상대 경로, 절대 경로)
def _list_files(root: Path, allowed: tuple[Path, ...], path_glob: str | tuple[str, ...],
                max_file_bytes: int | None) -> list[tuple[str, Path]]:
    files = []
    globs = (path_glob,) if isinstance(path_glob, str) else path_glob
    for f in sorted({f for g in globs for f in root.glob(g)}):
        rf = f.resolve()
        if (not any(rf.is_relative_to(r) for r in allowed) or not rf.is_file()
                or (max_file_bytes is not None and rf.stat().st_size > max_file_bytes)):
            continue
        files.append((Path(os.path.relpath(os.path.normpath(f), root)).as_posix(), rf))
    return files


# 대상 저장소의 glob 결과 캐시. 실행 중 대상 저장소의 파일 구성은 바뀌지 않는다는 전제 (내용 변경은 내용 캐시 키가 잡음)
@functools.lru_cache(maxsize=TARGET_CACHE_GLOBS)
def _list_target_files(root: Path, allowed: tuple[Path, ...], path_glob: str | tuple[str, ...],
                       max_file_bytes: int | None) -> tuple[tuple[str, Path], ...]:
    return tuple(_list_files(root, allowed, path_glob, max_file_bytes))


@log_tool
def list_dir(path: str = ".") -> str:
    """List a directory in the target repository. Directories end with "/".

    Args:
        path: Directory path relative to the target repository root.
    """
    return _list_entries(resolve_target(path), path)


# query_map 의 컬럼 / 테이블 오류에 붙일 실제 스키마. SQL 에 이름이 나온 테이블의 컬럼, 없으면 테이블 목록
# 쿼리 연결은 authorizer 가 PRAGMA 를 막으므로 별도 읽기 전용 연결로 조회
def _describe_tables(db: Path, sql: str) -> str:
    conn = sqlite3.connect(f"{Path(db).resolve().as_uri()}?mode=ro", uri=True)
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        named = [t for t in tables if re.search(rf"\b{re.escape(t)}\b", sql, re.IGNORECASE)]
        if not named:
            return "\nTables: " + ", ".join(tables)
        cols = {t: [r[1] for r in conn.execute(f'PRAGMA table_info("{t}")')] for t in named}
    finally:
        conn.close()
    return "\nColumns: " + "; ".join(f"{t}({', '.join(c)})" for t, c in cols.items())


@log_tool
def query_map(sql: str) -> str:
    """Run one read-only SQL SELECT on the code map database (SQLite). Only SELECT is allowed. Returns a tab-separated table.

    Args:
        sql: A single SELECT statement. Tables: files, functions, calls, entrypoints, sinkable, defense, defense_sites, peer_groups, peers, taint_paths, taint_path_nodes, hypothesis, hypothesis_counter, failure, success.
    """
    db = StaticInitializer.db_path
    if db is None:
        raise ToolError("db not initialized")
    conn = sqlite3.connect(f"{Path(db).resolve().as_uri()}?mode=ro", uri=True)
    conn.set_authorizer(lambda action, *_: sqlite3.SQLITE_OK if action in _ALLOWED_SQL else sqlite3.SQLITE_DENY)
    try:
        cur = conn.execute(sql)
        rows = cur.fetchmany(MAX_ROWS + 1)
        cols = [d[0] for d in cur.description or []]
    except (sqlite3.Error, sqlite3.Warning) as exc:
        hint = _describe_tables(db, sql) if re.search(r"no such (column|table)|ambiguous column", str(exc)) else ""
        raise ToolError(f"{type(exc).__name__}: {exc}{hint}") from None
    finally:
        conn.close()
    lines = ["\t".join(cols)] + ["\t".join("NULL" if v is None else str(v) for v in r)
                                  for r in translate_poc_columns(cols, rows[:MAX_ROWS])]
    if len(rows) > MAX_ROWS:
        lines.append(f"[more than {MAX_ROWS} rows, showing first {MAX_ROWS}]")
    return _clip("\n".join(lines))


READ_TOOLS = [read_file, grep, list_dir, query_map]
READ_TOOLS_ASYNC = [make_async(t, in_thread=True) for t in READ_TOOLS]


# PoC 디렉터리 읽기 툴. root 는 호출한 쪽이 정한다 (Hacker: poc_currdir 전체, Reviewer: 제출된 attempt 디렉터리)
# extra_roots: root 밖이지만 root 기준 상대 경로로 읽을 수 있는 디렉터리 (Reviewer 의 자기 실행 로그, ../logs/review<k>/...)
def build_poc_read_tools(root: Path, extra_roots: list[Path] = ()) -> list[LoggedAsyncTool]:
    root = Path(root).resolve()
    extra = tuple(Path(r).resolve() for r in extra_roots)

    async def read_poc_file(path: str, start: int = 1, end: int = 200) -> str:
        """Read lines of a proof-of-concept file. Output lines are prefixed with their line number.

        Args:
            path: File path relative to the proof-of-concept root.
            start: First line to read (1-based, inclusive).
            end: Last line to read (inclusive). At most 400 lines per call.
        """
        return _read_lines(_resolve_under(root, path, "poc root", extra), path, start, end)

    async def list_poc_dir(path: str = ".") -> str:
        """List a directory under the proof-of-concept root. Directories end with "/".

        Args:
            path: Directory path relative to the proof-of-concept root.
        """
        return _list_entries(_resolve_under(root, path, "poc root", extra), path)

    async def grep_poc(pattern: str, path_glob: str = "**/*") -> str:
        """Search proof-of-concept files and execute_poc logs with a Python regular expression. Returns path:line: text for each match; read around a match with read_poc_file.

        Args:
            pattern: Python regular expression, matched per line.
            path_glob: Glob relative to the proof-of-concept root selecting files to search, e.g. "hypothesis3/attempt1/logs/hacker/execute2/*.log".
        """
        return _grep_files(root, (root, *extra), pattern, path_glob, None)

    return [LoggedAsyncTool(read_poc_file), LoggedAsyncTool(list_poc_dir), LoggedAsyncTool(grep_poc)]
