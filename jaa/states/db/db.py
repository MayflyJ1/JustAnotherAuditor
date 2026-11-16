# sqlite 연결 전역 클래스
# 단일 스레드, 단일 연결. 향후 다중연결 위한 멀티스레딩, async 방식 도입 계획 중
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from jaa.states.misc.error import DetailedError


class NotConnectedError(DetailedError):
    default_message = "LiteConnector is not connected"


class AlreadyConnectedError(DetailedError):
    default_message = "LiteConnector is already connected"


class LiteConnector:
    path: Optional[Path] = None
    conn: Optional[sqlite3.Connection] = None

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("LiteConnector is a non-instance class")

    # autocommit=True: 암묵적 트랜잭션 없도록
    # 묶을 때는 transaction() 으로 명시
    @staticmethod
    def _open(target: str, uri: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(target, uri=uri, autocommit=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        # recon 의 query_map 툴이 읽는 동안에도 쓰기가 막히지 않도록
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    # 연결. 파일이 없으면 생성
    @classmethod
    def init(cls, path: Path) -> type["LiteConnector"]:
        if cls.conn is not None:
            raise AlreadyConnectedError(cls.path)
        cls.conn = cls._open(str(path))
        cls.path = Path(path)
        return cls

    # 기존 db 파일에 재연결. 파일이 없으면 생성하지 않고 예외
    # path 생략 시 마지막으로 연결했던 path
    @classmethod
    def db_connect(cls, path: Optional[Path] = None) -> type["LiteConnector"]:
        target = Path(path) if path is not None else cls.path
        if target is None:
            raise NotConnectedError("no path to reconnect")
        conn = cls._open(f"{target.resolve().as_uri()}?mode=rw", uri=True)
        cls.close()
        cls.conn = conn
        cls.path = target
        return cls

    # path 는 db_connect() 재연결용으로 남기기
    @classmethod
    def close(cls) -> None:
        if cls.conn is not None:
            cls.conn.close()
        cls.conn = None

    @classmethod
    def _require(cls) -> sqlite3.Connection:
        if cls.conn is None:
            raise NotConnectedError()
        return cls.conn

    # API 함수들--------------------------------------------------------------

    # 영향받은 행 수 반환
    @classmethod
    def execute(cls, sql: str, params: Iterable[Any] = ()) -> int:
        return cls._require().execute(sql, tuple(params)).rowcount

    @classmethod
    def executemany(cls, sql: str, rows: Iterable[Iterable[Any]]) -> int:
        return cls._require().executemany(sql, rows).rowcount

    # DDL 용. db_build 의 create 함수들이 사용
    @classmethod
    def executescript(cls, sql: str) -> None:
        cls._require().executescript(sql)

    # 기본 쿼리 함수
    @classmethod
    def query(cls, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return cls._require().execute(sql, tuple(params)).fetchall()

    # 첫 행의 첫 컬럼. 결과 없으면 None
    @classmethod
    def scalar(cls, sql: str, params: Iterable[Any] = ()) -> Any:
        row = cls._require().execute(sql, tuple(params)).fetchone()
        return None if row is None else row[0]

    # 예외 시 ROLLBACK 후 예외 throw
    @classmethod
    @contextmanager
    def transaction(cls) -> Iterator[None]:
        conn = cls._require()
        conn.execute("BEGIN")
        try:
            yield
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
