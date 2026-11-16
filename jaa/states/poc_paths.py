# poc 디렉터리 경로 규칙. Hacker, Reviewer, Sandbox 호출부, failure/success 테이블이 공유
# 한 시도에 관한 것은 attempt<a>/ 아래에 모음
#   <poc_currdir>/hypothesis<h>/attempt<a>/poc/                          Hacker 가 쓴 PoC (docker 빌드 컨텍스트, Reviewer 가 판정)
#   <poc_currdir>/hypothesis<h>/attempt<a>/logs/<actor>/execute<m>/      execute_poc 출력 전문 (build.log, run.log)
#     actor: hacker | review<k> (k = review 큐 항목의 시도 번호), m: 그 대화 안의 execute_poc 순번
# DB 의 poc_dir 은 공간을 아끼려 "<h>/<a>" 로 저장하고, 읽고 쓰는 곳에서 "hypothesis<h>/attempt<a>/poc" 로 번역
import re
from pathlib import Path

from jaa.states.static_init import StaticInitializer

_ATTEMPT = re.compile(r"attempt([0-9]+)")
_POC_DIR = re.compile(r"hypothesis([0-9]+)/attempt([0-9]+)/poc")
_DB_POC_DIR = re.compile(r"([0-9]+)/([0-9]+)")


def format_poc_dir(hypothesis_id: int, attempt: int) -> str:
    return f"hypothesis{hypothesis_id}/attempt{attempt}/poc"


def get_hypothesis_dir(hypothesis_id: int) -> Path:
    if StaticInitializer.poc_currdir is None:
        raise RuntimeError("poc directory is not initialized")
    return StaticInitializer.poc_currdir / f"hypothesis{hypothesis_id}"


# 시도 하나의 디렉터리 (poc/, logs/ 를 담는다)
def get_attempt_dir(hypothesis_id: int, attempt: int) -> Path:
    return get_hypothesis_dir(hypothesis_id) / f"attempt{attempt}"


# PoC 디렉터리 (docker 빌드 컨텍스트). format_poc_dir 와 같은 위치
def get_poc_dir(hypothesis_id: int, attempt: int) -> Path:
    return get_attempt_dir(hypothesis_id, attempt) / "poc"


def get_exec_actor_dir(hypothesis_id: int, attempt: int, actor: str) -> Path:
    return get_attempt_dir(hypothesis_id, attempt) / "logs" / actor


def get_exec_dir(hypothesis_id: int, attempt: int, actor: str, seq: int) -> Path:
    return get_exec_actor_dir(hypothesis_id, attempt, actor) / f"execute{seq}"


# "attempt<n>" 이면 n, 아니면 None
def parse_attempt_name(name: str) -> int | None:
    m = _ATTEMPT.fullmatch(name)
    return int(m.group(1)) if m else None


def encode_poc_dir(poc_dir: str) -> str:
    m = _POC_DIR.fullmatch(poc_dir)
    if not m:
        raise ValueError(f"invalid poc_dir: {poc_dir!r}")
    return f"{m.group(1)}/{m.group(2)}"


def decode_poc_dir(value: str) -> str:
    m = _DB_POC_DIR.fullmatch(value)
    if not m:
        raise ValueError(f"invalid stored poc_dir: {value!r}")
    return format_poc_dir(int(m.group(1)), int(m.group(2)))


# SELECT 결과에서 이름이 poc_dir 인 열을 번역. query_map, 단위 입력 표에서 사용 (별칭을 붙인 열은 번역하지 않는다)
def translate_poc_columns(cols: list[str], rows: list) -> list[list]:
    idx = [i for i, c in enumerate(cols) if c == "poc_dir"]
    out = []
    for r in rows:
        r = list(r)
        for i in idx:
            if r[i] is not None:
                r[i] = decode_poc_dir(r[i])
        out.append(r)
    return out
