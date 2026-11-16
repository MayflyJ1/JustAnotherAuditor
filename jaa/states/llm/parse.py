# LLM output parsing
from typing import Any, Optional

from jaa.states.misc.error import DetailedError


class MalformedOutput(DetailedError):
    default_message = "Failed to parse LLM response"


# JSON 추출

def _strip_fences(text: str) -> str:
    #```json ... ``` 펜스 제거. 펜스가 없으면 원문 그대로.
    s = text.strip()
    if not s.startswith("```"):
        return s
    nl = s.find("\n")
    if nl == -1:
        return s
    body = s[nl + 1:]
    end = body.rfind("```")
    return (body[:end] if end != -1 else body).strip()


def _find_first_object(s: str) -> Optional[str]:
    # 첫 번째 균형 잡힌 {...} 제거
    start = s.find("{")
    if start == -1:
        return None
    depth, in_str, esc = 0, False, False
    for i in range(start, len(s)):
        c = s[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return s[start:i + 1]
    return None


# code fence -> {} -> json.loads 순서
# 예외 시 전문 로깅 ㄴㄴ. 로그에 코드 들어가면 좀 그럼
def extract_json(text: str) -> dict:
    import json

    if not text or not text.strip():
        raise MalformedOutput("빈 출력")

    body = _strip_fences(text)
    for candidate in (body, _find_first_object(body)):
        if not candidate:
            continue
        try:
            obj = json.loads(candidate)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            return obj
        raise MalformedOutput(f"최상위가 객체가 아니다: {type(obj).__name__}")

    raise MalformedOutput(f"JSON 없음", text.strip()[:200])


# Raw data 정규화

def _to_str(v: Any, limit: int = 500) -> str:
    if v is None:
        return ""
    return str(v)[:limit]


def _to_int(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default

# 0.0 ~ 1.0
def _to_float01(v: Any, default: float = 0.0) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return 0.0 if f < 0.0 else (1.0 if f > 1.0 else f)

# 계통 번호 목록
# 1 ~ 12, 0은 미분류
def _to_int_list(v: Any) -> list[int]:
    if v is None:
        return []
    items = v if isinstance(v, (list, tuple, set)) else [v]
    out: list[int] = []
    for x in items:
        try:
            n = int(float(x))
        except (TypeError, ValueError):
            continue
        if 0 <= n <= 12 and n not in out:
            out.append(n)
    return out