# 현재 sdk 경로는 anthropic 만 구현. openai 경로는 추후 추가
import os
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional

import anthropic
import yaml

from states.misc.error import DetailedError

REQUEST_TIMEOUT = 120.0
MAX_RETRIES = 8
ERROR_MESSAGE_CHARS = 300   # 오류 본문 메시지 상한

# 진행 중인 대화의 task_key. run_tools / run_tools_async 가 대화 동안 설정하고, 툴 로그가 읽는다
# asyncio task 마다 값이 따로라 동시에 도는 대화끼리 섞이지 않는다. 대화 밖이면 None
CURRENT_TASK_KEY: ContextVar[Optional[str]] = ContextVar("CURRENT_TASK_KEY", default=None)
SDKS = ("anthropic", "openai")


class LLMConfigError(DetailedError):
    default_message = "Invalid LLM configuration"


# iterations: 대화 중 오류가 나기 전까지 받은 응답 수 (run_tools / run_tools_async 가 설정. 그 외 0)
# status: HTTP 상태 코드 (run_tools / run_tools_async 가 설정. 연결 오류 등 상태 코드가 없으면 None)
class ProviderError(DetailedError):
    default_message = "LLM provider call failed"
    iterations = 0
    status: Optional[int] = None


# 재시도해도 같은 결과인 상태 코드 (DeepSeek 오류 표 기준)
# PERMANENT_STATUS: 요청 단위 (400 형식 오류, 422 파라미터 오류). FATAL_STATUS: 계정 단위 (401 인증, 402 잔액)
PERMANENT_STATUS = frozenset({400, 422})
FATAL_STATUS = frozenset({401, 402})


# run_tools 루프 안의 ProviderError. 그때까지 받은 응답 수와 상태 코드를 함께 싣는다
def _make_provider_error(message: str, responses: list, status: Optional[int] = None) -> ProviderError:
    err = ProviderError(message)
    err.iterations = len(responses)
    err.status = status
    return err


# 응답 본문이 비거나 형식이 깨져 SDK 파싱이 APIError 가 아닌 오류를 내는 경우. 재시도 가능한 ProviderError 로 바꿔 대화 하나만 실패시켜 전체 crash 방지.
MALFORMED_RESPONSE_ERRORS = (AttributeError, KeyError, TypeError, ValueError)


# 안전 분류기 거절 (HTTP 200). 같은 입력이면 다시 거절되므로 에이전트는 재시도하지 않는다
REFUSAL = "refusal"


# 거절 사유 문자열 (단위 결과의 error, 판정 없는 PoC 출력). 예: "refusal (cyber)"
def describe_refusal(result: "AgentResult") -> str:
    return f"{REFUSAL} ({result.final.refusal_category or 'unknown'})"


# 예외 repr 에는 요청 헤더(인증 키)가 실릴 수 있어 타입, 상태 코드, 응답 본문의 error.message 만 남긴다
# (응답 본문은 서버가 돌려준 것이라 요청 헤더가 없다. 400 의 원인을 알 수 없던 문제, 2026-11-08)
def _redact(exc: Exception) -> str:
    parts = [type(exc).__name__]
    status = getattr(exc, "status_code", None)
    if status:
        parts.append(f"status={status}")
    body = getattr(exc, "body", None)
    error = body.get("error") if isinstance(body, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    if isinstance(message, str) and message:
        parts.append(f"message={message[:ERROR_MESSAGE_CHARS]!r}")
    return " ".join(parts)


@dataclass(frozen=True)
class Profile:
    # config/models.yaml 의 profile 하나
    name: str
    sdk: str # anthropic | openai. 호출 경로.
    model: str
    api_key_env: str
    base_url: Optional[str] = None
    params: dict = field(default_factory=dict)  # 이 프로파일에만 붙는 요청 인자 (thinking 등)

    @classmethod
    def from_config(cls, name: str, config: dict) -> "Profile":
        missing = [k for k in ("sdk", "model", "api_key_env") if not config.get(k)]
        if missing:
            raise LLMConfigError(f"profile '{name}' missing {missing}")
        if config["sdk"] not in SDKS:
            raise LLMConfigError(f"profile '{name}' unknown sdk {config['sdk']!r}")
        return cls(name=name, sdk=config["sdk"], model=config["model"],
                   api_key_env=config["api_key_env"], base_url=config.get("base_url"),
                   params=dict(config.get("params") or {}))

    # 키 값은 예외 메시지에 넣지 않는다
    def read_api_key(self) -> str:
        key = os.getenv(self.api_key_env)
        if not key:
            raise LLMConfigError(f"env {self.api_key_env} not set (profile '{self.name}')")
        return key

# LLM response 1차 wrapper
@dataclass
class LLMResponse:
    text: str
    input_tokens: int # 캐시 제외 입력 토큰량
    cache_read_tokens: int
    cache_write_tokens: int
    output_tokens: int
    model: str
    stop_reason: str
    raw_ref: Optional[str] = None  # on_response hook 이 반환한 로그 참조
    refusal_category: Optional[str] = None  # stop_reason refusal 일 때 stop_details.category (예: cyber)

    @property
    def total_input_tokens(self) -> int:
        return self.input_tokens + self.cache_read_tokens + self.cache_write_tokens


@dataclass
class AgentResult:
    final: LLMResponse
    responses: list[LLMResponse]
    iterations: int
    stop_reason: str              # 마지막 응답의 stop_reason, 또는 "max_iterations"


# Unit: 에이전트 작업 단위 = run_tools() 1회 (대화 1회). 에이전트마다 상속해 자기 필드를 정의 (예: UnitRecon)
# UnitKind: 에이전트 작업 단위의 종류. 에이전트마다 자기 kind Enum 을 정의 (예: UnitKindRecon)

# unit (큐 항목 하나. LLM에서 질문 한 번과 대응되는 단위)
# └ 시도(attempt) 최대 5회. 시도 하나 = 대화 하나 (처음부터 새로 시작)
#     └ iteration 최대 30회. iteration 하나 = LLM API 요청 하나 (응답에 tool_use가 있으면 그 도구들 실행 포함)
@dataclass(frozen=True)
class Unit:
    key: str                      # task_key. task의 이름을 지정하는 필드
    kind: Enum


@dataclass
class UnitResult:
    key: str
    status: str                   # ok | failed
    stop_reason: str
    iterations: int
    error: str = ""
    final_text: str = ""          # 마지막 응답 텍스트. 사람 검토용 (무엇을 했고 무엇을 확인 못 했는지)


# Hacker, Reviewer 대화 1회의 메모리 상태. run_unit이 대화마다 하나씩 만들고 그 대화의 툴들이 클로저로 공유
# write_seq / executed_seq: Hacker submit 은 마지막 쓰기 이후 실행했을 때만 (executed_seq == write_seq)
#   Reviewer 는 쓰기 툴이 없어 write_seq 가 0 으로 남음. executed_seq가 None이 아니면 한 번 이상 실행
# finished: 종료 툴 (submit_poc, give_up, approve, reject) 이 커밋됨. 이후 모든 툴 거부
@dataclass
class SessionStatus:
    hypothesis_id: int
    attempt: int
    attempt_dir: Path
    queue_id: int                         # 이 대화를 시작한 큐 항목 (running)
    write_seq: int = 0
    executed_seq: Optional[int] = None    # 마지막 실행이 시작될 때의 write_seq. 실행 전이면 None
    last_exec_ref: Optional[str] = None   # 마지막 실행의 exec 로그 (run, build 실패면 build)
    finished: bool = False
    exec_actor: str = "hacker"            # 실행 로그 디렉터리 이름 (hacker | review<k>, states/poc_paths)
    exec_seq: int = 0                     # 이 대화의 execute_poc 횟수
    last_build_ok: bool = False           # 마지막 실행의 build 가 exit 0 (Hacker submit 의 base 이미지 등록 조건)


# before_call(node, task_key) -> None
# on_response(node, task_key, raw: dict, resp: LLMResponse, wall: float) -> Optional[str]
BeforeCall = Callable[[str, str], None]
OnResponse = Callable[[str, str, dict, LLMResponse, float], Optional[str]]


class LLMClient:
    # 호출자는 node 이름만. routing 이 profile 고름
    profiles: dict[str, Profile] = {}
    routing: dict[str, str] = {}
    before_call: Optional[BeforeCall] = None
    on_response: Optional[OnResponse] = None

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("LLMClient is a non-instance class")

    @classmethod
    def init(cls, yaml_path: Path, before_call: Optional[BeforeCall] = None, on_response: Optional[OnResponse] = None) -> type["LLMClient"]:
        path = Path(yaml_path)
        if not path.is_file():
            raise LLMConfigError(f"config not found: {path}")
        config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        profiles = {n: Profile.from_config(n, c) for n, c in (config.get("profiles") or {}).items()}
        if not profiles:
            raise LLMConfigError("no profiles")
        routing = dict(config.get("routing") or {})
        bad = {n: p for n, p in routing.items() if p not in profiles}
        if bad:
            raise LLMConfigError(f"routing points to unknown profiles: {bad}")
        cls.profiles, cls.routing = profiles, routing
        cls.before_call, cls.on_response = before_call, on_response
        return cls

    @classmethod
    def get_profile(cls, node: str) -> Profile:
        name = cls.routing.get(node, node)
        if name not in cls.profiles:
            raise LLMConfigError(f"no profile for node '{node}' (profiles={sorted(cls.profiles)})")
        return cls.profiles[name]

    # 요청 공통 인자. system 이 비면 생략
    @staticmethod
    def _build_kwargs(profile: Profile, system: str, max_tokens: int) -> dict:
        kw = {"model": profile.model, "max_tokens": max_tokens, **profile.params}
        if system:
            kw["system"] = system
        return kw

    @classmethod
    def _make_client(cls, profile: Profile) -> anthropic.Anthropic:
        if profile.sdk != "anthropic":
            raise LLMConfigError(f"{profile.sdk} sdk path not implemented (profile '{profile.name}')")
        return anthropic.Anthropic(api_key=profile.read_api_key(), base_url=profile.base_url,
                                   timeout=REQUEST_TIMEOUT, max_retries=MAX_RETRIES)

    @classmethod
    def _make_async_client(cls, profile: Profile) -> anthropic.AsyncAnthropic:
        if profile.sdk != "anthropic":
            raise LLMConfigError(f"{profile.sdk} sdk path not implemented (profile '{profile.name}')")
        return anthropic.AsyncAnthropic(api_key=profile.read_api_key(), base_url=profile.base_url,
                                        timeout=REQUEST_TIMEOUT, max_retries=MAX_RETRIES)

    # 응답 1개 처리: 정규화 -> on_response hook
    @classmethod
    def _record(cls, node: str, task_key: str, message: Any, wall: float) -> LLMResponse:
        u = message.usage
        resp = LLMResponse(
            text="".join(b.text for b in message.content if b.type == "text"),
            input_tokens=u.input_tokens,
            cache_read_tokens=u.cache_read_input_tokens or 0,
            cache_write_tokens=u.cache_creation_input_tokens or 0,
            output_tokens=u.output_tokens,
            model=message.model,
            stop_reason=message.stop_reason or "",
        )
        if resp.stop_reason == REFUSAL:
            resp.refusal_category = getattr(getattr(message, "stop_details", None), "category", None)
        if cls.on_response is not None:
            resp.raw_ref = cls.on_response(node, task_key, message.model_dump(mode="json"), resp, wall)
        return resp

    # 툴 없이 1회 호출
    # 테스트용. 영구 오류로 인한 제외 기능 없음 주의
    @classmethod
    def call(cls, *, node: str, task_key: str, system: str, messages: list[dict], max_tokens: int = 16000) -> LLMResponse:
        profile = cls.get_profile(node)
        client = cls._make_client(profile)
        if cls.before_call is not None:
            cls.before_call(node, task_key)
        started = time.monotonic()
        try:
            message = client.beta.messages.create(
                messages=messages, **cls._build_kwargs(profile, system, max_tokens))
        except anthropic.APIError as exc:
            raise ProviderError(_redact(exc)) from None
        return cls._record(node, task_key, message, time.monotonic() - started)

    # tool_runner 루프. 응답마다 hook. pause_turn 이면 이어서 재시작
    # 한 번의 대화를 여러 번의 API 호출로 나누어 수행.
    @classmethod
    def run_tools(cls, *, node: str, task_key: str, system: str, messages: list[dict], tools: list, max_tokens: int = 16000, max_iterations: int = 30) -> AgentResult:
        token = CURRENT_TASK_KEY.set(task_key)
        try:
            profile = cls.get_profile(node)
            client = cls._make_client(profile)
            history = list(messages)
            responses: list[LLMResponse] = []
            while True:
                # 복사본 전달. history 는 아래에서 계속 늘어나므로 runner 의 요청 인자와 공유하면 안 된다
                runner = client.beta.messages.tool_runner(
                    messages=list(history), tools=tools, **cls._build_kwargs(profile, system, max_tokens))
                last = None
                it = iter(runner)
                while True:
                    # 다음 next() 가 API 요청을 하는 경우 (첫 요청 또는 직전 tool_use) 에만 상한, 예산 검사
                    if last is None or last.stop_reason == "tool_use":
                        if responses and len(responses) >= max_iterations:
                            return AgentResult(responses[-1], responses, len(responses), "max_iterations")
                        if cls.before_call is not None:
                            cls.before_call(node, task_key)
                    started = time.monotonic()
                    try:
                        message = next(it)
                    except StopIteration:
                        break
                    except anthropic.APIError as exc:
                        raise _make_provider_error(_redact(exc), responses, getattr(exc, "status_code", None)) from None
                    except MALFORMED_RESPONSE_ERRORS as exc:
                        raise _make_provider_error(f"malformed provider response: {type(exc).__name__}", responses) from None
                    last = cls._record(node, task_key, message, time.monotonic() - started)
                    responses.append(last)
                    # runner 는 내부 이력을 노출하지 않으므로 pause_turn 재시작용으로 따로 유지
                    history.append({"role": "assistant", "content": message.content})
                    tool_response = runner.generate_tool_call_response()
                    if tool_response is not None:
                        history.append(tool_response)
                if last is None:
                    raise _make_provider_error("tool runner returned no message", responses)
                if last.stop_reason != "pause_turn":
                    return AgentResult(last, responses, len(responses), last.stop_reason)
        finally:
            CURRENT_TASK_KEY.reset(token)

    # run_tools 의 비동기 버전. 루프와 반환값은 run_tools 와 동일. 툴은 BetaAsyncFunctionTool 이어야
    @classmethod
    async def run_tools_async(cls, *, node: str, task_key: str, system: str, messages: list[dict], tools: list, max_tokens: int = 16000, max_iterations: int = 30) -> AgentResult:
        token = CURRENT_TASK_KEY.set(task_key)
        try:
            profile = cls.get_profile(node)
            history = list(messages)
            responses: list[LLMResponse] = []
            async with cls._make_async_client(profile) as client:
                while True:
                    runner = client.beta.messages.tool_runner(
                        messages=list(history), tools=tools, **cls._build_kwargs(profile, system, max_tokens))
                    last = None
                    # 중간에 빠져나가면 (max_iterations, 오류, 취소) runner 의 generator 를 직접 닫는다
                    # 닫지 않으면 asyncio.run 종료 시 정리되면서 "error occurred during closing of asynchronous generator" 를 낸다
                    # SDK 에 공개 close 가 없어 _iterator 사용 (anthropic==1.11.0, llm_test RunnerCloseTest)
                    try:
                        while True:
                            if last is None or last.stop_reason == "tool_use":
                                if responses and len(responses) >= max_iterations:
                                    return AgentResult(responses[-1], responses, len(responses), "max_iterations")
                                if cls.before_call is not None:
                                    cls.before_call(node, task_key)
                            started = time.monotonic()
                            try:
                                message = await anext(runner)
                            except StopAsyncIteration:
                                break
                            except anthropic.APIError as exc:
                                raise _make_provider_error(_redact(exc), responses, getattr(exc, "status_code", None)) from None
                            except MALFORMED_RESPONSE_ERRORS as exc:
                                raise _make_provider_error(f"malformed provider response: {type(exc).__name__}", responses) from None
                            last = cls._record(node, task_key, message, time.monotonic() - started)
                            responses.append(last)
                            history.append({"role": "assistant", "content": message.content})
                            tool_response = await runner.generate_tool_call_response()
                            if tool_response is not None:
                                history.append(tool_response)
                    finally:
                        await runner._iterator.aclose()
                    if last is None:
                        raise _make_provider_error("tool runner returned no message", responses)
                    if last.stop_reason != "pause_turn":
                        return AgentResult(last, responses, len(responses), last.stop_reason)
        finally:
            CURRENT_TASK_KEY.reset(token)
