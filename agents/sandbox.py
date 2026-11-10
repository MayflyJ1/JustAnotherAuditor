# PoC 실행부. docker build 후 docker run. 
# LLM 개입 x
# 초기화는 StaticInitializer.init_sandbox()
import asyncio
import contextlib
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from agents.dockerfile_parser import read_from_image
from states.logstore import LogStore

SANDBOX_CONCURRENCY = 8        # 동시 execute 기본 상한
# 출력 전문은 로그 파일 (build.log, run.log) 에. 툴 결과에는 일부만
WRAP_CHARS = 4_000             # 로그 파일에 쓸 때 줄 길이 상한. 넘는 줄은 나눠 쓴다 (내용은 그대로, 줄 단위 읽기용)
INLINE_BYTES = 16_000          # 단계 출력이 이 이하이면 툴 결과에 전문
INLINE_BUILD_LINES = 200       # 넘으면: build 실패는 끝 200줄
INLINE_HEAD_TAIL_BYTES = 4_000 #         run 은 앞뒤 4KB. build 성공은 머리줄만
BUILD_TIMEOUT = 1800
RUN_TIMEOUT = 600
MEMORY = "3g"                  # 컨테이너별 상한
CPUS = "2"
IMAGE_PREFIX = "autocve-poc"


@dataclass
class StepResult:
    step: str                  # build | run
    exit_code: Optional[int]   # timeout 이면 None
    timed_out: bool
    output: str                # stdout, stderr 합친 전문
    seconds: float
    log_ref: str               # exec 로그 (명령, exit code, 로그 파일 경로)
    log_path: Path             # 출력 전문 파일


@dataclass
class ExecResult:
    build: StepResult
    run: Optional[StepResult]  # build 실패 시 None


class Sandbox:
    network_none: bool = False                     # --exec-network-none. run 단계만 --network none
    semaphore: Optional[asyncio.Semaphore] = None
    images: set[str] = set()                       # 지우지 못한 태그. execute 가 run 뒤 지우고, 남은 것은 실행 끝에 remove_images

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("Sandbox is a non-instance class")

    # 긴 줄을 WRAP_CHARS 마다 나누는 함수. 줄바꿈만 더하고 문자는 그대로
    @staticmethod
    def wrap_lines(text: str) -> str:
        return "\n".join(line[i:i + WRAP_CHARS] if line else ""
                         for line in text.split("\n") for i in range(0, max(len(line), 1), WRAP_CHARS))

    # cli 사전 검사용. docker 가 없거나 daemon 이 꺼져 있으면 False
    @staticmethod
    def is_docker_running() -> bool:
        try:
            return subprocess.run(["docker", "info"], capture_output=True).returncode == 0
        except FileNotFoundError:
            return False

    # 툴 반환용. Hacker, Reviewer 의 execute_poc 가 공유. shown_dir: 그 대화의 poc 읽기 툴로 쓰는 로그 디렉터리 경로
    # 단계별 머리줄 (상태, 초, 크기, 줄 수, 로그 경로) + INLINE_* 기준의 본문
    @classmethod
    def format_result(cls, result: ExecResult, shown_dir: str) -> str:
        parts = []
        for step in (result.build, result.run):
            if step is None:
                parts.append("run: skipped (build failed)")
                continue
            state = "timed out" if step.timed_out else f"exit {step.exit_code}"
            data = step.output.encode("utf-8")
            lines = step.output.splitlines()
            head = (f"{step.step}: {state} ({step.seconds}s), {len(data)} bytes, {len(lines)} lines, "
                    f"log {shown_dir}/{step.step}.log")
            if len(data) <= INLINE_BYTES:
                body = step.output
            elif step.step == "build" and (step.timed_out or step.exit_code != 0):
                body = f"[last {INLINE_BUILD_LINES} of {len(lines)} lines]\n" + "\n".join(lines[-INLINE_BUILD_LINES:])
            elif step.step == "build":
                body = "[build output not shown; read the log if needed]"
            else:
                n = INLINE_HEAD_TAIL_BYTES
                body = (data[:n].decode("utf-8", errors="ignore")
                        + f"\n[{len(data) - 2 * n} bytes not shown; full output in the log]\n"
                        + data[-n:].decode("utf-8", errors="ignore"))
            parts.append(f"{head}\n{body}")
        return "\n".join(parts)

    # client 를 죽여도 컨테이너는 남으므로 docker rm -f
    @staticmethod
    async def _remove_container(container: str) -> None:
        rm = await asyncio.create_subprocess_exec("docker", "rm", "-f", container,
                                                  stdout=asyncio.subprocess.DEVNULL,
                                                  stderr=asyncio.subprocess.DEVNULL)
        await rm.wait()

    # run 종료 후 (성공, 실패, timeout, 취소) 바로 삭제
    @classmethod
    async def _remove_image(cls, tag: str) -> None:
        rm = await asyncio.create_subprocess_exec("docker", "image", "rm", "-f", tag,
                                                  stdout=asyncio.subprocess.DEVNULL,
                                                  stderr=asyncio.subprocess.DEVNULL)
        await rm.wait()
        cls.images.discard(tag)

    # timeout 이나 취소 (FATAL_STATUS 로 TaskGroup 이 worker 를 취소, Ctrl-C) 면 프로세스 kill, run 은 컨테이너도 삭제
    @classmethod
    async def _run_step(cls, step: str, cmd: list[str], timeout: int, log_dir: Path,
                        container: Optional[str] = None, extra: Optional[dict] = None) -> StepResult:
        started = time.monotonic()
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT)
        timed_out = False
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except TimeoutError:
            timed_out = True
            proc.kill()
            await proc.wait()
            out = b""
            if container is not None:
                await cls._remove_container(container)
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
            if container is not None:
                await cls._remove_container(container)
            raise
        output = cls.wrap_lines((out or b"").decode("utf-8", errors="replace"))
        exit_code = None if timed_out else proc.returncode
        seconds = round(time.monotonic() - started, 1)
        log_path = log_dir / f"{step}.log"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path.write_text(output, encoding="utf-8")
        ref = LogStore.put({"step": step, "cmd": cmd, "exit_code": exit_code, "timed_out": timed_out,
                            "seconds": seconds, "log_path": str(log_path), **(extra or {})}, kind="exec")
        return StepResult(step, exit_code, timed_out, output, seconds, ref, log_path)

    # poc_dir 를 빌드 컨텍스트로, target 은 이름 붙은 컨텍스트 (Dockerfile: COPY --from=target)로 넘기는 함수
    # 실행 명령은 Dockerfile 의 CMD. 호스트 볼륨 마운트, --privileged 없음. 출력 전문은 log_dir 의 build.log, run.log
    # exec 로그의 from: Dockerfile 첫 FROM (base 이미지 사용 여부 측정용, agents/base_image)
    @classmethod
    async def execute(cls, poc_dir: Path, target: Path, tag: str, log_dir: Path) -> ExecResult:
        if cls.semaphore is None:
            raise RuntimeError("Sandbox is not initialized")
        dockerfile = poc_dir / "Dockerfile"

        if dockerfile.is_file():
            value = read_from_image(dockerfile.read_text(encoding="utf-8", errors="replace"))
        else:
            value = None
        extra = {"from": value}
        
        async with cls.semaphore:
            build = await cls._run_step("build", [
                "docker", "build", "--progress=plain", "-t", tag,
                "--build-context", f"target={target}", str(poc_dir)], BUILD_TIMEOUT, log_dir, extra=extra)
            if build.exit_code != 0:
                return ExecResult(build, None)
            cls.images.add(tag)
            net = ["--network", "none"] if cls.network_none else []
            try:
                run = await cls._run_step("run", [
                    "docker", "run", "--rm", "--name", tag, "--memory", MEMORY, "--cpus", CPUS, *net, tag],
                    RUN_TIMEOUT, log_dir, container=tag, extra=extra)
            finally:
                await cls._remove_image(tag)
        return ExecResult(build, run)

    # base 이미지 빌드 (run 없음). 남겨 두는 이미지라 images 에 넣지 않는다. semaphore 한 칸
    @classmethod
    async def build(cls, context: Path, target: Path, tag: str, log_dir: Path,
                    extra: Optional[dict] = None) -> StepResult:
        if cls.semaphore is None:
            raise RuntimeError("Sandbox is not initialized")
        async with cls.semaphore:
            return await cls._run_step("build", [
                "docker", "build", "--progress=plain", "-t", tag,
                "--build-context", f"target={target}", str(context)], BUILD_TIMEOUT, log_dir, extra=extra)

    @staticmethod
    async def has_image(tag: str) -> bool:
        proc = await asyncio.create_subprocess_exec("docker", "image", "inspect", tag,
                                                    stdout=asyncio.subprocess.DEVNULL,
                                                    stderr=asyncio.subprocess.DEVNULL)
        return await proc.wait() == 0

    # 실행 끝에 한꺼번에 삭제 함수. 없는 이미지는 무시
    @classmethod
    async def remove_images(cls) -> None:
        if not cls.images:
            return
        proc = await asyncio.create_subprocess_exec("docker", "image", "rm", "-f", *sorted(cls.images),
                                                    stdout=asyncio.subprocess.DEVNULL,
                                                    stderr=asyncio.subprocess.DEVNULL)
        await proc.wait()
        cls.images = set()
