import asyncio
import hashlib
import json
import re
import statistics
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from jaa.agents.dockerfile_parser import derive_base_dockerfile, normalize_dockerfile, read_from_image
from jaa.agents.sandbox import Sandbox
from jaa.states.db.db import LiteConnector
from jaa.states.logstore import LogStore

MAX_BASES = 5                  # 대상당 상한 (failed 제외). 넘으면 등록하지 않는다
TAG_REPO = "autocve-base"      # 태그: autocve-base:<target>-<commit12>-<sha8>
MAX_SHOWN_CHARS = 4_000        # Hacker, Reviewer 입력에 넣는 base Dockerfile, 원본 run.sh 하나의 상한
_PATH_UNSAFE = re.compile(r"[^a-z0-9_.-]+")



# Base image 하나 지칭
@dataclass
class BaseImageEntry:
    sha: str                   # 정규화 Dockerfile 의 sha256 앞 8자. 디렉터리 이름
    tag: str
    status: str                # pending | building | ready | failed
    source: str                # 잘라 온 PoC (hypothesis<h>/attempt<a>/poc)
    from_image: str            # base 의 첫 FROM
    seconds: Optional[float] = None

# Base image들 관리
class BaseImageManager:
    root: Optional[Path] = None                    # run_dir/base. None 이면 기능 꺼짐 (git 이 아닌 대상, 초기화 전)
    target: Optional[Path] = None                  # docker build 의 target 컨텍스트
    tag_prefix: str = ""                           # <target>-<commit12>
    entries: dict[str, BaseImageEntry] = {}             # sha -> entry. 등록 순서 유지
    tasks: set[asyncio.Task] = set()
    lock: Optional[asyncio.Lock] = None            # 등록 판단과 상태 변경 (이벤트 루프 안에서 만든다)

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("BaseImageManager is a non-instance class")

    # git 이 아니면 commit 을 정할 수 없어 끈다 (다른 내용의 대상이 같은 태그를 쓰지 않게)
    @classmethod
    def init(cls, run_dir: Path, target: Path) -> None:
        cls.reset()
        try:
            commit = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"],
                                    capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return
        name = _PATH_UNSAFE.sub("-", target.name.lower()).strip("-.") or "target"
        cls.root, cls.target, cls.tag_prefix = run_dir / "base", target, f"{name[:80]}-{commit[:12]}"
        index = cls.root / "index.json"
        if index.is_file():
            cls.entries = {e["sha"]: BaseImageEntry(**e) for e in json.loads(index.read_text(encoding="utf-8"))}

    @classmethod
    def reset(cls) -> None:
        cls.root = cls.target = None
        cls.tag_prefix = ""
        cls.entries, cls.tasks, cls.lock = {}, set(), None

    @classmethod
    def _save(cls) -> None:
        cls.root.mkdir(parents=True, exist_ok=True)
        (cls.root / "index.json").write_text(
            json.dumps([asdict(e) for e in cls.entries.values()], ensure_ascii=False, indent=1), encoding="utf-8")

    @classmethod
    def is_base_image(cls, image: Optional[str]) -> bool:
        return bool(image) and image.split(":", 1)[0] == TAG_REPO

    @classmethod
    def ready(cls) -> list[BaseImageEntry]:
        return [e for e in cls.entries.values() if e.status == "ready"]

    # 기능이 켜져 있는데 (git 대상) 빌드를 마친 base (ready, failed) 가 아직 없음. orchestrator 의 hacker 동시 실행 제한
    @classmethod
    def is_warming_up(cls) -> bool:
        return cls.root is not None and not any(e.status in ("ready", "failed") for e in cls.entries.values())

    @classmethod
    def find(cls, image: Optional[str]) -> Optional[BaseImageEntry]:
        return next((e for e in cls.entries.values() if e.tag == image), None)

    # submit_poc 직후 (build 성공한 실행만). 등록 여부를 정하고 빌드는 background task. submit 결과에는 영향 없음
    @classmethod
    async def register(cls, dockerfile: Path, source: str) -> Optional[BaseImageEntry]:
        if cls.root is None or not dockerfile.is_file():
            return None
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
        if cls.is_base_image(read_from_image(text)):
            return None
        derived = derive_base_dockerfile(text)
        if derived is None:
            return None
        sha = hashlib.sha256(normalize_dockerfile(derived).encode("utf-8")).hexdigest()[:8]
        cls.lock = cls.lock or asyncio.Lock()
        async with cls.lock:
            if sha in cls.entries:
                return None
            if sum(e.status != "failed" for e in cls.entries.values()) >= MAX_BASES:
                return None
            entry = BaseImageEntry(sha, f"{TAG_REPO}:{cls.tag_prefix}-{sha}", "pending", source, read_from_image(derived))
            (cls.root / sha).mkdir(parents=True, exist_ok=True)
            (cls.root / sha / "Dockerfile").write_text(derived, encoding="utf-8")
            cls.entries[sha] = entry
            cls._save()
        cls._start(entry)
        return entry

    @classmethod
    def _start(cls, entry: BaseImageEntry) -> None:
        task = asyncio.create_task(cls._build(entry))
        cls.tasks.add(task)
        task.add_done_callback(cls.tasks.discard)

    # Sandbox semaphore 한 칸. 실패는 기록만 하고 같은 sha 는 다시 빌드하지 않는다. 취소 (실행 끝) 면 pending 으로 되돌려 resume 이 다시 빌드
    @classmethod
    async def _build(cls, entry: BaseImageEntry) -> None:
        cls.lock = cls.lock or asyncio.Lock()
        async with cls.lock:
            entry.status = "building"
            cls._save()
        try:
            step = await Sandbox.build(cls.root / entry.sha, cls.target, entry.tag, cls.root / entry.sha,
                                       extra={"base_build": entry.tag})
        except asyncio.CancelledError:
            entry.status = "pending"
            cls._save()
            raise
        async with cls.lock:
            entry.status = "ready" if step.exit_code == 0 else "failed"
            entry.seconds = step.seconds
            cls._save()
        LogStore.put({"tag": entry.tag, "status": entry.status, "seconds": step.seconds, "source": entry.source},
                     kind="base_image")

    # 실행 시작 (resume 포함): 끝나지 않은 빌드와, ready 인데 이미지가 없는 것 (docker 에서 지워짐) 을 다시 빌드
    @classmethod
    async def resume_builds(cls) -> None:
        if cls.root is None:
            return
        for entry in list(cls.entries.values()):
            if entry.status in ("pending", "building") or (entry.status == "ready"
                                                            and not await Sandbox.has_image(entry.tag)):
                cls._start(entry)

    # 실행 끝: 진행 중인 빌드를 취소 (기다리지 않음). 이미지는 남김
    @classmethod
    async def cancel_builds(cls) -> None:
        tasks = list(cls.tasks)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # 실행 끝: PoC build 를 첫 FROM 이 base 인지로 나눈 횟수, 중앙값 초 (base 빌드 자체는 뺀다). run_dir/base/usage.json
    @classmethod
    def write_usage(cls) -> Optional[dict]:
        if cls.root is None or LogStore.root is None:
            return None
        groups: dict[str, list[float]] = {"base": [], "other": []}
        for f in sorted(LogStore.root.glob("*_exec.json")):
            e = json.loads(f.read_text(encoding="utf-8"))
            if e.get("step") != "build" or "base_build" in e or e.get("exit_code") is None:
                continue
            groups["base" if cls.is_base_image(e.get("from")) else "other"].append(e["seconds"])
        usage = {k: {"builds": len(v), "median_seconds": statistics.median(v) if v else None}
                 for k, v in groups.items()}
        usage["bases"] = {e.tag: e.status for e in cls.entries.values()}
        cls.root.mkdir(parents=True, exist_ok=True)
        (cls.root / "usage.json").write_text(json.dumps(usage, indent=1), encoding="utf-8")
        return usage

    @staticmethod
    def _clip(text: str) -> str:
        return text if len(text) <= MAX_SHOWN_CHARS else text[:MAX_SHOWN_CHARS] + "\n[... clipped]"

    @classmethod
    def read_dockerfile(cls, entry: BaseImageEntry) -> str:
        return (cls.root / entry.sha / "Dockerfile").read_text(encoding="utf-8")

    # 원본 PoC 의 run.sh (base 를 쓴 PoC 가 대상을 띄우는 방법). 없으면 None
    @classmethod
    def read_source_run_sh(cls, entry: BaseImageEntry) -> Optional[str]:
        f = cls.root.parent / "poc" / entry.source / "run.sh"     # root 는 run_dir/base, PoC 는 run_dir/poc
        return f.read_text(encoding="utf-8", errors="replace") if f.is_file() else None

    # 원본 PoC 의 리뷰 결과 한 줄. success 행이면 승인, failure 행이면 마지막 사유, 둘 다 없으면 리뷰 전
    @staticmethod
    def describe_source_review(source: str) -> str:
        from jaa.states.poc_paths import encode_poc_dir   # poc_paths 가 static_init 을, static_init 이 이 모듈을 import
        key = encode_poc_dir(source)
        if LiteConnector.scalar("SELECT COUNT(*) FROM success WHERE poc_dir = ?", (key,)):
            return "confirmed by review"
        rows = LiteConnector.query("SELECT failure_cause FROM failure WHERE poc_dir = ? ORDER BY id DESC LIMIT 1",
                                   (key,))
        return f"not confirmed: {rows[0]['failure_cause']}" if rows else "not reviewed yet"

    # Hacker 입력. ready 가 없으면 빈 문자열 (섹션 생략)
    # base 마다 Dockerfile 과 원본 PoC 의 run.sh: 대상을 띄우는 절차 (서비스, 환경 변수, 계정) 를 hacker 마다 다시 찾지 않게
    @classmethod
    def format_hacker_section(cls) -> str:
        ready = cls.ready()
        if not ready:
            return ""
        parts = ["## Base images (optional)\n"
                 "These images are already built on this host from earlier proofs of concept on this target: the "
                 "target is copied to /target and its dependencies are installed. Starting your Dockerfile with "
                 "`FROM <tag>` skips that installation; then add only what your proof of concept needs and do not "
                 "install the dependencies again. If none fits (other OS, services or versions), write your own. "
                 "The run.sh of the proof of concept each image came from shows how it started the target "
                 "(services, environment variables, accounts); reuse what fits instead of working it out again."]
        for e in ready:
            part = (f"### {e.tag}\nBuilt from {e.source}/Dockerfile ({cls.describe_source_review(e.source)})\n"
                    f"```dockerfile\n{cls._clip(cls.read_dockerfile(e)).rstrip()}\n```")
            if (run_sh := cls.read_source_run_sh(e)) is not None:
                part += f"\n{e.source}/run.sh\n```bash\n{cls._clip(run_sh).rstrip()}\n```"
            parts.append(part)
        return "\n\n".join(parts)

    # Reviewer 입력. PoC 의 첫 FROM 이 등록된 base 일 때만
    @classmethod
    def format_reviewer_section(cls, dockerfile: Path) -> str:
        if cls.root is None or not dockerfile.is_file():
            return ""
        entry = cls.find(read_from_image(dockerfile.read_text(encoding="utf-8", errors="replace")))
        if entry is None:
            return ""
        return (f"## Base image of this proof of concept ({entry.tag})\n"
                "The Dockerfile starts from this image, built from another submission's Dockerfile. Its settings "
                "are part of this proof of concept's environment.\n"
                f"```dockerfile\n{cls._clip(cls.read_dockerfile(entry)).rstrip()}\n```")
