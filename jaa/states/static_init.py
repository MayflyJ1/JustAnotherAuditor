# 전역 변수/클래스 초기화
# 프로그램 진입점에서 체크리스트처럼 쓰기
# 새 전역 컴포넌트가 생기면 여기에 init_xxx, done(), reset() 항목을 함께 추가
# 모든 전역 컴포넌트 여기서 관리하도록. 예외는 파일 하나에서만 사용하는 전역 변수
import asyncio
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dotenv import find_dotenv, load_dotenv

from jaa.agents.recon.codeql.run import (LANGUAGE_FILE, OUTPUTS, match_exclude_glob, normalize_exclude, normalize_exclude_glob,
                                     read_codeql_language, read_codeql_routes, read_codeql_taintpaths,
                                     read_codescanning_exclude)
import jaa.agents.sandbox as sdbx
from jaa.agents.base_image import BaseImageManager
from jaa.agents.sandbox import Sandbox
from jaa.states.db.db import LiteConnector
from jaa.states.llm.budget import BudgetLedger
from jaa.states.llm.client import LLMClient, LLMConfigError, LLMResponse
from jaa.states.logstore import LogStore
from jaa.states.console import Console
from jaa.states.misc.error import DetailedError
from jaa.states.security_policy import SecurityPolicy, discover_policy_files, read_policy


# require() 에서 초기화 안 된 컴포넌트 요청 시
class NotInitializedError(DetailedError):
    default_message = "Needed component for initialization not priorly initialized"


# init_xxx() 실패 시
class InitializeFailedError(DetailedError):
    default_message = "Initialization failed"


# LLMClient hook: 호출 전 예산 검사
def _before_call(node: str, task_key: str) -> None:
    BudgetLedger.check(node, task_key)


# LLMClient hook: 응답마다 raw 로그 적재 후 예산 기록. 로그 참조를 반환
# 동시에 도는 대화를 구분하도록 응답 원문 최상위에 node, task_key 를 더한다
def _on_response(node: str, task_key: str, raw: dict, resp: LLMResponse, wall: float) -> str:
    ref = LogStore.put({"node": node, "task_key": task_key, **raw}, kind="llm")
    Console.add_usage(resp)                     # cli 최종 요약의 토큰 합계
    # BudgetLedger.spend(resp, node, task_key, wall, ref)
    return ref


SKILLS_DIR = Path(__file__).resolve().parents[1] / "skills"


class StaticInitializer:
    # cli 에서 받아쓰는 값
    target_path: Optional[Path] = None
    db_path: Optional[Path] = None
    reuse_codeql: bool = False
    exclude: tuple[str, ...] = ()   # --exclude-dir. target 기준 상대 디렉터리. codeql 추출 (paths-ignore) 과 recon 쓰기 툴에서 제외
    exclude_glob: tuple[str, ...] = ()   # --exclude-file. target 기준 glob 패턴. exclude 와 같은 곳에서 제외
    models_path: Optional[Path] = None
    env_file: Optional[Path] = None   # --env-file. None 이면 현재 디렉터리에서 위로 .env 를 찾는다
    language: Optional[str] = None    # --language 또는 자동 판별. codeql pack, reuse 산출물 선택
    routes_path: Optional[Path] = None   # --routes. None 이면 pack 의 기본 Routes.qll. reuse 산출물 선택에도 쓴다
    taintpaths_path: Optional[Path] = None   # --taintpaths-query. None 이면 pack 의 기본 taintpaths.ql. reuse 선택에도 쓴다
    exec_network_none: bool = False   # --exec-network-none. PoC run 단계 네트워크 차단
    docker_concurrency: Optional[int] = None   # --docker-concurrency. None 이면 sandbox.SANDBOX_CONCURRENCY
    security_policy_paths: tuple[Path, ...] = ()   # --security-policy (반복). 비면 대상에서 탐색
    report_lang: str = "English"      # --report-lang. 자유 문자열 그대로 Reporter 단위 입력에
    # skill 지식 베이스. skill 없음 비교 실행은 빈 디렉터리로 바꾼다
    skills_path: Path = SKILLS_DIR
    skills: list = []                 # agents.skills.Skill

    # results/<target 이름>/<UTC>/{codeql,logs,poc}/
    # results/<target 이름> 이 out_root. <UTC> 까지가 run_dir. 같은 초에 겹치면 <UTC>_2, <UTC>_3
    # reuse 면 codeql_currdir 는 이전 run 의 codeql (새 run 에는 codeql 이 없다)
    out_root: Optional[Path] = None
    run_dir: Optional[Path] = None
    codeql_currdir: Optional[Path] = None
    log_currdir: Optional[Path] = None
    poc_currdir: Optional[Path] = None

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError(
            "StaticInitializer is a non-instance class")

    @classmethod
    def init_all(cls) -> None:
        cls.init_target()
        # 정책 문서 경로 오류도 빈 run_dir 을 남기지 않도록 run_dir 보다 먼저 읽는다. 사본은 run_dir 뒤
        cls.init_policy()
        cls.init_skills()
        # codeql 확인이 실패하면 빈 sqlite 파일, 빈 run_dir 을 만들지 않도록 db, run_dir 보다 먼저
        cls.init_codeql()
        cls.init_run_dir()
        # db 기본 경로가 run_dir/map.sqlite 라 run_dir 뒤
        cls.init_storage()
        cls.init_policy_copy()
        cls.init_logstore()
        cls.init_poc()
        cls.init_llm()
        cls.init_db()
        cls.init_sandbox()
        cls.init_base_image()

    @classmethod
    def init_target(cls) -> None:
        if cls.target_path is None:
            raise InitializeFailedError("target_path")
        p = Path(cls.target_path).resolve()
        if not p.is_dir():
            raise InitializeFailedError(f"target is not a directory({p})")
        cls.target_path = p

    # 보안 정책 문서. 옵션이 있으면 그 파일들 (없거나 파일이 아니면 실패), 없으면 대상에서 탐색. 항상 읽는다 (Lv2 생략 여부와 무관)
    @classmethod
    def init_policy(cls) -> None:
        if cls.target_path is None:
            raise InitializeFailedError("target_path")
        if cls.security_policy_paths:
            for p in cls.security_policy_paths:
                if not Path(p).is_file():
                    raise InitializeFailedError(f"security policy is not a file({p})")
            paths = [Path(p) for p in cls.security_policy_paths]
        else:
            paths = discover_policy_files(cls.target_path)
        SecurityPolicy.sources = [read_policy(p) for p in paths]

    # run_dir/policy/ 에 판정에 쓴 문서 사본
    @classmethod
    def init_policy_copy(cls) -> None:
        if cls.run_dir is None:
            raise InitializeFailedError("run_dir")
        SecurityPolicy.save(cls.run_dir / "policy")

    # 경로와 상위 디렉터리만. 실제 테이블은 build_db(). --db 가 없으면 run_dir/map.sqlite (실행마다 결과로 남는다)
    @classmethod
    def init_storage(cls) -> None:
        if cls.db_path is None:
            if cls.run_dir is None:
                raise InitializeFailedError("db_path")
            cls.db_path = cls.run_dir / "map.sqlite"
        p = Path(cls.db_path).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        cls.db_path = p

    # 연결 시 빈 sqlite 파일이 생성
    @classmethod
    def init_db(cls) -> None:
        if cls.db_path is None:
            raise InitializeFailedError("db_path")
        LiteConnector.init(cls.db_path)

    # 이전 스키마의 db 를 지금 스키마에 맞춤 (--resume, --report-only). db_build 가 이 모듈을 import 해서 지연 import
    @classmethod
    def init_schema_upgrade(cls) -> None:
        from jaa.states.db.db_build import upgrade_schema
        upgrade_schema()

    # 새 실행: codeql 실행 가능 여부만 확인. 디렉터리는 init_run_dir 에서 run_dir/codeql
    # reuse: out_root/*/codeql 중 지금 실행과 같은 조건으로 만든 가장 최근 디렉터리 사용
    # 조건: 산출물이 모두 존재, paths-ignore가 exclude 와 같음, 언어가 같음, route 모델이 같음
    @classmethod
    def init_codeql(cls) -> None:
        if cls.out_root is None:
            raise InitializeFailedError("out_root")
        root = Path(cls.out_root).resolve()
        if cls.reuse_codeql:
            exclude = set(normalize_exclude(cls.exclude)) | set(normalize_exclude_glob(cls.exclude_glob))
            routes = cls.routes_path.read_text(encoding="utf-8") if cls.routes_path else None
            taintpaths = cls.taintpaths_path.read_text(encoding="utf-8") if cls.taintpaths_path else None
            runs = sorted((d for d in root.glob("*/codeql")
                           if d.is_dir() and all((d / o).is_file() for o in OUTPUTS)
                           and read_codescanning_exclude(d) == exclude
                           and read_codeql_language(d) == cls.language
                           and read_codeql_routes(d) == routes
                           and read_codeql_taintpaths(d) == taintpaths), key=lambda d: d.parent.name)
            if not runs:
                raise InitializeFailedError(f"no reusable codeql output in {root} with exclude {sorted(exclude)},"
                                            f" language {cls.language}, routes {cls.routes_path or 'default'}"
                                            f" and taintpaths {cls.taintpaths_path or 'default'}")
            cls.codeql_currdir = runs[-1]
        elif shutil.which("codeql") is None:
            raise InitializeFailedError("codeql not found in PATH")
        elif cls.language == "javascript" and shutil.which("node") is None:
            raise InitializeFailedError("node not found in PATH (codeql needs it to extract TypeScript)")
        cls.out_root = root

    # out_root/<UTC>/ 생성. 새 codeql 실행이면 run_dir/codeql 도. 언어는 run_dir/language (--resume, --report-only 가 읽음)
    @classmethod
    def init_run_dir(cls) -> None:
        if cls.out_root is None:
            raise InitializeFailedError("out_root")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run, n = cls.out_root / stamp, 1
        while True:
            try:
                run.mkdir(parents=True, exist_ok=False)
                break
            except FileExistsError:
                n += 1
                run = cls.out_root / f"{stamp}_{n}"
        cls.run_dir = run
        if cls.language is not None:
            (run / LANGUAGE_FILE).write_text(cls.language + "\n", encoding="utf-8")
        if not cls.reuse_codeql:
            cls.codeql_currdir = run / "codeql"
            cls.codeql_currdir.mkdir()

    # --report-only RUN_DIR: 지난 실행의 db (RUN_DIR/map.sqlite) 와 poc 로 Reporter 만
    # codeql, 새 run_dir, sandbox 없음. 정책은 같은 규칙으로 다시 읽고 사본 (RUN_DIR/policy) 은 건드리지 않는다
    # 로그는 RUN_DIR/logs_report_<UTC>/ (기존 logs/ 의 순번 이름과 겹치지 않고 원래 로그를 보존)
    @classmethod
    def init_report_only(cls, run_dir: Path) -> None:
        run = Path(run_dir).resolve()
        if not (run / "map.sqlite").is_file():
            raise InitializeFailedError(f"no map.sqlite in {run}")
        cls.init_target()
        cls.init_policy()
        cls.run_dir = run
        cls.language = read_codeql_language(run)   # 언어 파일이 없는 이전 실행은 python
        cls.poc_currdir = run / "poc"
        cls.db_path = run / "map.sqlite"
        cls.init_side_logstore(run, "logs_report")
        cls.init_llm()
        cls.init_db()
        cls.init_schema_upgrade()

    # --resume RUN_DIR: FATAL_STATUS 로 멈춘 실행의 db (RUN_DIR/map.sqlite) 와 poc 로 Lv2 부터 다시
    # codeql, 새 run_dir 없음. 정책은 같은 규칙으로 다시 읽고 사본 (RUN_DIR/policy) 은 그대로. 로그는 RUN_DIR/logs_resume_<UTC>/
    @classmethod
    def init_resume(cls, run_dir: Path) -> None:
        run = Path(run_dir).resolve()
        if not (run / "map.sqlite").is_file():
            raise InitializeFailedError(f"no map.sqlite in {run}")
        cls.init_target()
        cls.init_policy()
        cls.init_skills()
        cls.run_dir = run
        cls.language = read_codeql_language(run)   # 언어 파일이 없는 이전 실행은 python
        cls.poc_currdir = run / "poc"
        cls.db_path = run / "map.sqlite"
        cls.init_side_logstore(run, "logs_resume")
        cls.init_llm()
        cls.init_db()
        cls.init_schema_upgrade()
        cls.init_sandbox()
        cls.init_base_image()

    # 지난 실행에 다시 붙을 때의 로그 디렉터리 RUN_DIR/<prefix>_<UTC>[_n]/ (기존 logs/ 의 순번 이름과 겹치지 않고 원래 로그를 보존)
    @classmethod
    def init_side_logstore(cls, run: Path, prefix: str) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        logs, n = run / f"{prefix}_{stamp}", 1
        while logs.exists():
            n += 1
            logs = run / f"{prefix}_{stamp}_{n}"
        cls.log_currdir = logs
        LogStore.init(logs)

    # run_dir/logs/
    @classmethod
    def init_logstore(cls) -> None:
        if cls.run_dir is None:
            raise InitializeFailedError("run_dir")
        cls.log_currdir = cls.run_dir / "logs"
        LogStore.init(cls.log_currdir)

    # run_dir/poc. 경로만 정하고 디렉터리는 첫 attempt 할당 때 생긴다
    @classmethod
    def init_poc(cls) -> None:
        if cls.run_dir is None:
            raise InitializeFailedError("run_dir")
        cls.poc_currdir = cls.run_dir / "poc"

    # .env 로드, 예산, LLM 하네스. hook 은 LogStore, LiteConnector 를 쓰지만 호출 시점에만 사용
    # 잘못된 skill 이 빈 run_dir 을 남기지 않도록 run_dir 보다 먼저
    @classmethod
    def init_skills(cls) -> None:
        from jaa.agents.skills import load_skills   # agents.tools 가 이 모듈을 import 하므로 여기서
        try:
            cls.skills = load_skills(cls.skills_path)
        except ValueError as e:
            raise InitializeFailedError(str(e)) from None

    # 설정 오류를 sqlite 생성 전에 잡도록 db 보다 먼저
    @classmethod
    def init_llm(cls) -> None:
        if cls.models_path is None:
            raise InitializeFailedError("models_path")
        p = Path(cls.models_path).resolve()
        if not p.is_file():
            raise InitializeFailedError(f"models config not found({p})")
        if cls.env_file is not None:
            env = Path(cls.env_file).resolve()
            if not env.is_file():
                raise InitializeFailedError(f"env file not found({env})")
            load_dotenv(env)
        else:
            load_dotenv(find_dotenv(usecwd=True))   # 현재 디렉터리에서 위로 찾는다 (설치하면 패키지 위치는 site-packages)
        try:
            # BudgetLedger.init(p)
            LLMClient.init(p, on_response=_on_response)
        except (LLMConfigError, KeyError) as e:
            raise InitializeFailedError(f"models config({p}): {e}") from None
        cls.models_path = p

    # path 가 exclude 디렉터리 아래이거나 exclude_glob 패턴에 맞는지 (상위 디렉터리가 맞아도 제외)
    # 디렉터리는 경로 구성요소 단위 앞부분 일치 (test 는 test/a.py 만, tests/a.py 는 아님)
    @classmethod
    def is_excluded(cls, path: str) -> bool:
        p = path.replace("\\", "/").removeprefix("./")
        for d in cls.exclude:
            d = d.replace("\\", "/").removeprefix("./").strip("/")
            if d and (p == d or p.startswith(d + "/")):
                return True
        return match_exclude_glob(p, cls.exclude_glob)

    # docker 확인은 안함. Hacker 배선 시 추가. semaphore 는 이벤트 루프 밖에서 만들어도 됨
    @classmethod
    def init_sandbox(cls) -> None:
        Sandbox.network_none = cls.exec_network_none
        Sandbox.semaphore = asyncio.Semaphore(cls.docker_concurrency or sdbx.SANDBOX_CONCURRENCY)
        Sandbox.images = set()

    # run_dir/base/ (agents/base_image). resume 이면 index.json 을 다시 읽음. 빌드는 orchestrator 가 루프 안에서
    @classmethod
    def init_base_image(cls) -> None:
        if cls.run_dir is None or cls.target_path is None:
            raise InitializeFailedError("run_dir")
        BaseImageManager.init(cls.run_dir, cls.target_path)

    # 초기화 상태 확인
    @classmethod
    def is_finished(cls) -> dict[str, bool]:
        return {
            "target": cls.target_path is not None and cls.target_path.is_dir(),
            "storage": cls.db_path is not None and cls.db_path.parent.is_dir(),
            "db": LiteConnector.conn is not None,
            "logstore": LogStore.root is not None,
            "run_dir": cls.run_dir is not None and cls.run_dir.is_dir(),
            "codeql": cls.codeql_currdir is not None and cls.codeql_currdir.is_dir(),
            "poc": cls.poc_currdir is not None,
            "llm": bool(LLMClient.profiles),
            "sandbox": Sandbox.semaphore is not None,
        }

    # 나중에 전역 컴포넌트 필요할 때 확인용 메서드
    @classmethod
    def require(cls, *names: str) -> None:
        state = cls.is_finished()
        unknown = [n for n in names if n not in state]
        if unknown:
            raise NotInitializedError(f"Unknown element: {unknown}")
        missing = [n for n in names if not state[n]]
        if missing:
            raise NotInitializedError(f"Not initialized: {missing}")

    # 종료 시 cleanup 용
    @classmethod
    def shutdown(cls) -> None:
        LiteConnector.close()

    # reset for test
    @classmethod
    def reset(cls) -> None:
        LiteConnector.close()
        LiteConnector.path = None
        cls.target_path = cls.db_path = None
        cls.out_root = cls.run_dir = cls.codeql_currdir = cls.poc_currdir = None
        LogStore.root = None
        LogStore.seq = 0
        cls.log_currdir = None
        cls.reuse_codeql = False
        cls.exclude = ()
        cls.exclude_glob = ()
        cls.language = None
        cls.routes_path = None
        cls.taintpaths_path = None
        cls.exec_network_none = False
        cls.docker_concurrency = None
        cls.security_policy_paths = ()
        cls.report_lang = "English"
        cls.skills_path, cls.skills = SKILLS_DIR, []
        SecurityPolicy.sources = []
        Sandbox.network_none, Sandbox.semaphore, Sandbox.images = False, None, set()
        BaseImageManager.reset()
        LLMClient.profiles, LLMClient.routing = {}, {}
        LLMClient.before_call = LLMClient.on_response = None
        # BudgetLedger.per_task_tokens, BudgetLedger.price_table = {}, {}
        cls.models_path = None
        cls.env_file = None
