# CodeQL 실행부. DB 생성부터 csv/sarif 산출까지
# 산출물 이름은 db_build.parse_codeql() 가 읽는 고정 이름
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, Optional

import yaml

from jaa.states.misc.error import DetailedError

# 언어별 쿼리 pack: PACK_ROOT/<언어>/qlpack.yml. 디렉터리 이름이 codeql --language 값
PACK_ROOT = Path(__file__).resolve().parent
# 언어 자동 판별에 세는 확장자
LANGUAGE_SUFFIXES = {"python": (".py",),
                     "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")}
# 판별에서 늘 빼는 디렉터리 이름 (의존성, VCS)
DETECT_SKIP_DIRS = {".git", "node_modules"}
# 2위 언어 파일 수가 1위의 이 비율 이상이면 판별하지 않는다 (romm, indico 처럼 프론트엔드가 있는 저장소)
DETECT_MAX_SECOND_RATIO = 0.1
TABLE_QUERIES = ["functions", "calls", "entrypoints", "sinkable", "defense"]
OUTPUTS = [f"{q}.csv" for q in TABLE_QUERIES] + ["taintpaths.sarif"]
# alert 당 SARIF 에 기록할 경로 상한. 작으면 경로가 잘린다
DEFAULT_MAX_PATHS = 1000
STDERR_TAIL = 20
# --exclude-dir, --exclude-file 을 담는 code scanning 설정 파일. database create 가 paths-ignore 로 추출에서 제외
CODESCANNING_CONFIG = "codescanning-config.yml"
# 산출물을 만든 언어 한 줄. 없으면 언어 분리 전 산출물이라 python
LANGUAGE_FILE = "language"
# --routes-query 로 받은 route 모델 사본. 없으면 pack 의 기본 Routes.qll 로 만든 산출물
ROUTES_FILE = "routes.qll"
# --taintpaths-query 로 받은 taint 경로 쿼리 사본. 없으면 pack 의 기본 taintpaths.ql 로 만든 산출물
TAINTPATHS_FILE = "taintpaths.ql"
# --routes-query, --taintpaths-query 를 쓸 때 pack 을 복사해 두는 out_dir 하위 디렉터리
PACK_COPY_DIR = "pack"


class CodeQLError(DetailedError):
    default_message = "CodeQL command failed"


def _run(cmd: list[str], log: Path) -> None:
    with log.open("w", encoding="utf-8") as f:
        proc = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-STDERR_TAIL:]
        raise CodeQLError(" ".join(cmd), f"exit={proc.returncode}", "\n".join(tail))


# 경로 정규화는 StaticInitializer.is_excluded 와 같은 규칙 (역슬래시, 앞의 ./, 앞뒤 / 제거). 빈 값은 버린다
def normalize_exclude(exclude: tuple[str, ...]) -> list[str]:
    paths = [d.replace("\\", "/").removeprefix("./").strip("/") for d in exclude]
    return [d for d in paths if d]


# --exclude-file 패턴 정규화: 역슬래시, 앞의 ./ 와 / 제거. 빈 값은 버린다
def normalize_exclude_glob(globs: tuple[str, ...]) -> list[str]:
    pats = [g.replace("\\", "/").removeprefix("./").lstrip("/") for g in globs]
    return [g for g in pats if g]


# glob 하나를 정규식으로. CodeQL paths-ignore 와 같은 의미 (2026-11-12 javascript, python 추출로 확인):
# 소스 루트 기준, * 는 경로 구성요소 하나 안, **/ 는 0 단계 이상의 디렉터리, 끝의 /** 와 ** 는 그 아래 전부.
# ? [ ] 등 다른 글자는 와일드카드가 아니라 글자 그대로 (CodeQL 도 a/x?.ts 로 a/x1.ts 를 빼지 않았다)
def _glob_regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


# path (소스 루트 기준) 또는 그 상위 디렉터리가 패턴 중 하나에 맞는지. 디렉터리에 맞는 패턴은 그 아래 전부를 뺀다
def match_exclude_glob(path: str, globs: tuple[str, ...]) -> bool:
    parts = path.replace("\\", "/").removeprefix("./").strip("/").split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(_glob_regex(g).fullmatch(pre) for g in normalize_exclude_glob(globs) for pre in prefixes)


# paths-ignore 설정 파일을 out_dir 에 쓴다 (디렉터리, glob 순). 둘 다 비면 쓰지 않고 None
def write_codescanning_config(out_dir: Path, exclude: tuple[str, ...],
                              exclude_glob: tuple[str, ...] = ()) -> Optional[Path]:
    paths = normalize_exclude(exclude) + normalize_exclude_glob(exclude_glob)
    if not paths:
        return None
    cfg = out_dir / CODESCANNING_CONFIG
    cfg.write_text(yaml.safe_dump({"paths-ignore": paths}), encoding="utf-8")
    return cfg


# out_dir 산출물을 만들 때 쓴 paths-ignore. 설정 파일이 없으면 제외 없이 만든 것
def read_codescanning_exclude(out_dir: Path) -> set[str]:
    cfg = out_dir / CODESCANNING_CONFIG
    if not cfg.is_file():
        return set()
    return set((yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}).get("paths-ignore", []))


# 쿼리 pack 이 있는 언어
def available_languages() -> list[str]:
    return sorted(d.name for d in PACK_ROOT.iterdir() if (d / "qlpack.yml").is_file())


# 대상의 코드 파일을 언어별로 세어 가장 많은 언어. exclude 디렉터리, exclude_glob 에 맞는 경로, DETECT_SKIP_DIRS 는 뺀다
# 코드 파일이 없거나 2위가 1위의 DETECT_MAX_SECOND_RATIO 이상이거나 그 언어의 pack 이 없으면 ValueError
def detect_language(target: Path, exclude: tuple[str, ...] = (), exclude_glob: tuple[str, ...] = ()) -> str:
    skip = [tuple(d.split("/")) for d in normalize_exclude(exclude)]
    counts = dict.fromkeys(LANGUAGE_SUFFIXES, 0)
    for f in target.rglob("*"):
        rel = f.relative_to(target).parts
        if (not f.is_file() or DETECT_SKIP_DIRS.intersection(rel[:-1])
                or any(rel[:len(s)] == s for s in skip) or match_exclude_glob("/".join(rel), exclude_glob)):
            continue
        for lang, suffixes in LANGUAGE_SUFFIXES.items():
            if f.suffix in suffixes:
                counts[lang] += 1
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    summary = ", ".join(f"{lang} {n}" for lang, n in ranked)
    if ranked[0][1] == 0:
        raise ValueError("no source files to detect the language from; pass --language")
    if ranked[1][1] >= ranked[0][1] * DETECT_MAX_SECOND_RATIO:
        raise ValueError(f"source files of several languages ({summary}); pass --language")
    if ranked[0][0] not in available_languages():
        raise ValueError(f"no CodeQL pack for detected language {ranked[0][0]} ({summary})")
    return ranked[0][0]


# out_dir 산출물을 만든 언어
def read_codeql_language(out_dir: Path) -> str:
    f = out_dir / LANGUAGE_FILE
    return f.read_text(encoding="utf-8").strip() if f.is_file() else "python"


# out_dir 산출물을 만든 route 모델 내용. 기본 Routes.qll 로 만들었으면 None
def read_codeql_routes(out_dir: Path) -> Optional[str]:
    f = out_dir / ROUTES_FILE
    return f.read_text(encoding="utf-8") if f.is_file() else None


# out_dir 산출물을 만든 taint 경로 쿼리 내용. 기본 taintpaths.ql 로 만들었으면 None
def read_codeql_taintpaths(out_dir: Path) -> Optional[str]:
    f = out_dir / TAINTPATHS_FILE
    return f.read_text(encoding="utf-8") if f.is_file() else None


# 쿼리를 돌릴 pack. routes, taintpaths 가 둘 다 없으면 원본 pack 그대로
# 하나라도 있으면 pack 을 out_dir/pack 에 복사한다. routes: Routes.qll 을 그 파일로 바꾸고, 원래 Routes.qll 은
# DefaultRoutes.qll 로 남긴다 (routes 파일이 import DefaultRoutes 로 기본 모델을 확장할 수 있게)
# taintpaths: taintpaths.ql 을 그 파일로 바꾼다 (pack 의 Sinkable, Routes 를 import 할 수 있게)
def prepare_pack(language: str, out_dir: Path, routes: Optional[Path] = None,
                 taintpaths: Optional[Path] = None) -> Path:
    pack = PACK_ROOT / language
    (out_dir / ROUTES_FILE).unlink(missing_ok=True)
    (out_dir / TAINTPATHS_FILE).unlink(missing_ok=True)
    if routes is None and taintpaths is None:
        return pack
    copy = out_dir / PACK_COPY_DIR
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(pack, copy)
    if routes is not None:
        (copy / "Routes.qll").rename(copy / "DefaultRoutes.qll")
        shutil.copyfile(routes, copy / "Routes.qll")
        shutil.copyfile(routes, out_dir / ROUTES_FILE)
    if taintpaths is not None:
        shutil.copyfile(taintpaths, copy / "taintpaths.ql")
        shutil.copyfile(taintpaths, out_dir / TAINTPATHS_FILE)
    return copy


def run_codeql(target: Path, out_dir: Path, language: str, ram: Optional[int] = None, threads: int = 8,
               max_paths: int = DEFAULT_MAX_PATHS, exclude: tuple[str, ...] = (),
               progress: Optional[Callable[[str], None]] = None, routes: Optional[Path] = None,
               exclude_glob: tuple[str, ...] = (), taintpaths: Optional[Path] = None) -> Path:
    n_queries = len(TABLE_QUERIES) + 1   # 표 쿼리 + taintpaths

    def step(text: str) -> None:
        if progress is not None:
            progress(text)
    logs = out_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    pack = prepare_pack(language, out_dir, routes, taintpaths)
    db = out_dir / "db"
    ram_opt = [f"--ram={ram}"] if ram is not None else []
    threads_opt = [f"--threads={threads}"]
    cfg = write_codescanning_config(out_dir, exclude, exclude_glob)
    cfg_opt = [f"--codescanning-config={cfg}"] if cfg is not None else []

    step("installing query pack")
    _run(["codeql", "pack", "install", str(pack)], logs / "pack_install.log")
    step("creating database")
    _run(["codeql", "database", "create", str(db), f"--language={language}",
          f"--source-root={target}", "--overwrite", *cfg_opt, *ram_opt, *threads_opt], logs / "database_create.log")

    for i, q in enumerate(TABLE_QUERIES):
        step(f"queries {i}/{n_queries}")
        bqrs = out_dir / f"{q}.bqrs"
        _run(["codeql", "query", "run", "-d", str(db), "-o", str(bqrs), *ram_opt, *threads_opt,
              str(pack / f"{q}.ql")], logs / f"{q}.log")
        _run(["codeql", "bqrs", "decode", "--format=csv", "-o", str(out_dir / f"{q}.csv"),
              str(bqrs)], logs / f"{q}_decode.log")

    step(f"queries {n_queries - 1}/{n_queries}")
    sarif = out_dir / "taintpaths.sarif"
    _run(["codeql", "database", "analyze", str(db), str(pack / "taintpaths.ql"),
          "--format=sarif-latest", f"--output={sarif}", f"--max-paths={max_paths}",
          "--rerun", *ram_opt, *threads_opt], logs / "taintpaths.log")

    (out_dir / LANGUAGE_FILE).write_text(language + "\n", encoding="utf-8")

    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0].get("results", [])
    capped = sum(1 for r in results if len(r.get("codeFlows", [])) >= max_paths)
    if capped:
        print(f"warning: {capped}/{len(results)} taint alerts hit --max-paths={max_paths}."
              " paths may be truncated, raise --max-paths", file=sys.stderr)
    return out_dir
