# CodeQL 실행부. DB 생성부터 csv/sarif 산출까지
# 산출물 이름은 db_build.parse_codeql() 가 읽는 고정 이름
import json
import subprocess
import sys
from pathlib import Path
from typing import Optional

import yaml

from states.misc.error import DetailedError

QUERY_DIR = Path(__file__).resolve().parent
TABLE_QUERIES = ["functions", "calls", "entrypoints", "sinkable", "defense"]
OUTPUTS = [f"{q}.csv" for q in TABLE_QUERIES] + ["taintpaths.sarif"]
# alert 당 SARIF 에 기록할 경로 상한. 작으면 경로가 잘린다
DEFAULT_MAX_PATHS = 1000
STDERR_TAIL = 20
# --exclude 를 담는 code scanning 설정 파일. database create 가 paths-ignore 로 추출에서 제외
CODESCANNING_CONFIG = "codescanning-config.yml"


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


# paths-ignore 설정 파일을 out_dir 에 쓴다. exclude 가 비면 쓰지 않고 None
def write_codescanning_config(out_dir: Path, exclude: tuple[str, ...]) -> Optional[Path]:
    paths = normalize_exclude(exclude)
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


# exclude: target 기준 상대 디렉터리. 추출 단계에서 빼므로 이후 쿼리 결과에도 나오지 않는다
def run_codeql(target: Path, out_dir: Path, ram: Optional[int] = None, max_paths: int = DEFAULT_MAX_PATHS,
               exclude: tuple[str, ...] = ()) -> Path:
    logs = out_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    db = out_dir / "db"
    ram_opt = [f"--ram={ram}"] if ram is not None else []
    cfg = write_codescanning_config(out_dir, exclude)
    cfg_opt = [f"--codescanning-config={cfg}"] if cfg is not None else []

    _run(["codeql", "pack", "install", str(QUERY_DIR)], logs / "pack_install.log")
    _run(["codeql", "database", "create", str(db), "--language=python",
          f"--source-root={target}", "--overwrite", *cfg_opt, *ram_opt], logs / "database_create.log")

    for q in TABLE_QUERIES:
        bqrs = out_dir / f"{q}.bqrs"
        _run(["codeql", "query", "run", "-d", str(db), "-o", str(bqrs), *ram_opt,
              str(QUERY_DIR / f"{q}.ql")], logs / f"{q}.log")
        _run(["codeql", "bqrs", "decode", "--format=csv", "-o", str(out_dir / f"{q}.csv"),
              str(bqrs)], logs / f"{q}_decode.log")

    sarif = out_dir / "taintpaths.sarif"
    _run(["codeql", "database", "analyze", str(db), str(QUERY_DIR / "taintpaths.ql"),
          "--format=sarif-latest", f"--output={sarif}", f"--max-paths={max_paths}",
          "--rerun", *ram_opt], logs / "taintpaths.log")

    results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0].get("results", [])
    capped = sum(1 for r in results if len(r.get("codeFlows", [])) >= max_paths)
    if capped:
        print(f"warning: {capped}/{len(results)} taint alerts hit --max-paths={max_paths}."
              " paths may be truncated, raise --max-paths", file=sys.stderr)
    return out_dir
