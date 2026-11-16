# 공격면 영역 (area 테이블). Detective 조사 단위가 맡을 범위. 기록하는 쪽은 recon 영역 배정 (source='recon') 과
# detective 계획 세션 (source='detective'). 등록 툴과 빈틈 계산 (DetectiveSession.gap_finder) 을 여기 둔다
# 빈틈 기준은 출처마다 다르다: recon 은 지도 (영역에 들지 않은 entrypoint, sink 파일), detective 는 지도를 쓰지 않으므로
# 파일 시스템 (영역에 들지 않은 코드 파일)
from collections import Counter
from pathlib import PurePosixPath

from anthropic.lib.tools import ToolError

from jaa.agents.tools import LoggedAsyncTool
from jaa.states.db.db import LiteConnector
from jaa.states.db.tbl_area import TblArea
from jaa.states.static_init import StaticInitializer

AREA_SOURCES = ("recon", "detective")
CODE_SUFFIXES = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".go", ".java", ".kt",
                 ".rb", ".php", ".rs", ".cs", ".swift", ".scala", ".ex", ".exs", ".lua", ".sh")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", "vendor"}
GAP_DIR_DEPTH = 2    # 코드 파일 빈틈을 묶는 디렉터리 깊이
GAP_MAX = 40         # 빈틈 목록 상한 (종류별)


def split_lines(text: str) -> list[str]:
    return [x for x in (t.strip() for t in text.splitlines()) if x]


# path 가 영역 경로 (파일 또는 디렉터리) 중 하나에 들어가는지. 경로 구성요소 단위 앞부분 일치
def is_covered(path: str, area_paths: list[str]) -> bool:
    p = PurePosixPath(path)
    return any(p == PurePosixPath(a) or PurePosixPath(a) in p.parents for a in area_paths)


def select_area_paths(source: str) -> list[str]:
    return [p for (paths,) in LiteConnector.query("SELECT paths FROM area WHERE source = ?", (source,))
            for p in split_lines(paths)]


# 대상 저장소의 코드 파일 (상대 경로). 숨김, 의존성, 빌드 디렉터리와 --exclude-dir, --exclude-file 제외
def list_code_files() -> list[str]:
    root = StaticInitializer.target_path.resolve()
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts[:-1]):
            continue
        if p.suffix.lower() in CODE_SUFFIXES and p.is_file() and not StaticInitializer.is_excluded(rel.as_posix()):
            out.append(rel.as_posix())
    return out


def _summarize_dirs(files: list[str], what: str) -> list[str]:
    by_dir = Counter(str(PurePosixPath(*PurePosixPath(f).parts[:GAP_DIR_DEPTH])) if len(PurePosixPath(f).parts) >
                     GAP_DIR_DEPTH else str(PurePosixPath(f).parent) for f in files)
    lines = [f"{d}: {n} {what} in no area" for d, n in by_dir.most_common(GAP_MAX)]
    if len(by_dir) > GAP_MAX:
        lines.append(f"[{len(by_dir)} directories, showing the {GAP_MAX} with most]")
    return lines


# recon 영역 배정의 빈틈: 어느 recon 영역에도 들지 않은 entrypoint (디렉터리별 개수) 와 sink 를 담은 파일
def find_recon_area_gaps() -> list[str]:
    paths = select_area_paths("recon")
    eps = [r["path"] for r in LiteConnector.query(
        "SELECT f.path FROM entrypoints e JOIN files f ON f.id = e.file_id") if not is_covered(r["path"], paths)]
    sinks = sorted({r["path"] for r in LiteConnector.query(
        "SELECT DISTINCT f.path FROM sinkable s JOIN files f ON f.id = s.file_id") if not is_covered(r["path"], paths)})
    return _summarize_dirs(eps, "entrypoints") + _summarize_dirs(sinks, "files with sinks")


# detective 계획 세션의 빈틈 (지도 없이): 어느 detective 영역에도 들지 않은 코드 파일
def find_detective_area_gaps() -> list[str]:
    paths = select_area_paths("detective")
    return _summarize_dirs([f for f in list_code_files() if not is_covered(f, paths)], "code files")


# 영역 경로: 대상 안의 기존 파일이나 디렉터리, --exclude-dir, --exclude-file 밖. 정규화한 상대 경로 목록
def check_area_paths(paths: list[str]) -> list[str]:
    root = StaticInitializer.target_path.resolve()
    out = []
    for raw in paths:
        rel = raw.strip().strip("/").removeprefix("./")
        if not rel:
            raise ToolError("empty path in paths")
        p = (root / rel).resolve()
        if not p.is_relative_to(root) or not p.exists():
            raise ToolError(f"no such file or directory in the target: {raw}")
        if StaticInitializer.is_excluded(rel):
            raise ToolError(f"path is excluded (--exclude-dir or --exclude-file): {raw}")
        out.append(p.relative_to(root).as_posix())
    return sorted(set(out))


# 같은 출처에 같은 이름이 있으면 그 영역을 바꾼다. 반환: area 행
def register_area(source: str, name: str, paths: list[str], entry_kinds: list[str], touch_points: list[str],
                  descr: str) -> TblArea:
    if source not in AREA_SOURCES:
        raise ValueError(f"unknown area source {source!r}")
    if not name.strip() or not descr.strip():
        raise ToolError("name and descr must not be empty")
    kinds = [k.strip() for k in entry_kinds if k.strip()]
    if not kinds:
        raise ToolError("entry_kinds needs at least one kind of input that reaches this area")
    values = ("\n".join(check_area_paths(paths)), "\n".join(kinds),
              "\n".join(t.strip() for t in touch_points if t.strip()), descr.strip())
    old = LiteConnector.query("SELECT id FROM area WHERE source = ? AND name = ?", (source, name.strip()))
    if old:
        row = TblArea(old[0]["id"], name.strip(), source, *values)
        row.upsert()
        return row
    return TblArea.create(name.strip(), source, *values)


# 출처별 등록 툴. 결과에 남은 빈틈 수를 붙인다 (gap_finder 는 DetectiveSession 의 것과 같은 함수)
def build_area_tool(source: str, gap_finder) -> LoggedAsyncTool:

    async def add_area(name: str, paths: list[str], entry_kinds: list[str], touch_points: list[str], descr: str) -> str:
        """Record one attack-surface area: a part of the application that one investigator can audit as a whole. Calling it again with the same name replaces the area.

        Args:
            name: Short name of the area, e.g. "uploads and file processing".
            paths: Files and directories that belong to the area, relative to the repository root.
            entry_kinds: Kinds of input that reach this area, e.g. "HTTP routes /api/saves", "socket events", "scheduled task", "files in scanned libraries", "webhook callbacks".
            touch_points: Places where this area exchanges data or privileges with other areas, each with a location, e.g. "stores uploaded files that the scan task in area 'library scan' reads (backend/handler/scan.py:120)". May be empty.
            descr: What the area does and who can reach it.
        """
        row = register_area(source, name, paths, entry_kinds, touch_points, descr)
        n = LiteConnector.scalar("SELECT COUNT(*) FROM area WHERE source = ?", (source,))
        gaps = gap_finder()
        return (f"area id={row.id} recorded ({len(split_lines(row.paths))} paths). {n} areas so far. "
                + (f"{len(gaps)} gap lines remain; finish_audit lists them." if gaps else "No coverage gaps remain."))

    return LoggedAsyncTool(add_area)


def has_areas(source: str) -> bool:
    return bool(LiteConnector.scalar("SELECT COUNT(*) FROM area WHERE source = ?", (source,)))

