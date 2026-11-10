# Detective 에이전트. 지도 없이 코드를 직접 읽는 긴 대화로 조사하고 (identifier, auditor 와 같은 층위), 부품을 이어 체인을 만든다
# 이 파일의 지금 범위: 계획 세션 (--area-source detective). 대상 저장소를 읽고 공격면 영역을 area 테이블에 source='detective' 로
# 툴: 읽기 (read_file, grep, list_dir. 지도를 쓰지 않으므로 query_map 은 없다), add_area, finish_audit
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path, PurePosixPath

from agents.detective.area_tools import build_area_tool, find_detective_area_gaps, list_code_files
from agents.detective.detective_session import DetectiveKind, DetectiveSession, build_finish_tool
from agents.tools import READ_TOOLS_ASYNC
from states.llm.client import FATAL_STATUS, REFUSAL, LLMClient, ProviderError, UnitResult, describe_refusal
from states.logstore import LogStore
from states.static_init import StaticInitializer

PLAN_DIR_DEPTH = 2       # 계획 세션 입력의 디렉터리 묶음 깊이
PLAN_LIST_MAX = 300      # 계획 세션 입력의 목록 상한
DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc")


class DetectiveAgent:
    NODE = "detective"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "detective_prompt.v1.md"
    PLAN_MAX_ITERATIONS = 40
    MAX_TOKENS = 16000

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("DetectiveAgent is a non-instance class")

    # 지도를 쓰지 않는 읽기 툴
    @staticmethod
    def build_read_tools() -> list:
        return [t for t in READ_TOOLS_ASYNC if t.name != "query_map"]

    # 계획 세션 입력: 디렉터리별 코드 파일 수와 확장자, 최상위 항목, 문서 파일. 지도는 쓰지 않는다
    @classmethod
    def summarize_plan(cls) -> str:
        root = StaticInitializer.target_path.resolve()
        files = list_code_files()
        dirs: dict[str, Counter] = defaultdict(Counter)
        for f in files:
            parts = PurePosixPath(f).parts
            d = str(PurePosixPath(*parts[:PLAN_DIR_DEPTH])) if len(parts) > PLAN_DIR_DEPTH else str(PurePosixPath(f).parent)
            dirs[d][PurePosixPath(f).suffix] += 1
        dir_lines = ["directory\tcode files\tby suffix"] + [
            f"{d}\t{sum(c.values())}\t{', '.join(f'{s} {n}' for s, n in c.most_common())}"
            for d, c in sorted(dirs.items())[:PLAN_LIST_MAX]]
        top = sorted(p.name + ("/" if p.is_dir() else "") for p in root.iterdir() if not p.name.startswith("."))
        docs = [p.relative_to(root).as_posix() for p in sorted(root.rglob("*"))
                if p.suffix.lower() in DOC_SUFFIXES and p.is_file() and len(p.relative_to(root).parts) <= 3
                and not any(x.startswith(".") or x == "node_modules" for x in p.relative_to(root).parts[:-1])]
        return "\n\n".join([
            f"# Detective planning session\nTarget: {root.name}\n"
            f"Excluded directories: {', '.join(StaticInitializer.exclude) or '(none)'}",
            "## Top level\n" + "\n".join(top),
            f"## Code files by directory ({len(files)} files)\n" + "\n".join(dir_lines),
            f"## Documentation files ({len(docs)})\n" + ("\n".join(docs[:PLAN_LIST_MAX]) or "(none)"),
        ])

    # 계획 세션 1회. 성공 = end_turn 이고 finish_audit 이 받아들여짐. 감사 상태는 detective_session 로그로
    # FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_plan_async(cls) -> UnitResult:
        key = "detective:plan"
        session = DetectiveSession(DetectiveKind.AREA, key, gap_finder=find_detective_area_gaps)
        tools = (cls.build_read_tools() + [build_area_tool("detective", find_detective_area_gaps)]
                 + [t for t in build_finish_tool(session) if t.name == "finish_audit"])
        try:
            r = await LLMClient.run_tools_async(node=cls.NODE, task_key=key,
                                                system=cls.PROMPT.read_text(encoding="utf-8"),
                                                messages=[{"role": "user", "content": cls.summarize_plan()}],
                                                tools=tools, max_tokens=cls.MAX_TOKENS,
                                                max_iterations=cls.PLAN_MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(session.to_record(), kind="detective_session")
            LogStore.put(asdict(result), kind="detective_unit")
            if exc.status in FATAL_STATUS:
                raise
            return result
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      "" if session.finished else "ended without finish_audit") if x)
        status = "ok" if r.stop_reason == "end_turn" and session.finished else "failed"
        result = UnitResult(key, status, r.stop_reason, r.iterations, error, r.final.text)
        LogStore.put(session.to_record(), kind="detective_session")
        LogStore.put(asdict(result), kind="detective_unit")
        return result
