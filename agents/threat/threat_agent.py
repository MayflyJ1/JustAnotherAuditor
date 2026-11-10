# Threat 에이전트. 프로젝트 위협 모델 (공격자 위치, 자산, 경계, 범위 밖 패턴) 을 threat_* 테이블에 기록
# 단위 = 프로젝트 하나 = 대화 1회 (threat:project). map 다음, recon 앞
# 입력: 보안 정책 문서, 대상의 문서, 설정 파일 목록, 운영자가 준 공개 advisory 파일 (--advisories)
# 운영자 문서 (대상 밖 정책 문서, advisory 파일) 는 run_dir/threat_inputs/ 에 사본을 두고 그 디렉터리만 읽는 툴로 준다
import re
import shutil
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from anthropic.lib.tools import ToolError

from agents.tools import MAX_FILE_BYTES, READ_TOOLS_ASYNC, LoggedAsyncTool, _grep_files, _read_lines, load_lines
from states.db.db import LiteConnector
from states.llm.client import FATAL_STATUS, REFUSAL, LLMClient, ProviderError, Unit, UnitResult, describe_refusal
from states.logstore import LogStore
from states.security_policy import SecurityPolicy, format_policy_section
from states.static_init import StaticInitializer
from states.threat_model import write_threat_model_md

KEY_FORMAT = re.compile(r"[a-z][a-z0-9_]{1,39}")
IMPACT_FORMAT = re.compile(r"C:[NLH]/I:[NLH]/A:[NLH]")
EVIDENCE_REF = re.compile(r"([^\s,;()`'\"]+):(\d+)")
AV_VALUES = ("N", "A", "L", "P")
PR_VALUES = ("N", "L", "H")
DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc")
CONFIG_NAMES = re.compile(r"(dockerfile|compose|\.ini$|\.cfg$|\.conf$|\.toml$|\.ya?ml$|settings|config|deploy"
                          r"|nginx|uwsgi|gunicorn|systemd|\.service$)", re.IGNORECASE)
SECURITY_NAMES = re.compile(r"(auth|security|permission|access|acl|protect|session|token|csrf|sandbox|policy)",
                            re.IGNORECASE)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
LIST_MAX = 300   # 단위 입력의 파일 목록 상한 (종류별)


class UnitKindThreat(Enum):
    PROJECT = "project"


@dataclass(frozen=True)
class UnitThreat(Unit):
    pass


# 대상 파일 목록 (상대 경로). 숨김, 의존성, 빌드 디렉터리와 exclude 제외
def list_target_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.startswith(".") and part not in (".github",) for part in rel.parts[:-1]):
            continue
        if p.is_file() and not StaticInitializer.is_excluded(rel.as_posix()):
            out.append(rel.as_posix())
    return out


class ThreatAgent:
    NODE = "threat_agent"
    PROMPT = Path(__file__).resolve().parent / "prompts" / "threat_prompt.v1.md"
    MAX_ITERATIONS = 40
    MAX_TOKENS = 16000
    inputs_dir: Path | None = None   # run_dir/threat_inputs. 운영자 문서 사본

    def __init__(self, *a, **kw) -> None:
        raise RuntimeError("ThreatAgent is a non-instance class")

    # 운영자 문서 사본: 대상 밖 정책 문서 (html 이면 전처리 텍스트) 와 advisory 파일. 반환: 사본 이름 목록
    @classmethod
    def copy_operator_inputs(cls) -> list[str]:
        target = StaticInitializer.target_path.resolve()
        d = StaticInitializer.run_dir / "threat_inputs"
        d.mkdir(parents=True, exist_ok=True)
        cls.inputs_dir = d
        names = []
        for s in SecurityPolicy.sources:
            if not s.path.is_relative_to(target):
                name = s.path.name + (".txt" if s.is_html else "")
                (d / name).write_text(s.text, encoding="utf-8")
                names.append(name)
        if StaticInitializer.advisories_path is not None:
            name = StaticInitializer.advisories_path.name
            shutil.copyfile(StaticInitializer.advisories_path, d / name)
            names.append(name)
        return sorted(names)

    # evidence 의 path:line 이 모두 대상 파일 또는 운영자 문서 사본의 실제 줄이어야 한다. 하나 이상
    @classmethod
    def check_evidence(cls, evidence: str) -> None:
        refs = EVIDENCE_REF.findall(evidence)
        if not refs:
            raise ToolError("evidence needs at least one path:line from a file you read")
        roots = [StaticInitializer.target_path.resolve()] + ([cls.inputs_dir.resolve()] if cls.inputs_dir else [])
        for path, line in refs:
            p = next((c for r in roots if (c := (r / path).resolve()).is_relative_to(r) and c.is_file()), None)
            if p is None:
                raise ToolError(f"evidence {path}:{line}: no such file in the target or the operator documents")
            if not 1 <= int(line) <= len(load_lines(p)):
                raise ToolError(f"evidence {path}:{line}: line out of range")

    @staticmethod
    def check_key(key: str) -> None:
        if not KEY_FORMAT.fullmatch(key):
            raise ToolError(f"key must match {KEY_FORMAT.pattern}, got {key!r}")

    @staticmethod
    def check_text(**fields: str) -> None:
        for name, value in fields.items():
            if not value.strip():
                raise ToolError(f"{name} is empty")

    @staticmethod
    def count_recorded() -> dict[str, int]:
        return {t: LiteConnector.scalar(f"SELECT COUNT(*) FROM threat_{t}")
                for t in ("attacker", "asset", "boundary", "out_of_scope")}

    @classmethod
    def format_counts(cls) -> str:
        return ", ".join(f"{k} {v}" for k, v in cls.count_recorded().items())

    @classmethod
    def build_tools(cls, operator_docs: list[str]) -> list:

        async def record_attacker(key: str, descr: str, av: str, pr: str, evidence: str) -> str:
            """Record an attacker position: who can send input to the project and with which privileges. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "unauth_network", "registered_user".
                descr: Who this attacker is, how input reaches the project, and which accounts or roles the attacker has.
                av: CVSS 3.1 attack vector of this position: N, A, L or P.
                pr: CVSS 3.1 privileges required of this position: N, L or H.
                evidence: path:line locations (target files or operator documents) that support this entry.
            """
            cls.check_key(key)
            cls.check_text(descr=descr)
            if av not in AV_VALUES or pr not in PR_VALUES:
                raise ToolError(f"av must be one of {AV_VALUES} and pr one of {PR_VALUES}")
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_attacker (key, descr, av, pr, evidence) "
                                  "VALUES (?, ?, ?, ?, ?)", (key, descr.strip(), av, pr, evidence.strip()))
            return f"attacker {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_asset(key: str, descr: str, impact: str, evidence: str) -> str:
            """Record an asset: something whose compromise matters to the project's users or operators. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "host_code_execution", "unpublished_papers".
                descr: What the asset is and who owns it.
                impact: The highest CVSS 3.1 impact if this asset is compromised, as "C:x/I:x/A:x" with x in N, L, H.
                evidence: path:line locations (target files or operator documents) that support this entry.
            """
            cls.check_key(key)
            cls.check_text(descr=descr)
            if not IMPACT_FORMAT.fullmatch(impact):
                raise ToolError(f'impact must look like "C:H/I:L/A:N", got {impact!r}')
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_asset (key, descr, impact, evidence) "
                                  "VALUES (?, ?, ?, ?)", (key, descr.strip(), impact, evidence.strip()))
            return f"asset {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_boundary(key: str, attacker_key: str, asset_key: str, descr: str, access_paths: str,
                                  evidence: str) -> str:
            """Record a security boundary the project defends: an attacker position that must not reach an asset, and the mechanism meant to stop it. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "event_protection".
                attacker_key: Key of a recorded attacker position.
                asset_key: Key of a recorded asset.
                descr: What must not happen, which mechanism enforces it (with locations), and how the project rated past breaches of it if the advisories show that.
                access_paths: Every way input from this attacker position can reach the asset that you found: endpoints or route groups, integrations, uploaded or fetched files, background tasks, each with a location. Later stages check each of them, so list the less obvious ones too.
                evidence: path:line locations (target files or operator documents) that support this entry.
            """
            cls.check_key(key)
            cls.check_text(descr=descr, access_paths=access_paths)
            if not LiteConnector.scalar("SELECT COUNT(*) FROM threat_attacker WHERE key = ?", (attacker_key,)):
                raise ToolError(f"unknown attacker_key {attacker_key!r}; record it with record_attacker first")
            if not LiteConnector.scalar("SELECT COUNT(*) FROM threat_asset WHERE key = ?", (asset_key,)):
                raise ToolError(f"unknown asset_key {asset_key!r}; record it with record_asset first")
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_boundary (key, attacker_key, asset_key, descr, "
                                  "access_paths, evidence) VALUES (?, ?, ?, ?, ?, ?)",
                                  (key, attacker_key, asset_key, descr.strip(), access_paths.strip(), evidence.strip()))
            return f"boundary {key} recorded. Recorded so far: {cls.format_counts()}"

        async def record_out_of_scope(key: str, pattern: str, quote: str, evidence: str) -> str:
            """Record a kind of finding the project does not treat as a vulnerability, or a deployment assumption that findings must respect. Calling it again with the same key replaces the entry.

            Args:
                key: Short snake_case name, e.g. "trusted_admin_actions".
                pattern: The kind of finding, concretely enough to match a hypothesis against it.
                quote: The project's own words that say so, quoted exactly.
                evidence: path:line locations of the quote.
            """
            cls.check_key(key)
            cls.check_text(pattern=pattern, quote=quote)
            cls.check_evidence(evidence)
            LiteConnector.execute("INSERT OR REPLACE INTO threat_out_of_scope (key, pattern, quote, evidence) "
                                  "VALUES (?, ?, ?, ?)", (key, pattern.strip(), quote.strip(), evidence.strip()))
            return f"out-of-scope pattern {key} recorded. Recorded so far: {cls.format_counts()}"

        tools = READ_TOOLS_ASYNC + [LoggedAsyncTool(f) for f in (record_attacker, record_asset, record_boundary,
                                                                 record_out_of_scope)]
        if operator_docs:
            root = cls.inputs_dir.resolve()

            def resolve(path: str) -> Path:
                p = (root / path).resolve()
                if not p.is_relative_to(root):
                    raise ToolError(f"path outside the operator documents: {path}")
                return p

            async def read_operator_document(path: str, start: int = 1, end: int = 200) -> str:
                """Read lines of an operator document listed in the user message. Output lines are prefixed with their line number.

                Args:
                    path: Document name as listed in the user message.
                    start: First line to read (1-based, inclusive).
                    end: Last line to read (inclusive). At most 400 lines per call.
                """
                return _read_lines(resolve(path), path, start, end)

            async def grep_operator_documents(pattern: str, path_glob: str = "*") -> str:
                """Search the operator documents with a Python regular expression. Returns name:line: text for each match.

                Args:
                    pattern: Python regular expression, matched per line.
                    path_glob: Glob selecting documents, e.g. "advisories.json".
                """
                return _grep_files(root, (root,), pattern, path_glob, MAX_FILE_BYTES)

            tools += [LoggedAsyncTool(read_operator_document), LoggedAsyncTool(grep_operator_documents)]
        return tools

    @classmethod
    def summarize(cls, operator_docs: list[str]) -> str:
        target = StaticInitializer.target_path
        files = list_target_files(target)
        docs = [f for f in files if f.lower().endswith(DOC_SUFFIXES)]
        config = [f for f in files if CONFIG_NAMES.search(Path(f).name) and f not in docs]
        security = [f for f in files if SECURITY_NAMES.search(f) and f not in docs and f not in config]

        def listing(title: str, items: list[str]) -> str:
            more = f"\n[{len(items)} files, showing first {LIST_MAX}; use list_dir and grep for the rest]" \
                if len(items) > LIST_MAX else ""
            return f"## {title} ({len(items)})\n" + ("\n".join(items[:LIST_MAX]) or "(none)") + more

        sizes = [f"- {n} ({(cls.inputs_dir / n).stat().st_size} bytes)" for n in operator_docs]
        return "\n\n".join([
            f"# Threat unit threat:project\nTarget: {target.name} ({len(files)} files)",
            format_policy_section(target),
            "## Operator documents (read with read_operator_document and grep_operator_documents; cite as name:line)\n"
            + ("\n".join(sizes) if sizes else "(none)"),
            listing("Documentation files", docs),
            listing("Configuration and deployment files", config),
            listing("Files whose path suggests authentication, authorization or sandboxing", security),
        ])

    # 성공 = 공격자 위치, 자산, 경계가 하나 이상. 끝나면 threat_model.md. FATAL_STATUS 는 로그 후 raise
    @classmethod
    async def run_async(cls) -> list[UnitResult]:
        unit = UnitThreat("threat:project", UnitKindThreat.PROJECT)
        docs = cls.copy_operator_inputs()
        try:
            r = await LLMClient.run_tools_async(
                node=cls.NODE, task_key=unit.key, system=cls.PROMPT.read_text(encoding="utf-8"),
                messages=[{"role": "user", "content": cls.summarize(docs)}], tools=cls.build_tools(docs),
                max_tokens=cls.MAX_TOKENS, max_iterations=cls.MAX_ITERATIONS)
        except ProviderError as exc:
            result = UnitResult(unit.key, "failed", "provider_error", exc.iterations, str(exc))
            LogStore.put(asdict(result), kind="threat_unit")
            if exc.status in FATAL_STATUS:
                raise
            return [result]
        counts = cls.count_recorded()
        missing = [k for k in ("attacker", "asset", "boundary") if not counts[k]]
        error = "; ".join(x for x in (describe_refusal(r) if r.stop_reason == REFUSAL else "",
                                      f"nothing recorded for: {', '.join(missing)}" if missing else "") if x)
        result = UnitResult(unit.key, "failed" if missing else "ok", r.stop_reason, r.iterations, error, r.final.text)
        write_threat_model_md(StaticInitializer.run_dir / "threat_model.md")
        LogStore.put(asdict(result), kind="threat_unit")
        return [result]
