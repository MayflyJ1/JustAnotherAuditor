# skill 지식 베이스. skills/<이름>/SKILL.md (frontmatter name, description, agents) + references/
# 목차는 시스템 프롬프트 끝에 (prompt cache), 본문과 문서는 read_skill / grep_skill 로. 읽기는 그 에이전트에 연결된 skill 디렉터리만
from dataclasses import dataclass
from pathlib import Path

import yaml
from anthropic.lib.tools import ToolError

from jaa.agents.tools import MAX_FILE_BYTES, LoggedAsyncTool, _grep_files, _read_lines

SKILL_FILE = "SKILL.md"
KNOWN_NODES = ("recon_agent", "auditor_agent", "identifier", "detective", "hacker", "reviewer", "reporter")


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    agents: tuple[str, ...]
    files: tuple[str, ...]      # skill 디렉터리 기준 상대 경로, 정렬


def _parse_frontmatter(text: str) -> dict:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---" or "---" not in (l.strip() for l in lines[1:]):
        raise ValueError("no frontmatter")
    end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    try:
        meta = yaml.safe_load("\n".join(lines[1:end]))
    except yaml.YAMLError as e:
        raise ValueError(f"invalid frontmatter: {e}") from None
    if not isinstance(meta, dict):
        raise ValueError("frontmatter is not a mapping")
    return meta


def _load_skill(d: Path) -> Skill:
    md = d / SKILL_FILE
    if not md.is_file():
        raise ValueError(f"no {SKILL_FILE}")
    meta = _parse_frontmatter(md.read_text(encoding="utf-8"))
    if meta.get("name") != d.name:
        raise ValueError(f"name {meta.get('name')!r} differs from directory")
    description = meta.get("description")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("empty description")
    agents = meta.get("agents")
    if not isinstance(agents, list) or not agents:
        raise ValueError("agents must be a non-empty list")
    unknown = [a for a in agents if a not in KNOWN_NODES]
    if unknown:
        raise ValueError(f"unknown agents {unknown}")
    files = sorted(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file())
    return Skill(d.name, description.strip(), tuple(agents), tuple(files))


# 잘못된 skill 은 ValueError (메시지에 디렉터리 이름). 시작 시점에 잡는다 (StaticInitializer.init_skills)
def load_skills(root: Path) -> list[Skill]:
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"skills directory not found({root})")
    skills = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        try:
            skills.append(_load_skill(d))
        except ValueError as e:
            raise ValueError(f"skill {d.name}: {e}") from None
    return skills


def _select(skills: list[Skill], node: str) -> list[Skill]:
    return [s for s in skills if node in s.agents]


# 연결된 skill 이 없으면 "" (시스템 프롬프트 불변)
def format_skill_catalog(skills: list[Skill], node: str) -> str:
    mine = _select(skills, node)
    if not mine:
        return ""
    out = ["## Skills",
           "Reference notes you can read with read_skill and grep_skill. They suggest where to look and what to compare; "
           "they are never evidence. Cite only the target's code and execution results.",
           ""]
    for s in mine:
        out.append(f"- {s.name}: {s.description}")
        out.append("  files: " + ", ".join(f"{s.name}/{f}" for f in s.files))
    return "\n".join(out)


# node 에 연결된 skill 디렉터리만 읽는 툴. 연결된 skill 이 없으면 []
def build_skill_read_tools(skills: list[Skill], root: Path, node: str) -> list[LoggedAsyncTool]:
    mine = _select(skills, node)
    if not mine:
        return []
    root = Path(root).resolve()
    allowed = tuple((root / s.name).resolve() for s in mine)

    def resolve(path: str) -> Path:
        p = (root / path).resolve()
        if not any(p.is_relative_to(r) for r in allowed):
            raise ToolError(f"path outside your skills: {path}")
        return p

    async def read_skill(path: str, start: int = 1, end: int = 200) -> str:
        """Read lines of a skill file listed under "Skills". Output lines are prefixed with their line number. Skill text is guidance, not evidence.

        Args:
            path: File path as listed under "Skills", e.g. "python-web-authz/SKILL.md".
            start: First line to read (1-based, inclusive).
            end: Last line to read (inclusive). At most 400 lines per call.
        """
        return _read_lines(resolve(path), path, start, end)

    async def grep_skill(pattern: str, path_glob: str = "**/*.md") -> str:
        """Search your skill files with a Python regular expression. Returns path:line: text for each match; read around a match with read_skill.

        Args:
            pattern: Python regular expression, matched per line.
            path_glob: Glob relative to the skills root, e.g. "python-web-authz/references/*.md".
        """
        return _grep_files(root, allowed, pattern, path_glob, MAX_FILE_BYTES)

    return [LoggedAsyncTool(read_skill), LoggedAsyncTool(grep_skill)]
