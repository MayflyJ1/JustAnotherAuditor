# 시스템 프롬프트 읽기. 본문의 {{LANGUAGE}} 를 대상 언어 이름으로 (StaticInitializer.language, 정해지기 전이면 python)
from pathlib import Path

from jaa.states.static_init import StaticInitializer

LANGUAGE_NAMES = {"python": "Python", "javascript": "JavaScript/TypeScript"}


def read_prompt(path: Path) -> str:
    name = LANGUAGE_NAMES[StaticInitializer.language or "python"]
    return path.read_text(encoding="utf-8").replace("{{LANGUAGE}}", name)
