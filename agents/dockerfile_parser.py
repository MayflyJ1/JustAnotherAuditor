# PoC Dockerfile 해석 (LLM 개입 x). base 이미지 자르기 (agents/base_image), exec 로그의 FROM 기록 (agents/sandbox)
from typing import Optional


# 명령 하나씩 (논리 줄, 원문). 논리 줄은 줄 이음 (\) 을 합친 것, 원문은 줄바꿈을 그대로 둔 것 (잘라 낸 base 출력용)
# 명령 밖의 주석, 빈 줄은 뺀다. 줄 이음 안의 주석, 빈 줄은 docker 처럼 논리 줄에서 빼고 원문에는 둔다
def _instructions(text: str) -> list[tuple[str, str]]:
    out, buf, raw_buf = [], "", []
    for raw in text.splitlines():
        line = raw.rstrip()
        comment_or_blank = not line.strip() or line.lstrip().startswith("#")
        if comment_or_blank:
            if buf:
                raw_buf.append(line)
            continue
        raw_buf.append(line)
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((buf + line, "\n".join(raw_buf)))
        buf, raw_buf = "", []
    if buf.strip():
        out.append((buf, "\n".join(raw_buf)))
    return out


def _logical_lines(text: str) -> list[str]:
    return [logical for logical, _ in _instructions(text)]


def _instruction(line: str) -> str:
    return line.split(None, 1)[0].upper() if line.strip() else ""


# COPY, ADD 가 다른 stage 나 이름 붙은 컨텍스트 (target) 에서 가져오는지
def _has_from_flag(line: str) -> bool:
    return any(tok.startswith("--from=") for tok in line.split()[1:])


# PoC Dockerfile 에서 base 로 쓸 부분. 대상이 아니면 None
# 첫 FROM 부터 PoC 컨텍스트에서 가져오는 첫 COPY/ADD 직전까지, CMD, ENTRYPOINT 는 뺀다
# None: FROM 이 없거나 둘 이상 (multi-stage), COPY --from=target 이 없음, RUN 이 없음 (설치가 없으면 이득 없음)
def derive_base_dockerfile(text: str) -> Optional[str]:
    items = _instructions(text)
    if sum(_instruction(l) == "FROM" for l, _ in items) != 1:
        return None
    start = next(i for i, (l, _) in enumerate(items) if _instruction(l) == "FROM")
    kept = []
    for line, raw in items[start:]:
        ins = _instruction(line)
        if ins in ("COPY", "ADD") and not _has_from_flag(line):
            break
        if ins in ("CMD", "ENTRYPOINT"):
            continue
        kept.append((line, raw))
    has_target = any(_instruction(l) == "COPY" and "--from=target" in l.split() for l, _ in kept)
    if not has_target or not any(_instruction(l) == "RUN" for l, _ in kept):
        return None
    return "\n".join(raw for _, raw in kept) + "\n"


# 공백만 다른 Dockerfile 을 같게 본다 (주석, 빈 줄은 _logical_lines 가 이미 뺐다)
def normalize_dockerfile(text: str) -> str:
    return "\n".join(" ".join(l.split()) for l in _logical_lines(text))


# 첫 FROM 의 이미지 (옵션 --platform 등 제외). 없으면 None
def read_from_image(text: str) -> Optional[str]:
    for line in _logical_lines(text):
        if _instruction(line) == "FROM":
            args = [t for t in line.split()[1:] if not t.startswith("--")]
            return args[0] if args else None
    return None
