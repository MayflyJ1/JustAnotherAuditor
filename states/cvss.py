# CVSS 3.1 base 벡터 검사와 점수 계산. Reviewer approve 가 벡터만 받고 점수는 여기서 계산
# 공식과 가중치: FIRST CVSS v3.1 Specification 7.1 (base), 7.4 (가중치), Appendix A (Roundup)
PREFIX = "CVSS:3.1/"
# 표준 순서. 값별 가중치 (PR 은 Scope 에 따라 달라서 따로)
WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": None, "L": None, "H": None},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": None, "C": None},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_WEIGHTS = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


# 순서는 자유. 8개 지표가 정확히 한 번씩, 허용 값만. 위반은 ValueError (이유 포함)
def parse_cvss_vector(vector: str) -> dict[str, str]:
    if not vector.startswith(PREFIX):
        raise ValueError(f"vector must start with {PREFIX!r}")
    metrics: dict[str, str] = {}
    for part in vector[len(PREFIX):].split("/"):
        name, sep, value = part.partition(":")
        if not sep:
            raise ValueError(f"malformed metric {part!r} (expected NAME:VALUE)")
        if name not in WEIGHTS:
            raise ValueError(f"unknown or non-base metric {name!r}")
        if name in metrics:
            raise ValueError(f"metric {name} given twice")
        if value not in WEIGHTS[name]:
            raise ValueError(f"invalid value {value!r} for {name} (allowed: {', '.join(WEIGHTS[name])})")
        metrics[name] = value
    missing = [m for m in WEIGHTS if m not in metrics]
    if missing:
        raise ValueError(f"missing metrics: {', '.join(missing)}")
    return metrics


def format_cvss_vector(metrics: dict[str, str]) -> str:
    return PREFIX + "/".join(f"{m}:{metrics[m]}" for m in WEIGHTS)


# 명세 Appendix A 그대로: 부동소수점 오차를 피하려고 소수 다섯째 자리까지 정수로 바꾼 뒤 소수 첫째 자리로 올림
def _roundup(x: float) -> float:
    n = round(x * 100_000)
    return n / 100_000 if n % 10_000 == 0 else (n // 10_000 + 1) / 10.0


def calculate_cvss_score(vector: str) -> float:
    m = parse_cvss_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - WEIGHTS["C"][m["C"]]) * (1 - WEIGHTS["I"][m["I"]]) * (1 - WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = (8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]] * PR_WEIGHTS[m["S"]][m["PR"]]
                      * WEIGHTS["UI"][m["UI"]])
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))
