# 진입점. 실행: jaa --target <repo> (설치 없이: python -m jaa.cli --target <repo>)
import argparse
import asyncio
import contextlib
import io
import re
import sys
import time
from pathlib import Path

import jaa.agents.hacker.hacker_agent as hacker_mod
import jaa.agents.sandbox as sandbox_mod
from jaa.agents.auditor.auditor_agent import AuditorAgent
from jaa.agents.detective.area_tools import has_areas
from jaa.agents.detective.chain_tools import plan_chain_pass
from jaa.agents.detective.detective_agent import DetectiveAgent
from jaa.agents.hacker.hacker_agent import HackerAgent
from jaa.agents.identifier.identifier_agent import IdentifierAgent
from jaa.agents.orchestrator import AgentOrchestrator
from jaa.agents.recon.codeql.run import CodeQLError, DEFAULT_MAX_PATHS, available_languages, detect_language, run_codeql
from jaa.agents.recon.recon_agent import ReconAgent
from jaa.agents.reporter.reporter_agent import ReporterAgent
from jaa.agents.reviewer.reviewer_agent import ReviewerAgent
from jaa.agents.sandbox import SANDBOX_CONCURRENCY, Sandbox
from jaa.states.db.db_build import build_db
from jaa.states.db.db import LiteConnector
from jaa.states.llm.client import REFUSAL, LLMClient, LLMConfigError, ProviderError
from jaa.states.poc_paths import format_poc_dir
from jaa.states.queue import QueueManager
from jaa.states.console import (Console, fit, format_count, format_duration, format_tokens, get_width, install_logging,
                            run_with_status)
from jaa.states.security_policy import SecurityPolicy
from jaa.states.static_init import StaticInitializer, InitializeFailedError

PACKAGE_ROOT = Path(__file__).resolve().parent   # jaa 패키지 디렉터리 (설치하면 site-packages 안)


def positive_int(text: str) -> int:
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {n}")
    return n


# 조정 옵션: 값은 코드 기본값 그대로 두고 옵션으로만 바꾼다
WORKER_AGENTS = ("recon", "auditor", "identifier", "detective", "hacker", "reviewer", "reporter")
ITERATION_AGENTS = ("hacker", "reviewer", "reporter")


# "AGENT=N" (N >= 1). allowed 밖의 AGENT 는 오류
def agent_count(allowed: tuple[str, ...]):
    def parse(text: str) -> tuple[str, int]:
        name, sep, value = text.partition("=")
        if not sep or name not in allowed:
            raise argparse.ArgumentTypeError(f"expected AGENT=N with AGENT in {', '.join(allowed)}, got {text!r}")
        try:
            return name, positive_int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"N must be an integer, got {value!r}") from None
    return parse


# docker --memory 형식 (예: 512m, 3g)
def memory_size(text: str) -> str:
    if not re.fullmatch(r"[1-9][0-9]*[bkmg]?", text):
        raise argparse.ArgumentTypeError(f"expected a size like 512m or 3g, got {text!r}")
    return text


def positive_float(text: str) -> str:
    try:
        ok = float(text) > 0
    except ValueError:
        ok = False
    if not ok:
        raise argparse.ArgumentTypeError(f"must be a number > 0, got {text!r}")
    return text


# 옵션으로 받은 조정값을 실행 동안만 적용. 반환한 함수가 원래 값으로 되돌린다 (같은 프로세스에서 cli 를 여러 번 부르는 테스트)
def apply_tuning(args: argparse.Namespace):
    agents = {"recon": ReconAgent, "auditor": AuditorAgent, "identifier": IdentifierAgent, "hacker": HackerAgent, "reviewer": ReviewerAgent,
              "reporter": ReporterAgent}
    saved: list[tuple[object, str, object]] = []

    def put(obj: object, attr: str, value: object) -> None:
        saved.append((obj, attr, getattr(obj, attr)))
        setattr(obj, attr, value)

    workers = dict(AgentOrchestrator.WORKERS)
    for name, n in args.workers:
        workers[name] = n
    put(AgentOrchestrator, "WORKERS", workers)
    for name, n in args.max_iterations:
        put(agents[name], "MAX_ITERATIONS", n)
    if args.max_tokens is not None:
        for agent in agents.values():
            put(agent, "MAX_TOKENS", args.max_tokens)
    if args.container_memory is not None:
        put(sandbox_mod, "MEMORY", args.container_memory)
    if args.container_cpus is not None:
        put(sandbox_mod, "CPUS", args.container_cpus)
    if args.max_poc_file_bytes is not None:
        put(hacker_mod, "MAX_POC_FILE_BYTES", args.max_poc_file_bytes)
    if args.max_failed_hacker is not None:
        put(QueueManager, "MAX_FAILED_HACKER", args.max_failed_hacker)
    if args.max_failed_identifier is not None:
        put(QueueManager, "MAX_FAILED_IDENTIFIER", args.max_failed_identifier)

    def restore() -> None:
        for obj, attr, value in reversed(saved):
            setattr(obj, attr, value)
    return restore


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="jaa")

    io = ap.add_argument_group("I/O")
    io.add_argument("--target", required=True, type=Path,
                    help="repository directory to analyze")
    io.add_argument("--out-dir", type=Path, default=None,
                    help="output root. Each run writes map.sqlite, codeql, logs and poc under <UTC>/ "
                         "(default: results/<target name> in the current directory)")
    io.add_argument("--db", type=Path, default=None,
                    help="sqlite file path (default: <out-dir>/<UTC>/map.sqlite, kept as part of each run's output)")
    io.add_argument("--report-lang", default="English", metavar="LANG",
                    help="report language, passed to the Reporter as given (default: English)")
    io.add_argument("--verbose", action="store_true",
                    help="detailed output: absolute paths, db build statistics, unit counts and failures per agent "
                         "(task key, stop_reason)")

    conf = ap.add_argument_group("config files")
    conf.add_argument("--models", type=Path, default=PACKAGE_ROOT / "config" / "models.yaml",
                      help="LLM profiles and budget settings (default: the packaged jaa/config/models.yaml)")
    conf.add_argument("--env-file", type=Path, default=None, metavar="PATH",
                      help=".env file to read environment variables such as API keys from. Variables already set "
                           "are not overwritten (default: the first .env found from the current directory upward)")

    mode = ap.add_argument_group("run modes")
    mode.add_argument("--resume", type=Path, default=None, metavar="RUN_DIR",
                      help="continue a run directory (results/<target>/<UTC>) that stopped in Lv2. "
                           "The map, recon and audit are not run again")
    mode.add_argument("--report-only", type=Path, default=None, metavar="RUN_DIR",
                      help="rerun only the Reporter on the map.sqlite and poc of a previous run directory "
                           "(results/<target>/<UTC>)")
    mode.add_argument("--reaudit", action="store_true",
                      help="with --resume: audit again only the units missing control records and add the new controls "
                           "to the identifier queue (for runs whose audit units failed, e.g. out of credit)")
    mode.add_argument("--detective", action="store_true",
                      help="with --resume: add detective investigation units to a previous run (areas are made first "
                           "with --area-source if there are none). The chain stage follows the investigation")
    mode.add_argument("--chain", action="store_true",
                      help="with --resume: run only the chain stage on a previous run's results (hypotheses confirmed "
                           "by PoC). Seeds are split by the areas of --area-source (made first if there are none)")
    mode.add_argument("--reuse-codeql", action="store_true",
                      help="build the db from the latest codeql output in <out-dir> without running codeql")

    skip = ap.add_argument_group("skip", "combinations that leave a later stage without input stop before the run")
    skip.add_argument("--skip-recon", action="store_true",
                      help="skip Recon (LLM map enrichment, recon area assignment). "
                           "With --area-source recon, --skip-detective is also required")
    skip.add_argument("--skip-auditor", action="store_true",
                      help="skip the Auditor (per-handler control records). No control items reach the identifier queue")
    skip.add_argument("--skip-identifier", action="store_true",
                      help="skip the Identifier (map-based hypotheses). Its queue is still loaded so --resume can continue it")
    skip.add_argument("--skip-detective", action="store_true",
                      help="skip the Detective (area planning, investigation without the map). Requires --skip-chain")
    skip.add_argument("--skip-hacker", action="store_true",
                      help="skip the Hacker (PoC writing). Hypotheses stay pending in the hacker queue for --resume. "
                           "Requires --skip-reviewer and --skip-chain")
    skip.add_argument("--skip-reviewer", action="store_true",
                      help="skip the Reviewer (PoC verdicts). Requires --skip-reporter and --skip-chain")
    skip.add_argument("--skip-reporter", action="store_true",
                      help="skip the Reporter (root cause grouping, report drafts). Stops after Reviewer verdicts")
    skip.add_argument("--skip-chain", action="store_true",
                      help="skip the chain stage (the Detective links PoC-confirmed hypotheses into larger impact)")

    scope = ap.add_argument_group("analysis scope")
    scope.add_argument("--language", choices=available_languages(), default=None,
                       help="codeql language (default: detected from the target's code file counts)")
    scope.add_argument("--routes-query", type=Path, default=None, metavar="FILE",
                       help="route model .qll to use instead of the pack's default Routes.qll. It defines routeHandler "
                            "and routeParameter, and can extend the default model with import DefaultRoutes as D")
    scope.add_argument("--taintpaths-query", type=Path, default=None, metavar="FILE",
                       help="taint path query .ql to use instead of the pack's taintpaths.ql. It runs inside a copy of "
                            "the pack (can import Sinkable, Routes). Its message must contain 'reaches <kind> sink'. A "
                            "@kind problem query whose message links the source with $@ gives two-step paths "
                            "(source, sink) without the path graph")
    scope.add_argument("--exclude-dir", action="append", default=[], metavar="DIR",
                       help="directory relative to the target to exclude from codeql extraction. Repeatable "
                            "(e.g. --exclude-dir test --exclude-dir demo)")
    scope.add_argument("--exclude-file", action="append", default=[], metavar="PATTERN",
                       help="glob pattern relative to the target to exclude from codeql extraction. Repeatable. ** matches "
                            "several directories, * stays within one component, other characters match literally. A "
                            "matching directory excludes everything under it (e.g. --exclude-file '**/*.test.ts' "
                            "--exclude-file '**/__tests__')")
    scope.add_argument("--max-paths", type=int, default=DEFAULT_MAX_PATHS,
                       help=f"maximum paths recorded per taint alert (default: {DEFAULT_MAX_PATHS})")
    scope.add_argument("--security-policy", action="append", default=[], type=Path, metavar="PATH",
                       help="security policy document (md, txt or html source). Repeatable. If none is given, SECURITY* "
                            "is searched in the target root, docs/ and .github/")
    scope.add_argument("--extensive-defense-check", action="store_true",
                       help="also load name_heuristic defenses without sites into the identifier queue")
    scope.add_argument("--area-source", choices=("recon", "detective"), default="detective",
                       help="what makes the attack surface areas for detective investigation units. recon: the recon "
                            "area assignment unit (from the map), detective: the detective planning session (without "
                            "the map). Runs at the end of the recon phase (default: detective)")

    limit = ap.add_argument_group("run limits")
    limit.add_argument("--ram", type=int, default=None,
                       help="codeql memory in MB (default: codeql's default)")
    limit.add_argument("--threads-codeql", type=positive_int, default=8, metavar="N",
                       help="codeql threads for database creation and queries (default: 8)")
    limit.add_argument("--workers", action="append", default=[], type=agent_count(WORKER_AGENTS), metavar="AGENT=N",
                       help=f"concurrent conversations per agent. Repeatable (default: {AgentOrchestrator.WORKERS})")
    limit.add_argument("--max-iterations", action="append", default=[], type=agent_count(ITERATION_AGENTS),
                       metavar="AGENT=N", help=f"request limit per conversation ({', '.join(ITERATION_AGENTS)}). Repeatable "
                       f"(default: hacker {HackerAgent.MAX_ITERATIONS}, reviewer {ReviewerAgent.MAX_ITERATIONS}, "
                       f"reporter {ReporterAgent.MAX_ITERATIONS})")
    limit.add_argument("--max-tokens", type=positive_int, default=None, metavar="N",
                       help=f"output token limit per response, all agents (default: {HackerAgent.MAX_TOKENS})")
    limit.add_argument("--max-failed-hacker", type=positive_int, default=None, metavar="N",
                       help=f"Hacker-side failure limit per lineage; reaching it abandons the hypothesis "
                            f"(default: {QueueManager.MAX_FAILED_HACKER})")
    limit.add_argument("--max-failed-identifier", type=positive_int, default=None, metavar="N",
                       help=f"Identifier-side failure limit per lineage (default: {QueueManager.MAX_FAILED_IDENTIFIER})")
    limit.add_argument("--exec-network-none", action="store_true",
                       help="block the network in the PoC run step (docker run). The build step keeps network access")
    limit.add_argument("--docker-concurrency", type=positive_int, default=None, metavar="N",
                       help=f"concurrent PoC executions (docker build + run) (default: {SANDBOX_CONCURRENCY})")
    limit.add_argument("--container-memory", type=memory_size, default=None, metavar="SIZE",
                       help=f"memory limit per PoC container, in docker --memory format (default: {sandbox_mod.MEMORY})")
    limit.add_argument("--container-cpus", type=positive_float, default=None, metavar="N",
                       help=f"CPU limit per PoC container (default: {sandbox_mod.CPUS})")
    limit.add_argument("--max-poc-file-bytes", type=positive_int, default=None, metavar="N",
                       help=f"size limit per file for write_poc_file (default: {hacker_mod.MAX_POC_FILE_BYTES})")
    return ap.parse_args(argv)


# ---- 출력. 상태 줄과 오류는 stderr, 머리 부분, 단계 결과 줄, 최종 요약은 stdout ----
PHASES = 5


def phase_prefix(n: int, total: int, name: str) -> str:
    return f"[{n}/{total}] {name:<9} "


def phase_done(prefix: str, body: str, started: float) -> None:
    Console.line(fit(prefix + body, format_duration(time.monotonic() - started), get_width()))


# 현재 디렉터리 기준 상대 경로, 밖이면 절대 경로
def show_path(p: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(p)


def describe_policy() -> str:
    target = StaticInitializer.target_path
    parts = [f"{s.path.name} ({'repository' if target and s.path.is_relative_to(target) else 'operator'}, "
             f"{format_count(len(s.raw.encode('utf-8')))} bytes)" for s in SecurityPolicy.sources]
    return ", ".join(parts) or "none"


# figlet doom 폰트 (글자 간격 그대로) 로 그린 "JustAnotherAuditor". 위아래 = 줄은 가장 긴 줄 길이
BANNER = r"""
   ___              _     ___                 _    _                   ___              _  _  _
  |_  |            | |   / _ \               | |  | |                 / _ \            | |(_)| |
    | | _   _  ___ | |_ / /_\ \ _ __    ___  | |_ | |__    ___  _ __ / /_\ \ _   _   __| | _ | |_   ___   _ __
    | || | | |/ __|| __||  _  || '_ \  / _ \ | __|| '_ \  / _ \| '__||  _  || | | | / _` || || __| / _ \ | '__|
/\__/ /| |_| |\__ \| |_ | | | || | | || (_) || |_ | | | ||  __/| |   | | | || |_| || (_| || || |_ | (_) || |
\____/  \__,_||___/ \__|\_| |_/|_| |_| \___/  \__||_| |_| \___||_|   \_| |_/ \__,_| \__,_||_| \__| \___/ |_|
"""[1:-1].splitlines()


# mode: "" (새 실행), "report only", "resume"
def print_header(mode: str = "") -> None:
    rule_banner = "=" * max(len(line) for line in BANNER)
    for text in (rule_banner, *BANNER, rule_banner, ""):
        Console.line(text)
    rows = [("target", show_path(StaticInitializer.target_path)),
            ("run", show_path(StaticInitializer.run_dir) + (f" ({mode})" if mode else "")),
            ("policy", describe_policy())]
    if StaticInitializer.language:
        rows.append(("lang", StaticInitializer.language))
    if StaticInitializer.routes_path:
        rows.append(("routes", show_path(StaticInitializer.routes_path)))
    if StaticInitializer.taintpaths_path:
        rows.append(("taint", show_path(StaticInitializer.taintpaths_path)))
    for label, value in rows:
        Console.line(f"{label:<9}{value}")
    rule_line = "-" * max(len(line) for line in BANNER)
    Console.line(rule_line)
    # --verbose: 지금까지의 절대 경로 줄
    Console.detail(f"target: {StaticInitializer.target_path}")
    Console.detail(f"db:     {StaticInitializer.db_path}")
    Console.detail(f"run:    {StaticInitializer.run_dir}")
    if not mode:
        Console.detail(f"codeql: {StaticInitializer.codeql_currdir}")
    Console.detail("policy: " + (", ".join(str(s.path) for s in SecurityPolicy.sources) or "none"))
    Console.line()


def count_rows(table: str, where: str = "") -> int:
    return LiteConnector.scalar(f"SELECT COUNT(*) FROM {table} {where}")


def hypothesis_counts() -> dict[str, int]:
    return {r["status"]: r["n"] for r in LiteConnector.query(
        "SELECT status, COUNT(*) AS n FROM hypothesis GROUP BY status")}


# 상태 줄 형식 목록 (자세한 것부터. console.fit_status)
def render_recon() -> list[str]:
    return [f"units {ReconAgent.units_done}/{ReconAgent.units_total}"]


def render_audit() -> list[str]:
    return [f"units {AuditorAgent.units_done}/{AuditorAgent.units_total}"]


# hyp 가설 수, ok 확인, ab 포기 | id identifier, dt detective, hk hacker, rv reviewer 진행 수 (+대기 수). 두 번째는 대기 수를 뺀 형식
def render_hacking() -> list[str]:
    h = hypothesis_counts()
    q: dict[tuple[str, str], int] = {(r["name"], r["status"]): r["n"] for r in LiteConnector.query(
        "SELECT name, status, COUNT(*) AS n FROM queue WHERE status IN ('pending', 'running') GROUP BY name, status")}
    head = f"hyp {sum(h.values())} ok {h.get('success', 0)} ab {h.get('abandoned', 0)}"
    full, short = [head], [head]
    for name, queue in (("id", "identifier"), ("dt", "detective"), ("hk", "hacker"), ("rv", "review")):
        running, waiting = q.get((queue, "running"), 0), q.get((queue, "pending"), 0)
        full.append(f"{name} {running}" + (f" (+{waiting})" if waiting else ""))
        short.append(f"{name} {running}")
    return [" | ".join(full), " | ".join(short)]


def render_report() -> list[str]:
    if ReporterAgent.stage != "writing":
        return ["grouping..."]
    done = count_rows("queue", "WHERE name = 'report' AND status IN ('done', 'failed')")
    return [f"writing {done}/{count_rows('queue', "WHERE name = 'report'")}"]


# --verbose: 에이전트별 단위 수와 실패 목록 (지금까지의 요약 줄)
def detail_units(name: str, rs: list) -> None:
    final = list({r.key: r for r in rs}.values())      # results 는 시도마다 하나. 단위는 마지막 시도로 한 번
    failed = [r for r in final if r.status != "ok"]
    Console.detail(f"{name}: {len(final)} units, {len(rs)} attempts, ok {len(final) - len(failed)}, failed {len(failed)}")
    for r in failed:
        Console.detail(f"  failed {r.key}: {r.stop_reason} {r.error}".rstrip())


# Reporter 실행 (알림은 cli 출력). 반환: ReporterAgent.run_async 결과
def run_reporter(prefix: str) -> dict:
    started = time.monotonic()
    out = asyncio.run(run_with_status(ReporterAgent.run_async(AgentOrchestrator.WORKERS["reporter"]),
                                      render_report, prefix, started))
    group = out["group"]
    if group.stop_reason == "no_success":
        Console.detail("reports: none (no success)")
        phase_done(prefix, "no confirmed findings", started)
        return out
    final = list({r.key: r for r in out["write"]}.values())
    failed = [r for r in final if r.status != "ok"]
    attempts = int(group.key.rsplit(":", 1)[1])
    state = "ok" if group.status == "ok" else "failed, fallback to single-success groups"
    Console.detail(f"reporter: grouping {state} ({attempts} attempt{'s' if attempts > 1 else ''}), "
                   f"{len(final) - len(failed)} reports, failed {len(failed)}")
    for r in failed:
        Console.detail(f"  failed {r.key}: {r.stop_reason} {r.error}".rstrip())
    groups = ReporterAgent.summarize_groups()
    Console.detail(f"reports: {len(groups)} groups (success {sum(g['success'] for g in groups)}, "
                   f"merged {sum(g['merged'] for g in groups)})")
    phase_done(prefix, f"{len(groups)} groups, {sum(1 for g in groups if g['file'])} reports"
               + (", grouping fell back to single-success groups" if group.status != "ok" else ""), started)
    return out


# 판정 없이 끝난 PoC (review 큐 failed) 와 사유. 사유는 그 항목의 마지막 Reviewer 시도 결과
# 거절이면 "refusal (<category>)", 아니면 "<stop_reason> (<시도 수> attempts)". 실행 중 결과가 없으면 unknown
def format_unreviewed(attempts: list) -> list[str]:
    keys = [r["item_key"] for r in LiteConnector.query(
        "SELECT item_key FROM queue WHERE name = 'review' AND status = 'failed' ORDER BY id")]
    if not keys:
        return []
    lines = [f"unreviewed   {len(keys)} PoC{'s' if len(keys) > 1 else ''} ran but got no verdict"]
    for k in keys:
        h, a = (int(x) for x in k.split(":"))
        tries = [r for r in attempts if r.key == f"review:{h}:{a}"]
        if not tries:
            reason = "unknown"
        elif tries[-1].stop_reason == REFUSAL:
            reason = tries[-1].error
        else:
            reason = f"{tries[-1].stop_reason} ({len(tries)} attempt{'s' if len(tries) > 1 else ''})"
        lines.append(f"  poc/{format_poc_dir(h, a)}/  {reason}")
    return lines


# 최종 요약. 화면 용어: success -> confirmed, superseded -> replaced
def print_summary(started: float, attempts: list, hacking: bool, reported: bool) -> None:
    Console.line()
    Console.line(f"Done in {format_duration(time.monotonic() - started)}")
    Console.line()
    if hacking:
        h = hypothesis_counts()
        Console.line(f"hypotheses   {sum(h.values())} tested: {h.get('success', 0)} confirmed, {h.get('abandoned', 0)} "
                     f"abandoned, {h.get('superseded', 0)} replaced" + (f", {h['open']} open" if h.get("open") else ""))
        merged = count_rows("merged_hypothesis", "WHERE status = 'merged'")
        if merged:
            from jaa.agents.reporter.reporter_agent import select_report_items
            Console.line(f"             {merged} duplicates merged before testing "
                         f"({len(select_report_items()[1])} of them point to a confirmed finding)")
        for line in format_unreviewed(attempts):
            Console.line(line)
    if reported:
        groups = ReporterAgent.summarize_groups()
        if not groups:
            Console.line("reports      none (no confirmed findings)")
        else:
            Console.line(f"reports      {len(groups)} groups from {sum(g['success'] for g in groups)} confirmed findings")
            for g in groups:
                Console.line(f"  {g['id']:<2} {g['cwe']:<9}{g['cvss']:>4}  {g['title']}"
                             + ("" if g["file"] else "  (report not written)")
                             + (f"  suspect {g['suspect']}" if g["suspect"] else ""))
    t = Console.tokens
    Console.line(f"tokens       input {format_tokens(t['input'])} (cache {format_tokens(t['cache'])}), "
                 f"output {format_tokens(t['output'])}")
    failed = sum(1 for r in attempts if r.status != "ok")
    if failed:
        Console.line(f"failures     {failed} conversations ended without a result (retried); --verbose for details")
    index = StaticInitializer.run_dir / "report" / "index.md"
    if reported and index.is_file():
        Console.line()
        Console.line(f"report index  {show_path(index)}")


SKIP_STAGES = ("recon", "auditor", "identifier", "detective", "hacker", "reviewer", "reporter", "chain")
REPORT_ONLY_CONFLICTS = (("db", "--db"), ("out_dir", "--out-dir"), ("reuse_codeql", "--reuse-codeql"),
                         ("language", "--language"), ("routes_query", "--routes-query"),
                         ("taintpaths_query", "--taintpaths-query"),
                         *((f"skip_{a}", f"--skip-{a}") for a in SKIP_STAGES))
# --resume: 지도, recon, audit, 큐 적재에만 쓰이는 옵션 (조용히 무시하면 적용됐다고 착각할 수 있다)
RESUME_CONFLICTS = (("db", "--db"), ("out_dir", "--out-dir"), ("reuse_codeql", "--reuse-codeql"),
                    ("exclude_dir", "--exclude-dir"), ("exclude_file", "--exclude-file"), ("language", "--language"), ("routes_query", "--routes-query"),
                    ("taintpaths_query", "--taintpaths-query"), ("skip_recon", "--skip-recon"), ("skip_auditor", "--skip-auditor"),
                    ("extensive_defense_check", "--extensive-defense-check"), ("report_only", "--report-only"))


# --report-only: 함께 줄 수 없는 옵션은 오류 (조용히 무시하면 다른 db 를 쓴다고 착각할 수 있다)
def main_report_only(args: argparse.Namespace) -> int:
    bad = [flag for attr, flag in REPORT_ONLY_CONFLICTS if getattr(args, attr) not in (None, False)]
    if bad:
        Console.error(f"{bad[0]} cannot be used with --report-only")
        return 1
    started = time.monotonic()
    StaticInitializer.target_path = args.target
    StaticInitializer.models_path = args.models
    StaticInitializer.env_file = args.env_file
    StaticInitializer.security_policy_paths = tuple(args.security_policy)
    StaticInitializer.report_lang = args.report_lang
    restore_logging = lambda: None
    try:
        StaticInitializer.init_report_only(args.report_only)
        restore_logging = install_logging(StaticInitializer.log_currdir / "python.log", Console.verbose)
        print_header("report only")
        LLMClient.get_profile(ReporterAgent.NODE).read_api_key()
        out = run_reporter(phase_prefix(1, 1, "report"))
        print_summary(started, [out["group"], *out["write"]], hacking=False, reported=True)
    except (InitializeFailedError, LLMConfigError) as e:
        Console.error(f"{type(e).__name__}: {e}")
        return 1
    except ProviderError as e:
        Console.error(f"{type(e).__name__}: {e}. reporter stopped; rerun with --report-only")
        return 1
    finally:
        StaticInitializer.shutdown()
        restore_logging()
    return 0


# --resume --detective / --chain: 영역이 없으면 --area-source 로 만들고, 조사 단위 또는 체인 1회차를 적재. 반환: 영역 대화 결과
def add_detective_stage(args: argparse.Namespace) -> list:
    results = []
    if not has_areas(args.area_source):
        Console.status(f"resume: making areas ({args.area_source})...")
        areas = ReconAgent.run_areas_async() if args.area_source == "recon" else DetectiveAgent.run_plan_async()
        results.append(asyncio.run(areas))
        Console.clear_status()
        Console.line(f"  areas   {count_rows('area', f"WHERE source = '{args.area_source}'")} ({args.area_source}, "
                     f"{results[-1].status})")
    if args.detective:
        counts = QueueManager.load_detective(args.area_source)
        Console.line("  detective  " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    else:
        Console.line(f"  chain   pass 1: {plan_chain_pass(args.area_source)} units")
    return results


# --skip-<agent> 조합 검사. 켠 단계의 입력을 만드는 단계를 껐으면 오류 문장, 문제가 없으면 None
def check_skips(args: argparse.Namespace) -> str | None:
    off = {a for a in SKIP_STAGES if getattr(args, f"skip_{a}")}
    if "hacker" in off and "reviewer" not in off:
        return "--skip-hacker requires --skip-reviewer (Reviewer only judges Hacker PoCs)"
    if "reviewer" in off and "reporter" not in off:
        return "--skip-reviewer requires --skip-reporter (Reporter only reports findings Reviewer confirmed)"
    for a in ("detective", "hacker", "reviewer"):
        if a in off and "chain" not in off:
            return (f"--skip-{a} requires --skip-chain (the chain stage runs in Detective on hypotheses tested by "
                    f"Hacker and Reviewer)")
    if {"identifier", "detective"} <= off and "hacker" not in off:
        return "--skip-identifier and --skip-detective leave Hacker no hypotheses; add --skip-hacker"
    if args.area_source == "recon" and "recon" in off and "detective" not in off:
        return "--area-source recon requires Recon; drop --skip-recon, use --area-source detective, or add --skip-detective"
    if args.detective and "detective" in off:
        return "--detective cannot be used with --skip-detective"
    if args.chain and "chain" in off:
        return "--chain cannot be used with --skip-chain"
    if args.reaudit and "identifier" in off:
        return "--reaudit adds control items for Identifier; it cannot be used with --skip-identifier"
    return None


def main_run(args: argparse.Namespace) -> int:
    resume = args.resume is not None
    if args.reaudit and not resume:
        Console.error("--reaudit requires --resume")
        return 1
    for flag, on in (("--detective", args.detective), ("--chain", args.chain)):
        if on and not resume:
            Console.error(f"{flag} requires --resume")
            return 1
    if args.detective and args.chain:
        Console.error("--detective already runs the chain stage after the investigation; use one of them")
        return 1
    if resume:
        bad = [flag for attr, flag in RESUME_CONFLICTS if getattr(args, attr) not in (None, False, [])]
        if bad:
            Console.error(f"{bad[0]} cannot be used with --resume")
            return 1
    error = check_skips(args)
    if error:
        Console.error(error)
        return 1
    # Lv2 에서 돌릴 에이전트, recon 단계의 일 (recon 단위, 영역 배정. 영역은 detective 조사만 쓴다)
    lv2 = tuple(a for a in AgentOrchestrator.AGENTS if not getattr(args, f"skip_{a}"))
    run_recon = not resume and not args.skip_recon
    run_areas = not resume and not args.skip_detective
    run_audit = (not resume and not args.skip_auditor) or args.reaudit

    # Init
    StaticInitializer.target_path = args.target
    StaticInitializer.out_root = (args.out_dir if args.out_dir is not None
                                  else Path.cwd() / "results" / args.target.resolve().name)
    StaticInitializer.db_path = args.db   # None 이면 init_storage 가 run_dir/map.sqlite 로 정한다
    StaticInitializer.reuse_codeql = args.reuse_codeql
    StaticInitializer.exclude = tuple(args.exclude_dir)
    StaticInitializer.exclude_glob = tuple(args.exclude_file)
    if args.routes_query is not None:
        if not args.routes_query.is_file() or args.routes_query.suffix != ".qll":
            Console.error(f"--routes-query must be an existing .qll file: {args.routes_query}")
            return 1
        StaticInitializer.routes_path = args.routes_query.resolve()
    if args.taintpaths_query is not None:
        if not args.taintpaths_query.is_file() or args.taintpaths_query.suffix != ".ql":
            Console.error(f"--taintpaths-query must be an existing .ql file: {args.taintpaths_query}")
            return 1
        StaticInitializer.taintpaths_path = args.taintpaths_query.resolve()
    if not resume and args.target.is_dir():   # 없는 대상은 init_target 이 오류
        try:
            StaticInitializer.language = args.language or detect_language(args.target, StaticInitializer.exclude,
                                                                        StaticInitializer.exclude_glob)
        except ValueError as e:
            Console.error(str(e))
            return 1
    StaticInitializer.exec_network_none = args.exec_network_none
    StaticInitializer.docker_concurrency = args.docker_concurrency
    StaticInitializer.models_path = args.models
    StaticInitializer.env_file = args.env_file
    StaticInitializer.security_policy_paths = tuple(args.security_policy)
    StaticInitializer.report_lang = args.report_lang
    started = time.monotonic()
    attempts: list = []          # 모든 대화 시도 결과 (최종 요약의 실패 수)
    restore_logging = lambda: None
    try:
        stage = "init"
        if resume:
            StaticInitializer.init_resume(args.resume)
        else:
            StaticInitializer.init_all()
        restore_logging = install_logging(StaticInitializer.log_currdir / "python.log", Console.verbose)
        print_header("resume" if resume else "")
        if resume and not (args.detective or args.chain) and not count_rows("queue", "WHERE name = 'identifier'"):
            raise InitializeFailedError(f"identifier queue not loaded in {StaticInitializer.db_path}; rerun from the start")

        # 사전 키 누락 검사
        # 키 누락은 codeql 오래걸리니까 그 전에 실패시키기
        nodes = {"recon": ReconAgent.NODE, "auditor": AuditorAgent.NODE, "identifier": IdentifierAgent.NODE,
                 "detective": DetectiveAgent.NODE, "hacker": HackerAgent.NODE, "reviewer": ReviewerAgent.NODE,
                 "reporter": ReporterAgent.NODE}
        need = set(lv2)
        if run_recon:
            need.add("recon")
        if run_areas or args.detective or args.chain:
            need.add("recon" if args.area_source == "recon" else "detective")
        if run_audit:
            need.add("auditor")
        if not args.skip_reporter:
            need.add("reporter")
        for a in SKIP_STAGES[:-1]:   # chain 은 detective 키
            if a in need:
                LLMClient.get_profile(nodes[a]).read_api_key()
        if {"hacker", "reviewer"} & need and not Sandbox.is_docker_running():
            raise InitializeFailedError("docker daemon not running")

        # [1/5] map: codeql (단계마다 상태 줄 갱신), db 구축. db 통계는 --verbose
        prefix, t = phase_prefix(1, PHASES, "map"), time.monotonic()
        if not resume and not args.reuse_codeql:
            run_codeql(StaticInitializer.target_path, StaticInitializer.codeql_currdir, StaticInitializer.language,
                       ram=args.ram, threads=args.threads_codeql, max_paths=args.max_paths, exclude=StaticInitializer.exclude,
                       routes=StaticInitializer.routes_path, exclude_glob=StaticInitializer.exclude_glob,
                       taintpaths=StaticInitializer.taintpaths_path,
                       progress=lambda step: Console.status(f"{prefix}codeql {step}..."))
        if not resume:
            Console.status(prefix + "building map...")
            if Console.verbose:
                Console.clear_status()
                build_db(StaticInitializer.codeql_currdir)
            else:
                with contextlib.redirect_stdout(io.StringIO()):
                    build_db(StaticInitializer.codeql_currdir)
        mode = "resumed" if resume else f"codeql {'reused' if args.reuse_codeql else 'ran'}"
        phase_done(prefix, f"{mode}, {format_count(count_rows('files'))} files, "
                   f"{format_count(count_rows('functions'))} functions, {format_count(count_rows('entrypoints'))} "
                   f"entrypoints, {format_count(count_rows('sinkable'))} sinks, "
                   f"{format_count(count_rows('taint_paths'))} taint paths", t)

        # [2/5] recon
        prefix, t = phase_prefix(2, PHASES, "recon"), time.monotonic()
        if not (run_recon or run_areas):
            Console.line(prefix + ("skipped (resume)" if resume else "skipped"))
        else:
            stage = "recon"
            results = []
            if run_recon:
                results += asyncio.run(run_with_status(ReconAgent.run_async(AgentOrchestrator.WORKERS["recon"]),
                                                       render_recon, prefix, t))
            # 영역 배정: detective 조사 단위가 맡을 영역. --skip-detective 면 쓰는 곳이 없어 만들지 않는다
            if run_areas:
                Console.status(prefix + f"areas ({args.area_source})...")
                areas = (ReconAgent.run_areas_async() if args.area_source == "recon" else DetectiveAgent.run_plan_async())
                results.append(asyncio.run(areas))
            attempts += results
            failed = [r for r in results if r.status != "ok"]
            Console.detail(f"recon:  {len(results)} units, ok {len(results) - len(failed)}, failed {len(failed)}")
            for r in failed:
                Console.detail(f"  failed {r.key}: {r.stop_reason} {r.error}".rstrip())
            parts = [f"{len(results)} units" + (f" ({len(failed)} failed)" if failed else "")]
            if run_recon:
                parts.append(f"+{count_rows('entrypoints', "WHERE source = 'llm'")} entrypoints, "
                             f"+{count_rows('taint_paths', "WHERE source = 'llm'")} taint paths")
            else:
                parts.append("recon skipped")
            parts.append(f"{count_rows('area', f"WHERE source = '{args.area_source}'")} areas ({args.area_source})"
                         if run_areas else "areas skipped")
            phase_done(prefix, ", ".join(parts), t)

        # [3/5] audit
        prefix, t = phase_prefix(3, PHASES, "audit"), time.monotonic()
        if not run_audit:
            Console.line(prefix + ("skipped (resume)" if resume else "skipped"))
        else:
            stage = "audit"
            results = asyncio.run(run_with_status(AuditorAgent.run_async(AgentOrchestrator.WORKERS["auditor"],
                                                                         only_unrecorded=args.reaudit),
                                                  render_audit, prefix, t))
            attempts += results
            detail_units("auditor", results)
            failed = [r for r in results if r.status != "ok"]
            total = sum(len(u.function_ids) for u in AuditorAgent.select_units())
            phase_done(prefix, f"{len(results)} units" + (f" ({len(failed)} failed)" if failed else "")
                       + f", {count_rows('control')}/{total} handlers recorded", t)

        # [4/5] hacking: identifier 큐 적재 후 세 에이전트 동시 실행. resume 이면 큐는 그대로, 중단 때 running 이던 항목만 pending 으로
        if resume:
            added = QueueManager.load_new_controls() if args.reaudit else 0
            Console.detail(f"resume: recovered {QueueManager.recover()} running queue items, "
                           f"{count_rows('queue', "WHERE status = 'pending'")} pending"
                           + (f", {added} new control items (reaudit)" if args.reaudit else ""))
            if args.detective or args.chain:
                stage = "areas"
                attempts += add_detective_stage(args)
        else:
            counts = QueueManager.load_identifier(extensive=args.extensive_defense_check)
            Console.detail("identifier queue: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
            # detective 조사 단위: --area-source 의 영역마다 하나, 영역이 없으면 저장소 전체 하나
            counts = QueueManager.load_detective(args.area_source)
            Console.detail(f"detective queue ({args.area_source} areas): "
                           + ", ".join(f"{k} {v}" for k, v in counts.items()))
        prefix, t = phase_prefix(4, PHASES, "hacking"), time.monotonic()
        if not lv2:
            Console.line(prefix + "skipped")
        else:
            stage = "lv2"
            results = asyncio.run(run_with_status(AgentOrchestrator.run_async(lv2, chain=not args.skip_chain),
                                                  render_hacking, prefix, t))
            for name, rs in results.items():
                attempts += rs
                detail_units(name, rs)
            status = hypothesis_counts()
            merged = count_rows("merged_hypothesis", "WHERE status = 'merged'")
            # 체인 단계 회차별: 단위 수, 체인 가설 수, 확인 수, 확인된 것의 최고 CVSS (효과 측정용)
            for p in (1, 2):
                units = count_rows("queue", f"WHERE name = 'detective' AND item_kind = 'chain' AND item_key LIKE '{p}:%'")
                if not units:
                    continue
                row = LiteConnector.query(
                    "SELECT COUNT(*) AS n, SUM(status = 'success') AS ok, (SELECT MAX(cvss) FROM success "
                    "WHERE origin = 'chain' AND chain_pass = ?) AS top FROM hypothesis WHERE origin = 'chain' "
                    "AND chain_pass = ? AND status != 'superseded'", (p, p))[0]
                Console.detail(f"chain pass {p}: {units} units, {row['n']} hypotheses, confirmed {row['ok'] or 0}"
                               + (f", top CVSS {row['top']}" if row["top"] is not None else ""))
            Console.detail("hypotheses: " + ", ".join(f"{s} {status.get(s, 0)}"
                                                      for s in ("success", "abandoned", "open", "superseded"))
                           + f", merged {merged}")
            if "hacker" not in lv2:
                phase_done(prefix, f"hypotheses {sum(status.values())} (PoC skipped, "
                           f"{count_rows('queue', "WHERE name = 'hacker' AND status = 'pending'")} waiting in hacker queue)", t)
            else:
                phase_done(prefix, f"hypotheses {sum(status.values())} (confirmed {status.get('success', 0)}, "
                           f"abandoned {status.get('abandoned', 0)})", t)

        # [5/5] report: Reporter (Lv2 루프 밖. db 는 run_dir/map.sqlite 그대로)
        prefix = phase_prefix(5, PHASES, "report")
        if args.skip_reporter:
            Console.line(prefix + "skipped")
        else:
            stage = "reporter"
            out = run_reporter(prefix)
            attempts += [out["group"], *out["write"]]
        print_summary(started, attempts, hacking="hacker" in lv2, reported=not args.skip_reporter)
    except (InitializeFailedError, CodeQLError, LLMConfigError) as e:
        Console.error(f"{type(e).__name__}: {e}")
        return 1
    # FATAL_STATUS (401, 402). recon 은 큐가 없어 처음부터 다시. Lv2 큐 항목은 pending / running 으로 남아 --resume 으로 이어간다
    except ProviderError as e:
        if stage in ("recon", "audit"):
            Console.error(f"{type(e).__name__}: {e}. {stage} stopped; rerun from the start")
        elif stage == "reporter":
            Console.error(f"{type(e).__name__}: {e}. reporter stopped; rerun with --report-only "
                          f"{StaticInitializer.run_dir}")
        else:
            Console.error(f"{type(e).__name__}: {e}. lv2 stopped; rerun with --resume {StaticInitializer.run_dir}")
        return 1
    finally:
        StaticInitializer.shutdown()
        restore_logging()
    return 0

def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    Console.reset()
    Console.verbose = args.verbose
    restore = apply_tuning(args)
    try:
        if args.report_only is not None and args.resume is None:   # 둘 다 주면 main_run 의 충돌 검사가 알린다
            return main_report_only(args)
        return main_run(args)
    finally:
        restore()


if __name__ == "__main__":
    sys.exit(main())
