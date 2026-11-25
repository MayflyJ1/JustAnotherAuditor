# Just-Another-Auditor
Multi-agentic code auditor. For CVE hunting-like research.
Made by a lazy-ass CS student, not wanting to lift a finger for finding CVEs

```
jaa --target ./some-repo
```

# Core Features
- Thorough static scan on code, powered by CodeQL and LLMs
- Automated PoC writing, executed in local Docker containers and re-verified by a separate reviewer
- Chaining confirmed findings into higher-impact vulnerabilities
- Report drafts grouped by root cause, with CWE and CVSS 3.1 vector
- Pick up anytime where you dropped off (`--resume`)

# Made for
- Individual security researchers searching for vulnerabilities on open source repos
- Developers who want a thorough code audit of their own code

# Test Results
## add a chart of cve, ghsa gained using this program 대충 한 12월 쯤에 ㄱㄱ

# Requirements
- Python 3.14+
- [CodeQL CLI](https://github.com/github/codeql-cli-binaries) on `PATH`
- Docker (only for the Hacker and Reviewer, which build and run PoCs)
- API keys for the models in `models.yaml` (default: `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`)

Supported target languages: Python, JavaScript/TypeScript.

# Installation
```
pip install just-another-auditor
```
From source:
```
git clone https://github.com/MayflyJ1/JustAnotherAuditor
cd JustAnotherAuditor
pip install -e .
```

# How to use
Put the API keys in a `.env` file. JAA reads the first `.env` found from the current directory upward, or the file given with `--env-file`. Variables already set in the shell take precedence.
```
ANTHROPIC_API_KEY=...
DEEPSEEK_API_KEY=...
```

Full run:
```
jaa --target ./some-repo --exec-network-none
```

Find hypotheses only, without writing PoCs:
```
jaa --target ./some-repo --skip-hacker --skip-reviewer --skip-reporter --skip-chain
```

Continue a stopped run, or write PoCs for the hypotheses left by the run above:
```
jaa --target ./some-repo --resume results/some-repo/<UTC>
```

Rewrite the reports of a finished run:
```
jaa --target ./some-repo --report-only results/some-repo/<UTC>
```

## Recommendations
- This is an assiste tool, built on the premise of HITL. Report drafts are drafts: verify and rewrite them before sending.
- Use your own CodeQL query for each tests. It **significantly** enhances the result. If you don't know or too lazy to write a CodeQL query, don't worry; LLMs can work miracles.

## Models
Each agent uses a profile from `models.yaml`. The default sends the long, judgment-heavy conversations to a strong model and the high-volume ones to a cheap model:

| Profile | Default model | Agents |
|---|---|---|
| strong | claude-opus-4-8 | Auditor, Detective, Reviewer |
| cheap | deepseek-v4-pro (Anthropic-compatible API) | Recon, Identifier, Hacker, Reporter |

To change models, copy the packaged file, edit it and pass it with `--models`:
```
python -c "import jaa, pathlib; print(pathlib.Path(jaa.__file__).parent / 'config/models.yaml')"
jaa --target ./some-repo --models ./models.yaml
```

## Options
`jaa --help` lists every option. They are grouped as:

| Group | Options |
|---|---|
| input and output | `--target`, `--out-dir`, `--db`, `--report-lang`, `--verbose` |
| config files | `--models`, `--env-file` |
| run modes | `--resume`, `--report-only`, `--reaudit`, `--detective`, `--chain`, `--reuse-codeql` |
| skip | `--skip-recon`, `--skip-auditor`, `--skip-identifier`, `--skip-detective`, `--skip-hacker`, `--skip-reviewer`, `--skip-reporter`, `--skip-chain` |
| analysis scope | `--language`, `--routes-query`, `--taintpaths-query`, `--exclude-dir`, `--exclude-file`, `--max-paths`, `--security-policy`, `--extensive-defense-check`, `--area-source` |
| run limits | `--ram`, `--workers`, `--max-iterations`, `--max-tokens`, `--max-failed-hacker`, `--max-failed-identifier`, `--exec-network-none`, `--docker-concurrency`, `--container-memory`, `--container-cpus`, `--max-poc-file-bytes` |

A skip that leaves a later stage without input stops before the run. For example, `--skip-hacker` also needs `--skip-reviewer` and `--skip-chain`, because the Reviewer only judges Hacker PoCs.

If the target has a security policy (`SECURITY*` in the root, `docs/` or `.github/`), the agents read it to decide what counts as a vulnerability. Pass other documents with `--security-policy`.

## Output
Each run writes to `results/<target name>/<UTC>/` in the current directory:
```
map.sqlite                         map, hypotheses, verdicts (SQLite)
codeql/                            CodeQL database and query results
logs/<kind>.jsonl                  every LLM call, tool call and PoC execution, one record per line
poc/hypothesis<h>/attempt<a>/poc/  PoC files
poc/hypothesis<h>/attempt<a>/logs/ build and run output of each execution
report/index.md                    list of report groups
report/group<N>.md                 report draft per root cause
```

# How it works
```mermaid
flowchart LR
    T[target repo] --> M[CodeQL map]
    M --> R[Recon]
    M --> A[Auditor]
    R --> I[Identifier]
    A --> I
    T --> D[Detective]
    I --> H[Hacker]
    D --> H
    H --> V[Reviewer]
    V -->|confirmed| C[Chain stage]
    C --> H
    V -->|confirmed| P[Reporter]
    V -->|rejected| I
    V -->|rejected| D
```

1. **map**: CodeQL extracts functions, calls, HTTP entrypoints, sinks, defenses and taint paths into `map.sqlite`.
2. **recon**: Recon fills gaps in the map. Areas of the attack surface are assigned for the Detective.
3. **audit**: the Auditor records the access control facts of every HTTP handler.
4. **hacking**: Identifier, Detective, Hacker and Reviewer run concurrently from queues. Hypotheses that fail go back to the agent that made them, until they are confirmed or abandoned. When the queues are empty, the chain stage links confirmed findings.
5. **report**: the Reporter groups confirmed findings by root cause and writes a draft per group.

# Agents in this project

## Recon Agent
Reviews each entrypoint the CodeQL map found: identifies defenses, adds taint paths and entrypoints CodeQL missed, and groups handlers that should share the same checks (peers).

## Auditor Agent
Goes through every HTTP handler and records who may call it, which resource it touches, what operation it performs and whether it checks ownership. These records are what the Identifier uses to find missing authorization.

## Identifier Agent
Turns map items into testable hypotheses: taint paths, peer groups with an inconsistent check, defenses that can be bypassed, and the Auditor's control records. Revises a hypothesis when its PoC shows a precondition was wrong.

## Detective Agent
Investigates an area of the code in a long conversation without the map, the way a human auditor reads code. Finds what the map-based agents cannot see, such as business logic flaws. Also runs the chain stage.

## Hacker Agent
Writes a PoC for one hypothesis: a Dockerfile that runs the target and a script that triggers the issue. Builds and runs it in Docker, fixes it, and submits it or gives up with a reason.

## Reviewer Agent
Gets only the submitted PoC directory. Runs it again itself and approves or rejects it. Approval needs output that can only come from the target. Assigns CWE and CVSS 3.1 vector.

## Reporter Agent
Groups confirmed findings by root cause and writes a report draft per group in `--report-lang`. It does not change verdicts.

# Safety
- PoCs are real exploits run against the target in local Docker containers. Use `--exec-network-none` to block the network in the run step. The build step keeps network access to install dependencies.
- This project is for security research only. Only audit code you are allowed to test, and report findings through the project's security policy (coordinated disclosure).
- `logs/` and `poc/` contain working exploits for unpatched issues. Do not publish them.

# License
Apache-2.0