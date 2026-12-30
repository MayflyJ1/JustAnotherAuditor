<h1><img src="https://raw.githubusercontent.com/MayflyJ1/JustAnotherAuditor/main/assets/logo.svg" alt="JAA logo" width="40" align="top"> Just-Another-Auditor</h1>

<img src="https://raw.githubusercontent.com/MayflyJ1/JustAnotherAuditor/main/assets/banner.svg" alt="Just Another Auditor. No PoC, No finding" width="100%">

Multi-agentic code auditor, for CVE hunting-like research.<br>
Made by a lazy-ass CS student, not wanting to lift a finger for finding CVEs

```
jaa --target ./some-repo
```

# Core Features
Tired of LLMs spamming you with "vulnerabilities" that turn out to be trash? Make them bring proof.

- Thorough static scan on code, powered by CodeQL and LLMs
- Automated PoC writing, executed in local Docker containers and re-verified by a separate reviewer
- Chaining confirmed findings into higher-impact vulnerabilities
- Report drafts grouped by root cause, with CWE and CVSS 3.1 vector
- Pick up anytime where you dropped off (`--resume`)

# Made for
- Individual security researchers searching for vulnerabilities on open source repos
- Developers who want a thorough code audit of their own code

# Test Results
35 published advisories across 5 open source projects, as of 2026-12-28: 1 Critical, 7 High, 26 Moderate, 1 Low.
Tested on Ubuntu 24.04 LTS and macOS.

| Repository | Advisory | Severity (CVSS) | CVE |
|---|---|---|---|
| [indico/indico](https://github.com/indico/indico) | [GHSA-8jf6-2275-3wcm](https://github.com/indico/indico/security/advisories/GHSA-8jf6-2275-3wcm) | Moderate | Pending |
| [indico/indico](https://github.com/indico/indico) | [GHSA-g3j6-p33m-m226](https://github.com/indico/indico/security/advisories/GHSA-g3j6-p33m-m226) | Moderate | Pending |
| [indico/indico](https://github.com/indico/indico) | [GHSA-c5rp-2r66-phhw](https://github.com/indico/indico/security/advisories/GHSA-c5rp-2r66-phhw) | Low | Pending |
| [pyload/pyload](https://github.com/pyload/pyload) | [GHSA-jchh-84j5-v5gh](https://github.com/pyload/pyload/security/advisories/GHSA-jchh-84j5-v5gh) | Moderate (6.5) | [CVE-2026-150355](https://nvd.nist.gov/vuln/detail/CVE-2026-150355) |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-fqp6-x89j-4wcq](https://github.com/rommapp/romm/security/advisories/GHSA-fqp6-x89j-4wcq) | High (8.0) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-jh62-v95f-jxwp](https://github.com/rommapp/romm/security/advisories/GHSA-jh62-v95f-jxwp) | High (8.0) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-4r94-6v84-wq9c](https://github.com/rommapp/romm/security/advisories/GHSA-4r94-6v84-wq9c) | High (7.1) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-cjmp-g72r-fgvg](https://github.com/rommapp/romm/security/advisories/GHSA-cjmp-g72r-fgvg) | High (7.1) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-7p73-8vq9-x57v](https://github.com/rommapp/romm/security/advisories/GHSA-7p73-8vq9-x57v) | Moderate (6.5) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-8f26-x5jv-x57v](https://github.com/rommapp/romm/security/advisories/GHSA-8f26-x5jv-x57v) | Moderate (6.5) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-hmfp-j4j9-cf3f](https://github.com/rommapp/romm/security/advisories/GHSA-hmfp-j4j9-cf3f) | Moderate (6.5) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-rmj3-php6-gj5c](https://github.com/rommapp/romm/security/advisories/GHSA-rmj3-php6-gj5c) | Moderate (6.5) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-vmg6-p8wh-77p3](https://github.com/rommapp/romm/security/advisories/GHSA-vmg6-p8wh-77p3) | Moderate (6.5) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-gjfv-jq6p-m2w4](https://github.com/rommapp/romm/security/advisories/GHSA-gjfv-jq6p-m2w4) | Moderate (5.3) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-qxph-vh5c-cj6c](https://github.com/rommapp/romm/security/advisories/GHSA-qxph-vh5c-cj6c) | Moderate (5.3) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-f24w-m56h-pffq](https://github.com/rommapp/romm/security/advisories/GHSA-f24w-m56h-pffq) | Moderate (4.9) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-5rg4-m4p5-2fw2](https://github.com/rommapp/romm/security/advisories/GHSA-5rg4-m4p5-2fw2) | Moderate (4.3) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-p8vf-c3mg-9rxh](https://github.com/rommapp/romm/security/advisories/GHSA-p8vf-c3mg-9rxh) | Moderate (4.3) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-qw4h-prc4-wp93](https://github.com/rommapp/romm/security/advisories/GHSA-qw4h-prc4-wp93) | Moderate (4.3) | - |
| [rommapp/romm](https://github.com/rommapp/romm) | [GHSA-xmhc-399w-27qc](https://github.com/rommapp/romm/security/advisories/GHSA-xmhc-399w-27qc) | Moderate (4.3) | - |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-7gg4-cm2v-2p42](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-7gg4-cm2v-2p42) | Moderate (6.5) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-7h42-2qmc-rfw4](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-7h42-2qmc-rfw4) | Moderate (6.5) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-p93c-6m6f-h588](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-p93c-6m6f-h588) | Moderate (6.5) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-p9gr-v4cj-7wvx](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-p9gr-v4cj-7wvx) | Moderate (6.4) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-q9j5-86v5-r2hg](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-q9j5-86v5-r2hg) | Moderate (5.4) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-c34j-hcg4-386m](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-c34j-hcg4-386m) | Moderate (4.3) | Pending |
| [TandoorRecipes/recipes](https://github.com/TandoorRecipes/recipes) | [GHSA-pmqm-pmxf-fr3g](https://github.com/TandoorRecipes/recipes/security/advisories/GHSA-pmqm-pmxf-fr3g) | Moderate (4.3) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-8x9f-5p9p-qw3g](https://github.com/Unleash/unleash/security/advisories/GHSA-8x9f-5p9p-qw3g) | Critical (9.6) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-fqvx-7r7p-qv45](https://github.com/Unleash/unleash/security/advisories/GHSA-fqvx-7r7p-qv45) | High (8.2) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-cfv8-pgmw-j5q5](https://github.com/Unleash/unleash/security/advisories/GHSA-cfv8-pgmw-j5q5) | High (7.5) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-jjv4-wjj6-wxg8](https://github.com/Unleash/unleash/security/advisories/GHSA-jjv4-wjj6-wxg8) | High (7.1) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-6888-5v48-wp45](https://github.com/Unleash/unleash/security/advisories/GHSA-6888-5v48-wp45) | Moderate (6.5) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-hhcp-38g2-wjcp](https://github.com/Unleash/unleash/security/advisories/GHSA-hhcp-38g2-wjcp) | Moderate (6.5) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-qmp6-rcx4-xghv](https://github.com/Unleash/unleash/security/advisories/GHSA-qmp6-rcx4-xghv) | Moderate (6.5) | Pending |
| [Unleash/unleash](https://github.com/Unleash/unleash) | [GHSA-v7hc-7f2m-w8rh](https://github.com/Unleash/unleash/security/advisories/GHSA-v7hc-7f2m-w8rh) | Moderate (6.5) | Pending |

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

# Coming Soon
- Lowering token usage
- Support for repos built with multiple languages
- Budget limit features
- Web viewer for easier reading
- Report delivery and alerts via email or Slack

# Safety
- PoCs are real exploits run against the target in local Docker containers. Use `--exec-network-none` to block the network in the run step. The build step keeps network access to install dependencies.
- This project is for security research only. Only audit code you are allowed to test, and report findings through the project's security policy (coordinated disclosure).
- `logs/` and `poc/` contain working exploits for unpatched issues. Do not publish them.

# License
Apache-2.0