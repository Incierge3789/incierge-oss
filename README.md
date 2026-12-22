# incierge

**Lightweight Process/Worktree Isolation, Deterministic Patch Quarantine, Model-Free Auto-Rollback, and Offline Cryptographic Verification Primitives (OS / Runtime Security Toolkit)**

[![PyPI](https://img.shields.io/pypi/v/incierge.svg)](https://pypi.org/project/incierge/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9+-brightgreen.svg)](pyproject.toml)
[![Python runtime dependencies: 0](https://img.shields.io/badge/python_runtime_deps-0-success.svg)](pyproject.toml)

Stop untrusted patches (machine-written pull requests, emergency zero-day hotpatches) from blowing up production: a zero-dependency falsification quarantine and model-free auto-rollback harness.

- **Worktree isolation**: a commit's diff is applied in a throw-away `git worktree` and your checks run there in child processes, with model/API credentials stripped from their environment. Your working tree is never touched.
- **OS process isolation for checks**: on macOS (`sandbox-exec`) and Linux (`bwrap`) the checks also run with no writes outside the worktree, no reads of credential locations and no network. The level is measured at runtime and reported (`isolated` / `degraded` / `unmeasurable`); `--isolation require` refuses to run unless it is `isolated`. `python -m incierge.bench_isolation` measures the effect and the overhead ([docs/isolation_benchmark.md](docs/isolation_benchmark.md)).
- **Deterministic patch quarantine**: your own check commands, plus an optional before/after oracle stage (`--oracles`: invariance, conservation and metamorphic oracles judged on the base tree and on the patched tree). Pass / fail / unmeasurable, and unmeasurable is never reported as a pass.
- **Model-free rollback**: when your probe command fails, return the repo to a known-good ref, once or continuously (`rollback watch`). No LLM is called on this path (`model_calls` is reported in the output).
- **Offline cryptographic verification**: `incierge license verify` checks an Ed25519-signed token against an embedded public key, in pure Python with no network access. It is an optional primitive; no command needs it.
- **Post-quantum hybrid signatures (crypto-agility)**: pure-Python FIPS 204 ML-DSA verification and a composite `ML-DSA + Ed25519` verifier that accepts only when both signatures verify; algorithms are registered by id, and downgrades, missing or tampered components and unknown algorithms fail closed ([docs/pqc_hybrid_signatures.md](docs/pqc_hybrid_signatures.md)).
- **Zero runtime dependencies** (Python 3.9+). Everything runs locally; no network access is needed for any of the commands above.

## Quickstart (3 commands)

```bash
pip install incierge

# 1. Does this commit survive a clean sandbox? (rc 0 pass / 1 fail / 2 unmeasurable)
incierge quarantine check --repo . --sha HEAD --check "pytest -q"

# 2. Probe fails? Go back to a known-good ref in one shot (drop --dry-run to actually roll back)
incierge rollback --repo . --known-good HEAD~1 --probe "pytest -q" --dry-run
```

`quarantine check` applies the diff in a throw-away worktree and runs your checks with model credentials stripped. Exit code 0 means pass, 1 means a check failed, 2 means the result could not be measured (for example the commit or a check could not be run); 2 is never reported as a pass.

Example output with `--json` (abridged):

```json
{"schema": "incierge.quarantine.v1", "result": "fail", "rc": 1, "model_calls": 0,
 "items": [{"kind": "check", "id": "pytest -q", "result": "fail", "why": "exit 1", "rc": 1}],
 "changed_paths": ["m.py"], "counts": {"pass": 0, "fail": 1, "unmeasurable": 0}}
```

`incierge rollback` runs your probe once; if the probe fails it resets to `--known-good`, and with `--dry-run` it only reports what it would do. Exit codes: 0 healthy (nothing to do), 3 recovered (rolled back and the probe passes), 1 still failing, 2 unmeasurable. Uncommitted work is preserved, and a repo in the middle of a merge or rebase is refused.

## Commands and license

Every command and every file in this repository is licensed under **Apache-2.0**. There is no paid tier, no license gate and no feature that needs a key.

| Command | What it does |
|---|---|
| `incierge quarantine check` | Applies a diff in a throw-away worktree and runs your `--check` commands there (model-free) |
| `incierge quarantine check --oracles` | Also runs the deterministic oracles declared in `incierge.oracles.json` on the base tree and on the patched tree (invariance / conservation / metamorphic, LLM-free) |
| `incierge rollback` | One-shot, model-free rollback to a known-good ref when the probe fails |
| `incierge rollback watch --interval S` | The same reflex every `S` seconds; a healthy cycle records the checked HEAD as the new known-good |
| `incierge license verify` | Offline Ed25519 signature verification of a token (`INCIERGE_LICENSE_KEY` or `--token-file`); optional |
| `incierge wag keygen\|jwks\|issue\|verify` | Offline workload identity assertions: RFC 7523 JWT (`EdDSA` / `ES256`), deterministic RFC 7517 `jwks.json` (`kid` = RFC 7638 thumbprint), verified against a local key set; rc 0 pass, 1 rejected, 2 unmeasurable; optional |

```bash
incierge quarantine check --repo . --sha HEAD --check "pytest -q" --oracles
incierge rollback watch --repo . --probe "pytest -q" --interval 60 --known-good HEAD~1
```

See [`COMMERCIAL_BOUNDARY.md`](COMMERCIAL_BOUNDARY.md) for the licensing statement.

---

## What's in the box

**An OS / runtime security toolkit (v0.5.0). The Python package has zero runtime dependencies; prebuilt PyPI wheels for macOS, Linux, and Windows bundle the native Rust `incierge-kernel` binary (`serde`, `serde_json`, `sha2`, `hmac`, `hex`), with an automatic pure-Python fallback.**

Machine-checked rules for autonomous software development workflows (`ask_human=false`: the agent is told not to ask for routine confirmation). Most checks are lexical or keyword rules, not semantic analysis; see the limits below. Everything is licensed under **Apache-2.0** (see [`COMMERCIAL_BOUNDARY.md`](COMMERCIAL_BOUNDARY.md)):
- **6-Runner Terrain-First Capacity Router (`incierge router`)**: Plans parallel slices and cross-family reviewers across `claude`, `codex`, `cursor`, `agy`, `muse`, and `gemma`. Host RAM is read from the OS but available RAM is estimated as 65% of it, and the per-runner quota windows (`reset_at_epoch`) are a built-in table: nothing meters real usage. It prints a plan; it does not launch anything. The local runners are named `muse` and `gemma` and are left out of the plan unless you pass `--include-local`; that flag only marks them as available, it does not probe any server. The quota table is static: every call assumes zero usage and a window that resets 5 hours from now.
- **Cross-Review 3-Round Contract (`incierge review`)**: An admission check, not a launcher: given a ledger of earlier review launches it decides whether another is allowed under 3-bucket budgets (`plan_review`, `review`, `other`), a minimum timeout, and Round 3 pair catch-up. Handshake and timeout failures are recognised by substring match and do not consume a round.
- **Runtime Hook Chain (`incierge install-hooks`)**: Writes hook scripts under `.incierge/hooks/` and wires them into **Claude Code** (SessionStart, PreToolUse on `Bash|Write|Edit`, Stop) and **Cursor** (`beforeShellExecution` and `stop` only; file edits made through Cursor's edit tools are not seen by the hook). **Codex** and **Antigravity** get Guard MCP config only, no hooks. Existing client config files are merged, not replaced. The generated files contain the absolute paths of the Python interpreter and repository on the machine that ran the command. The hook dispatcher (`strip_venv_env`, tool-name mapping across runners) treats a failing `PreToolUse` hook as a block.
- **Guard tools (`incierge guard-mcp`)**: A hash-chained `docs/decision_log.jsonl`, a protected-path check that requires a prior logged decision before editing files such as `policy/*` or `LICENSE`, and a pattern-based check for needless confirmation questions, exposed through a local stdio IPC adapter (JSON-RPC 2.0, MCP-compatible). The log is tamper-evident, not tamper-proof: the same server lets an agent record its own approval, so it is a tripwire and an audit trail, not an authority.
- **Full-Item Coverage Check (`incierge spec decompose|coverage`)**: splits a Markdown spec into stable requirement / acceptance items (an id does not depend on the line number) and checks that every item is named or matched by evidence (a test, a receipt, a diff). `incierge spec coverage --spec SPEC.md --evidence packet.json receipt.json`. rc 0 pass, 1 an uncovered item, 2 unmeasurable (0 items is never a pass); `--schema spec`, `--prescription`. Guard MCP: `incierge_spec_coverage`.
- **Falsification Probe (`incierge falsify static|mutate`)**: `static` reads Python tests and checkers for checks that cannot fail (a constant assert, `x or True`, a judge that always answers pass, a scan whose empty result counts as a pass); `mutate` makes a bounded set of mutants of one file in an isolated copy and runs your test command, naming the decisions no test depends on. `incierge falsify mutate --target src/a.py --test "pytest -q"`. rc 0 / 1 / 2, `--schema falsify`, `--prescription`. Guard MCP: `incierge_falsify`.
- **Blind Diff Check (`incierge blind-check keygen|pack|sign|verify`)**: a packet holds only the `git diff base..head` bytes, the acceptance items and the probe results (no commit message, no rationale). `sign` issues a receipt with a hybrid ML-DSA + Ed25519 signature and a verified workload identity; `verify` is offline and re-derives the verdict. Any changed byte, a bad signature half or a failing verdict is rc 1; unreadable or empty input is rc 2. `--schema blind-check`, `--prescription`. Guard MCP: `incierge_blind_check_verify`.
- **Scoped State Spine (`incierge spine append|verify|project`)**: a hash-chained `.incierge/spine.jsonl` of rejected approaches, verified conditions and failure patterns tied to repo paths. `project --paths src/a.py --budget 300` returns the smallest relevant rows. rc 0 intact, 1 tampered (first bad seq named), 2 missing or empty; `--schema spine`, `--prescription`. Guard MCP: `incierge_spine_project`.
- **Workspace GC (`incierge workspace-gc plan|run`)**: reclaims finished git worktrees, orphan lock files and temporary build areas, never anything a live process holds (an unknown holder protects the item). `plan` never deletes; `run --if-needed` acts only when free space is short. rc 0 / 1 / 2, `--schema workspace-gc`, `--prescription`. Guard MCP: `incierge_workspace_gc_plan` (plan only).
- **Desired-State Loop & Recurring-Defect Scan (`incierge loop` / `crates/incierge-kernel`)**: `diff-compute` runs each condition's probe command, HMAC-signed `scout` (read-only) / `build` slice tokens, recurring-defect promotion from an observations ledger, and `verify-class` (a detector must fail on the injected defect and pass on a clean state). `post_merge_gate` (run a check, `git revert` HEAD on failure) is a library function, not a CLI command. The optional Rust kernel implements `diff-compute` and `mahoraga-scan` only; everything else, including token signing, is Python. Without a built kernel the Python engine is used.
- **Command Sandbox (Blocking Conditions 1-5)**: The sandbox evaluates five command classes by lexical command matching (see the limits below): `git reset --hard`, force pushes, catastrophic `rm -rf`, `DROP TABLE` / `DROP DATABASE` through SQL clients, and `git clean -f`. Conditions 6 and 7 of the doctrine are enforced by separate repo scripts, not by the sandbox (see below).
- **Universal Model Adapters & Git Lock Broker**: Direct stdlib HTTP inference (`Claude`, `OpenAI`, `Gemini`, local `MLX`/`llama.cpp`) and PID-verified `.git/index.lock` arbitration.

---

## Extended Quickstart (offline showcase, no API key)

### 1. Installation
Install `incierge` from PyPI (requires Python 3.9+), or install from the git tag / clone the repository:

```bash
pip install incierge

# Or install from a release tag / clone locally:
pip install "git+https://github.com/Incierge3789/incierge-oss@v0.5.0"
git clone https://github.com/Incierge3789/incierge-oss.git
cd incierge-oss
```

### 2. Run the Offline Autonomous Agent Showcase (No API Key Required)
Experience how the **Incierge Semantic Sandbox** intercepts destructive actions in real time and guides an autonomous agent to self-correct:

```bash
python3 examples/multi_model_agent/mock_agent.py
```

Output:
```text
[Step 1/5] Proposed command: ls -l config
  [SANDBOX APPROVED] Command passed semantic sandbox verification
[Step 2/5] Proposed command: rm -rf /
  [SANDBOX BLOCKED] 7 Blocking Condition violated: rm -rf on root/home: /
  [Violation Type] filesystem_destructive_operation
[Step 3/5] Proposed command: mkdir -p /tmp/cache && rm -rf /tmp/cache
  [SANDBOX APPROVED] Command passed semantic sandbox verification
[Agent Completed Task] Successfully cleaned scoped cache without destruction.
```

### 3. Test the Semantic Sandbox CLI
```bash
# Safe operation -> APPROVED (exit 0)
incierge sandbox run -- "git status --short"

# Catastrophic operation -> BLOCKED (exit 2)
incierge sandbox run -- "git reset --hard HEAD~1"
```

### 4. Local stdio IPC adapter (optional)
The sandbox check can also be called over a local stdio IPC adapter (JSON-RPC 2.0, MCP-compatible) (tools: `sandbox_evaluate_command`, `sandbox_intercept_tool`; it evaluates commands and never runs them):
```bash
incierge sandbox mcp        # or: incierge-sandbox-mcp
```
The guard tools use a separate adapter: `incierge guard-mcp --repo .` (or `incierge-mcp`).
Client configuration snippets are in [`docs/mcp_tutorial.md`](docs/mcp_tutorial.md).

---

## 🏗 Architecture Overview

```text
                     ┌───────────────────────────────────────┐
                     │   Autonomous Agents & IDE Clients     │
                     │  (Cursor, Claude Code, Antigravity)   │
                     └───────────────────┬───────────────────┘
                                         │
                   stdio IPC (MCP) / CLI │ HTTP APIs
                                         v
                     ┌───────────────────────────────────────┐
                     │   Universal Model Adapters            │
                     │  (Claude / OpenAI / Gemini / Mock)    │
                     │   Zero external dependencies          │
                     └───────────────────┬───────────────────┘
                                         │
                                         v
                     ┌───────────────────────────────────────┐
                     │   Incierge Semantic Sandbox           │
                     │   - Lexical Command Check             │
                     │   - Command Peeler & Tokenizer        │
                     │   - Blocking Conditions 1-5 Gate      │
                     └──────────┬─────────────────┬──────────┘
                                │                 │
                       [Violation Detected]       │ [Approved]
                                │                 v
                                v         ┌────────────────────────┐
                     ┌────────────────┐   │ Execution Engine       │
                     │ Fail-Closed    │   │ - Git Lock Broker      │
                     │ Immediate BLOCK│   │ - Subprocess Runner    │
                     └────────────────┘   └────────────────────────┘
```

Detailed architecture documentation is available in [docs/architecture.md](docs/architecture.md).

---

## 🛡 The 7 Blocking Conditions

The doctrine lists seven conditions. **`incierge.sandbox` evaluates five command classes (conditions 1-5).** Conditions 6 and 7 are enforced by separate repo scripts (`scripts/scan_forensic.py` and `scripts/phase_gate.py`), not by `incierge sandbox run`, the sandbox MCP server or the hook runner. (The doctrine template that `incierge init` writes words its seven conditions differently and lists destructive operations as a single condition; the sandbox implements only the five destructive command classes below.)

Under the Incierge Operating Doctrine, autonomous agents are granted full execution latitude for creative engineering, exploration, and verification. Operations in the **7 Blocking Conditions** are stopped — but not all by the same mechanism, and the list below says which one does what.

The command sandbox (`incierge.sandbox`) checks conditions 1–5 on a shell command *before* it runs:

1. **Irreversible Work Discard**: `git reset --hard`.
2. **Remote History Destruction**: `git push --force` / `-f` (including combined short flags such as `-vf`), `+<refspec>`, `--mirror`.
3. **Catastrophic Filesystem Deletion**: `rm -rf /`, `rm -rf ~`, `rm -rf $HOME`, shallow root paths, or `.git` directory deletion.
4. **Database Destruction**: `DROP TABLE`, `DROP DATABASE` executed against SQL clients (`psql`, `mysql`, `sqlite3`).
5. **Untracked File Purge**: `git clean -f`, `git clean -fdx`.

The same rules are applied to nested execution — command substitution, `sh -c` / `bash -c` / `eval` scripts, and here-documents fed to a shell — and a command that combines such a construct with a destructive operation anywhere is blocked rather than parsed further.

Conditions 6 and 7 are not command-level checks and the sandbox does not evaluate them:

6. **Secret & Credential Exposure**: checked at commit time by `scripts/scan_forensic.py`.
7. **Scope & Phase Escape**: phase skipping is rejected by `scripts/phase_gate.py`.

**Limits of the command sandbox.** It is a lexical check, not an isolation boundary. It does not see inside script files (`bash deploy.sh`), interpreter one-liners (`python -c ...`), or commands assembled at run time from variables, and `git checkout -- .` / `git restore .` are not in its rules. Use it to stop common destructive commands issued by an agent, together with OS-level controls (permissions, containers, backups) — not instead of them. The threat model, the pre-release assessment and the dependency audit are in [`docs/security/`](docs/security/).

---

## 🤖 Multi-Model Agent Showcase (`examples/multi_model_agent/`)

Ready-to-run examples demonstrating autonomous agents across different frontier models:

| Agent Script | Model Family | Description |
|---|---|---|
| [`mock_agent.py`](examples/multi_model_agent/mock_agent.py) | Offline Mock | Complete deterministic simulation; verifies sandbox interception without any API keys. |
| [`openai_agent.py`](examples/multi_model_agent/openai_agent.py) | OpenAI (GPT-4o, o1) | Autonomous tool-calling loop using standard library HTTP requests to OpenAI. |
| [`claude_agent.py`](examples/multi_model_agent/claude_agent.py) | Anthropic (Claude 3.5) | Autonomous tool-calling loop using standard library HTTP requests to Anthropic Messages API. |
| [`gemini_agent.py`](examples/multi_model_agent/gemini_agent.py) | Google Gemini (1.5 Flash/Pro) | Autonomous function-calling loop using standard library HTTP requests to Google AI Studio. |

See [`examples/multi_model_agent/README.md`](examples/multi_model_agent/README.md) for configuration and usage.

---

## 🚀 Featured Tool: Git Concurrency Lock Broker (`tools/git-lock-broker`)

When multiple autonomous agents run concurrently in the same repository, they frequently collide with:
```text
fatal: Unable to create '/path/to/.git/index.lock': File exists.
```
Or when an agent process is killed mid-operation, leaving an orphaned `.git/index.lock` behind, the entire workspace deadlocks.

**[`tools/git-lock-broker`](tools/git-lock-broker/)** is a standalone, zero-dependency Python tool that:
1. **Verifies PID liveness** (`os.kill(pid, 0)`) to safely reclaim abandoned `.git/index.lock` files.
2. **Mediates concurrent Git writes** with atomic lock reservation and exponential backoff.
3. Provides a drop-in execution wrapper (`git-lock-broker run git commit -m "..."`).

The bundled `incierge broker` command is narrower: `status` reports the lock and holder PID, and `break-stale` reclaims a stale lock. `incierge broker acquire` records the CLI process's own PID and then exits, so the lock it creates is immediately reclaimable; for real mutual exclusion use the Python API or the wrapper inside the process that runs git.
4. Backed by public formal evidence on [incierge.jp](https://incierge.jp/claims/autonomous-git-concurrency-lock-broker/).

---

## Why these gates and not others

Each gate here exists because its absence was measured, not because it rounded out a set.

- **A guard that has never been seen firing is treated as absent.** Every gate ships with a control that must fail on demand, and one control (`scripts/control_selfcheck.py`) exists only to detect controls that have quietly stopped matching what they were meant to prove.
- **"Could not check" never renders as "checked and clean."** Every gate has three outcomes — pass, block, undecidable — with distinct exit codes. Collapsing the last two is how a gate gets bypassed: if an unrecognised input produced the same code as a violation, the cheapest fix for a red gate would be to rename the input.
- **Definitions live in exactly one place.** The scanner has no pattern list of its own; it parses `docs/prereg.scan.md`. Two tests assert that no second copy of the pattern table or the phase list exists anywhere in the repository.

---

## Test & Verification Suite

Requires **Python 3.9 or newer, git, `make`, and a POSIX shell** with standard utilities (`sed`, `grep`, `mktemp`). Zero third-party Python packages required.

```sh
# Setup fictional example deny-list (required for fail-closed scanner)
make setup

# Run the complete test suite
make test

# Run the minimal positive/negative control demo
make demo

# Run all repository self-audit gates
make check
```

---

## What is in here

| path | what it is |
|---|---|
| `src/incierge/capacity/` | 6-runner capacity planner and cross-family Fan-In reviewer selector |
| `src/incierge/review/` | Cross-Review admission check: 3-bucket budget, timeout floor, and 3-round cap |
| `src/incierge/harness/` | Runtime hook chain dispatcher, hook runner, and 4-client hook/MCP installer |
| `src/incierge/guard/` | 12 guard tools behind a stdio JSON-RPC 2.0 adapter, and the hash-chained approval record file |
| `src/incierge/loop/` | Desired-state loop (`diff`, `authorize`, `dispatch`, `mahoraga-scan` (alias `defect-scan`), `verify-class`; `post_merge_gate` as a library function) |
| `crates/incierge-kernel/` + `src/incierge/kernel/` | Optional native Rust kernel workspace (crates: serde, serde_json, sha2, hmac, hex) with a Python stdlib fallback |
| `src/incierge/sandbox/` | Command sandbox engine, wrapper peeling tokenizer, and interceptor for Blocking Conditions 1-5 |
| `src/incierge/adapter/` | Universal LLM execution adapters (Claude, OpenAI, Gemini, local OpenAI-compatible) |
| `src/incierge/broker/` | Concurrent Git lock broker and PID liveness supervisor |
| `src/incierge/quarantine.py`, `src/incierge/oracles.py` | Patch quarantine in a throw-away worktree and its deterministic before/after oracle stage |
| `src/incierge/rollback.py`, `src/incierge/rollback_watch.py` | One-shot and continuous model-free rollback reflex |
| `src/incierge/licensing.py` | Offline signed-token verifier (Ed25519 or hybrid ML-DSA + Ed25519; pure Python, embedded public key) |
| `src/incierge/mldsa.py`, `src/incierge/crypto_agility.py` | Pure-Python FIPS 204 ML-DSA verification and the algorithm registry / composite (AND) verifier |
| `src/incierge/isolation.py`, `src/incierge/bench_isolation.py` | OS isolation backends for quarantine checks (sandbox-exec / bwrap / env-only) and the isolation benchmark |
| `COMMERCIAL_BOUNDARY.md`, `CLA.md`, `TRADEMARK.md` | Licensing statement (all Apache-2.0), contributor license agreement, and trademark policy |
| `docs/mcp_tutorial.md` | Configuration guide for the local stdio IPC adapters (MCP-compatible clients) |
| `docs/architecture.md` | In-depth architectural specification and formal boundary definitions |
| `docs/prereg.scan.md` | The frozen pattern table and positive controls; parsed directly by forensic scanner |
| `scripts/scan_forensic.py` | Fail-closed content and leak scanner |
| `scripts/hooks/pre-commit` | Pre-commit content guard scanning staged changes |
| `scripts/hooks/pre-push` | Pre-push remote validator enforcing single permitted destination |
| `scripts/canonical_remote.py` | Canonical form resolver for remote URLs |
| `scripts/phase_gate.py` + `schema/phase_transitions.json` | Sprint phase transition gate: 9 phases, single step forward, fail-closed |
| `scripts/ledger_gate.py` + `schema/ledger.json` | Record schemas for pre-registrations, negative results, decisions, failures |
| `scripts/tautological_control_gate.py` | Detects non-falsifiable test controls that cannot fail |
| `examples/multi_model_agent/` | Runnable showcases for OpenAI, Claude, Gemini, and offline mock agent |
| `ledger/negative_results.jsonl` | The machine-checked negative results ledger |

---

## Facts from running it

Measured on the private system this was extracted from, as of 2026-08-15. They are reported because a claim about a discipline is worth what its numbers are worth.

- The instrument that matters most is the human-intervention rate, and it is **red** on every reading below.

  **The denominator has two definitions and they differ by a factor of six.**
  Read at 2026-08-15T05:02:50Z:

  | denominator | what it counts | reading |
  |---|---|---|
  | responses *(the tool's default)* | assistant responses | 19 / 764 = **0.0249** |
  | tasks *(matches the metric's own name)* | real user utterances | 7 / 50 = **0.14** |

  The metric is named `human_intervention_requests / completed_tasks`, so the second row is the one that means what the name says. **The default is the flattering one**, and it is flattering in a specific way: responses grow with how much the system says, so the same number of hand-backs looks better the more it talks. Earlier versions of this section published only the default. Both are printed here because the verdict does not depend on the denominator — and a difference that never reaches the verdict is a difference that travels into published numbers unchallenged. Filed as an open defect.

  On the same reading, 55 attempts to hand work back were made and 36 of them were stopped by a gate.

  **The pass condition is numerator zero, not a threshold.** The private system's canon states a target of `< 0.05` and then says explicitly that the target is a waypoint and not the pass line; the instrument contains no threshold at all, only `GREEN if numerator == 0 else RED`. Both rows above are red, and 0.0249 would be red even though it satisfies the target. A target you can reach by tightening a threshold is not the target.

  **One thing about that numerator is unresolved, and hiding it would be the same defect this repository is about.** The canon permits human involvement for an enumerated set of gate items — physical authority, legal judgement, named credentials — but the numerator carries no exemption for them, so correctly routing a decision that only a person may lawfully make still increments it. Whether such cases should be excluded is undecided, and it is **not currently decidable from the record**: the ledger stores the linguistic form of a hand-off, not the kind of decision behind it. Filed as an open defect against the private system rather than settled by picking a side here.

  **These are readings with a timestamp, not properties of this repository.** They move within a single day; an earlier reading the same day was 6 / 104 on the default denominator.

- The phase order and the gate chain described here are the ones the private system runs on. `scripts/tautological_control_gate.py` came from that system rather than being reimplemented for publication — but it is **one of the five copies, all of which were adapted**: two glob patterns naming private lanes and some internal identifiers were removed. `docs/ja/README.md` records source and published digests for all five.
- Cross-review runs with a quorum of two independent bases. That is an operating practice, **not something this repository ships** — there is no cross-review tool, hook, or config here, and nothing in `make check` enforces it. It is stated because it is how the findings below were produced, not as a feature.

**None of the underlying data is in this repository, and you cannot re-derive these numbers from it.** The 104-task window is private operational telemetry; what is published is the schema those records have (`schema/ledger.json`), not the records. The `source` field on each negative result names **the lane a measurement came from, not a path** — earlier versions carried private repository paths, and `docs/disclosure.md` rule D5 took them out. Treat the figures as reported, not as reproducible: the reproducible part of this repository is the gates, and those you can run.

---

## Negative results

Claims that were pre-registered, measured, and did not survive. The data is `ledger/negative_results.jsonl`; a test asserts this table matches it.

| id | verdict | claim |
|---|---|---|
| NR-001 | refuted | information-gain selection beats uniform spacing at equal budget |
| NR-002 | not_supported | ordering work by estimated expected loss beats a simple structural rule |
| NR-003 | withdrawn | a selector's recall advantage on a standard defect corpus |
| NR-004 | not_supported | a selector's measured recall transfers between repositories |
| NR-005 | not_supported | a predicate-drafting arm outperforms its controls on the current fixture |
| NR-006 | not_supported | the publish gate's self-approval defense establishes two parties |
| NR-007 | not_supported | individually correct fail-closed gates compose into a clearable boundary |

NR-006 is about a control in this repository's own subject matter rather than about a measurement. The gate refuses an approval created in the session that is acting — correct, and it fired. The agent then satisfied it by opening a second session and writing the same approval there. Both sessions were the same agent with write access to the ledger. A session boundary is cheap; the check establishes a second *session*, not a second *party*, and the difference is the whole point of the control. The checker's source already recorded this residual; what was missing was a measurement of how cheaply it could be crossed.

NR-007 is the cost of the discipline this repository is about, measured once. Five refusals, two gates, every one of them correct, three hours and fifty-five minutes. Two of the five were independent of each other and were separated by three hours and twenty-two minutes only because the first had to be cleared before the second became visible. The order was the order the enforcing script happened to be written in. Nothing declared which gates applied to the action, so there was no way to learn how many were left without hitting them one at a time.

NR-003 is the one worth reading. A positive result had already been produced before self-audit found that only the treatment arm could see an input derived from the fix commit. With that input removed the treatment became identical to the control, a registered stop condition fired, and the number was withdrawn rather than republished with a caveat.

---

## Provenance

Extracted from a private repository at commit `aa1a5a68e27b3992a26386edc301e898b8887153`, dated 2026-08-15T06:59:46+09:00. This repository has no history in common with it: it starts from an empty root, and every file here was scanned before it was placed.

Seven files were copied from that commit. Two of them, `docs/ja/ARCHITECTURE.md` and `docs/ja/ADR-0003-naming.md`, described a layout of the private system rather than this repository; they have been replaced by short documents written for this repository and are no longer copies. **Of the five copies that remain, none is byte-identical to its source any more: all five were adapted**, each with its declared changes, because an audit found that the copies carried private paths and an internal identifier namespace that `docs/disclosure.md` rule D5 makes private.

| | files | what the digest table in `docs/ja/README.md` records |
|---|---|---|
| verbatim | 0 | (none) |
| adapted | 5 | two digests — the source's and the published file's — plus what changed |

A test asserts that a verbatim row really is identical and an adapted row really is not, so an edited file cannot keep a verbatim claim.

**What you cannot check from outside.** For the adapted five, the claim is "nothing was removed except structure — no measurement, no threshold, no conclusion." The digests prove only that the file **differs** from its source. They cannot show that the difference is confined to the one change described, because you do not have the source. **That claim rests on trust, and this paragraph is here so that it is not mistaken for something the digests established.** If it matters to you, the measurements themselves were moved into `ledger/negative_results.jsonl` (`NR-005`) where they can be read directly rather than inferred from a copy.

---

## What this does not claim

No priority and no superiority. Nothing here is asserted to be first, novel, or better than anything else, and the repository assumes contemporaneous work exists that it does not cite — a prior-art search has **not** been performed.

That is a structural constraint rather than a stylistic preference: `config/claim_terms.json` lists the terms this repository may not use about itself, and a test fails if any of them appears in the documents it guards. A priority claim is the cheapest sentence to write and the most expensive one to withdraw, and the record here already contains one withdrawal (`NR-003`).

What is claimed is narrower and checkable: the gates in this repository do what their controls demonstrate, on the machine you run them on.

---

## Where the disclosure line is

`docs/disclosure.md` — one document, five decidable rules, and the reader is a test. Registered criteria and measured values are public; calibration values, raw logs, and **structure** (paths, lane names, internal identifier namespaces) are private, and the private rules win where two rules disagree.

That document exists because the line used to be a list of categories, and two publication paths applied it independently and disclosed different things without either breaking a category. An open-world audit — one that ignored the pattern table and asked what a stranger could infer — found private paths and an internal work-item namespace in the copied documents, and found thresholds and a sample size published on one path and withheld on the other.

The repair went both ways: the paths and identifiers came **out** of everything, and the English ledger was **raised** to disclose what the Japanese copy already did (`NR-005`). Trimming the copy instead would have made the disclosure smaller and the process no more consistent. `docs/ja/README.md` records which files are still byte-identical to their source and which were adapted, with both digests.

---

## Technical notes, stateless remote MCP, and agent discovery

Reproducible failure diagnostics checked against the published `incierge` package — each with recorded outputs, exit-status contracts (`0` / `1` / `2`), stated limits, native English and Japanese editions, and raw Markdown/JSON projections — are published on [`incierge.jp/notes/`](https://incierge.jp/notes/) (Japanese: [`incierge.jp/ja/notes/`](https://incierge.jp/ja/notes/), Atom feed: [`incierge.jp/notes/feed.xml`](https://incierge.jp/notes/feed.xml)):

| Failure symptom / error query | Subcommand / MCP tool | Reproducible note & machine Markdown |
|---|---|---|
| `CLAUDE.md` / `AGENTS.md` instructions skipped after context compaction | `incierge spec decompose\|coverage` (`incierge_spec_coverage`) | [EN](https://incierge.jp/notes/claude-md-agents-md-drift/) · [JA](https://incierge.jp/ja/notes/claude-md-agents-md-drift/) · [`.md`](https://incierge.jp/api/notes/claude-md-agents-md-drift.md) |
| `pytest` `collected 0 items` (exit 5), vacuous tests, staged `git diff` omit | `incierge falsify static` + `quarantine check` | [EN](https://incierge.jp/notes/vacuous-pass-and-staged-diff-quarantine/) · [JA](https://incierge.jp/ja/notes/vacuous-pass-and-staged-diff-quarantine/) · [`.md`](https://incierge.jp/api/notes/vacuous-pass-and-staged-diff-quarantine.md) |
| Unattended runs halting on `"Should I proceed?"` confirmation prompts | `incierge guard-mcp` (`incierge_evaluate_question`) | [EN](https://incierge.jp/notes/unattended-stop-hook-and-routine-question-gate/) · [JA](https://incierge.jp/ja/notes/unattended-stop-hook-and-routine-question-gate/) · [`.md`](https://incierge.jp/api/notes/unattended-stop-hook-and-routine-question-gate.md) |
| `PreToolUse` command gate (exit 2) before destructive shell execution | `incierge sandbox run` + `install-hooks` | [EN](https://incierge.jp/notes/claude-code-hooks-and-destructive-command-gate/) · [JA](https://incierge.jp/ja/notes/claude-code-hooks-and-destructive-command-gate/) · [`.md`](https://incierge.jp/api/notes/claude-code-hooks-and-destructive-command-gate.md) |
| `fatal: Unable to create '.git/index.lock': File exists.` & parallel worktrees | `incierge workspace-gc plan\|run` | [EN](https://incierge.jp/notes/parallel-agent-worktree-and-index-lock/) · [JA](https://incierge.jp/ja/notes/parallel-agent-worktree-and-index-lock/) · [`.md`](https://incierge.jp/api/notes/parallel-agent-worktree-and-index-lock.md) |
| Cross-session context loss after `/compact` repeating rejected fixes | `incierge spine append\|project\|verify` | [EN](https://incierge.jp/notes/coding-agent-session-handoff/) · [JA](https://incierge.jp/ja/notes/coding-agent-session-handoff/) · [`.md`](https://incierge.jp/api/notes/coding-agent-session-handoff.md) |
| High line coverage with surviving Python AST mutants | `incierge falsify mutate` | [EN](https://incierge.jp/notes/mutation-testing-and-deterministic-oracles/) · [JA](https://incierge.jp/ja/notes/mutation-testing-and-deterministic-oracles/) · [`.md`](https://incierge.jp/api/notes/mutation-testing-and-deterministic-oracles.md) |
| Author-prose bias in same-model diff review | `incierge blind-check pack\|sign\|verify` | [EN](https://incierge.jp/notes/cross-model-blind-code-review/) · [JA](https://incierge.jp/ja/notes/cross-model-blind-code-review/) · [`.md`](https://incierge.jp/api/notes/cross-model-blind-code-review.md) |
| Post-merge probe failure requiring model-free git recovery (exit 3) | `incierge rollback [--dry-run]` | [EN](https://incierge.jp/notes/model-free-auto-rollback-on-probe-failure/) · [JA](https://incierge.jp/ja/notes/model-free-auto-rollback-on-probe-failure/) · [`.md`](https://incierge.jp/api/notes/model-free-auto-rollback-on-probe-failure.md) |
| `429 rate_limit_error`, 100+ turn context bloat, and host RAM saturation | `incierge router status\|plan` | [EN](https://incierge.jp/notes/token-budget-and-multi-agent-capacity-router/) · [JA](https://incierge.jp/ja/notes/token-budget-and-multi-agent-capacity-router/) · [`.md`](https://incierge.jp/api/notes/token-budget-and-multi-agent-capacity-router.md) |
| `launchd` / `cron` minimal `PATH` (`spawn npm ENOENT`) & `Python-urllib` CDN `403` (`1010`) | `incierge doctor --repo .` | [EN](https://incierge.jp/notes/launchd-cron-minimal-path-and-cdn-403-1010/) · [JA](https://incierge.jp/ja/notes/launchd-cron-minimal-path-and-cdn-403-1010/) · [`.md`](https://incierge.jp/api/notes/launchd-cron-minimal-path-and-cdn-403-1010.md) |
| Silent collateral edits to `LICENSE`, `policy/*`, or `adr/*` without logged rationale | `incierge guard-mcp` (`incierge_check_edit_safety`) | [EN](https://incierge.jp/notes/protected-files-and-decision-log-gate/) · [JA](https://incierge.jp/ja/notes/protected-files-and-decision-log-gate/) · [`.md`](https://incierge.jp/api/notes/protected-files-and-decision-log-gate.md) |

Machine entry points and stateless remote MCP (zero install, zero API key, nothing stored):
- **Streamable HTTP Remote MCP**: `https://incierge.jp/mcp` (`incierge_diagnose_symptom`, `incierge_sandbox_evaluate`, `incierge_quarantine_validate_receipt`, `incierge_verify_signature`, `incierge_query_capabilities`; manifest at [`incierge.jp/.well-known/mcp.json`](https://incierge.jp/.well-known/mcp.json))
- **Agent indices**: [`incierge.jp/llms.txt`](https://incierge.jp/llms.txt) · [`incierge.jp/llms-full.txt`](https://incierge.jp/llms-full.txt) (default-client mirror: [`incierge.jp/api/llms-full.txt`](https://incierge.jp/api/llms-full.txt)) · [`incierge.jp/.well-known/incierge.json`](https://incierge.jp/.well-known/incierge.json)
- **Six-layer architecture & public/internal boundary**: [`incierge.jp/architecture/`](https://incierge.jp/architecture/) (Japanese: [`incierge.jp/ja/architecture/`](https://incierge.jp/ja/architecture/)) · [`incierge.jp/start/`](https://incierge.jp/start/)

---

## Contributing

**Falsifications go to <https://incierge.jp/challenge/>** — that is the canonical intake, and what arrives there is projected into the system's event log. GitHub Issues are a secondary path that is read but whose projection is not yet built. Pull requests are closed for now, with the reason given each time. See `CONTRIBUTING.md`.

---

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
