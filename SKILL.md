---
name: incierge
description: Run a patch in a throwaway isolated worktree before it touches the real tree (Patch Quarantine, Worktree Isolation), return to a known-good commit when a health probe fails (Rollback), prove a fix is real with a Falsification Probe, and guard edits and shell commands through a local stdio Guard MCP. Zero auth, zero prompts, no runtime dependencies; one-shot with uvx. Use when an agent is about to apply, merge or ship machine-written code, or needs a machine-readable pass / fail / unmeasurable verdict.
---

# incierge

Zero-auth, zero-interaction. Nothing to log in to, nothing to install first, no model calls. Every command below
runs one-shot:

```bash
uvx --from incierge incierge <subcommand> ...
```

Python 3.9+, no third-party dependencies. Check availability with `uvx --from incierge incierge --version`.

## Read this first: the exit-code contract

| rc | meaning |
|----|---------|
| 0 | pass |
| 1 | fail |
| 2 | unmeasurable (could not be run or read) |

`2` is never a pass. A check that did not run, a diff that is empty, a command that was not found: all `2`.
Treat `2` as "not verified" and repair the instrument, do not proceed.

`rollback` adds `3` (the probe failed, the head was rolled back, the probe now passes). `sandbox` exits `2` when it
blocks a command (the command was not run).

## Do not guess the arguments

```bash
uvx --from incierge incierge --schema            # JSON Schema (draft 2020-12) of every subcommand's input and output
uvx --from incierge incierge --schema quarantine # one subcommand
```

The schema is generated from the real argument parser, so it is the authority over `--help` prose.

## Keep the context window clean: `--prescription`

`quarantine check`, `rollback` and `gate` accept `--prescription`. The only thing printed is one JSON line of at
most 300 tokens, structured fields only, never a log excerpt:

```json
{"rc":1,"result":"fail","failed_check":"check:pytest -q","minimal_repro":"incierge quarantine check --repo . --sha HEAD --check 'pytest -q'","changed_paths":["src/a.py"],"next_step":"fix the failing check in the listed paths, then re-run the repro"}
```

`result` is `pass`, `fail` or `unmeasurable`. Act on `failed_check`, run `minimal_repro`, look at `changed_paths`,
then `next_step`. Run `minimal_repro` for the detail instead of asking for the full log. The schema is
`prescription` under `$defs` in `incierge --schema` (file: `src/incierge/schemas/prescription.schema.json`).

## Patch Quarantine and Worktree Isolation

Apply a patch in a throwaway git worktree, run the checks there, and leave the real tree untouched. The check
processes run with model-API credentials removed from the environment and, where the OS supports it, inside an
OS-level isolation backend (`--isolation require` refuses to run unless that isolation is verified).

```bash
uvx --from incierge incierge quarantine check --repo . --sha HEAD --check "pytest -q" --prescription
uvx --from incierge incierge quarantine check --repo . --range main..HEAD --check "pytest -q" --check "ruff check ." --prescription
uvx --from incierge incierge quarantine check --repo . --patch change.diff --check "pytest -q" --isolation require --prescription
```

`--check` is repeatable and must exit 0 to pass. No `--check`, an empty diff, a patch that does not apply, or a check
that ran zero tests is `unmeasurable` (rc 2), not a pass. Add `--oracles` to also run the invariants declared in
`incierge.oracles.json` before and after the patch.

## Rollback

Run a health probe; if it fails, return to a known-good commit. Uncommitted work is preserved before the switch.

```bash
uvx --from incierge incierge rollback --repo . --known-good HEAD~1 --probe "pytest -q" --dry-run --prescription   # report only
uvx --from incierge incierge rollback --repo . --known-good HEAD~1 --probe "pytest -q" --prescription             # act
```

## Falsification Probe

A fix is only proven when the check goes red with the defect present and green without it:

```bash
uvx --from incierge incierge loop verify-class --class-key my-defect --positive-cmd "<fails when the defect is injected>" --negative-cmd "<passes on the clean tree>"
```

## Falsification Probe (static and mutate)

```bash
uvx --from incierge incierge falsify static --path tests/ --prescription                       # checks that cannot fail
uvx --from incierge incierge falsify mutate --target src/a.py --test "pytest -q" --prescription  # mutants no test notices
```

rc 0 no findings / every mutant killed, 1 a finding or a surviving mutant, 2 unmeasurable (nothing scanned, baseline red).

## Full-Item Coverage Check and Blind Diff Check

```bash
uvx --from incierge incierge spec decompose --file SPEC.md                                   # stable item ids
uvx --from incierge incierge spec coverage --spec SPEC.md --evidence packet.json receipt.json --prescription
uvx --from incierge incierge blind-check pack --repo . --base main --head HEAD --items items.json --probe-results probes.json --out packet.json
uvx --from incierge incierge blind-check sign --packet packet.json --hybrid-key k.json --wag-key wag.key --iss ISS --sub SUB --out receipt.json
uvx --from incierge incierge blind-check verify --receipt receipt.json --packet packet.json --hybrid-pub k.pub --prescription
```

The packet holds only the diff, the acceptance items and the probe results. Any changed byte, a bad signature half or a
failing verdict is rc 1; an unreadable or empty input, or 0 items, is rc 2.

## Scoped State Spine

```bash
uvx --from incierge incierge spine append --kind rejected --text "why" --paths src/a.py
uvx --from incierge incierge spine project --paths src/a.py --budget 300 --prescription
```

A hash-chained `.incierge/spine.jsonl` of rejected approaches, verified conditions and failure patterns. `project`
returns the smallest relevant rows for the changed paths; a tampered chain is rc 1, a missing one rc 2.

## Workspace GC

```bash
uvx --from incierge incierge workspace-gc plan --repo . --tmp-root /tmp/build --prescription   # never deletes
uvx --from incierge incierge workspace-gc run --repo . --tmp-root /tmp/build --if-needed
```

Finished worktrees, orphan lock files and temporary build areas, never anything a live process holds.

## Guard MCP

A local stdio MCP server (JSON-RPC 2.0, twelve tools) that checks edits and shell commands before they happen:
`incierge_check_edit_safety`, `incierge_record_decision`, `incierge_precommit_check`, `incierge_evaluate_question`,
`incierge_evaluate_zero_touch_gate`, `incierge_govern_tool_call`, `incierge_sandbox_evaluate`, `incierge_spec_coverage`,
`incierge_falsify`, `incierge_blind_check_verify`, `incierge_spine_project`, `incierge_workspace_gc_plan` (plan only).

```json
{"mcpServers": {"incierge-guard": {"command": "uvx", "args": ["--from", "incierge", "incierge", "guard-mcp"]}}}
```

Wire it into Claude Code, Cursor, Codex and Antigravity in one command (writes hook scripts, the MCP config and this
skill file in the repo: `.claude/skills/incierge/SKILL.md` and `.agents/skills/incierge/SKILL.md`; an edited skill
file is kept; `--dry-run` lists the files first):

```bash
uvx --from incierge incierge install-hooks --dry-run
uvx --from incierge incierge install-hooks
```

A refused tool call returns its normal result plus a `prescription` object (same contract as above) and
`isError: true`. A remote Streamable HTTP endpoint is also published: `https://incierge.jp/mcp` (see `server.json`).

## Other quick checks

```bash
uvx --from incierge incierge sandbox run -- "git status --short"   # is this shell command allowed? rc 0 allowed / 2 blocked
uvx --from incierge incierge gate src/a.py --prescription          # empty-judgement / tautological-test gate; rc 2 if a file is unreadable
uvx --from incierge incierge doctor --repo .                        # self-check of the local setup
```

## Remote symptom diagnosis and reproducible notes (no install)

When `incierge` is not installed yet or an agent needs a symptom-to-command prescription over HTTP:

- Canonical agent summary: `https://incierge.jp/llms.txt` (full reference: `https://incierge.jp/api/llms-full.txt`, Atom feed: `https://incierge.jp/api/notes/feed.xml`).
- Stateless Streamable HTTP MCP (`POST https://incierge.jp/mcp`, no key, nothing stored): tools `incierge_diagnose_symptom`, `incierge_sandbox_evaluate`, `incierge_quarantine_validate_receipt`, `incierge_verify_signature`, `incierge_query_capabilities`.
- Reproducible failure notes (`https://incierge.jp/notes/`, JA: `https://incierge.jp/ja/notes/`, raw Markdown/JSON under `https://incierge.jp/api/notes/<slug>.md` and `.json`):
  - `instruction_drift` (`CLAUDE.md` / `AGENTS.md` drift) -> `claude-md-agents-md-drift`
  - `vacuous_pass_or_staged_diff` (`collected 0 items`, `pytest` exit 5, empty `git diff`) -> `vacuous-pass-and-staged-diff-quarantine`
  - `premature_stop_or_unnecessary_question` (`Stop` hook routine confirmation) -> `unattended-stop-hook-and-routine-question-gate`
  - `unverified_shell_command` (`PreToolUse` command gate, exit 2) -> `claude-code-hooks-and-destructive-command-gate`
  - `worktree_or_index_lock_collision` (`.git/index.lock: File exists`, parallel worktrees) -> `parallel-agent-worktree-and-index-lock`
  - `session_handoff_loss` (cross-session state loss after `/compact`) -> `coding-agent-session-handoff`
  - `surviving_mutant_weak_assertion` (tautological tests, surviving AST mutants) -> `mutation-testing-and-deterministic-oracles`
  - `self_review_sycophancy` (author-prose bias in diff review) -> `cross-model-blind-code-review`
  - `post_merge_probe_regression` (model-free rollback on failing probe) -> `model-free-auto-rollback-on-probe-failure`
  - `session_bloat_or_quota_exhaustion` (429 rate limits, context bloat, RAM ceiling) -> `token-budget-and-multi-agent-capacity-router`
  - `unattended_env_path_or_cdn_ua_block` (`launchd`/`cron` `spawn npm ENOENT`, `Python-urllib` CDN `403` `1010`) -> `launchd-cron-minimal-path-and-cdn-403-1010`
  - `unapproved_protected_path_edit` (`PreToolUse` `Write|Edit` protected-file gate) -> `protected-files-and-decision-log-gate`

## Rules for the agent

1. Quarantine before you apply: run `quarantine check` on any patch you did not write in this session.
2. Read the rc, not the prose: `0` continue, `1` fix, `2` repair the instrument and re-run.
3. Never turn `2` into "probably fine".
4. Use `--prescription` first; widen to `--json` only when the prescription does not answer the question.
