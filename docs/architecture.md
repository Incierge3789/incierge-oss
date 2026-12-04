# Architecture of Incierge

Incierge is an OS / runtime security toolkit: lightweight process/worktree isolation, deterministic patch quarantine, model-free auto-rollback, and offline cryptographic verification primitives, plus machine-enforced repository checks, a lexical command sandbox, and execution safety for automated software engineering workflows.

---

## High-Level System Architecture

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                          1. Agent Interface Layer                           │
│  - Local stdio IPC Adapter (JSON-RPC 2.0, MCP-compatible)                   │
│  - Universal Model Adapters (Claude / OpenAI / Gemini / Mock)                │
│  - Zero External Dependencies (urllib & standard library)                   │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                          2. Semantic Sandbox Engine                         │
│  - Shell Tokenization & Wrapper Peeling (sudo, env, nohup, timeout, xargs)  │
│  - Blocking Conditions 1-5 Gate (git reset --hard, rm -rf /, DROP TABLE)    │
│  - Lexical check only: not an isolation boundary (see README limits)        │
│  - Immediate Fail-Closed Interception before Subprocess Execution           │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                          3. Execution & Storage Layer                       │
│  - Git Concurrency Lock Broker (PID liveness check via os.kill(pid, 0))     │
│  - Safe Subprocess Runner & Working Tree Isolator                           │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                          4. Repository & Content Guards                     │
│  - 3-Tier Forensic Content Scanner (docs/prereg.scan.md + config/literals)  │
│  - Single Permitted Push Destination Enforcement                            │
│  - Sprint Phase Lifecycle Gate (9 phases, forward-only, no skipping)        │
│  - Non-Falsifiable Control & Tautological Detection Engine                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. The Semantic Sandbox Engine (`incierge.sandbox`)

The Semantic Sandbox operates as a preemptive interceptor positioned between the autonomous agent and the host OS.

### Wrapper Peeling & Canonical Tokenization
Agents frequently invoke destructive commands through innocent-looking shell wrappers (e.g., `sudo -u root git reset --hard` or `env FOO=1 xargs rm -rf /`).
The sandbox peels known command wrappers recursively:
- Standard execution wrappers: `env`, `nohup`, `nice`, `sudo`, `doas`, `stdbuf`, `timeout`
- Batch pipelines: `xargs` with argument flags
- Path prefixes: resolving `/bin/rm`, `/usr/bin/git` to canonical forms.

### Preemptive Enforcement of the Command-Level Conditions (1–5)
If a normalized command violates one of the command-level Blocking Conditions:
1. `git reset --hard` (irreversible uncommitted discard)
2. `git push --force` / `-f` / combined short flags / `+<refspec>` / `--mirror` (remote history destruction)
3. `rm -rf /` / `~` / `$HOME` / `.git` / shallow root paths (catastrophic filesystem deletion)
4. `DROP TABLE` / `DROP DATABASE` (database destruction via SQL CLI)
5. `git clean -f` (untracked working tree file destruction)

The command is blocked immediately with a structured `SandboxDecision(allowed=False)`. No subprocess is spawned. The refusal reason is returned to the agent's context, allowing it to self-correct autonomously.

Nested execution (command substitution, `sh -c` / `eval` scripts, here-documents fed to a shell) is evaluated with the same rules, nesting deeper than `MAX_NESTING_DEPTH` is blocked, and a command that combines an execution construct with a destructive operation anywhere is blocked by a conservative backstop instead of being parsed further. Conditions 6 (secrets) and 7 (phase escape) are enforced at commit time by `scripts/scan_forensic.py` and `scripts/phase_gate.py`, not by this sandbox.

**Limits.** This is a lexical check, not an isolation boundary: script files, interpreter one-liners and commands assembled at run time are outside its view, and `git checkout -- .` / `git restore .` are not in its rules. Pair it with OS-level controls.

---

## 2. Universal Model Adapters (`incierge.adapter`)

To eliminate runtime fragility caused by third-party SDK dependencies and version mismatches, `incierge` implements direct HTTP inference adapters:
- **Anthropic Claude Adapter**: Connects to the Anthropic Messages API (`/v1/messages`).
- **OpenAI Adapter**: Connects to OpenAI-compatible Chat Completion APIs (`/v1/chat/completions`).
- **Google Gemini Adapter**: Connects to the Google AI Studio Gemini API (`generateContent`).
- **Mock Adapter**: Offline deterministic state machine for local testing and CI without API keys.

All adapters share a unified abstraction:
- `ModelRequest(model, messages, tools, temperature)`
- `ModelResponse(content, tool_calls, usage)`
- `ToolDefinition(name, description, parameters)`

---

## 3. Git Concurrency Lock Broker (`tools/git-lock-broker`)

Multi-agent swarms working concurrently within a single Git working tree inevitably trigger lock contention (`.git/index.lock`). Additionally, hard-terminated agent processes leave behind stale lock files that halt all future operations.

The Git Concurrency Lock Broker solves this without external daemons:
1. **OS-Level PID Liveness**: When an existing lock file contains a PID, the broker issues `os.kill(pid, 0)`:
   - If the process is dead (raises `ProcessLookupError`), the lock is safely unlinked.
   - If the process is alive, the lock is respected.
2. **Atomic Lock Creation**: Uses `O_CREAT | O_EXCL` for race-free lock acquisition with exponential backoff.

---

## 4. Repository & Content Guards

```text
                     docs/prereg.scan.md          <- the only pattern table
                              |
                              | parsed (never copied)
                              v
     scripts/scan_forensic.py  --- config/literals.json   (deny-list, never committed)
                    |    |
        --staged    |    |  --all
                    v    v
   scripts/hooks/pre-commit          scripts/hooks/pre-push
     |  scan_forensic   (content)      |  canonical_remote  (one destination,
     |  control_selfcheck              |                     six spellings)
     |  tautological_control_gate      |  deny-list first, then allow-list
     |  ledger_gate      (schemas)     |  marker files prove repo identity
     |  phase_gate       (definition)  |  rejections logged outside the work tree
```

### The Three-Outcome Rule
Every gate returns one of three outcomes with distinct exit codes:

| exit | meaning |
|---|---|
| 0 | checked, and clean |
| 1 | checked, and in violation |
| 2 | **could not check (undecidable)** |

Exit 2 is the load-bearing mechanism. A missing deny-list, an unreadable file, an unparsable pattern table, a binary blob, an empty record set, an unknown phase name — all of these exit 2 rather than 0.

If "could not check" returned 0, then every gate would have a documented way to be satisfied by breaking it. If it returned 1, the cheapest fix for a red gate would be to rename the input until the gate stopped recognizing it.

### The Single-Definition-Point Rule
`docs/prereg.scan.md` holds the patterns. `schema/phase_transitions.json` holds the phase list. `schema/ledger.json` holds the record types. Each is parsed by exactly one reader, and automated tests assert that no second copy exists anywhere in the repository.

### Why the Deny-List Is Not in the Repository
Classes (a) and (d) are literal lists of real proper nouns. Publishing the deny-list would publish exactly the strings the deny-list exists to withhold: the pattern table would be its own leak.

So the mechanism is public and the literals are not. `config/literals.json` is loaded at run time, is path-guarded in `.gitignore`, and its absence is **undecidable**, not empty. `config/literals.example.json` ships fictional entries so a fresh clone can run every control without any real list.

### Why Controls Are Stored Next to What They Prove
Positive-control payloads live in the pattern table, not in separate test files. Exclusion rules carry `example_hit` and `example_miss` in the same object as the exclusion regex.

`scripts/control_selfcheck.py` closes the loop: it re-matches every declared control against its own class and fails if a control has stopped firing. It runs in `pre-commit`, ensuring tests and rules never drift apart silently.

---

## 5. Patch Quarantine, Rollback Reflex and Offline Verification

- **Patch quarantine (`incierge.quarantine`, `incierge.oracles`)**: `incierge quarantine check` applies a diff in a throw-away `git worktree add --detach` and runs the named checks there in child processes, with model/API credentials removed from their environment; the caller's checkout is never touched. `--oracles` adds a deterministic stage: the oracles declared in `incierge.oracles.json` (invariance, conservation, metamorphic) run on the base tree and on the patched tree, and the base tree's declaration wins, so a patch cannot weaken the declaration it is judged by. Outcomes are pass / fail / unmeasurable, and unmeasurable is never a pass.
- **Rollback reflex (`incierge.rollback`, `incierge.rollback_watch`)**: `incierge rollback` runs a probe and, when it fails, returns the working tree to a known-good commit and probes again; uncommitted work is backed up and stashed, never discarded. `incierge rollback watch` repeats this every interval and records each healthy HEAD as the new known-good. No model is called on either path.
- **Offline verification (`incierge.licensing`)**: `incierge license verify` checks an Ed25519 signature (RFC 8032, pure Python) on a token against the public key embedded in the module. There is no network path and no environment or file path that supplies a public key. It is an optional primitive, and it is not called by any other command.

All of the above is Apache-2.0, like the rest of the repository.

---

## 6. What this does not claim

No priority and no superiority. Nothing here is asserted to be first, novel, or better than anything else, and the repository assumes contemporaneous work exists that it does not cite — a prior-art search has not been performed.

What is claimed is narrower and checkable: the gates in this repository do what their controls demonstrate, on the machine you run them on.
