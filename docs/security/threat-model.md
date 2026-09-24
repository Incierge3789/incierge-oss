# Threat model — incierge 0.1.0

This is the risk assessment for the `incierge` package as released. It says what each
component protects against, what it does not, and what a user must add around it.

## What the package is trusted to do

| Component | Protects against | Does not protect against |
|---|---|---|
| `incierge.sandbox` (command sandbox) | An agent issuing a common destructive command directly: hard resets, force pushes (including `+refspec`, `--mirror`, combined short flags, git global options before the subcommand), recursive deletes of root / home / `.git` in their plain spellings, table drops, `git clean -f`. The same rules apply inside command substitution, `sh -c` / `eval` scripts and here-documents fed to a shell. When text that executes appears together with a destructive operation and exact parsing is not possible, it blocks (fail-closed). | Anything it cannot see as text: script files (`bash deploy.sh`), interpreter one-liners (`python -c ...`), commands assembled at run time from variables or files. `git checkout -- .` and `git restore .` are not in its rules. Open audit findings: brace groups, function bodies, `!`, backslash line continuations, SQL piped or here-doc'd into a database client, and path spellings such as `.git/`, `.git/*`, `${HOME}/` are not caught yet. It is a **lexical check, not an isolation boundary**. |
| `incierge.broker` (git lock broker) | Concurrent agents corrupting one working tree through `.git/index.lock` races; orphaned locks left by a dead process. A lock taken by a live broker client is never reclaimed, however old. A lock with no known holder (for example one git itself created) is reclaimed only when it is older than the stale threshold and no git process is running. | Processes that do not go through the broker. An orphaned git lock is kept for as long as any git process runs on the machine. |
| `incierge.adapter` (Claude / OpenAI / Gemini) | API keys leaking through URLs: the Gemini key is sent in a header. | Tool calls bypassing the sandbox: **the adapters do not call the sandbox**; your tool executor must (the examples do, in `examples/multi_model_agent/common.py`). The model provider's own handling of prompts and data. Live provider endpoints are not exercised by the test suite. |
| MCP server (stdio, standard library) | Malformed requests stopping the server: non-object JSON returns `-32600`, a failing request returns `-32603`, and the loop keeps serving. | Multi-process concurrency has not been benchmarked. The server trusts its stdio peer; it has no authentication of its own. |
| `scripts/scan_forensic.py`, `scripts/phase_gate.py` | Secrets and private identifiers entering commits (Blocking Condition 6) and phase skipping (Blocking Condition 7). These are **commit-time** checks, not runtime checks. | Content that never passes through a commit. |

## Trust boundaries

1. **Agent → shell.** The sandbox sits here. Treat it as a guard against mistakes and common
   destructive commands, not against an agent that is trying to escape. Put OS-level controls
   behind it: least-privilege accounts, containers or VMs, read-only mounts where possible,
   and backups.
2. **Adapter → model provider.** API keys come from the environment or the caller. Keep keys
   out of logs and out of the working tree; the forensic scan catches them at commit time only.
3. **Repository → package index.** Releases are built by `.github/workflows/release.yml` and
   published with PyPI trusted publishing (OIDC, no long-lived token). The workflow runs the
   forensic scan and the test suite before building.

## Supply chain

- **No third-party runtime dependencies** (`dependencies = []`); a cleanroom test
  (`tests/test_cleanroom.py`) fails if a non-standard-library import enters `src/incierge`.
- `uv.lock` pins the resolution; `sbom.cdx.json` is a CycloneDX 1.5 SBOM generated from it.
- `make audit` runs `pip-audit` over the locked runtime dependencies; CI runs the same audit.
  The result for this release is in [`dependency-audit-2026-09-24.json`](dependency-audit-2026-09-24.json).
- The build toolchain (`setuptools`, `build`, `twine`) is installed at build time and is not
  pinned by `uv.lock`.

## Residual risks

| Risk | Severity | Status |
|---|---|---|
| The sandbox's fail-closed backstop for nested execution (added before release) has been tested with positive and negative controls but has not had an independent adversarial review. Lexical checks of this kind tend to admit new bypasses one at a time. | High | Adversarial bypass exploration is the next planned security work. Until then, rely on OS-level controls as described above. |
| Commands the sandbox cannot see (scripts, interpreter one-liners, run-time assembly). | High | By design. Documented in the README and here. |
| MCP server behaviour under many concurrent clients. | Low | Not measured. |

## Reporting a vulnerability

Open a GitHub issue that describes the class of problem without a working exploit, and say
that you have details to share privately. See [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for
the issues policy.
