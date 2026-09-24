# Pre-release security assessment — incierge 0.1.0

What was checked before the first public release, what was found, and what is still open.

## Scope

The code published between `de095a6` and `8ff61e0`: the package (`src/incierge/`), the
command sandbox, the MCP server, the model adapters, the git lock broker (three copies:
the package, `scripts/git_lock_broker.py`, `tools/git-lock-broker`), and the CI / release
workflows.

## Method

1. **Independent review, three rounds.** Two reviewers from different model families were
   asked for P0 / P1 defects that would make public release unsafe. Each round reviewed the
   fixes from the round before.
2. **Controls for every fix.** Each fix has a positive control (the unsafe input is blocked or
   rejected) and a negative control (the safe input still passes). Reverting a fix to its
   pre-release version makes its tests fail.
3. **Content checks.** `scripts/scan_forensic.py --all` over every tracked file; the
   cleanroom test for zero third-party runtime dependencies; `scripts/verify_distribution.py`
   over the built wheel and sdist.
4. **Supply chain.** Dependency audit with `pip-audit` over the locked runtime dependencies
   ([result](dependency-audit-2026-09-24.json)); CycloneDX SBOM (`sbom.cdx.json`).

## Findings and fixes

All rows except the last were found by the independent review. The release-workflow defect
was found when GitHub rejected the workflow after the push.

| Area | Defect | Fixed in |
|---|---|---|
| Sandbox | Nested execution (command substitution, `sh -c` / `bash -c`, `eval`, here-documents fed to a shell) was not evaluated with the same rules | `c3c40a8` |
| Sandbox | Force-push detection missed combined short flags (`-vf`, `-fu`), `+<refspec>` and `--mirror` | `c3c40a8` |
| MCP server | A request that was valid JSON but not an object, or a failure inside one request, could stop the server loop | `c3c40a8` |
| Gemini adapter | The API key was sent in the URL query, where proxy / access logs and error objects can expose it | `c3c40a8` |
| Sandbox | Exact parsing of quoted parentheses and here-document consumers could be evaded; added a fail-closed backstop | `ca0fe0e` |
| Lock broker | A lock held by a live but slow process could be reclaimed as stale (all three copies) | `ca0fe0e` |
| Sandbox | The backstop missed path-qualified shells (`/bin/sh`, `/usr/bin/env bash -c`) and git global options before the subcommand (`git -C . reset --hard`) | `0598d31` |
| Docs | The README claimed sandbox coverage the rules did not have (`git checkout -- .`, `git restore .`) and did not say the sandbox is lexical | `0598d31` |
| Release workflow | An unquoted step name made the workflow invalid YAML, so a published release would not have triggered the build or the PyPI job | `8ff61e0` |

## Results at release

| Check | Result |
|---|---|
| Runtime dependencies | 0 (`dependencies = []`, cleanroom test) |
| Known vulnerabilities in runtime dependencies (`pip-audit` 2.10.1) | 0 |
| Forensic content scan | clean (also re-run by the release workflow before building) |

## Second pass: comprehensive audit (open)

A second, comprehensive audit ran every finding against the code and reproduced these.
The rows not marked fixed block publishing this version:

| Area | Finding |
|---|---|
| CLI | `incierge sandbox run -- "<cmd>"` (the form in the README) evaluated `run <cmd>`, so any command was allowed — **fixed** (tests/test_cli_sandbox_forms.py) |
| Docs | an earlier draft said the adapters intercept every tool call; they do not (the tool executor does) — corrected |
| Lock broker | a lock git created itself has no broker metadata and could be reclaimed while git was still writing — **fixed** in all three copies (tests/test_broker_unknown_holder.py) |
| Sandbox | brace groups, function bodies and `!` are not unwrapped |
| Sandbox | backslash line continuations can split a flag across lines |
| Sandbox | SQL piped or here-doc'd into a database client is not checked |
| Sandbox | path spellings such as `.git/`, `.git/*`, `${HOME}/` are not matched |

Lower-severity findings from the same audit (additional launchers and option spellings,
MCP tool names, redirect handling in the adapters, workflow action pinning and the release
trigger, and others) are tracked alongside these.

## Open

- The fail-closed backstop added in `0598d31` has not itself had an independent adversarial
  review. Lexical checks tend to admit bypasses one at a time; the next security work is an
  adversarial bypass exploration of the sandbox and a decision on whether to keep a lexical
  design or move to run-time isolation. See [threat-model.md](threat-model.md) for what to
  put around the sandbox until then.
- The build toolchain is not pinned by `uv.lock`.
