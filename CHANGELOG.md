# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0.0,
a minor version may contain breaking changes; they are listed under **Changed** or
**Removed** with the migration step.

## [Unreleased]

## [0.5.0] - 2026-12-09

Five development-runtime modules, all offline and standard library only, each with the exit-code contract (0 pass, 1 fail,
2 unmeasurable; 2 is never a pass), `--schema` and `--prescription`. The Guard MCP now has 12 tools (was 7).

### Added
- Full-Item Coverage Check, `incierge spec decompose|coverage` and Guard MCP `incierge_spec_coverage`: a Markdown spec becomes stable
  requirement / acceptance / path / command items (ids independent of line numbers); coverage names every item without evidence.
- Falsification Probe, `incierge falsify static|mutate` and Guard MCP `incierge_falsify`: `static` finds checks that cannot fail
  (constant asserts, `x or True`, constant judges, a bare except that answers pass, tests without an assertion, empty-scan passes);
  `mutate` runs a bounded Mutation run of one target in an isolated copy and reports surviving mutants.
- Blind Diff Check, `incierge blind-check keygen|pack|sign|verify` and Guard MCP `incierge_blind_check_verify`: a packet of the diff,
  acceptance items and probe results only; a receipt signed with ML-DSA-65 + Ed25519 and a workload identity assertion; offline
  verification re-derives the verdict (`incierge.mldsa_sign` adds ML-DSA signing next to the existing verifier).
- Scoped State Spine, `incierge spine append|verify|project` and Guard MCP `incierge_spine_project`: a hash-chained record of rejected
  approaches, verified conditions and failure patterns, projected to the smallest relevant rows for a set of changed paths.
- Workspace GC, `incierge workspace-gc plan|run [--if-needed]` and Guard MCP `incierge_workspace_gc_plan` (dry run only): reclaims
  finished worktrees, orphan lock files and temporary build areas, never anything a live process holds.
- `tests/test_v050_pipeline.py`: the modules chained in one temporary repository (decompose, commit, pack, sign, verify, coverage, spine).
- CI: a macOS job (Python 3.12) runs the same gates as the Linux job.
- `incierge install-hooks` also installs the bundled `SKILL.md` as an agent skill: `.claude/skills/incierge/SKILL.md` for
  Claude Code and `.agents/skills/incierge/SKILL.md` for Cursor, Codex and Antigravity. A skill file you edited is kept; the result lists
  every skill path with its status (`written`, `unchanged`, `kept_edited`, `dry_run`, `unreadable`).
- `incierge wag keygen|jwks|issue|verify`: short-lived workload identity assertions (RFC 7523 `jwt-bearer` shape; claims
  `iss` `sub` `aud` `exp` `iat` `jti`; `EdDSA` and `ES256`) issued and verified offline against a local RFC 7517
  `jwks.json`, standard library only. `jwks` exports public keys only, deterministically, with the RFC 7638 thumbprint
  as `kid`. A bit-flipped signature, an expired `exp`, a wrong `aud`, an unknown `iss` or `kid` and an `alg: none`
  header are all rc 1; a missing, unreadable or empty key set is rc 2, never a pass. Shared test vectors live in
  `tests/fixtures/wag_vectors.json`.

### Fixed
- `cargo test -p incierge-kernel` failed on a host with no git identity (the crates release job on Linux): the temporary repositories of
  the post-merge gate and red/green tests now set their own identity.

### Changed
- `SKILL.md`, `llms.txt` and the README list the 12 Guard MCP tools and the five modules.
- `llms.txt` describes the tools in developer-runtime words only.

## [0.4.2] - 2026-12-09

Agent-facing surface: a machine-readable schema for the CLI, a compact prescription for failed checks, a bundled skill
file and a Remote MCP endpoint in the registry manifest. One exit-code change in `gate` (see **Changed**).

### Added
- `incierge --schema [SUBCOMMAND]`: prints one JSON Schema (draft 2020-12) covering every subcommand's input and output
  and the exit-code contract. It is generated from the same argparse definition the CLI runs on, so the two cannot drift.
  An unknown subcommand name exits 2.
- `--prescription` on `gate`, `quarantine check` and `rollback`: prints only a compact JSON prescription (at most 300
  tokens, structured fields only, schema `schemas/prescription.schema.json`) for the failed check, and keeps the
  command's normal exit code. A refused `guard-mcp` tool call now carries the same prescription in the `prescription`
  field of its result.
- `SKILL.md` (repository root and bundled in the package): an agent skill file describing when and how to call incierge.
- `server.json`: a Remote MCP endpoint (`https://incierge.jp/mcp`, streamable-http) next to the PyPI stdio package; the
  manifest is registry-valid and its version fields match the release.

### Changed
- **`incierge gate` now exits 2, not 1, when it cannot measure.** Exit codes are 0 = passed, 1 = a violation was found,
  2 = nothing could be measured (previously both cases exited 1). An unmeasurable result is never read as a pass.
  Callers that treat any non-zero exit as failure are unaffected; callers that match exit code 1 exactly must also
  handle 2.

## [0.4.1] - 2026-12-05

Conformance evidence for the signature primitives, a side-by-side isolation comparison, English-only public text and
packaging metadata. One verifier change (strict public-key policy) found by the Wycheproof run.

### Security
- `incierge.licensing.ed25519_verify` / `ed25519_verify_pure` now reject a public key that is the identity, a
  small-order point or a mixed-order point (anything outside the prime-order subgroup). Project Wycheproof lists these
  keys as `acceptable` because RFC 8032 section 5.1.7 does not forbid them, but with the identity key a signature can be
  forged for any message without the private key. The repository's policy is strict, so they fail closed. Keys produced by
  a normal key generation are in the prime-order subgroup and are unaffected; every RFC 8032, hybrid and license test
  vector still verifies. The hybrid verifier inherits the change (its Ed25519 component goes through the same function).

### Added
- Project Wycheproof vectors (`ed25519_test.json`, `mldsa_44|65|87_verify_test.json`, Apache-2.0, pinned to an upstream
  commit and SHA-256, provenance in `tests/fixtures/wycheproof/SOURCE.md`) and `tests/test_wycheproof.py`: every vector
  runs through every verify path. `valid` must verify, `invalid` and `acceptable` must be rejected (strict policy), a
  vector the verifier cannot consume is counted as unsupported and never as passed. Result: 0 false accepts, 0 false
  rejects over 841 vectors (see `docs/pqc_hybrid_signatures.md`).
- `python -m incierge.bench_isolation --compare`: the same workload under a plain subprocess, incierge isolation and
  `docker run --network=none`, with p50 / p95 and which of the five escape attempts were blocked. A column that cannot be
  measured (no docker, daemon down, no local image with python3, or a docker VM that cannot see the host directories of the world, which is then moved under the home dir or set with --workdir; nothing is ever pulled) reports `unmeasurable` with the
  reason, never 0. See `docs/isolation_benchmark.md`.
- `incierge loop defect-scan`: plain-English name of `incierge loop mahoraga-scan` (same behaviour; the old name keeps working).
- `.pre-commit-hooks.yaml`: hooks `incierge-gate` and `incierge-doctor` for the pre-commit framework.
- `action.yml`: a composite GitHub Action (`uses: Incierge3789/incierge-oss@v0.4.1`) that installs the matching
  `incierge` release from PyPI and runs `incierge quarantine check`.
- crates.io package support: `incierge-kernel` is publishable (`cargo install incierge-kernel`), and the release workflow
  has an independent crates.io Trusted Publishing job whose outcome never affects the PyPI publish.
- `crates/incierge-kernel`: `homepage`, `repository`, `readme`, `keywords`, `categories` and a bundled `LICENSE`;
  `cargo package` succeeds (20 files).

### Changed
- All user-facing text outside `docs/ja/` is English: the Rust kernel's output and error strings, the Python gate and
  CLI reason strings, comments and docstrings, and the README tagline. Rule dictionaries that match Japanese input
  (guard patterns, risk keywords, the intervention classifier) are unchanged. Identifiers such as `mahoraga-scan`,
  `--mahoraga-queue`, `mahoraga_route_queue.jsonl` and `MahoragaScanReport` are unchanged for compatibility.
- `scripts/scan_forensic.py` skips the vendored Wycheproof vectors only while their SHA-256 equals the pin in
  `tests/fixtures/wycheproof/SHA256SUMS` (a changed byte, or a file with no pin, is scanned as before).
- The placeholder author e-mail was removed from `pyproject.toml` and `Cargo.toml`.
- The crate `homepage` is now `https://incierge.jp/oss/`.

## [0.4.0] - 2026-12-05

Adds a post-quantum hybrid signature verification primitive and OS-level isolation for `quarantine check`, each with
known-answer tests and negative controls. Existing Ed25519 tokens and existing quarantine calls behave as before.

### Added
- `incierge.mldsa`: pure-Python FIPS 204 ML-DSA verification (ML-DSA-44 / 65 / 87), pure and internal interfaces,
  exact key and signature lengths, every FIPS 204 malformed-hint rejection. No new dependency (`dependencies = []`).
  Checked against NIST ACVP ML-DSA sigVer vectors (FIPS 204), expected-pass and expected-fail cases.
- `incierge.crypto_agility`: an algorithm registry (`ed25519`, `ml-dsa-44|65|87`, `ml-dsa-44|65|87+ed25519`) and a
  composite verifier that accepts only when every component verifies. Both components sign a domain-separated message
  that binds the composite id, so a component cannot be stripped and replayed as a single-algorithm signature.
  Unknown algorithm, missing component, wrong key or signature length, policy downgrade and an invalid component each
  fail closed with their own reason code; hostile input never raises. See `docs/pqc_hybrid_signatures.md`.
- `incierge.licensing`: keyring entries may declare an algorithm (`{"alg": ..., "key": hex}`; a plain hex string is
  still Ed25519). A key registered as hybrid refuses an Ed25519-only token (`policy_downgrade`).
- `incierge.isolation`: isolation backends for quarantine checks: macOS `sandbox-exec` (generated profile: no writes
  outside the quarantine worktree, no reads of credential locations, no network), Linux `bwrap` (and `unshare -rn`,
  network only, reported as degraded), and an env-only fallback that always reports itself `degraded`. Every mode
  scrubs credentials from the environment. The backend is chosen by a runtime probe that performs the forbidden
  actions and observes whether they happened; a probe that could not run is `unmeasurable`, never a pass.
- `quarantine check --isolation auto|require|off` (env `INCIERGE_QUARANTINE_ISOLATION`): the result carries
  `isolation = {backend, level, guarantees}`. `require` runs nothing unless the level is `isolated` (fail closed).
- `python -m incierge.bench_isolation`: a reproducible benchmark that runs five attacks (write outside the worktree,
  symlink escape, credential read, loopback connect, env leak) with and without isolation and measures the overhead.
  It passes only if every attack succeeds without isolation and is blocked with it; a vacuous control is
  `unmeasurable`. `--weaken network|write|secret` removes one rule and must turn the verdict to `fail`.
  Measured values: `docs/isolation_benchmark.md`.

### Notes
- The oracle stage of `quarantine check` runs through the same isolation backend: the patched-tree child and the base-tree
  child each get their own spec (writable: that tree and the private dir only; the work dir and the oracle module are
  read-only). `isolation.stage_covered` is true only under an `isolated` level; with `--isolation off`, a degraded backend
  or a custom runner it is false with `stage_not_covered_why`. `--isolation require` refuses (unmeasurable, nothing ran)
  when the stage cannot run isolated.
- A check that cannot start under an isolation backend is `unmeasurable`, not `fail`. The wrapper itself starts and
  reports the failed exec with its own exit code (`sandbox-exec`: 71, `bwrap`: 1, `unshare`: 1 / 126 / 127); its
  exec-failure line on stderr is recognised. A check that really ran and exited 71 or 1 is still measured (`fail`).

## [0.3.2] - 2026-12-04

Fixes `quarantine check`, `rollback`, `rollback watch`, `--oracles` and `slice` on Windows. POSIX behaviour is unchanged
except for the two patch-byte points below.

### Fixed
- Windows: check, probe and runner command strings were split with POSIX shell rules, which read every backslash as an
  escape, so a program path such as `C:\Python\python.exe` could not start and every check was reported unmeasurable.
  Commands are now split with the rules of the OS they run on (`incierge.quarantine.split_command`: POSIX shell rules on
  POSIX, Microsoft C runtime rules on Windows, the inverse of `subprocess.list2cmdline`). An unclosed quote is still
  reported as unparsable, never guessed.
- Windows: `pytest.exe` / `PyTest.EXE` are recognised as pytest (a run that collected nothing stays unmeasurable), and a
  model runner spelled the Windows way (`C:\npm\claude.cmd`, `Codex.EXE`) is refused on every OS.
- Patches are carried byte for byte: `quarantine` reads `git diff` output and writes the patch file without newline
  translation, and `rollback` keeps its `uncommitted.patch` backup the same way. On Windows a text-mode write turned
  `\n` into `\r\n`, so a file without a final newline no longer applied. As a consequence, on every OS a patch file
  containing `\r` is passed to `git apply` unchanged, and a range whose files have CRLF content now applies.

## [0.3.1] - 2026-12-04

Repositions the project as an OS / runtime security toolkit and makes every feature Apache-2.0.
No behaviour of an existing command changes except that nothing asks for a license any more.

### Changed
- Positioning: lightweight process/worktree isolation, deterministic patch quarantine, model-free
  auto-rollback, and offline cryptographic verification primitives (OS / runtime security
  toolkit). README, `pyproject.toml` (description, keywords, classifiers), `COMMERCIAL_BOUNDARY.md`,
  `NOTICE` and `docs/` are rewritten to match; the MCP servers are described as local stdio IPC
  adapters.
- All features are Apache-2.0. `incierge quarantine check --oracles` and `incierge rollback watch`
  run without any license key. Their code moved from `src/incierge/pro/` to
  `src/incierge/oracles.py` and `src/incierge/rollback_watch.py` with Apache-2.0 SPDX headers.
  Migration: `from incierge.pro.oracles import ...` becomes `from incierge.oracles import ...`, and
  `from incierge.pro.watch import ...` becomes `from incierge.rollback_watch import ...`.
- `incierge license verify` and `src/incierge/licensing.py` stay, unchanged in behaviour and with the
  same embedded public key, as an optional offline Ed25519 signature-verification primitive. No
  other command calls it.

### Removed
- The license gate (`src/incierge/pro/gate.py`), the `src/incierge/pro/` package and its separate
  license file; the package metadata now declares Apache-2.0 only.
- Purchase links, the tier table and every billing reference from the README and
  `COMMERCIAL_BOUNDARY.md`.

## [0.3.0] - 2026-12-04

Ports the full Tier-1 kernel and slice executor into the public repository, and adds the patch
quarantine and the rollback reflex as commands. The Python package still has no runtime
dependencies; the Rust kernel crate adds `libc` (peer credentials of the identity authority).

### Added
- Rust kernel subsystems, previously private, now Apache-2.0 under `crates/incierge-kernel/`:
  capability state machine (`state_machine`), identity authority with peer-credential checks
  (`identity`), capacity ledger with a built-in model catalog (`capacity`), dispatch ranking
  (`dispatch_rank`), Done gate (`done_gate`), beads / DAG-cache gate (`gate`), five-way supervisor
  (`supervisor`), message-bus protocol (`bus_protocol`) and the desired-state loop engine
  (`native_loop`); the `incierge-cap` binary; and the `incierge-kernel` subcommands that drive them
  (`beads-validate`, `capacity-allocate`, `supervisor-route`, `slice-dispatch`, `dispatch-choose`,
  `done-verify`, `bus-validate`, `self-test`, ...). `diff-compute` and `mahoraga-scan` keep their
  v0.2 behaviour (the Python bridge is unchanged); the lane-aware engines are `loop-diff-compute`
  and `loop-mahoraga-scan`.
- `incierge slice run`: the direct slice executor (`incierge.loop.slice_worker`). One signed dispatch
  token in; an isolated `git worktree`, runner fallback order, write-set enforcement, verify and an
  optional fast-forward landing out. Runners are commands you configure (`INCIERGE_RUNNER_<NAME>`).
- `incierge quarantine check --repo PATH (--sha X | --range A..B | --patch FILE) --check "CMD" ...`:
  applies a diff in a throw-away worktree and runs your checks there with model credentials removed
  and model-runner commands refused. Exit 0 pass / 1 fail / 2 unmeasurable (no check, a patch that
  does not apply, a check that could not run or ran no test).
- `incierge rollback --repo PATH --known-good REF --probe "CMD" [--dry-run]`: model-free reflex that
  returns the working tree to a known-good commit when the probe fails and confirms with a second
  probe run. Uncommitted work is backed up and stashed, never discarded. Exit 0 healthy / 1 failed /
  2 unmeasurable / 3 rolled back and recovered.
- `incierge license verify [--token-file F]`: offline Ed25519 license check (`INCIERGE_LICENSE_KEY`).
  The embedded keyring holds one production public key (`prod-2026-01`); a token signed by any other
  key fails closed, and no environment variable or file can supply a public key.
- `incierge quarantine check --oracles` and `incierge rollback watch`, in a separately licensed
  directory `src/incierge/pro/` behind a license check (without a valid license they exited 2).
  Both were moved to Apache-2.0 and the license check was removed in 0.3.1.
- `incierge.loop.outcome_contract`: strict (duplicate-key / NaN refusing) outcome-contract decoder
  used by the Rust kernel.

### Changed
- State directory: kernel and executor state lives under `$INCIERGE_HOME` (default `~/.incierge`);
  project roots come from `$INCIERGE_PROJECTS` (default `~/projects`); no machine path is built in.
- `gate_authorize` / `verify_dispatch_token` / `slice_dispatch` strip a leading `./` as a prefix
  instead of with `str.lstrip("./")`, which turned `.github/ci.yml` into `github/ci.yml`.

## [0.2.1] - 2026-11-30

Aligns PyPI distribution metadata with the live PyPI package and ships precompiled native Rust
`incierge-kernel` binaries inside platform-specific PyPI wheels alongside the universal pure-Python
fallback wheel and Rust-source-complete `sdist`.

### Added
- Native platform wheels (`macosx_11_0_arm64`, `macosx_10_12_x86_64`, `manylinux2014_x86_64`,
  `manylinux2014_aarch64`, `win_amd64`) bundling the compiled `incierge-kernel` executable at
  `incierge/_bin/incierge-kernel` (`Requires-Dist` remains empty; zero Python runtime dependencies).
  `pip install incierge` on supported platforms activates `active_backend: "rust_native"` out of
  the box without requiring a local `cargo` toolchain, while unsupported platforms automatically
  fall back to the `py3-none-any` wheel (`python_stdlib_fallback`).
- `MANIFEST.in` including `Cargo.toml`, `Cargo.lock`, and `crates/incierge-kernel/` in the source
  distribution (`sdist`), plus `[project.urls]` (`Homepage`, `Repository`, `Documentation`,
  `Changelog`, `Issues`) in `pyproject.toml`.

### Fixed
- PyPI project description (`METADATA` rendered from `README.md`): removed stale pre-publication
  `"It is not published on PyPI"` wording that remained in the `0.2.0` archive built prior to
  initial PyPI registration, and added a distribution gate check in `scripts/verify_distribution.py`
  so stale `"not on PyPI"` text cannot ship again.

## [0.2.0] - 2026-11-29

Adds a capacity planner, a review-admission check, a runtime hook chain, a Guard MCP server,
a desired-state loop and an optional Rust kernel to the v0.1.0 toolkit (sandbox, lock broker,
adapters, Rule 5 gate), and writes down the Open-Core boundary (`COMMERCIAL_BOUNDARY.md`,
`CLA.md`, `TRADEMARK.md`). Most of the new checks are lexical or keyword rules, not analysis. The Python package has no
runtime dependencies; the optional Rust kernel crate depends on `serde`, `serde_json`, `sha2`,
`hmac` and `hex`. Published on PyPI (`pip install incierge`) via GitHub Actions OIDC Trusted
Publishing, or install from the git tag (`pip install "git+https://github.com/Incierge3789/incierge-oss@v0.2.0"`).

### Added
- `incierge.capacity` (`incierge router status|plan`) — capacity planner across `claude`,
  `codex`, `cursor`, `agy`, `muse`, and `gemma` (`frontier` / `standard` / `bulk` / `local`):
  concurrency sized from host CPU count and RAM (available RAM is estimated as 65% of total),
  `reset_at_epoch` quota-window arithmetic over a built-in table (no usage metering), vendor-
  diverse Fan-Out slice packing, and cross-family Fan-In reviewer selection. It prints a plan
  and launches nothing. The local runners are `muse` and `gemma`; they are included only with
  `--include-local`, which marks them as available and does not probe any server. The quota
  table is static: every call assumes zero usage and a window that resets 5 hours from now.
- `incierge.review` (`incierge review`) — admission check for cross-review rounds (it decides
  whether a launch is allowed; it does not run reviewers): 3-bucket budget (`plan_review`,
  `review`, `other`), minimum timeout (`min_inner_timeout_s=300`), substring-based
  handshake/transport failure classification that does not consume a round, and Round 3
  pair-vendor catch-up. Exit code 2 when a launch is refused.
- `incierge.harness` (`incierge install-hooks`) — runtime hook dispatcher (`strip_venv_env`,
  cross-runner tool-name mapping, a failing `PreToolUse` hook blocks) and an installer that
  writes hook scripts and Guard MCP config for Claude Code, Cursor, Codex, and Antigravity,
  merging into existing client config files. Hook scripts are wired for Claude Code (SessionStart,
  PreToolUse on `Bash|Write|Edit`, Stop) and Cursor (`beforeShellExecution` and `stop` only; file
  edits made through Cursor's edit tools are not seen by the hook). Codex and Antigravity get
  Guard MCP config only. Generated files contain the absolute interpreter and repository paths
  of the machine that ran the installer.
- `incierge.guard` (`incierge guard-mcp` / `incierge-mcp`) — 7-tool Guard MCP JSON-RPC 2.0
  server over a hash-chained `docs/decision_log.jsonl` (tamper-evident, not tamper-proof; the
  server can also record an agent's own approval), a protected-path check that needs a prior
  logged decision, keyword matching for four human-notification conditions, and pattern
  matching for needless confirmation questions. Decision-record locking needs POSIX `fcntl`.
- `incierge.loop` (`incierge loop`) — desired-state loop (`diff`, `authorize`, `dispatch`,
  `mahoraga-scan`, `verify-class`) with HMAC-SHA256 `SliceDispatchToken`s, read-only `scout`
  staging when a condition declares no `write_files`, and `verify-class`, which requires a
  detector command that fails on the injected defect and one that passes on a clean state
  (both must be given). `post_merge_gate` (run a check, `git revert` HEAD on failure) is a
  library function, not a CLI command.
- `crates/incierge-kernel` & `incierge.kernel` (`incierge kernel status|build`) — optional
  native Rust kernel implementing `diff-compute` and `mahoraga-scan` (probes time out after
  15 s, as in the Python engine), used when `INCIERGE_KERNEL_BIN` or a build under `target/`
  or `.incierge/bin/` exists; otherwise the Python engine runs. A same-named binary on `PATH`
  is deliberately ignored. Token signing is Python only. The crate depends on `serde`,
  `serde_json`, `sha2`, `hmac` and `hex`.
- `incierge.adapter.local` (`LocalOpenAIAdapter`) — keyless adapter for local OpenAI-compatible
  servers (`muse`, `gemma`, `local`, `mlx`, `llamacpp`, `ollama`), a `/v1/models` probe, and a
  `check_ram_guard` helper (64 GB default floor). It does not start any server.
- Governance & legal boundary documents: `COMMERCIAL_BOUNDARY.md`, `CLA.md`, `TRADEMARK.md`,
  and updated `NOTICE`.

### Changed
- `import incierge` no longer re-exports `evaluate_command`, `SandboxDecision`, `GitLockBroker`,
  `check_empty_judgement` or `check_precommit`; import them from `incierge.sandbox.interceptor`,
  `incierge.broker.lock` and `incierge.gate.selfcheck`.
- Console scripts `incierge-mcp` (Guard MCP) and `incierge-sandbox-mcp` (sandbox MCP) are added.
- Documentation corrected to match the code: the command sandbox evaluates five command classes
  (Blocking Conditions 1-5; conditions 6 and 7 are enforced by `scripts/scan_forensic.py` and
  `scripts/phase_gate.py`); `docs/mcp_tutorial.md` and `docs/ja/MCP_TUTORIAL.md` now list the
  real tools of the sandbox MCP server (`sandbox_evaluate_command`, `sandbox_intercept_tool`,
  which evaluate and never execute) and the Guard MCP server; `incierge broker acquire` records
  the CLI process's own PID and exits, so the lock is immediately reclaimable.
- `docs/ja/ARCHITECTURE.md` and `docs/ja/ADR-0003-naming.md` described the private system's
  layout rather than this repository; they are replaced by documents about this repository.
  Internal work-item identifiers are removed from comments, docs and test names, so
  `docs/ja/guard_positive_tests.md` is no longer a verbatim copy (`docs/ja/README.md`).
- `Cargo.lock` is committed, since the kernel crate ships a binary.

## [0.1.0] - 2026-09-24

First public release of the `incierge` Python package: a toolkit with zero Python runtime
dependencies for running AI coding agents under explicit, machine-checked boundaries.

### Added
- `incierge.sandbox` — a portable command sandbox. It unwraps command wrappers and blocks
  common destructive operations (hard resets, force pushes including `+refspec` and
  `--mirror`, recursive deletes of root, home or `.git` in their plain spellings, table drops,
  `git clean -f`) before
  an agent runs them, including inside command substitution, `sh -c` / `eval` scripts and
  here-documents fed to a shell. Usable as a tool hook, from the CLI, or through the bundled
  standard-library MCP server.
- `incierge.adapter` — one interface over Claude, OpenAI and Gemini tool-calling loops. The
  adapters do not call the sandbox themselves; the tool executor does (see
  `examples/multi_model_agent/common.py`, which runs every shell tool call through
  `incierge.sandbox.interceptor.evaluate_command`).
- `incierge.broker` — a git lock broker that serializes concurrent agent access to one
  working tree.
- `incierge.gate` — rejects tautological checks and empty-population judgements (a gate that
  cannot fail, or that reads "nothing scanned" as "nothing found").
- CLI: `incierge init`, `incierge gate`, `incierge broker`, `incierge adapter list`.
- Examples: an offline, deterministic mock agent (no API key) and Claude / OpenAI / Gemini agents.
- Docs: architecture overview, MCP setup tutorial (English and Japanese), and
  [`docs/security/`](docs/security/) (threat model, pre-release assessment, dependency audit).
- Supply chain: `uv.lock`, a CycloneDX SBOM (`sbom.cdx.json`), and a dependency audit
  (`make audit`, also run in CI).

### Security
- The Gemini adapter sends the API key in the `x-goog-api-key` header, never in the URL.
- The git lock broker never reclaims a lock taken by a live broker client. A lock with no
  known holder (for example one git itself created) is reclaimed only when it is older than
  the stale threshold and no git process is running; if that cannot be determined, it is kept.
- `incierge sandbox run -- "<cmd>"` judges the command itself (it used to read `run` as part
  of the command and allow anything).
- The command sandbox fails closed when text that executes appears together with a
  destructive operation and exact parsing is not possible.

### Known limitations
- The command sandbox is a lexical check, not an isolation boundary. It does not see inside
  script files (`bash deploy.sh`), interpreter one-liners (`python -c ...`) or commands
  assembled at run time from variables, and `git checkout -- .` / `git restore .` are not in
  its rules. Use it together with OS-level controls. See
  [`docs/security/threat-model.md`](docs/security/threat-model.md).
- Live calls to external model providers are exercised by unit tests and dry-run formatting
  only; end-to-end runs against live provider endpoints are not part of the test suite.
- Multi-process concurrency of the MCP server has not been benchmarked.
- Open findings from the pre-release security audit, to be fixed before this version is
  published: command forms the sandbox does not catch yet (brace groups, function bodies,
  `!`, backslash line continuations, SQL piped or here-doc'd into a database client, path
  spellings such as `.git/`, `.git/*`, `${HOME}/`). See
  [`docs/security/assessment-v0.1.0.md`](docs/security/assessment-v0.1.0.md).

[0.2.1]: https://github.com/Incierge3789/incierge-oss/releases/tag/v0.2.1
[0.2.0]: https://github.com/Incierge3789/incierge-oss/releases/tag/v0.2.0
[0.1.0]: https://github.com/Incierge3789/incierge-oss/releases/tag/v0.1.0
