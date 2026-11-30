# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0.0,
a minor version may contain breaking changes; they are listed under **Changed** or
**Removed** with the migration step.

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
