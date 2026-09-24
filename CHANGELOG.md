# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0.0,
a minor version may contain breaking changes; they are listed under **Changed** or
**Removed** with the migration step.

## [0.1.0] - 2026-09-24

First public release of the `incierge` Python package: a zero-dependency toolkit for
running AI coding agents under explicit, machine-checked boundaries.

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

[0.1.0]: https://github.com/Incierge3789/incierge-oss/releases/tag/v0.1.0
