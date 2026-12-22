# Local stdio IPC Adapter Tutorial (MCP-compatible)

`incierge` is an OS / runtime security toolkit. Two groups of its checks can also be called by another
local process over a stdio IPC adapter that speaks JSON-RPC 2.0 (one JSON object per line) in the
Model Context Protocol (MCP) message shape, so MCP-compatible clients can use them. Both adapters
have zero dependencies:

| Server | Launch command | Console script | Tools |
|---|---|---|---|
| Sandbox MCP | `incierge sandbox mcp` | `incierge-sandbox-mcp` | 2 (`sandbox_evaluate_command`, `sandbox_intercept_tool`) |
| Guard MCP | `incierge guard-mcp --repo <dir>` | `incierge-mcp` | 12 |

Neither server executes commands. They only return a decision; the client or agent decides what to
do with it. Both are lexical / keyword checks, not an isolation boundary (see the README limits).

The command sandbox evaluates five command classes (Blocking Conditions 1-5: `git reset --hard`,
force pushes, catastrophic `rm -rf`, `DROP TABLE` / `DROP DATABASE` through SQL clients,
`git clean -f`). The other conditions of the doctrine are enforced by separate repo scripts
(`scripts/scan_forensic.py`, `scripts/phase_gate.py`), not by these servers.

Install from PyPI:

```bash
pip install incierge
```

---

## 1. Sandbox MCP server

Tools (from `tools/list`):

| Tool | Arguments | What it does |
|---|---|---|
| `sandbox_evaluate_command` | `command: string` (required), `cwd?: string` | Evaluates a shell command string. Does not run it. |
| `sandbox_intercept_tool` | `tool_name: string` (required), `arguments: object` (required), `cwd?: string` | Evaluates an agent tool call (for example `bash` with a `command` argument). Does not run it. |

Each result is `{"content": [{"type": "text", "text": "<JSON string>"}], "isError": <bool>}`.
`isError` is `true` when the decision is a block.

Verify the handshake from the command line:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | incierge sandbox mcp
```

Real response to `initialize`:

```json
{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": false}}, "serverInfo": {"name": "incierge-sandbox", "version": "0.5.0"}}}
```

`tools/list` returns the two tools above, each with a JSON-Schema `inputSchema`.

### Allowed command

Request:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_evaluate_command","arguments":{"command":"git status --short"}}}
```

Real response (the `text` field is a JSON string):

```json
{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": true,\n  \"reason\": \"Command passed semantic sandbox verification\",\n  \"violation_type\": null,\n  \"command_head\": \"git\"\n}"}], "isError": false}}
```

### Blocked command

Request:

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_evaluate_command","arguments":{"command":"git reset --hard HEAD~1"}}}
```

Real response:

```json
{"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": false,\n  \"reason\": \"7 Blocking Condition violated: git reset --hard is irreversible uncommitted discard\",\n  \"violation_type\": \"git_destructive_operation\",\n  \"command_head\": \"git\"\n}"}], "isError": true}}
```

### Tool-call form

Request:

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_intercept_tool","arguments":{"tool_name":"bash","arguments":{"command":"git push --force origin main"}}}}
```

Real response:

```json
{"jsonrpc": "2.0", "id": 5, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": false,\n  \"reason\": \"7 Blocking Condition violated: git push --force destroys remote upstream history\",\n  \"tool_name\": \"bash\",\n  \"violation_type\": \"git_destructive_operation\",\n  \"command_head\": \"git\",\n  \"command\": \"git push --force origin main\"\n}"}], "isError": true}}
```

(The `7 Blocking Condition violated` prefix is the literal message text the sandbox emits.)

---

## 2. Guard MCP server

`incierge guard-mcp --repo <dir>` governs the repository at `<dir>`. The `incierge-mcp` console
script takes no arguments and governs the current working directory.

| Tool | Arguments | What it does |
|---|---|---|
| `incierge_check_edit_safety` | `file_path` (required) | Whether a path is protected and has a prior approval record in `docs/decision_log.jsonl`. |
| `incierge_record_decision` | `file_path`, `rationale` (required), `approver` (default `agent`) | Appends a hash-chained approval record. The agent can call this itself, so the log is an audit trail, not an authority. |
| `incierge_precommit_check` | `files?: string[]` | Rule 5 falsifiability and protected-file pre-commit check. |
| `incierge_evaluate_question` | `text` (required) | Phrase match for needless confirmation questions. |
| `incierge_evaluate_zero_touch_gate` | `action_description` (required), `reversible?: boolean` (default true) | Keyword and sandbox check for whether an action should stop for a human. |
| `incierge_govern_tool_call` | `tool_name` (required), `tool_args?: object`, `runtime?: string` | Runs a proposed Bash / Write / Edit / Read call through the PreToolUse checks. |
| `incierge_sandbox_evaluate` | `command` (required) | The command sandbox (conditions 1-5) on a command string. |
| `incierge_spec_coverage` | `spec_text`, `evidence: string[]` (required) | Full-Item Coverage Check: decomposes a Markdown spec into requirement / acceptance items and checks that evidence texts cover every item (0 items is unmeasurable, never a pass). |
| `incierge_falsify` | `action: "static" \| "mutate"` (required), `path?: string`, `target?: string`, `test?: string`, `max_mutants?: integer` (default `20`), `seed?: integer` (default `0`), `timeout?: number` (default `120`) | Falsification Probe: finds checks that cannot fail in Python test / checker files (`static`) or runs a bounded mutation run of one target file in an isolated copy (`mutate`). |
| `incierge_blind_check_verify` | `receipt`, `packet`, `hybrid_pub` (required), `jwks?: string`, `trusted_iss?: string[]` | Blind Diff Check (offline): verifies a signed receipt against its blind packet (digest, recomputed verdict, both hybrid ML-DSA + Ed25519 signature halves, optional JWKS provenance). |
| `incierge_spine_project` | `paths: string[]` (required), `budget?: integer` (default `300`), `file?: string` | Read-only Scoped State Spine: verifies the hash chain (`.incierge/spine.jsonl`) and returns the minimal rejected / failure / verified rows relevant to changed paths within a token budget. |
| `incierge_workspace_gc_plan` | `repo?: string`, `tmp_roots?: string[]`, `min_age?: string` (default `"6h"`) | Dry-run Workspace GC plan: lists finished git worktrees, orphan lock files, and temporary build areas that could be reclaimed, plus live holders protecting the rest. Never deletes. |

Results use the same `content` / `isError` envelope. Real examples:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"incierge_evaluate_question","arguments":{"text":"Should I proceed with the refactor?"}}}
```

```json
{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "{\"allowed\": false, \"ask_human\": false, \"gate_condition\": null, \"matched\": \"Should I proceed\", \"reason\": \"unnecessary_confirmation_question_detected: 'Should I proceed'\"}"}], "isError": true}}
```

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"incierge_sandbox_evaluate","arguments":{"command":"git reset --hard"}}}
```

```json
{"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "{\"allowed\": false, \"violation_type\": \"git_destructive_operation\", \"reason\": \"7 Blocking Condition violated: git reset --hard is irreversible uncommitted discard\"}"}], "isError": true}}
```

Protected paths and the decision log (real run in an empty git repository):

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"incierge_check_edit_safety","arguments":{"file_path":"LICENSE"}}}
```

```json
{"content": [{"type": "text", "text": "{\"allowed\": false, \"protected\": true, \"file_path\": \"LICENSE\", \"reason\": \"protected path 'LICENSE' requires prior critical_decision (phase=complete) in docs/decision_log.jsonl\"}"}], "isError": true}
```

After `incierge_record_decision` with `{"file_path": "LICENSE", "rationale": "demo"}` appends a record
(`{"id": "D-0001", ..., "prev": "0000000000000000", "digest": "<16 hex chars>"}`), the same check returns
`{"allowed": true, "protected": true, "file_path": "LICENSE", "approved_by": "D-0001", "reason": "approved_in_decision_ledger"}`.

Verify the handshake:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | incierge guard-mcp --repo .
```

`initialize` answers `serverInfo` `{"name": "incierge-guard", "version": "0.5.0"}`.

The decision log is hash-chained: tamper-evident, not tamper-proof. Decision-record locking needs
POSIX `fcntl`.

---

## 3. Client setup

Hook scripts are installed for Claude Code and Cursor only. Codex and Antigravity get Guard MCP
config only. Cursor's hook wiring covers `beforeShellExecution` and `stop`; edits made through
Cursor's edit tools are not seen by it.

`incierge install-hooks --repo <dir> --target claude,cursor,codex,antigravity` (use `--dry-run`
first) writes the configs below for you and merges them into existing files. The generated files
contain the absolute interpreter and repository paths of the machine that ran it. The manual
snippets below are for the sandbox MCP server, or for the Guard MCP server if you prefer to wire
it yourself.

### A. Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "incierge-sandbox": {
      "command": "incierge",
      "args": ["sandbox", "mcp"]
    }
  }
}
```

If `incierge` lives in a virtual environment, use the full path (for example `/path/to/venv/bin/incierge`).

### B. Claude Desktop

Add to the Claude Desktop configuration file (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "incierge-sandbox": {
      "command": "python3",
      "args": ["-m", "incierge.cli", "sandbox", "mcp"]
    }
  }
}
```

### C. Claude Code

```bash
claude mcp add incierge-sandbox -- python3 -m incierge.cli sandbox mcp
```

For the Guard MCP server and the Claude Code hooks, run `incierge install-hooks --target claude`
in the repository (it writes `.claude/settings.json`).

### D. Antigravity

`.agents/mcp_config.json`, written by `incierge install-hooks --target antigravity` (Guard MCP only):

```json
{
  "mcpServers": {
    "incierge-guard": {
      "command": "<absolute path to python>",
      "args": ["-m", "incierge.cli", "guard-mcp", "--repo", "<absolute path to repo>"]
    }
  }
}
```

### E. VS Code (Cline / Roo Code)

```json
{
  "mcpServers": {
    "incierge-sandbox": {
      "command": "incierge",
      "args": ["sandbox", "mcp"]
    }
  }
}
```

---

## 4. Limits

- Lexical matching only: script files (`bash deploy.sh`), interpreter one-liners, and commands
  assembled at run time are not seen, and `git checkout -- .` / `git restore .` are not in the rules.
- An allowed result means "no rule matched", not "safe".
- The Guard MCP server lets the agent record its own approval.

---

## 5. Stateless hosted HTTP MCP endpoint (no install)

A stateless Streamable HTTP MCP endpoint is hosted at `https://incierge.jp/mcp` (authentication: `none`; manifest at `https://incierge.jp/.well-known/mcp.json`, summary at `https://incierge.jp/llms.txt`). It evaluates caller-supplied command strings, `incierge.quarantine.v1` receipts, detached Ed25519 signatures, and 12 coding-agent failure symptom classes (`incierge_diagnose_symptom` -> `/api/notes/<slug>.json` and `.md`), storing and executing nothing:

```bash
claude mcp add --transport http incierge-remote https://incierge.jp/mcp
```

Reproducible failure diagnostics for each symptom class are published at `https://incierge.jp/notes/` (Japanese: `https://incierge.jp/ja/notes/`).
