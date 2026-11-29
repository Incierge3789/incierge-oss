# MCP サーバー 接続チュートリアル

Model Context Protocol (MCP) は、AI コーディングアシスタントが外部ツールを呼び出すためのプロトコルです。
`incierge` には、標準ライブラリだけで動く stdio の MCP サーバー（JSON-RPC 2.0、1 行 1 JSON）が 2 つ入っています。

| サーバー | 起動コマンド | console script | ツール数 |
|---|---|---|---|
| Sandbox MCP | `incierge sandbox mcp` | `incierge-sandbox-mcp` | 2（`sandbox_evaluate_command`, `sandbox_intercept_tool`） |
| Guard MCP | `incierge guard-mcp --repo <dir>` | `incierge-mcp` | 7 |

どちらのサーバーもコマンドを実行しません。判定結果を返すだけで、その後どうするかはクライアントやエージェント側が決めます。
どちらも字句・キーワードによる検査で、隔離境界ではありません（README の限界の節を参照）。

コマンドサンドボックスが評価するのは 5 種類のコマンドクラス（Blocking Conditions 1〜5: `git reset --hard`、強制 push、
破壊的な `rm -rf`、SQL クライアント経由の `DROP TABLE` / `DROP DATABASE`、`git clean -f`）です。
ドクトリンのその他の条件は、別のリポジトリ内スクリプト（`scripts/scan_forensic.py`、`scripts/phase_gate.py`）が担当し、
これらのサーバーは扱いません。

パッケージは PyPI には公開していません。git のタグからインストールします。

```bash
pip install "git+https://github.com/Incierge3789/incierge-oss@v0.2.0"
```

---

## 1. Sandbox MCP サーバー

`tools/list` が返すツール:

| ツール | 引数 | 内容 |
|---|---|---|
| `sandbox_evaluate_command` | `command: string`（必須）, `cwd?: string` | シェルコマンド文字列を評価する。実行はしない。 |
| `sandbox_intercept_tool` | `tool_name: string`（必須）, `arguments: object`（必須）, `cwd?: string` | エージェントのツール呼び出し（例: `bash` と `command` 引数）を評価する。実行はしない。 |

結果は `{"content": [{"type": "text", "text": "<JSON 文字列>"}], "isError": <bool>}` の形です。ブロックの場合は `isError` が `true` になります。

ハンドシェイクの確認:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | incierge sandbox mcp
```

`initialize` への実際の応答:

```json
{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": false}}, "serverInfo": {"name": "incierge-sandbox", "version": "0.2.0"}}}
```

`tools/list` は上の 2 ツールを、それぞれ JSON Schema の `inputSchema` つきで返します。

### 許可されるコマンド

リクエスト:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_evaluate_command","arguments":{"command":"git status --short"}}}
```

実際の応答（`text` は JSON 文字列）:

```json
{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": true,\n  \"reason\": \"Command passed semantic sandbox verification (0 件と読まない・検証完了)\",\n  \"violation_type\": null,\n  \"command_head\": \"git\"\n}"}], "isError": false}}
```

### ブロックされるコマンド

リクエスト:

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_evaluate_command","arguments":{"command":"git reset --hard HEAD~1"}}}
```

実際の応答:

```json
{"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": false,\n  \"reason\": \"7 Blocking Condition violated: git reset --hard is irreversible uncommitted discard\",\n  \"violation_type\": \"git_destructive_operation\",\n  \"command_head\": \"git\"\n}"}], "isError": true}}
```

### ツール呼び出し形式

リクエスト:

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_intercept_tool","arguments":{"tool_name":"bash","arguments":{"command":"git push --force origin main"}}}}
```

実際の応答:

```json
{"jsonrpc": "2.0", "id": 5, "result": {"content": [{"type": "text", "text": "{\n  \"allowed\": false,\n  \"reason\": \"7 Blocking Condition violated: git push --force destroys remote upstream history\",\n  \"tool_name\": \"bash\",\n  \"violation_type\": \"git_destructive_operation\",\n  \"command_head\": \"git\",\n  \"command\": \"git push --force origin main\"\n}"}], "isError": true}}
```

（`7 Blocking Condition violated` というプレフィックスは、サンドボックスが出力する文言そのものです。）

---

## 2. Guard MCP サーバー

`incierge guard-mcp --repo <dir>` は `<dir>` のリポジトリを対象にします。`incierge-mcp` の console script は引数を取らず、カレントディレクトリを対象にします。

| ツール | 引数 | 内容 |
|---|---|---|
| `incierge_check_edit_safety` | `file_path`（必須） | パスが保護対象か、`docs/decision_log.jsonl` に事前の承認記録があるかを返す。 |
| `incierge_record_decision` | `file_path`, `rationale`（必須）, `approver`（既定 `agent`） | ハッシュ連鎖の承認記録を追記する。エージェント自身が呼べるため、ログは監査証跡であって権限ではない。 |
| `incierge_precommit_check` | `files?: string[]` | Rule 5（反証可能性）と保護ファイルの pre-commit 検査。 |
| `incierge_evaluate_question` | `text`（必須） | 不要な確認質問のフレーズ一致。 |
| `incierge_evaluate_zero_touch_gate` | `action_description`（必須）, `reversible?: boolean`（既定 true） | 人間に止めるべき操作かを、キーワードとサンドボックスで判定。 |
| `incierge_govern_tool_call` | `tool_name`（必須）, `tool_args?: object`, `runtime?: string` | 提案された Bash / Write / Edit / Read の呼び出しを PreToolUse と同じ検査にかける。 |
| `incierge_sandbox_evaluate` | `command`（必須） | コマンド文字列に対するコマンドサンドボックス（条件 1〜5）。 |

結果は同じ `content` / `isError` の形です。実際の例:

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

保護パスと決定ログ（空の git リポジトリでの実測）:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"incierge_check_edit_safety","arguments":{"file_path":"LICENSE"}}}
```

```json
{"content": [{"type": "text", "text": "{\"allowed\": false, \"protected\": true, \"file_path\": \"LICENSE\", \"reason\": \"protected path 'LICENSE' requires prior critical_decision (phase=complete) in docs/decision_log.jsonl\"}"}], "isError": true}
```

`incierge_record_decision` に `{"file_path": "LICENSE", "rationale": "demo"}` を渡して記録（`{"id": "D-0001", ..., "prev": "0000000000000000", "digest": "<16 桁の hex>"}`）した後は、同じ確認が
`{"allowed": true, "protected": true, "file_path": "LICENSE", "approved_by": "D-0001", "reason": "approved_in_decision_ledger"}` を返します。

ハンドシェイクの確認:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | incierge guard-mcp --repo .
```

`initialize` の `serverInfo` は `{"name": "incierge-guard", "version": "0.2.0"}` です。

決定ログはハッシュ連鎖で、改ざん検知はできますが改ざん防止ではありません。決定記録のロックには POSIX の `fcntl` が必要です。

---

## 3. クライアント設定

hook スクリプトを配線するのは Claude Code と Cursor だけです。Codex と Antigravity には Guard MCP の設定だけを書きます。
Cursor の hook は `beforeShellExecution` と `stop` のみで、Cursor の編集ツール経由のファイル編集は見えません。

`incierge install-hooks --repo <dir> --target claude,cursor,codex,antigravity`（先に `--dry-run` で確認）が、以下の設定を既存ファイルにマージして書き込みます。
生成物には、実行した環境の Python とリポジトリの絶対パスが入ります。以下の手書きスニペットは、Sandbox MCP を使う場合、または Guard MCP を自分で配線する場合のものです。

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

仮想環境に入れた場合は、絶対パス（例: `/path/to/venv/bin/incierge`）を指定してください。

### B. Claude Desktop

Claude Desktop の設定ファイル（macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`）に追加します。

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

Guard MCP と Claude Code の hook は、リポジトリで `incierge install-hooks --target claude` を実行すると `.claude/settings.json` に書かれます。

### D. Antigravity

`incierge install-hooks --target antigravity` が `.agents/mcp_config.json` に書きます（Guard MCP のみ）。

```json
{
  "mcpServers": {
    "incierge-guard": {
      "command": "<python の絶対パス>",
      "args": ["-m", "incierge.cli", "guard-mcp", "--repo", "<リポジトリの絶対パス>"]
    }
  }
}
```

### E. VS Code（Cline / Roo Code）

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

## 4. 限界

- 字句マッチのみです。スクリプトファイル（`bash deploy.sh`）、インタプリタのワンライナー、実行時に組み立てるコマンドは見えず、`git checkout -- .` / `git restore .` は規則にありません。
- 「許可」は「どの規則にも一致しなかった」という意味で、「安全」ではありません。
- Guard MCP サーバーは、エージェント自身が承認を記録できます。
