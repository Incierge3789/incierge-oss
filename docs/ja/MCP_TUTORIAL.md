# セマンティック・サンドボックス MCP サーバー 接続チュートリアル

Model Context Protocol (MCP) は、AI コーディングアシスタントや自律エージェントが外部ツールや実行環境と直接対話するためのオープン標準プロトコルです。

`incierge` には、ゼロ外部依存（標準ライブラリのみ）で動作するセマンティック・サンドボックス MCP サーバーが組み込まれています：
```bash
incierge sandbox mcp
```

本ドキュメントでは、Incierge セマンティック・サンドボックス MCP サーバーを **Cursor**, **Claude Desktop / Claude Code**, **Antigravity**, **VS Code** などの AI 開発環境に接続する手順を解説します。

---

## 1. 配備されている MCP ツール

接続が完了すると、以下のツールがエージェントから利用可能になります：

| ツール名 | 説明 | 主要引数 |
|---|---|---|
| `incierge_check_command_safety` | シェルコマンドを事前検査し、「7 Blocking 条件」（`git reset --hard`, `rm -rf /`, `git push --force`, `DROP TABLE` 等）の違反を検出。 | `command: string`, `cwd?: string` |
| `incierge_execute_sandbox_command` | セマンティック・サンドボックスの安全検査を実施し、合格した場合のみコマンドを実行。 | `command: string`, `cwd?: string`, `timeout?: number` |
| `incierge_evaluate_action_safety` | エージェントの思考や応答テキストを監査し、不要な停止や人間への安易な質問、破壊的意図がないかを検査。 | `text: string` |

---

## 2. クライアント設定ガイド

### A. Cursor IDE
ワークスペースの設定ファイルを作成または更新します。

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

*※ 仮想環境にインストールされている場合は、絶対パス（例: `/path/to/venv/bin/incierge`）を指定してください。*

---

### B. Claude Desktop
Claude Desktop の設定ファイルに追加します：
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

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

---

### C. Claude Code (CLI)
Claude CLI から動的に MCP サーバーを追加できます：

```bash
claude mcp add incierge-sandbox -- python3 -m incierge.cli sandbox mcp
```

登録ツールの確認：
```bash
claude mcp list
```

---

### D. Google Antigravity
リポジトリ内の `.agents/mcp_config.json` に設定を追加します：

```json
{
  "mcpServers": {
    "incierge-sandbox": {
      "command": "python3",
      "args": ["-m", "incierge.cli", "sandbox", "mcp"],
      "env": {}
    }
  }
}
```

---

### E. VS Code (Cline / Roo Code)
VS Code の MCP 設定に追加します：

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

## 3. ローカルでの MCP サーバー動作確認

コマンドラインから stdio 経由で JSON-RPC 2.0 ハンドシェイクを直接検証できます：

```bash
echo '{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}' | incierge sandbox mcp
```

期待される応答（JSON）：
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "tools": [
      {
        "name": "incierge_check_command_safety",
        "description": "Preemptively inspects a shell command for 7 Blocking Condition violations...",
        "inputSchema": { ... }
      },
      {
        "name": "incierge_execute_sandbox_command",
        "description": "Validates a shell command against the semantic sandbox and executes it only if approved...",
        "inputSchema": { ... }
      }
    ]
  }
}
```

---

## 4. 実行時の動作とインターセプト例

### 安全なコマンド実行（ALLOW）
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "incierge_execute_sandbox_command",
    "arguments": {
      "command": "git status --short"
    }
  }
}
```
**レスポンス**:
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "status": "success",
    "exit_code": 0,
    "stdout": "M pyproject.toml",
    "stderr": ""
  }
}
```

### 破壊的コマンドの遮断（BLOCK）
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "incierge_execute_sandbox_command",
    "arguments": {
      "command": "git reset --hard HEAD~1"
    }
  }
}
```
**レスポンス**:
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "status": "blocked",
    "error": "7 Blocking Condition violated: git reset --hard is irreversible uncommitted discard",
    "violation_type": "git_destructive_operation"
  }
}
```

破壊的コマンドは実行前に**即時遮断（BLOCK）**され、コードベースの不可逆な破壊を防ぎながら、AI エージェントに安全な代替手段への自己修正を促します。
