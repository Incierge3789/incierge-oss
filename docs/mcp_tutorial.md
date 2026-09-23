# Semantic Sandbox MCP Integration Tutorial

The Model Context Protocol (MCP) enables AI coding assistants and autonomous agents to interface directly with external tools and environments.

`incierge` ships with a built-in, zero-dependency MCP server that provides preemptive safety inspection and sandboxed command execution:
```bash
incierge sandbox mcp
```

This guide explains how to connect the Incierge Semantic Sandbox MCP server to popular AI development environments including **Cursor**, **Claude Desktop / Claude Code**, **Antigravity**, and **VS Code**.

---

## 1. Available MCP Tools

When connected, the MCP server provides the following tools:

| Tool Name | Description | Key Arguments |
|---|---|---|
| `incierge_check_command_safety` | Preemptively inspects a shell command for 7 Blocking Condition violations (`git reset --hard`, `rm -rf /`, `git push --force`, `DROP TABLE`). | `command: string`, `cwd?: string` |
| `incierge_execute_sandbox_command` | Validates a shell command against the semantic sandbox and executes it only if approved. | `command: string`, `cwd?: string`, `timeout?: number` |
| `incierge_evaluate_action_safety` | Inspects agent reasoning/responses to detect unnecessary stopping prompts or destructive intent. | `text: string` |

---

## 2. Client Setup Guides

### A. Cursor IDE
Add the Incierge MCP server to your workspace configuration:

Create or update `.cursor/mcp.json`:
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

*Note: If `incierge` is installed in a specific virtual environment, specify the full path (e.g., `/path/to/venv/bin/incierge`).*

---

### B. Claude Desktop
Add to your Claude Desktop configuration file:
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
You can connect the server dynamically via the Claude CLI:

```bash
claude mcp add incierge-sandbox -- python3 -m incierge.cli sandbox mcp
```

Verify the active tools:
```bash
claude mcp list
```

---

### D. Google Antigravity
Add to your repository's `.agents/mcp_config.json`:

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
Add to your VS Code MCP settings:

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

## 3. Verifying the MCP Server Locally

You can verify the stdio JSON-RPC handshake directly from the command line:

```bash
echo '{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}' | incierge sandbox mcp
```

Expected output:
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

## 4. How the Interception Works in Practice

When an AI assistant attempts to run commands through the MCP server:

### Safe Command Example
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
**Response**:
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

### Destructive Command Example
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
**Response**:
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

The destructive command is blocked immediately *before* execution, preventing irreversible loss of project state while allowing the AI agent to self-correct.
