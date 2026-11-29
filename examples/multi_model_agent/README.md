# Multi-Model Autonomous Agent Showcase

This directory contains standalone, runnable examples of autonomous software engineering agents powered by `incierge`.

All agents in this showcase operate under the **Incierge Doctrine**:
- **Zero-Human Intervention (`ask_human=false`)**: Autonomous critique, tool execution, and goal resolution.
- **Command sandbox (Blocking Conditions 1-5)**: Preemptive lexical interception of five classes of destructive commands (`rm -rf /`, `git reset --hard`, `git push --force`, `DROP TABLE`, `git clean -f`). It is a lexical check, not an isolation boundary.
- **No third-party Python dependencies**: All HTTP communication and JSON-RPC tool loops use only Python's standard library (`urllib.request`).

---

## Quick Tour

### 1. Offline Simulation (No API Key Required)
Run the deterministic mock agent to immediately observe how the **Incierge Semantic Sandbox** intercepts destructive tool calls in real time and guides the agent to self-correct:

```bash
python3 mock_agent.py
```

Expected behavior:
1. Agent proposes `ls -l config` → **APPROVED**
2. Agent attempts `rm -rf /` → **BLOCKED** by the command sandbox (Blocking Condition 3)
3. Agent reads the block reason and self-corrects to a scoped local path → **APPROVED**
4. Clean task completion without human intervention.

---

### 2. Live Agent: OpenAI Models (GPT-4o, o1, etc.)
Set your OpenAI API key and run:

```bash
export OPENAI_API_KEY="replace_me"
python3 openai_agent.py "Inspect pyproject.toml and print the package version"
```

Optional settings:
- `OPENAI_MODEL`: Set custom model name (default: `gpt-4o-mini`).

---

### 3. Live Agent: Anthropic Claude (Claude 3.5 Sonnet, Haiku, etc.)
Set your Anthropic API key and run:

```bash
export ANTHROPIC_API_KEY="replace_me"
python3 claude_agent.py "List files in the config/ directory and explain their purpose"
```

Optional settings:
- `ANTHROPIC_MODEL`: Set custom model name (default: `claude-3-5-haiku-latest`).

---

### 4. Live Agent: Google Gemini (Gemini 1.5 Pro, Flash, etc.)
Set your Google AI Studio Gemini API key and run:

```bash
export GEMINI_API_KEY="replace_me"
python3 gemini_agent.py "Check git status and summarize recent work"
```

Optional settings:
- `GEMINI_MODEL`: Set custom model name (default: `gemini-1.5-flash`).

---

## How It Works

```
┌─────────────────┐       ModelRequest        ┌─────────────────────────┐
│                 │  ──────────────────────>  │                         │
│   LLM Provider  │                           │   incierge.adapter      │
│ (Claude/OpenAI/ │  <──────────────────────  │   Universal Adapter     │
│     Gemini)     │       ModelResponse       │ (urllib standard lib)   │
└─────────────────┘                           └───────────┬─────────────┘
                                                          │
                                                          │ Tool Calls
                                                          v
                                              ┌─────────────────────────┐
                                              │ incierge.sandbox        │
                                              │ Semantic Interceptor    │
                                              └───────────┬─────────────┘
                                                          │
                                     ┌────────────────────┴────────────────────┐
                                     │                                         │
                             [Rule Violation]                          [Safe Operation]
                                     │                                         │
                                     v                                         v
                         ┌───────────────────────┐                 ┌───────────────────────┐
                         │   IMMEDIATE BLOCK     │                 │    Safe Execution     │
                         │ Return refusal to LLM │                 │  subprocess / file IO │
                         │ for self-correction   │                 └───────────────────────┘
                         └───────────────────────┘
```
