#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.sandbox.mcp — Model Context Protocol (MCP) Stdio Server for Semantic Sandbox.

Provides a lightweight, zero-dependency JSON-RPC 2.0 stdio MCP server exposing
safety evaluation tools for agent runtimes.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from incierge.sandbox.hook import PreToolInterceptor
from incierge.sandbox.interceptor import evaluate_command

SERVER_NAME = "incierge-sandbox"
SERVER_VERSION = "0.5.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS_METADATA: List[Dict[str, Any]] = [
    {
        "name": "sandbox_evaluate_command",
        "description": (
            "Evaluate a shell command string (lexical match) against the five command classes of "
            "Blocking Conditions 1-5 (destructive rm -rf, git reset --hard, DROP TABLE, force push, git clean -f). "
            "It does not run the command."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command line to evaluate for safety",
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional working directory context",
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "sandbox_intercept_tool",
        "description": (
            "Evaluate an agent tool call before execution to prevent dangerous command execution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {
                    "type": "string",
                    "description": "Name of the tool being called (e.g. bash, run_command)",
                },
                "arguments": {
                    "type": "object",
                    "description": "Arguments dictionary passed to the tool",
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional working directory context",
                },
            },
            "required": ["tool_name", "arguments"],
        },
    },
]


class MCPServer:
    """JSON-RPC 2.0 MCP Server handler for sandbox safety tools."""

    def __init__(self):
        self.interceptor = PreToolInterceptor()

    def handle_request(self, req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        # Notifications (no id)
        if req_id is None:
            if method == "notifications/initialized":
                return None
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": False,
                        },
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            }

        if method == "ping":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {},
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOLS_METADATA,
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}

            if tool_name == "sandbox_evaluate_command":
                cmd = str(arguments.get("command", ""))
                cwd = arguments.get("cwd")
                decision = evaluate_command(cmd, cwd=cwd)
                res_json = decision.to_dict()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(res_json, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": not decision.allowed,
                    },
                }

            if tool_name == "sandbox_intercept_tool":
                t_name = str(arguments.get("tool_name", ""))
                t_args = arguments.get("arguments") or {}
                cwd = arguments.get("cwd")
                result = self.interceptor.intercept(t_name, t_args, cwd=cwd)
                res_json = result.to_dict()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(res_json, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": not result.allowed,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": f"Method or tool not found: {tool_name}",
                },
            }

        # Unknown method
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": f"Method not supported: {method}",
            },
        }

    def process_message(self, line: str) -> Optional[str]:
        stripped = line.strip()
        if not stripped:
            return None
        try:
            req = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32700,
                    "message": f"Parse error: {exc}",
                },
            })

        if not isinstance(req, dict):
            # JSON-RPC 2.0: a request must be an object (batches are not supported by this server)
            return json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected a JSON object"},
            })
        try:
            resp = self.handle_request(req)
        except Exception as exc:  # noqa: BLE001 — one malformed request must not terminate the server
            req_id = req.get("id")
            if req_id is None:
                return None
            return json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
            })
        if resp is not None:
            return json.dumps(resp, ensure_ascii=False)
        return None


def run_mcp_server(in_stream: Optional[TextIO] = None, out_stream: Optional[TextIO] = None) -> None:
    """Run MCP server reading JSON-RPC lines from in_stream and writing to out_stream."""
    in_s = in_stream or sys.stdin
    out_s = out_stream or sys.stdout
    server = MCPServer()

    for line in in_s:
        try:
            resp = server.process_message(line)
        except Exception as exc:  # noqa: BLE001 — keep serving; report the failure on the protocol channel
            resp = json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}"},
            })
        if resp is not None:
            out_s.write(resp + "\n")
            out_s.flush()


if __name__ == "__main__":
    run_mcp_server()
