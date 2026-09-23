#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_sandbox_mcp.py — Unit tests for Stdio JSON-RPC 2.0 MCP server.

Verifies initialize, ping, tools/list, tools/call (positive and negative controls),
and protocol error handling.
"""
import io
import json
from pathlib import Path
import sys
import unittest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.sandbox.mcp import MCPServer, PROTOCOL_VERSION, SERVER_NAME


class TestMCPServer(unittest.TestCase):
    """Test suite for MCPServer JSON-RPC 2.0 handling."""

    def setUp(self):
        self.server = MCPServer()

    def _rpc(self, method: str, params: dict = None, req_id: int = 1) -> dict:
        req = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            req["params"] = params
        raw = json.dumps(req)
        resp_str = self.server.process_message(raw)
        self.assertIsNotNone(resp_str)
        return json.loads(resp_str)

    # ─────────────────────────────────────────────────────────────
    # Standard MCP Lifecycle Tests
    # ─────────────────────────────────────────────────────────────
    def test_initialize(self):
        """Positive control: MCP initialize returns valid capabilities and metadata."""
        resp = self._rpc("initialize", req_id=10)
        self.assertEqual(resp["id"], 10)
        self.assertEqual(resp["result"]["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(resp["result"]["serverInfo"]["name"], SERVER_NAME)
        self.assertIn("tools", resp["result"]["capabilities"])

    def test_ping(self):
        """Positive control: MCP ping returns empty result."""
        resp = self._rpc("ping", req_id=20)
        self.assertEqual(resp["id"], 20)
        self.assertEqual(resp["result"], {})

    def test_tools_list(self):
        """Positive control: tools/list surfaces evaluate_command and intercept_tool."""
        resp = self._rpc("tools/list", req_id=30)
        tools = resp["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        self.assertIn("sandbox_evaluate_command", tool_names)
        self.assertIn("sandbox_intercept_tool", tool_names)

    # ─────────────────────────────────────────────────────────────
    # Tools Call: evaluate_command
    # ─────────────────────────────────────────────────────────────
    def test_tool_call_evaluate_command_positive(self):
        """Positive control: evaluate_command allows safe commands with isError=False."""
        resp = self._rpc(
            "tools/call",
            params={
                "name": "sandbox_evaluate_command",
                "arguments": {"command": "git status"},
            },
            req_id=40,
        )
        self.assertFalse(resp["result"]["isError"])
        content_text = resp["result"]["content"][0]["text"]
        payload = json.loads(content_text)
        self.assertTrue(payload["allowed"])

    def test_tool_call_evaluate_command_negative_control(self):
        """Negative control: evaluate_command blocks destructive operations with isError=True."""
        resp = self._rpc(
            "tools/call",
            params={
                "name": "sandbox_evaluate_command",
                "arguments": {"command": "rm -rf /"},
            },
            req_id=41,
        )
        self.assertTrue(resp["result"]["isError"])
        content_text = resp["result"]["content"][0]["text"]
        payload = json.loads(content_text)
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["violation_type"], "filesystem_destructive_operation")

    # ─────────────────────────────────────────────────────────────
    # Tools Call: intercept_tool
    # ─────────────────────────────────────────────────────────────
    def test_tool_call_intercept_positive(self):
        """Positive control: intercepting a safe tool call succeeds."""
        resp = self._rpc(
            "tools/call",
            params={
                "name": "sandbox_intercept_tool",
                "arguments": {
                    "tool_name": "bash",
                    "arguments": {"command": "cargo build"},
                },
            },
            req_id=50,
        )
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertTrue(payload["allowed"])

    def test_tool_call_intercept_negative_control(self):
        """Negative control: intercepting a destructive tool call reports error."""
        resp = self._rpc(
            "tools/call",
            params={
                "name": "sandbox_intercept_tool",
                "arguments": {
                    "tool_name": "run_command",
                    "arguments": {"command": "git reset --hard HEAD~1"},
                },
            },
            req_id=51,
        )
        self.assertTrue(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["violation_type"], "git_destructive_operation")

    # ─────────────────────────────────────────────────────────────
    # Protocol Error Handling (Negative Controls)
    # ─────────────────────────────────────────────────────────────
    def test_unknown_method_negative_control(self):
        """Negative control: unknown JSON-RPC method returns -32601."""
        resp = self._rpc("unknown_method_xyz", req_id=60)
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32601)

    def test_unknown_tool_negative_control(self):
        """Negative control: calling unregistered tool returns -32601."""
        resp = self._rpc(
            "tools/call",
            params={"name": "non_existent_tool", "arguments": {}},
            req_id=61,
        )
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32601)

    def test_non_object_requests_negative_control(self):
        """Negative control: valid JSON that is not a request object returns an error, never raises."""
        for raw in ("[]", "123", '"text"', "null",
                    json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": ["x"]})):
            resp_str = self.server.process_message(raw)
            self.assertIsNotNone(resp_str, raw)
            resp = json.loads(resp_str)
            self.assertIn("error", resp, raw)
            self.assertIn(resp["error"]["code"], (-32600, -32603), raw)

    def test_server_loop_survives_bad_message(self):
        """Negative control: a malformed line does not terminate the server; the next request is served."""
        from incierge.sandbox.mcp import run_mcp_server
        lines = "[]\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"
        out = io.StringIO()
        run_mcp_server(in_stream=io.StringIO(lines), out_stream=out)
        replies = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["error"]["code"], -32600)
        self.assertEqual(replies[1]["id"], 2)
        self.assertNotIn("error", replies[1])

    def test_malformed_json_negative_control(self):
        """Negative control: sending non-JSON payload returns -32700 parse error."""
        resp_str = self.server.process_message("not valid json at all {")
        self.assertIsNotNone(resp_str)
        resp = json.loads(resp_str)
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
