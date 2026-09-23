#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_adapter.py — Unit and integration tests for multi-runtime model adapters.

Verifies request formatting, response parsing, tool call schemas, error handling,
and negative controls across Anthropic, OpenAI, and Gemini adapters.
"""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge.adapter import (
    AdapterError,
    AnthropicAdapter,
    GeminiAdapter,
    Message,
    ModelRequest,
    ModelResponse,
    OpenAIAdapter,
    ToolCall,
    ToolDefinition,
    get_adapter,
)


class TestModelAdapters(unittest.TestCase):
    """Test suite for portable multi-runtime LLM adapters."""

    def setUp(self):
        self.sample_tools = [
            ToolDefinition(
                name="get_weather",
                description="Get current weather for a location",
                parameters={
                    "type": "object",
                    "properties": {
                        "location": {"type": "string"},
                    },
                    "required": ["location"],
                },
            )
        ]

    # ─────────────────────────────────────────────────────────────
    # Factory & Registry Tests
    # ─────────────────────────────────────────────────────────────
    def test_factory_positive_controls(self):
        """Positive control: factory resolves known providers and model families."""
        self.assertIsInstance(get_adapter("anthropic"), AnthropicAdapter)
        self.assertIsInstance(get_adapter("claude"), AnthropicAdapter)
        self.assertIsInstance(get_adapter("claude-3-7-sonnet"), AnthropicAdapter)

        self.assertIsInstance(get_adapter("openai"), OpenAIAdapter)
        self.assertIsInstance(get_adapter("codex"), OpenAIAdapter)
        self.assertIsInstance(get_adapter("gpt-4o"), OpenAIAdapter)
        self.assertIsInstance(get_adapter("o1-preview"), OpenAIAdapter)

        self.assertIsInstance(get_adapter("gemini"), GeminiAdapter)
        self.assertIsInstance(get_adapter("google"), GeminiAdapter)
        self.assertIsInstance(get_adapter("antigravity"), GeminiAdapter)
        self.assertIsInstance(get_adapter("gemini-2.5-flash"), GeminiAdapter)

    def test_factory_negative_controls(self):
        """Negative control: factory rejects unsupported providers and models."""
        with self.assertRaises(ValueError) as ctx:
            get_adapter("unknown-provider-xyz")
        self.assertIn("Unsupported provider or model name", str(ctx.exception))

        with self.assertRaises(ValueError):
            get_adapter("llama-3-8b")

    # ─────────────────────────────────────────────────────────────
    # Anthropic Adapter Tests
    # ─────────────────────────────────────────────────────────────
    def test_anthropic_format_request(self):
        """Positive control: Anthropic request formatting with tools and system prompt."""
        adapter = AnthropicAdapter()
        req = ModelRequest(
            model="claude-3-5-sonnet",
            system_prompt="You are a helpful assistant.",
            messages=[
                Message(role="user", content="What's the weather in Tokyo?"),
                Message(
                    role="assistant",
                    content="",
                    tool_calls=[ToolCall(id="call_1", name="get_weather", arguments={"location": "Tokyo"})],
                ),
                Message(role="tool", content="Sunny, 22C", tool_call_id="call_1"),
            ],
            tools=self.sample_tools,
            temperature=0.7,
            max_tokens=2048,
        )

        formatted = adapter.format_request(req)
        self.assertEqual(formatted["model"], "claude-3-5-sonnet")
        self.assertEqual(formatted["system"], "You are a helpful assistant.")
        self.assertEqual(formatted["max_tokens"], 2048)
        self.assertEqual(formatted["temperature"], 0.7)

        # Messages verification
        msgs = formatted["messages"]
        self.assertEqual(len(msgs), 3)
        self.assertEqual(msgs[0]["role"], "user")
        self.assertEqual(msgs[0]["content"], "What's the weather in Tokyo?")

        # Assistant tool call block
        self.assertEqual(msgs[1]["role"], "assistant")
        self.assertEqual(msgs[1]["content"][0]["type"], "tool_use")
        self.assertEqual(msgs[1]["content"][0]["name"], "get_weather")

        # Tool result block
        self.assertEqual(msgs[2]["role"], "user")
        self.assertEqual(msgs[2]["content"][0]["type"], "tool_result")
        self.assertEqual(msgs[2]["content"][0]["tool_use_id"], "call_1")

        # Tools
        self.assertEqual(len(formatted["tools"]), 1)
        self.assertEqual(formatted["tools"][0]["name"], "get_weather")
        self.assertIn("input_schema", formatted["tools"][0])

    def test_anthropic_parse_response(self):
        """Positive control: parse Anthropic message response with text and tool use."""
        adapter = AnthropicAdapter()
        raw_resp = {
            "id": "msg_123",
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Checking the weather for you..."},
                {
                    "type": "tool_use",
                    "id": "call_abc",
                    "name": "get_weather",
                    "input": {"location": "Kyoto"},
                },
            ],
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 150,
                "output_tokens": 42,
            },
        }

        resp = adapter.parse_response(raw_resp)
        self.assertEqual(resp.content, "Checking the weather for you...")
        self.assertEqual(len(resp.tool_calls), 1)
        self.assertEqual(resp.tool_calls[0].name, "get_weather")
        self.assertEqual(resp.tool_calls[0].arguments, {"location": "Kyoto"})
        self.assertEqual(resp.usage.input_tokens, 150)
        self.assertEqual(resp.usage.output_tokens, 42)
        self.assertEqual(resp.usage.total_tokens, 192)
        self.assertEqual(resp.stop_reason, "tool_use")

    # ─────────────────────────────────────────────────────────────
    # OpenAI Adapter Tests
    # ─────────────────────────────────────────────────────────────
    def test_openai_format_request(self):
        """Positive control: OpenAI request formatting with function tools."""
        adapter = OpenAIAdapter()
        req = ModelRequest(
            model="gpt-4o",
            system_prompt="System directive",
            messages=[
                Message(role="user", content="Hello"),
                Message(
                    role="assistant",
                    content="",
                    tool_calls=[ToolCall(id="call_x", name="get_weather", arguments={"location": "Osaka"})],
                ),
                Message(role="tool", content="Rainy, 18C", tool_call_id="call_x"),
            ],
            tools=self.sample_tools,
        )

        formatted = adapter.format_request(req)
        self.assertEqual(formatted["model"], "gpt-4o")
        msgs = formatted["messages"]
        self.assertEqual(len(msgs), 4)  # system + user + assistant + tool
        self.assertEqual(msgs[0]["role"], "system")
        self.assertEqual(msgs[0]["content"], "System directive")
        self.assertEqual(msgs[2]["tool_calls"][0]["function"]["name"], "get_weather")
        self.assertEqual(msgs[3]["role"], "tool")
        self.assertEqual(msgs[3]["tool_call_id"], "call_x")

        # Tools format
        self.assertEqual(formatted["tools"][0]["type"], "function")
        self.assertEqual(formatted["tools"][0]["function"]["name"], "get_weather")

    def test_openai_parse_response(self):
        """Positive control: parse OpenAI response with function tool call."""
        adapter = OpenAIAdapter()
        raw_resp = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Sure, one moment.",
                        "tool_calls": [
                            {
                                "id": "call_999",
                                "type": "function",
                                "function": {
                                    "name": "get_weather",
                                    "arguments": '{"location": "Sapporo"}',
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 30,
                "total_tokens": 150,
            },
        }

        resp = adapter.parse_response(raw_resp)
        self.assertEqual(resp.content, "Sure, one moment.")
        self.assertEqual(len(resp.tool_calls), 1)
        self.assertEqual(resp.tool_calls[0].name, "get_weather")
        self.assertEqual(resp.tool_calls[0].arguments, {"location": "Sapporo"})
        self.assertEqual(resp.usage.total_tokens, 150)

    # ─────────────────────────────────────────────────────────────
    # Gemini Adapter Tests
    # ─────────────────────────────────────────────────────────────
    def test_gemini_format_request(self):
        """Positive control: Gemini generateContent formatting."""
        adapter = GeminiAdapter()
        req = ModelRequest(
            model="gemini-2.5-flash",
            system_prompt="Be concise.",
            messages=[
                Message(role="user", content="Ping"),
                Message(
                    role="assistant",
                    content="",
                    tool_calls=[ToolCall(id="c1", name="get_weather", arguments={"location": "Nara"})],
                ),
            ],
            tools=self.sample_tools,
            temperature=0.2,
        )

        formatted = adapter.format_request(req)
        self.assertIn("systemInstruction", formatted)
        self.assertEqual(formatted["systemInstruction"]["parts"][0]["text"], "Be concise.")
        self.assertEqual(len(formatted["contents"]), 2)
        self.assertEqual(formatted["contents"][0]["role"], "user")
        self.assertEqual(formatted["contents"][1]["role"], "model")
        self.assertEqual(
            formatted["contents"][1]["parts"][0]["functionCall"]["name"], "get_weather"
        )
        self.assertEqual(formatted["generationConfig"]["temperature"], 0.2)
        self.assertEqual(
            formatted["tools"][0]["functionDeclarations"][0]["name"], "get_weather"
        )

    def test_gemini_parse_response(self):
        """Positive control: parse Gemini response with function call."""
        adapter = GeminiAdapter()
        raw_resp = {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [
                            {"text": "Looking up details..."},
                            {
                                "functionCall": {
                                    "name": "get_weather",
                                    "args": {"location": "Fukuoka"},
                                }
                            },
                        ],
                    },
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 80,
                "candidatesTokenCount": 25,
                "totalTokenCount": 105,
            },
        }

        resp = adapter.parse_response(raw_resp)
        self.assertEqual(resp.content, "Looking up details...")
        self.assertEqual(len(resp.tool_calls), 1)
        self.assertEqual(resp.tool_calls[0].name, "get_weather")
        self.assertEqual(resp.tool_calls[0].arguments, {"location": "Fukuoka"})
        self.assertEqual(resp.usage.total_tokens, 105)

    # ─────────────────────────────────────────────────────────────
    # Mock HTTP Execution & Error Negative Controls
    # ─────────────────────────────────────────────────────────────
    @patch("urllib.request.urlopen")
    def test_execute_success_mock(self, mock_urlopen):
        """Positive control: adapter execute dispatches request and parses response."""
        adapter = OpenAIAdapter()
        fake_response_data = {
            "choices": [{"message": {"role": "assistant", "content": "Mocked response"}}],
            "usage": {"total_tokens": 50},
        }

        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(fake_response_data).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp

        req = ModelRequest(model="gpt-4o", messages=[Message(role="user", content="Hi")])
        resp = adapter.execute(req, api_key="example_key")

        self.assertEqual(resp.content, "Mocked response")
        self.assertEqual(resp.usage.total_tokens, 50)
        self.assertTrue(mock_urlopen.called)

    @patch("urllib.request.urlopen")
    def test_execute_http_error_negative_control(self, mock_urlopen):
        """Negative control: adapter handles HTTP error and surfaces status and body."""
        adapter = AnthropicAdapter()
        mock_error = urllib.error.HTTPError(
            url="https://api.anthropic.com/v1/messages",
            code=401,
            msg="Unauthorized",
            hdrs={},
            fp=io.BytesIO(b'{"error": {"message": "Invalid API key"}}'),
        )
        mock_urlopen.side_effect = mock_error

        req = ModelRequest(model="claude-3-5-sonnet", messages=[Message(role="user", content="Hi")])
        with self.assertRaises(AdapterError) as ctx:
            adapter.execute(req, api_key="bad-key")

        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIn("Invalid API key", ctx.exception.response_body)

    def test_gemini_key_is_sent_in_header_not_url(self):
        """Negative control: the Gemini key never appears in the URL (proxy/access logs, HTTPError.url)."""
        adapter = GeminiAdapter()
        req = ModelRequest(model="gemini-2.5-flash", messages=[Message(role="user", content="Hi")])
        url = adapter.get_endpoint_url(req, api_key="replace_me")
        self.assertNotIn("replace_me", url)
        self.assertNotIn("key=", url)
        self.assertTrue(url.endswith("gemini-2.5-flash:generateContent"))
        self.assertEqual(adapter.get_headers(req, api_key="replace_me")["x-goog-api-key"], "replace_me")
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(AdapterError):
                adapter.get_endpoint_url(req, api_key=None)

    def test_missing_api_key_negative_control(self):
        """Negative control: executing without API key raises AdapterError."""
        with patch.dict("os.environ", {}, clear=True):
            adapter = OpenAIAdapter()
            req = ModelRequest(model="gpt-4o", messages=[Message(role="user", content="Hi")])
            with self.assertRaises(AdapterError) as ctx:
                adapter.execute(req, api_key=None)
            self.assertIn("OPENAI_API_KEY is not configured", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
