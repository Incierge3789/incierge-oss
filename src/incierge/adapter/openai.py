#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter.openai — OpenAI & Codex execution adapter.

Standard library implementation of OpenAI Chat Completions API format (/v1/chat/completions).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from incierge.adapter.base import (
    AdapterError,
    BaseAdapter,
    Message,
    ModelRequest,
    ModelResponse,
    ToolCall,
    Usage,
)


class OpenAIAdapter(BaseAdapter):
    """Execution adapter for OpenAI GPT & Codex models."""

    DEFAULT_MODEL = "gpt-4o"
    DEFAULT_API_URL = "https://api.openai.com/v1/chat/completions"

    def get_endpoint_url(self, request: ModelRequest, api_key: Optional[str] = None) -> str:
        base = os.environ.get("OPENAI_BASE_URL", "")
        if base:
            return base.rstrip("/") + "/chat/completions"
        return self.DEFAULT_API_URL

    def get_headers(self, request: ModelRequest, api_key: Optional[str] = None) -> Dict[str, str]:
        key = api_key or os.environ.get("OPENAI_API_KEY", "")
        if not key:
            raise AdapterError("OPENAI_API_KEY is not configured or provided")
        return {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }

    def format_request(self, request: ModelRequest) -> Dict[str, Any]:
        messages_payload: List[Dict[str, Any]] = []

        if request.system_prompt:
            messages_payload.append({
                "role": "system",
                "content": request.system_prompt,
            })

        for msg in request.messages:
            if msg.role == "system":
                messages_payload.append({
                    "role": "system",
                    "content": msg.content,
                })
            elif msg.role == "tool":
                messages_payload.append({
                    "role": "tool",
                    "tool_call_id": msg.tool_call_id or "",
                    "content": msg.content,
                })
            elif msg.role == "assistant":
                m_dict: Dict[str, Any] = {
                    "role": "assistant",
                    "content": msg.content or None,
                }
                if msg.tool_calls:
                    m_dict["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments),
                            },
                        }
                        for tc in msg.tool_calls
                    ]
                messages_payload.append(m_dict)
            else:
                messages_payload.append({
                    "role": "user",
                    "content": msg.content,
                })

        payload: Dict[str, Any] = {
            "model": request.model or self.default_model or self.DEFAULT_MODEL,
            "messages": messages_payload,
        }

        if request.temperature is not None:
            payload["temperature"] = request.temperature

        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens

        if request.stop_sequences:
            payload["stop"] = request.stop_sequences

        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters if t.parameters else {"type": "object"},
                    },
                }
                for t in request.tools
            ]

        return payload

    def parse_response(self, raw_json: Dict[str, Any]) -> ModelResponse:
        choices = raw_json.get("choices", [])
        if not choices:
            return ModelResponse(
                content="",
                raw_response=raw_json,
            )

        first_choice = choices[0]
        message = first_choice.get("message", {})
        content = message.get("content") or ""
        stop_reason = first_choice.get("finish_reason")

        tool_calls: List[ToolCall] = []
        raw_tool_calls = message.get("tool_calls", [])
        for rtc in raw_tool_calls:
            func = rtc.get("function", {})
            args_str = func.get("arguments", "{}")
            try:
                args = json.loads(args_str) if isinstance(args_str, str) else args_str
            except json.JSONDecodeError:
                args = {"raw_arguments": args_str}

            tool_calls.append(ToolCall(
                id=str(rtc.get("id", "")),
                name=str(func.get("name", "")),
                arguments=args if isinstance(args, dict) else {},
            ))

        usage_raw = raw_json.get("usage", {})
        usage = Usage(
            input_tokens=usage_raw.get("prompt_tokens", 0),
            output_tokens=usage_raw.get("completion_tokens", 0),
            total_tokens=usage_raw.get("total_tokens", 0),
        )

        return ModelResponse(
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            stop_reason=stop_reason,
            raw_response=raw_json,
        )
