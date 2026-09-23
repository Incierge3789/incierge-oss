#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter.anthropic — Anthropic Claude model execution adapter.

Standard library implementation of Anthropic Messages API format (/v1/messages).
"""
from __future__ import annotations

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


class AnthropicAdapter(BaseAdapter):
    """Execution adapter for Anthropic Claude models."""

    DEFAULT_MODEL = "claude-3-5-sonnet-latest"
    DEFAULT_API_URL = "https://api.anthropic.com/v1/messages"
    API_VERSION = "2023-06-01"

    def get_endpoint_url(self, request: ModelRequest, api_key: Optional[str] = None) -> str:
        return os.environ.get("ANTHROPIC_BASE_URL", self.DEFAULT_API_URL)

    def get_headers(self, request: ModelRequest, api_key: Optional[str] = None) -> Dict[str, str]:
        key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        if not key:
            raise AdapterError("ANTHROPIC_API_KEY is not configured or provided")
        return {
            "x-api-key": key,
            "anthropic-version": self.API_VERSION,
            "content-type": "application/json",
        }

    def format_request(self, request: ModelRequest) -> Dict[str, Any]:
        system_prompts: List[str] = []
        if request.system_prompt:
            system_prompts.append(request.system_prompt)

        messages_payload: List[Dict[str, Any]] = []

        for msg in request.messages:
            if msg.role == "system":
                system_prompts.append(msg.content)
                continue

            if msg.role == "tool":
                # Tool responses are wrapped as user messages with tool_result content block
                content_block = {
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id or "",
                    "content": msg.content,
                }
                messages_payload.append({
                    "role": "user",
                    "content": [content_block],
                })
                continue

            # Assistant role
            if msg.role == "assistant":
                blocks: List[Dict[str, Any]] = []
                if msg.content:
                    blocks.append({"type": "text", "text": msg.content})
                if msg.tool_calls:
                    for tc in msg.tool_calls:
                        blocks.append({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        })
                messages_payload.append({
                    "role": "assistant",
                    "content": blocks if blocks else msg.content,
                })
                continue

            # Standard user role
            messages_payload.append({
                "role": "user",
                "content": msg.content,
            })

        payload: Dict[str, Any] = {
            "model": request.model or self.default_model or self.DEFAULT_MODEL,
            "messages": messages_payload,
            "max_tokens": request.max_tokens if request.max_tokens is not None else 4096,
        }

        if system_prompts:
            payload["system"] = "\n\n".join(system_prompts)

        if request.temperature is not None:
            payload["temperature"] = request.temperature

        if request.stop_sequences:
            payload["stop_sequences"] = request.stop_sequences

        if request.tools:
            tools_payload = []
            for t in request.tools:
                tools_payload.append({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters if t.parameters else {"type": "object"},
                })
            payload["tools"] = tools_payload

        return payload

    def parse_response(self, raw_json: Dict[str, Any]) -> ModelResponse:
        text_parts: List[str] = []
        tool_calls: List[ToolCall] = []

        content_blocks = raw_json.get("content", [])
        if isinstance(content_blocks, list):
            for block in content_blocks:
                b_type = block.get("type")
                if b_type == "text":
                    text_parts.append(block.get("text", ""))
                elif b_type == "tool_use":
                    tool_calls.append(ToolCall(
                        id=str(block.get("id", "")),
                        name=str(block.get("name", "")),
                        arguments=block.get("input", {}),
                    ))
        elif isinstance(content_blocks, str):
            text_parts.append(content_blocks)

        usage_raw = raw_json.get("usage", {})
        inp_tokens = usage_raw.get("input_tokens", 0)
        out_tokens = usage_raw.get("output_tokens", 0)
        usage = Usage(
            input_tokens=inp_tokens,
            output_tokens=out_tokens,
            total_tokens=inp_tokens + out_tokens,
        )

        return ModelResponse(
            content="".join(text_parts),
            tool_calls=tool_calls,
            usage=usage,
            stop_reason=raw_json.get("stop_reason"),
            raw_response=raw_json,
        )
