#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter.gemini — Google Gemini & Antigravity execution adapter.

Standard library implementation of Google Generative Language API (v1beta).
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


class GeminiAdapter(BaseAdapter):
    """Execution adapter for Google Gemini models."""

    DEFAULT_MODEL = "gemini-2.5-flash"
    BASE_API_URL = "https://generativelanguage.googleapis.com/v1beta/models"

    @staticmethod
    def _resolve_key(api_key: Optional[str]) -> str:
        key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
        if not key:
            raise AdapterError("GEMINI_API_KEY (or GOOGLE_API_KEY) is not configured or provided")
        return key

    def get_endpoint_url(self, request: ModelRequest, api_key: Optional[str] = None) -> str:
        # The key is sent in the `x-goog-api-key` header, never in the URL: URLs end up in proxy and
        # access logs and in `HTTPError.url`, which the adapter chains into its own exceptions.
        self._resolve_key(api_key)
        model = request.model or self.default_model or self.DEFAULT_MODEL
        base = os.environ.get("GEMINI_BASE_URL", self.BASE_API_URL).rstrip("/")
        return f"{base}/{model}:generateContent"

    def get_headers(self, request: ModelRequest, api_key: Optional[str] = None) -> Dict[str, str]:
        return {
            "Content-Type": "application/json",
            "x-goog-api-key": self._resolve_key(api_key),
        }

    def format_request(self, request: ModelRequest) -> Dict[str, Any]:
        contents: List[Dict[str, Any]] = []
        system_instructions: List[str] = []

        if request.system_prompt:
            system_instructions.append(request.system_prompt)

        for msg in request.messages:
            if msg.role == "system":
                system_instructions.append(msg.content)
                continue

            if msg.role == "tool":
                contents.append({
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": msg.tool_call_id or "tool_result",
                            "response": {"output": msg.content},
                        }
                    }],
                })
                continue

            if msg.role == "assistant":
                parts: List[Dict[str, Any]] = []
                if msg.content:
                    parts.append({"text": msg.content})
                if msg.tool_calls:
                    for tc in msg.tool_calls:
                        parts.append({
                            "functionCall": {
                                "name": tc.name,
                                "args": tc.arguments,
                            }
                        })
                contents.append({
                    "role": "model",
                    "parts": parts if parts else [{"text": msg.content or ""}],
                })
                continue

            # Standard user role
            contents.append({
                "role": "user",
                "parts": [{"text": msg.content}],
            })

        payload: Dict[str, Any] = {
            "contents": contents,
        }

        if system_instructions:
            payload["systemInstruction"] = {
                "parts": [{"text": "\n\n".join(system_instructions)}]
            }

        generation_config: Dict[str, Any] = {}
        if request.temperature is not None:
            generation_config["temperature"] = request.temperature
        if request.max_tokens is not None:
            generation_config["maxOutputTokens"] = request.max_tokens
        if request.stop_sequences:
            generation_config["stopSequences"] = request.stop_sequences

        if generation_config:
            payload["generationConfig"] = generation_config

        if request.tools:
            function_declarations = []
            for t in request.tools:
                decl: Dict[str, Any] = {
                    "name": t.name,
                    "description": t.description,
                }
                if t.parameters:
                    decl["parameters"] = t.parameters
                function_declarations.append(decl)
            payload["tools"] = [{"functionDeclarations": function_declarations}]

        return payload

    def parse_response(self, raw_json: Dict[str, Any]) -> ModelResponse:
        candidates = raw_json.get("candidates", [])
        if not candidates:
            return ModelResponse(content="", raw_response=raw_json)

        first_cand = candidates[0]
        content_obj = first_cand.get("content", {})
        parts = content_obj.get("parts", [])

        text_pieces: List[str] = []
        tool_calls: List[ToolCall] = []

        for i, part in enumerate(parts):
            if "text" in part:
                text_pieces.append(part["text"])
            if "functionCall" in part:
                fc = part["functionCall"]
                tool_calls.append(ToolCall(
                    id=f"call_{i}_{fc.get('name', 'tool')}",
                    name=fc.get("name", ""),
                    arguments=fc.get("args", {}),
                ))

        usage_meta = raw_json.get("usageMetadata", {})
        usage = Usage(
            input_tokens=usage_meta.get("promptTokenCount", 0),
            output_tokens=usage_meta.get("candidatesTokenCount", 0),
            total_tokens=usage_meta.get("totalTokenCount", 0),
        )

        return ModelResponse(
            content="".join(text_pieces),
            tool_calls=tool_calls,
            usage=usage,
            stop_reason=first_cand.get("finishReason"),
            raw_response=raw_json,
        )
