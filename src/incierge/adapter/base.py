#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter.base — Zero-dependency multi-runtime model execution interface.

Provides normalized abstractions for LLM chat requests, responses, tool definitions,
and execution adapters across various inference providers without external SDK dependencies.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ToolDefinition:
    name: str
    description: str
    parameters: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
        }


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "arguments": self.arguments,
        }


@dataclass
class Message:
    role: str  # "system", "user", "assistant", "tool"
    content: str
    tool_calls: Optional[List[ToolCall]] = None
    tool_call_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            d["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        if self.tool_call_id:
            d["tool_call_id"] = self.tool_call_id
        return d


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
        }


@dataclass
class ModelRequest:
    model: str
    messages: List[Message]
    tools: Optional[List[ToolDefinition]] = None
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    system_prompt: Optional[str] = None
    stop_sequences: Optional[List[str]] = None
    extra_headers: Optional[Dict[str, str]] = None
    timeout: float = 60.0


@dataclass
class ModelResponse:
    content: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    stop_reason: Optional[str] = None
    raw_response: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "content": self.content,
            "tool_calls": [tc.to_dict() for tc in self.tool_calls],
            "usage": self.usage.to_dict(),
            "stop_reason": self.stop_reason,
            "raw_response": self.raw_response,
        }


class AdapterError(Exception):
    """Base exception for model execution adapter failures."""

    def __init__(self, message: str, status_code: Optional[int] = None, response_body: Optional[str] = None):
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class BaseAdapter(ABC):
    """Abstract base adapter for LLM inference execution."""

    def __init__(self, default_model: Optional[str] = None):
        self.default_model = default_model

    @abstractmethod
    def format_request(self, request: ModelRequest) -> Dict[str, Any]:
        """Convert standard ModelRequest into provider payload."""
        pass

    @abstractmethod
    def parse_response(self, raw_json: Dict[str, Any]) -> ModelResponse:
        """Parse provider response payload into standard ModelResponse."""
        pass

    @abstractmethod
    def get_endpoint_url(self, request: ModelRequest, api_key: Optional[str] = None) -> str:
        """Return the API endpoint URL for HTTP request."""
        pass

    @abstractmethod
    def get_headers(self, request: ModelRequest, api_key: Optional[str] = None) -> Dict[str, str]:
        """Return HTTP headers for authentication and content type."""
        pass

    def execute(self, request: ModelRequest, api_key: Optional[str] = None) -> ModelResponse:
        """Execute request via standard library urllib.request."""
        url = self.get_endpoint_url(request, api_key)
        headers = self.get_headers(request, api_key)
        if request.extra_headers:
            headers.update(request.extra_headers)

        payload = self.format_request(request)
        data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=request.timeout) as resp:
                resp_bytes = resp.read()
                resp_json = json.loads(resp_bytes.decode("utf-8"))
                return self.parse_response(resp_json)
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace") if hasattr(e, "read") else ""
            raise AdapterError(
                f"HTTP {e.code} error from provider: {e.reason}",
                status_code=e.code,
                response_body=err_body,
            ) from e
        except urllib.error.URLError as e:
            raise AdapterError(f"Network error communicating with provider: {e.reason}") from e
        except json.JSONDecodeError as e:
            raise AdapterError(f"Failed to decode provider JSON response: {e}") from e
