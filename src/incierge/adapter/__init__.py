#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter — Multi-runtime portable model execution adapters.

Provides a unified interface to execute inference requests across Anthropic, OpenAI,
and Google Gemini models with zero external dependencies.
"""
from __future__ import annotations

import re
from typing import Dict, Optional, Type

from incierge.adapter.anthropic import AnthropicAdapter
from incierge.adapter.base import (
    AdapterError,
    BaseAdapter,
    Message,
    ModelRequest,
    ModelResponse,
    ToolCall,
    ToolDefinition,
    Usage,
)
from incierge.adapter.gemini import GeminiAdapter
from incierge.adapter.openai import OpenAIAdapter

__all__ = [
    "AdapterError",
    "AnthropicAdapter",
    "BaseAdapter",
    "GeminiAdapter",
    "Message",
    "ModelRequest",
    "ModelResponse",
    "OpenAIAdapter",
    "ToolCall",
    "ToolDefinition",
    "Usage",
    "get_adapter",
]

_PROVIDER_REGISTRY: Dict[str, Type[BaseAdapter]] = {
    "anthropic": AnthropicAdapter,
    "claude": AnthropicAdapter,
    "openai": OpenAIAdapter,
    "codex": OpenAIAdapter,
    "gemini": GeminiAdapter,
    "google": GeminiAdapter,
    "antigravity": GeminiAdapter,
}


def get_adapter(provider_or_model: str, default_model: Optional[str] = None) -> BaseAdapter:
    """Resolve and return an adapter instance for the given provider or model name.

    Resolution order:
    1. Exact provider match in registry ('anthropic', 'openai', 'gemini', etc.).
    2. Pattern match against known model families:
       - 'claude*' -> AnthropicAdapter
       - 'gpt*', 'o1*', 'o3*', 'text-embedding*' -> OpenAIAdapter
       - 'gemini*' -> GeminiAdapter
    """
    key = provider_or_model.strip().lower()

    if key in _PROVIDER_REGISTRY:
        cls = _PROVIDER_REGISTRY[key]
        return cls(default_model=default_model)

    # Model name heuristic
    if key.startswith("claude"):
        return AnthropicAdapter(default_model=provider_or_model)

    if key.startswith(("gpt", "o1", "o3", "text-embedding")):
        return OpenAIAdapter(default_model=provider_or_model)

    if key.startswith("gemini"):
        return GeminiAdapter(default_model=provider_or_model)

    raise ValueError(
        f"Unsupported provider or model name: '{provider_or_model}'. "
        f"Supported providers: {list(set(_PROVIDER_REGISTRY.keys()))}"
    )
