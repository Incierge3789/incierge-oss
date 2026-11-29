#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter — Multi-runtime portable model execution adapters.

Provides a unified interface to execute inference requests across Anthropic, OpenAI,
Google Gemini, and local OpenAI-compatible servers (`muse` / `gemma` / `mlx` / `llamacpp`)
with zero external dependencies.
"""
from __future__ import annotations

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
from incierge.adapter.local import LocalOpenAIAdapter
from incierge.adapter.openai import OpenAIAdapter

__all__ = [
    "AdapterError",
    "AnthropicAdapter",
    "BaseAdapter",
    "GeminiAdapter",
    "LocalOpenAIAdapter",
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
    "agy": GeminiAdapter,
    "local": LocalOpenAIAdapter,
    "muse": LocalOpenAIAdapter,
    "gemma": LocalOpenAIAdapter,
    "mlx": LocalOpenAIAdapter,
    "llamacpp": LocalOpenAIAdapter,
    "ollama": LocalOpenAIAdapter,
}


def get_adapter(provider_or_model: str, default_model: Optional[str] = None) -> BaseAdapter:
    """Resolve and return an adapter instance for the given provider or model name."""
    key = provider_or_model.strip().lower()

    if key in _PROVIDER_REGISTRY:
        cls = _PROVIDER_REGISTRY[key]
        return cls(default_model=default_model)

    if key.startswith("claude"):
        return AnthropicAdapter(default_model=provider_or_model)

    if key.startswith(("gpt", "o1", "o3", "o4", "text-embedding")):
        return OpenAIAdapter(default_model=provider_or_model)

    if key.startswith("gemini"):
        return GeminiAdapter(default_model=provider_or_model)

    if key.startswith(("muse", "gemma", "local-")):
        return LocalOpenAIAdapter(default_model=provider_or_model)

    raise ValueError(
        f"Unsupported provider or model name: '{provider_or_model}'. "
        f"Supported providers: {sorted(set(_PROVIDER_REGISTRY.keys()))}"
    )
