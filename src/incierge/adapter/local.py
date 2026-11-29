#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.adapter.local — Local OpenAI-compatible inference adapter (llama-server / mlx / ollama).

Supports keyless local inference for `muse`, `gemma`, `local`, `mlx`, and `llamacpp`
with optional `/v1/models` & `/health` readiness probing and host RAM floor guard.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from incierge.adapter.openai import OpenAIAdapter
from incierge.adapter.base import ModelRequest


class LocalOpenAIAdapter(OpenAIAdapter):
    """Execution adapter for local OpenAI-compatible servers (llama.cpp, MLX, Ollama, vLLM)."""

    DEFAULT_MODEL = "local-default"
    DEFAULT_BASE_URL = "http://127.0.0.1:8080/v1"
    MIN_RAM_GB_FOR_AUTO_START = 64

    def _base_url(self) -> str:
        return (
            os.environ.get("INCIERGE_LOCAL_LLM_URL")
            or os.environ.get("LOCAL_OPENAI_BASE_URL")
            or self.DEFAULT_BASE_URL
        ).rstrip("/")

    def get_endpoint_url(self, request: ModelRequest, api_key: Optional[str] = None) -> str:
        base = self._base_url()
        if base.endswith("/chat/completions"):
            return base
        return base + "/chat/completions"

    def get_headers(self, request: ModelRequest, api_key: Optional[str] = None) -> Dict[str, str]:
        key = api_key or os.environ.get("INCIERGE_LOCAL_LLM_KEY", "")
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def probe_served_models(self, timeout_sec: float = 2.0) -> List[str]:
        """Return model IDs currently served by `/v1/models`, or empty list if unreachable."""
        base = self._base_url()
        models_url = base + "/models" if base.endswith("/v1") else base.rstrip("/") + "/v1/models"
        req = urllib.request.Request(models_url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                payload: Dict[str, Any] = json.loads(resp.read().decode("utf-8", errors="replace"))
                data = payload.get("data") or []
                return [str(item.get("id")) for item in data if isinstance(item, dict) and item.get("id")]
        except (OSError, urllib.error.URLError, ValueError):
            return []

    @classmethod
    def check_ram_guard(cls, host_ram_gb: int, min_ram_gb: Optional[int] = None) -> bool:
        """Enforce minimum RAM floor before auto-spawning heavy local model servers."""
        floor = cls.MIN_RAM_GB_FOR_AUTO_START if min_ram_gb is None else int(min_ram_gb)
        return int(host_ram_gb) >= floor
