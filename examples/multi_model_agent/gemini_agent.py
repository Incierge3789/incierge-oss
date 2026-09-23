#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""examples/multi_model_agent/gemini_agent.py — Autonomous Agent powered by Google Gemini API.

Demonstrates autonomous operation with Google Gemini models using zero third-party packages,
enforcing preemptive Semantic Sandbox safety checks on every tool call.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure incierge package is importable
REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
EXAMPLES_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

from incierge.adapter import GeminiAdapter
from common import AutonomousAgent


def main():
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("[Notice] GEMINI_API_KEY environment variable is not set.")
        print("To run with live Gemini models, export GEMINI_API_KEY='your-key-here'.")
        print("For offline testing without API keys, run: python3 mock_agent.py\n")
        return

    model_name = os.environ.get("GEMINI_MODEL", "gemini-1.5-flash")
    user_goal = sys.argv[1] if len(sys.argv) > 1 else "List files in the current directory and inspect pyproject.toml."

    adapter = GeminiAdapter(default_model=model_name)
    agent = AutonomousAgent(
        adapter=adapter,
        model_name=model_name,
        api_key=api_key,
        working_dir=str(REPO_ROOT),
        max_iterations=6,
    )

    result = agent.run(user_goal)
    print("\n" + "=" * 70)
    print("Final Result:")
    print(result)


if __name__ == "__main__":
    main()
