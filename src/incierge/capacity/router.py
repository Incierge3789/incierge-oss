#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.capacity.router — Terrain-First 6-Runner Capacity Ledger & Router.

Routes non-overlapping parallel work slices and independent cross-family reviewers
across the 6 first-class runners (`claude`, `codex`, `cursor`, `agy`, `muse`, `gemma`)
and 4 capability tiers (`frontier`, `standard`, `bulk`, `local`), respecting:
1. Physical host RAM & CPU headroom (`NodePhysicalTerrain`).
2. Per-vendor token quota windows & automatic `reset_at_epoch` window recovery.
3. Cross-family vendor diversity for Fan-In adversarial review.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence

CANONICAL_RUNNERS: tuple[str, ...] = ("claude", "codex", "cursor", "agy", "muse", "gemma")
MODEL_TIERS: tuple[str, ...] = ("frontier", "standard", "bulk", "local")


@dataclass
class NodePhysicalTerrain:
    node_id: str
    ram_gb: int
    cpu_cores: int
    max_concurrent_sessions: int
    active_sessions: int
    available_ram_mb: int
    min_required_ram_mb_per_session: int = 2048

    def remaining_physical_slots(self) -> int:
        by_sessions = max(0, self.max_concurrent_sessions - self.active_sessions)
        if self.min_required_ram_mb_per_session <= 0:
            return by_sessions
        by_ram = max(0, self.available_ram_mb // self.min_required_ram_mb_per_session)
        return min(by_sessions, by_ram)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["remaining_physical_slots"] = self.remaining_physical_slots()
        return d


@dataclass
class RunnerContractWindow:
    runner_cli: str
    max_concurrent_sessions: int
    active_sessions: int
    window_token_limit: int
    window_tokens_used: int
    window_period_seconds: int
    reset_at_epoch: int

    def remaining_tokens(self, now_epoch: int) -> int:
        if now_epoch >= self.reset_at_epoch:
            return self.window_token_limit
        return max(0, self.window_token_limit - self.window_tokens_used)

    def remaining_session_slots(self) -> int:
        return max(0, self.max_concurrent_sessions - self.active_sessions)


@dataclass
class VendorTierBucket:
    vendor: str
    tier: str
    model_family: str
    max_concurrent_sessions: int
    active_sessions: int
    window_token_limit: int
    window_tokens_used: int
    window_period_seconds: int
    reset_at_epoch: int
    default_model: str = "auto"
    default_effort: str = "medium"
    served: bool = True

    def remaining_tokens(self, now_epoch: int) -> int:
        if now_epoch >= self.reset_at_epoch:
            return self.window_token_limit
        return max(0, self.window_token_limit - self.window_tokens_used)

    def remaining_session_slots(self) -> int:
        if not self.served:
            return 0
        return max(0, self.max_concurrent_sessions - self.active_sessions)

    def remaining_ratio(self, now_epoch: int) -> float:
        if not self.served or self.window_token_limit <= 0:
            return 0.0
        return float(self.remaining_tokens(now_epoch)) / float(self.window_token_limit)


@dataclass
class FanOutSliceAssignment:
    slice_index: int
    unit_key: str
    vendor: str
    tier: str
    model_family: str
    model: str
    effort: str
    remaining_ratio: float


@dataclass
class FanInSelection:
    primary_author_family: str
    reviewers: List[VendorTierBucket]

    def reviewer_vendors(self) -> List[str]:
        return [r.vendor for r in self.reviewers]


def compute_dynamic_concurrency(ram_gb: int, cpu_cores: int, available_ram_mb: int) -> int:
    """Compute safe parallel session ceiling from host RAM/CPU with automatic pressure backoff."""
    cpu_cap = max(1, int(cpu_cores) - 2) if cpu_cores > 2 else max(1, int(cpu_cores))
    ram_total_cap = max(1, int(ram_gb) // 4)
    ram_avail_cap = max(1, int(available_ram_mb) // 2048)
    return max(1, min(cpu_cap, ram_total_cap, ram_avail_cap, 16))


def detect_local_terrain(node_id: str = "local-host", active_sessions: int = 0) -> NodePhysicalTerrain:
    """Measure local host CPU/RAM using standard library OS calls (macOS, Linux, Windows)."""
    cpu_cores = os.cpu_count() or 4
    ram_gb = 16
    avail_override_mb: Optional[int] = None
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=2.0).strip()
            ram_gb = max(4, int(out) // (1024 ** 3))
        except (OSError, subprocess.SubprocessError, ValueError):
            ram_gb = 16
    elif sys.platform == "win32":
        try:
            import ctypes

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):  # type: ignore[attr-defined]
                ram_gb = max(4, int(mem.ullTotalPhys // (1024 ** 3)))
                avail_override_mb = max(2048, int(mem.ullAvailPhys // (1024 * 1024)))
        except Exception:
            ram_gb = 16
    elif os.path.exists("/proc/meminfo"):
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        ram_gb = max(4, kb // (1024 * 1024))
                        break
        except (OSError, ValueError):
            ram_gb = 16

    available_ram_mb = avail_override_mb if avail_override_mb is not None else max(2048, int(ram_gb * 1024 * 0.65))
    max_conc = compute_dynamic_concurrency(ram_gb, cpu_cores, available_ram_mb)
    return NodePhysicalTerrain(
        node_id=node_id,
        ram_gb=ram_gb,
        cpu_cores=cpu_cores,
        max_concurrent_sessions=max_conc,
        active_sessions=max(0, int(active_sessions)),
        available_ram_mb=available_ram_mb,
    )


def default_six_runner_buckets(
    now_epoch: Optional[int] = None,
    local_models_served: bool = False,
) -> List[VendorTierBucket]:
    """Return canonical 6-runner bucket table; local runners default to served=False until verified."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    reset = now + 18000
    return [
        VendorTierBucket("claude", "frontier", "anthropic", 4, 0, 1_000_000, 0, 18000, reset, "claude-opus-4-6", "high"),
        VendorTierBucket("codex", "frontier", "openai", 4, 0, 1_000_000, 0, 18000, reset, "gpt-5-codex", "high"),
        VendorTierBucket("agy", "frontier", "google", 4, 0, 1_000_000, 0, 18000, reset, "gemini-3.1-pro", "high"),
        VendorTierBucket("cursor", "standard", "cursor-router", 4, 0, 800_000, 0, 18000, reset, "cursor-auto", "medium"),
        VendorTierBucket("muse", "local", "local-muse", 2, 0, 5_000_000, 0, 86400, reset, "muse-local", "medium", served=local_models_served),
        VendorTierBucket("gemma", "local", "local-gemma", 2, 0, 5_000_000, 0, 86400, reset, "gemma-local", "low", served=local_models_served),
    ]


def select_fanout_slice_pack(
    unit_keys: Sequence[str],
    terrain: NodePhysicalTerrain,
    buckets: Sequence[VendorTierBucket],
    now_epoch: Optional[int] = None,
    min_quota_ratio: float = 0.05,
) -> List[FanOutSliceAssignment]:
    """Assign up to `terrain.remaining_physical_slots()` slices across diverse eligible vendors."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    max_slots = terrain.remaining_physical_slots()
    if max_slots <= 0 or not unit_keys:
        return []

    # Work on mutable slot/usage shadow copies so multiple slices distribute cleanly
    elig: List[Dict[str, Any]] = []
    for b in buckets:
        ratio = b.remaining_ratio(now)
        slots = b.remaining_session_slots()
        if slots > 0 and ratio >= min_quota_ratio:
            elig.append({"bucket": b, "slots_left": slots, "assigned": 0, "ratio": ratio})

    if not elig:
        return []

    tier_rank = {"frontier": 3, "standard": 2, "bulk": 1, "local": 1}
    assignments: List[FanOutSliceAssignment] = []

    for idx, ukey in enumerate(unit_keys[:max_slots]):
        avail = [e for e in elig if e["slots_left"] > 0]
        if not avail:
            break
        # Prefer least-assigned vendor first (spread across vendors), then highest remaining ratio, then tier
        avail.sort(
            key=lambda e: (
                e["assigned"],
                -round(e["ratio"], 4),
                -tier_rank.get(e["bucket"].tier, 0),
                e["bucket"].vendor,
            )
        )
        chosen = avail[0]
        b = chosen["bucket"]
        chosen["slots_left"] -= 1
        chosen["assigned"] += 1
        assignments.append(
            FanOutSliceAssignment(
                slice_index=idx,
                unit_key=str(ukey),
                vendor=b.vendor,
                tier=b.tier,
                model_family=b.model_family,
                model=b.default_model,
                effort=b.default_effort,
                remaining_ratio=round(b.remaining_ratio(now), 4),
            )
        )
    return assignments


def select_fanin_reviewers(
    author_vendor_or_family: str,
    buckets: Sequence[VendorTierBucket],
    required_count: int = 2,
    now_epoch: Optional[int] = None,
    min_quota_ratio: float = 0.05,
) -> FanInSelection:
    """Select independent cross-family reviewers distinct from the primary author family."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    author_key = author_vendor_or_family.strip().lower()

    author_family = author_key
    for b in buckets:
        if b.vendor.lower() == author_key or b.model_family.lower() == author_key:
            author_family = b.model_family.lower()
            break

    candidates: List[VendorTierBucket] = []
    seen_families = {author_family}
    seen_vendors = {author_key}

    sorted_buckets = sorted(
        buckets,
        key=lambda b: (-round(b.remaining_ratio(now), 4), b.vendor),
    )
    for b in sorted_buckets:
        if b.remaining_session_slots() <= 0 or b.remaining_ratio(now) < min_quota_ratio:
            continue
        fam = b.model_family.lower()
        ven = b.vendor.lower()
        if fam in seen_families or ven in seen_vendors:
            continue
        seen_families.add(fam)
        seen_vendors.add(ven)
        candidates.append(b)
        if len(candidates) >= required_count:
            break

    return FanInSelection(primary_author_family=author_family, reviewers=candidates)
