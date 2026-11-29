#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.review.contract — Cross-Review 3-Bucket Budget & Execution Contract.

Implements:
1. 3-Bucket normalization (`plan_review`, `review`, `other`) so plan reviews never
   starve code reviews and vice versa.
2. Execution timeout contract (`min_inner_timeout_s=300`, `default_inner_timeout_s=600`,
   `stall_timeout_s=300`) rejecting short-timeout launches before consuming a round.
3. Non-consuming failure classification: `tool_handshake_failed`, `sandbox_denied`,
   `transport_or_timeout`, and `not_spawned_launch` do NOT consume the 3-round cap
   and never pass as valid reviews.
4. Pair-vendor catch-up in Round 3 when one vendor failed in Round 2, while blocking
   single-vendor infinite rotation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

NON_ROUND_CONSUMING_STATUSES: frozenset[str] = frozenset({
    "tool_handshake_failed",
    "sandbox_denied",
    "transport_or_timeout",
    "contract_violation",
    "not_spawned_launch",
    "admission_blocked",
    "preflight_blocked",
})

BROKEN_HANDSHAKE_MARKERS: tuple[str, ...] = (
    "sandbox_apply: operation not permitted",
    "code-mode host exited during handshake",
    "tool_handshake_failed",
    "insufficient_evidence",
)

_ROUND_SUFFIX_RE = re.compile(r"(?:[-_.]r(\d+))$", re.IGNORECASE)


@dataclass(frozen=True)
class ReviewExecutionContract:
    min_inner_timeout_s: int = 300
    default_inner_timeout_s: int = 600
    stall_timeout_s: int = 300
    max_rounds: int = 3
    required_distinct_vendors: int = 2

    def normalize_timeout(self, requested_timeout_s: Optional[int], auto_floor: bool = False) -> Tuple[bool, int, str]:
        """Validate or raise timeout to contract floor."""
        if requested_timeout_s is None:
            return True, self.default_inner_timeout_s, "ok_default"
        val = int(requested_timeout_s)
        if val < self.min_inner_timeout_s:
            if auto_floor:
                return True, self.min_inner_timeout_s, "floored_to_contract_min"
            return (
                False,
                val,
                f"contract_violation: requested timeout {val}s < min_inner_timeout_s ({self.min_inner_timeout_s}s)",
            )
        return True, val, "ok"


@dataclass
class ReviewLaunchRecord:
    subject_id: str
    claim_tag: str
    vendor: str
    status: str
    verdict: str = ""
    p0_count: int = 0


@dataclass
class ReviewAdmissionDecision:
    allowed: bool
    bucket: str
    rounds_used: int
    max_rounds: int
    effective_timeout_s: int
    reason: str


def tag_bucket(claim_tag: str) -> str:
    """Normalize arbitrary review tags into one of 3 canonical buckets."""
    raw = (claim_tag or "").strip().lower()
    base = _ROUND_SUFFIX_RE.sub("", raw)
    if "plan" in base:
        return "plan_review"
    if "review" in base or "close" in base or "verify" in base or "audit" in base:
        return "review"
    return "other"


def extract_round_index(claim_tag: str) -> Optional[int]:
    m = _ROUND_SUFFIX_RE.search((claim_tag or "").strip())
    return int(m.group(1)) if m else None


def classify_review_outcome(exit_code: int, stdout_text: str, stderr_text: str = "") -> str:
    """Classify a review execution so infrastructure/handshake failures never count as valid reviews."""
    combined = f"{stdout_text}\n{stderr_text}".lower()
    if "sandbox_apply: operation not permitted" in combined:
        return "sandbox_denied"
    if "code-mode host exited during handshake" in combined or "tool_handshake_failed" in combined:
        return "tool_handshake_failed"
    if "timed out" in combined or "timeout expired" in combined:
        return "transport_or_timeout"
    if exit_code != 0 and not stdout_text.strip():
        return "transport_or_timeout"
    return "completed"


def bucket_launch_count(
    records: Sequence[ReviewLaunchRecord],
    subject_id: str,
    bucket: str,
) -> Tuple[int, Dict[int, Set[str]], Set[str]]:
    """Compute effective rounds consumed in `(subject_id, bucket)`, ignoring non-consuming failures."""
    explicit_rounds: Dict[int, Set[str]] = {}
    untagged_vendors: List[str] = []
    all_valid_vendors: Set[str] = set()

    for rec in records:
        if rec.subject_id != subject_id:
            continue
        if tag_bucket(rec.claim_tag) != bucket:
            continue
        if rec.status in NON_ROUND_CONSUMING_STATUSES:
            continue
        ven = rec.vendor.strip().lower()
        all_valid_vendors.add(ven)
        r_idx = extract_round_index(rec.claim_tag)
        if r_idx is not None:
            explicit_rounds.setdefault(r_idx, set()).add(ven)
        else:
            untagged_vendors.append(ven)

    if explicit_rounds:
        rounds_used = len(explicit_rounds)
    else:
        # Pair launches into 2-vendor rounds when explicit -rN suffix is omitted
        rounds_used = (len(untagged_vendors) + 1) // 2 if untagged_vendors else 0

    return rounds_used, explicit_rounds, all_valid_vendors


def evaluate_review_admission(
    records: Sequence[ReviewLaunchRecord],
    subject_id: str,
    claim_tag: str,
    vendor: str,
    requested_timeout_s: Optional[int] = None,
    contract: Optional[ReviewExecutionContract] = None,
    auto_floor_timeout: bool = False,
) -> ReviewAdmissionDecision:
    """Decide whether a review invocation is permitted under the 3-round & timeout contract."""
    cfg = contract or ReviewExecutionContract()
    bucket = tag_bucket(claim_tag)
    ven = vendor.strip().lower()

    ok_to, eff_timeout, to_reason = cfg.normalize_timeout(requested_timeout_s, auto_floor=auto_floor_timeout)
    rounds_used, explicit_rounds, all_valid_vendors = bucket_launch_count(records, subject_id, bucket)

    if not ok_to:
        return ReviewAdmissionDecision(
            allowed=False,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason=to_reason,
        )

    r_idx = extract_round_index(claim_tag)

    # Duplicate vendor within same explicit round is blocked
    if r_idx is not None and ven in explicit_rounds.get(r_idx, set()):
        return ReviewAdmissionDecision(
            allowed=False,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason=f"duplicate_in_round: vendor '{ven}' already completed round r{r_idx}",
        )

    # Continuing an existing open round within max_rounds (including pair-vendor catch-up in round <= max_rounds)
    if r_idx is not None and r_idx in explicit_rounds and r_idx <= cfg.max_rounds:
        # Block solo-vendor rotation if already >=2 rounds with only 1 vendor total and trying same vendor again
        if len(all_valid_vendors) == 1 and ven in all_valid_vendors and rounds_used >= 2:
            return ReviewAdmissionDecision(
                allowed=False,
                bucket=bucket,
                rounds_used=rounds_used,
                max_rounds=cfg.max_rounds,
                effective_timeout_s=eff_timeout,
                reason="single_vendor_rotation_blocked: cross-vendor pair required",
            )
        return ReviewAdmissionDecision(
            allowed=True,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason=f"pair_vendor_catchup_allowed_r{r_idx}",
        )

    if rounds_used >= cfg.max_rounds:
        return ReviewAdmissionDecision(
            allowed=False,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason=f"subject_cap_reached: {rounds_used}/{cfg.max_rounds} rounds consumed in bucket '{bucket}'",
        )

    if r_idx is not None and r_idx > cfg.max_rounds:
        return ReviewAdmissionDecision(
            allowed=False,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason=f"round_index_exceeds_cap: r{r_idx} > max_rounds ({cfg.max_rounds})",
        )

    # Prevent solo-vendor loop on round 2+ when no cross-vendor partner has participated yet
    if rounds_used >= 1 and len(all_valid_vendors) == 1 and ven in all_valid_vendors:
        return ReviewAdmissionDecision(
            allowed=False,
            bucket=bucket,
            rounds_used=rounds_used,
            max_rounds=cfg.max_rounds,
            effective_timeout_s=eff_timeout,
            reason="single_vendor_rotation_blocked: distinct second vendor required before repeating solo vendor",
        )

    return ReviewAdmissionDecision(
        allowed=True,
        bucket=bucket,
        rounds_used=rounds_used,
        max_rounds=cfg.max_rounds,
        effective_timeout_s=eff_timeout,
        reason="admitted",
    )
