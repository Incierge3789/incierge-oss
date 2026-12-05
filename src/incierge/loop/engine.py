#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.loop.engine — Deterministic Agentic-Native 1-Flow Loop & Recurring-Defect Engine.

Implements the complete deterministic loop without prose sprint/handoff overhead:
1. `diff_compute`: Evaluates desired-state conditions (`docs/outcome_contracts/conditions.jsonl`)
   and black-box probes; fail-closed (`unmeasurable`) when condition ledger is malformed.
2. `gate_authorize` & `verify_dispatch_token`: Single pre-dispatch irreversible gate
   issuing HMAC-SHA256 signed `SliceDispatchToken`s bound to `stage` (`scout` | `build`)
   and `write_files` (refusing unapproved protected paths).
3. `slice_dispatch`: 80% main engine / 20% immune engine slot allocation across host
   capacity, automatic Read-Only Stage-1 `scout` generation when `write_files` are unknown,
   and non-overlapping file-set wave arbitration.
4. `post_merge_gate`: Runs deterministic integration test suite immediately after slice
   merge and executes automatic `git revert --no-edit HEAD` on failure.
5. `mahoraga_scan` & `mahoraga_verify_class`: Aggregates `(defect_class, reason_code)`
   antigens from `docs/observations.jsonl`, tolerates `environment` noise, promotes
   recurring defects at `count >= threshold` (default 2), and verifies permanent fixes
   only when BOTH positive control (fails when broken) and negative control (passes when clean) hold.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from incierge.guard.mcp_server import check_edit_safety


@dataclass
class ConditionResult:
    condition_id: str
    title: str
    side: str  # "world" | "self"
    risk: str  # "High" | "Low"
    state: str  # "satisfied" | "unmet" | "unmeasurable"
    satisfied: bool
    reason: str
    write_files: List[str] = field(default_factory=list)
    engine_lane: str = "main"  # "main" | "immune"


@dataclass
class DiffComputeReport:
    schema: str
    scanned_conditions: int
    satisfied_count: int
    unmet_count: int
    unmeasurable_count: int
    candidates: List[ConditionResult]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "scanned_conditions": self.scanned_conditions,
            "satisfied_count": self.satisfied_count,
            "unmet_count": self.unmet_count,
            "unmeasurable_count": self.unmeasurable_count,
            "candidates": [asdict(c) for c in self.candidates],
        }


@dataclass
class SliceDispatchToken:
    token_id: str
    unit_key: str
    stage: str  # "scout" | "build"
    engine_lane: str  # "main" | "immune"
    write_files: List[str]
    issued_at_epoch: int
    expires_at_epoch: int
    signature: str


@dataclass
class SliceDispatchPlan:
    schema: str
    total_slots: int
    main_budget_slots: int
    immune_budget_slots: int
    dispatched: List[SliceDispatchToken]
    deferred_overlap: List[str]
    refused_gate: List[Dict[str, str]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "total_slots": self.total_slots,
            "main_budget_slots": self.main_budget_slots,
            "immune_budget_slots": self.immune_budget_slots,
            "dispatched": [asdict(t) for t in self.dispatched],
            "deferred_overlap": list(self.deferred_overlap),
            "refused_gate": list(self.refused_gate),
        }


@dataclass
class MahoragaClassTally:
    class_key: str
    defect_class: str
    reason_code: str
    count: int
    promoted: bool
    recommended_write_files: List[str]
    sample_message: str


@dataclass
class MahoragaScanReport:
    schema: str
    scanned_events: int
    tolerated_environment_count: int
    threshold: int
    classes: List[MahoragaClassTally]
    promoted_count: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "scanned_events": self.scanned_events,
            "tolerated_environment_count": self.tolerated_environment_count,
            "threshold": self.threshold,
            "classes": [asdict(c) for c in self.classes],
            "promoted_count": self.promoted_count,
        }


@dataclass
class MahoragaVerifyReport:
    schema: str
    class_key: str
    positive_control_passed: bool
    negative_control_passed: bool
    passed: bool
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _rel_path(p: Any) -> str:
    """A repository-relative path: surrounding blanks and any leading `./` removed, nothing else.
    (`str.lstrip("./")` strips *characters*: `.github/x` became `github/x` and a dotfile write set named a path
    that does not exist.)"""
    s = str(p or "").strip()
    while s.startswith("./"):
        s = s[2:]
    return s


def load_or_create_hmac_secret(repo_root: pathlib.Path) -> bytes:
    env_secret = os.environ.get("INCIERGE_KERNEL_HMAC_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    key_path = repo_root.resolve() / ".incierge" / "kernel_hmac.key"
    if key_path.is_file():
        return key_path.read_text(encoding="utf-8").strip().encode("utf-8")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    key_path.write_text(generated + "\n", encoding="utf-8")
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return generated.encode("utf-8")


def _token_signing_payload(
    token_id: str,
    unit_key: str,
    stage: str,
    engine_lane: str,
    write_files: Sequence[str],
    issued_at_epoch: int,
    expires_at_epoch: int,
) -> bytes:
    canonical = json.dumps(
        {
            "engine_lane": engine_lane,
            "expires_at_epoch": int(expires_at_epoch),
            "issued_at_epoch": int(issued_at_epoch),
            "stage": stage,
            "token_id": token_id,
            "unit_key": unit_key,
            "write_files": sorted(set(write_files)),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return canonical.encode("utf-8")


def gate_authorize(
    repo_root: pathlib.Path,
    unit_key: str,
    stage: str,
    write_files: Sequence[str],
    engine_lane: str = "main",
    ttl_seconds: int = 3600,
    now_epoch: Optional[int] = None,
) -> SliceDispatchToken:
    """Single pre-dispatch irreversible gate: checks protected files & signs `SliceDispatchToken`."""
    root = repo_root.resolve()
    if stage not in ("scout", "build"):
        raise ValueError(f"Unsupported dispatch stage '{stage}': expected 'scout' or 'build'")

    normalized_files = sorted({_rel_path(f) for f in write_files if str(f).strip()})
    if stage == "scout":
        if normalized_files:
            raise PermissionError("Read-only 'scout' stage cannot claim write_files")
    else:
        if not normalized_files:
            raise PermissionError("'build' stage requires explicit non-empty write_files; run 'scout' first")
        for wf in normalized_files:
            safety = check_edit_safety(root, wf)
            if not safety["allowed"]:
                raise PermissionError(f"gate-authorize BLOCK: {safety['reason']}")

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    expires = now + max(60, int(ttl_seconds))
    token_id = f"sdt-{hashlib.sha256(f'{unit_key}:{stage}:{now}'.encode('utf-8')).hexdigest()[:12]}"
    secret = load_or_create_hmac_secret(root)
    msg = _token_signing_payload(token_id, unit_key, stage, engine_lane, normalized_files, now, expires)
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return SliceDispatchToken(
        token_id=token_id,
        unit_key=unit_key,
        stage=stage,
        engine_lane=engine_lane,
        write_files=normalized_files,
        issued_at_epoch=now,
        expires_at_epoch=expires,
        signature=sig,
    )


def verify_dispatch_token(
    repo_root: pathlib.Path,
    token: SliceDispatchToken,
    target_write_file: Optional[str] = None,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify HMAC signature, expiration, stage write rights, and `write_files` scope."""
    root = repo_root.resolve()
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if now > token.expires_at_epoch:
        return {"valid": False, "reason": "token_expired"}

    secret = load_or_create_hmac_secret(root)
    msg = _token_signing_payload(
        token.token_id,
        token.unit_key,
        token.stage,
        token.engine_lane,
        token.write_files,
        token.issued_at_epoch,
        token.expires_at_epoch,
    )
    expected_sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, token.signature):
        return {"valid": False, "reason": "signature_mismatch"}

    if target_write_file is not None:
        if token.stage == "scout":
            return {"valid": False, "reason": "scout_stage_is_read_only"}
        rel = _rel_path(target_write_file)
        if rel not in set(token.write_files):
            return {
                "valid": False,
                "reason": f"write_file_out_of_scope: '{rel}' not in {token.write_files}",
            }

    return {"valid": True, "reason": "authorized"}


def _run_shell_command(cmd: str, cwd: pathlib.Path, timeout_sec: float) -> subprocess.CompletedProcess[str]:
    """Run probe/verification command via POSIX `sh -c` when available, or native `cmd /C` on bare Windows."""
    if os.name == "nt":
        force_cmd = os.environ.get("INCIERGE_WINDOWS_NATIVE_CMD") == "1"
        sh_bin = None if force_cmd else shutil.which("sh")
        argv = [sh_bin, "-c", cmd] if sh_bin else ["cmd", "/C", cmd]
    else:
        argv = ["sh", "-c", cmd]
    return subprocess.run(
        argv,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )


def diff_compute(
    repo_root: pathlib.Path,
    conditions_path: Optional[pathlib.Path] = None,
    run_probes: bool = True,
    probe_timeout_sec: float = 15.0,
) -> DiffComputeReport:
    """Compute unmet desired-state conditions (`Desired - Observed`). Fail-closed on corrupt ledger."""
    root = repo_root.resolve()
    cpath = conditions_path or (root / "docs" / "outcome_contracts" / "conditions.jsonl")
    if not cpath.is_file():
        raise FileNotFoundError(f"Conditions ledger missing (unmeasurable, not 0 unmet): {cpath}")

    raw_lines = [ln for ln in cpath.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not raw_lines:
        raise ValueError(f"Conditions ledger is empty (unmeasurable, not 0 unmet): {cpath}")

    latest_by_id: Dict[str, Dict[str, Any]] = {}
    for idx, ln in enumerate(raw_lines, 1):
        try:
            obj = json.loads(ln)
        except ValueError as exc:
            raise ValueError(f"Corrupt JSON in {cpath} at line {idx}: {exc}") from exc
        if not isinstance(obj, dict) or not obj.get("condition_id"):
            raise ValueError(f"Condition row at line {idx} missing 'condition_id'")
        latest_by_id[str(obj["condition_id"])] = obj

    satisfied_n = 0
    unmet_n = 0
    unmeasurable_n = 0
    candidates: List[ConditionResult] = []

    for cid, spec in latest_by_id.items():
        title = str(spec.get("title") or cid)
        side = str(spec.get("side") or "world")
        risk = str(spec.get("risk") or "Low")
        lane = str(spec.get("engine_lane") or "main")
        wfiles = [str(x) for x in (spec.get("write_files") or []) if str(x).strip()]
        probe_cmd = str(spec.get("probe_cmd") or "").strip()

        if run_probes and probe_cmd:
            try:
                proc = _run_shell_command(probe_cmd, root, probe_timeout_sec)
                if proc.returncode == 0:
                    satisfied_n += 1
                    continue
                if proc.returncode == 2:
                    state = "unmeasurable"
                    unmeasurable_n += 1
                    reason = proc.stderr.strip() or "probe_exited_2_unmeasurable"
                else:
                    state = "unmet"
                    unmet_n += 1
                    reason = proc.stderr.strip() or proc.stdout.strip() or f"probe_failed_rc_{proc.returncode}"
            except subprocess.TimeoutExpired:
                state = "unmeasurable"
                unmeasurable_n += 1
                reason = "probe_timeout"
        else:
            explicit_state = str(spec.get("state") or "unmet")
            if explicit_state == "satisfied":
                satisfied_n += 1
                continue
            if explicit_state == "unmeasurable":
                state = "unmeasurable"
                unmeasurable_n += 1
                reason = str(spec.get("reason") or "declared_unmeasurable")
            else:
                state = "unmet"
                unmet_n += 1
                reason = str(spec.get("reason") or "condition_unmet")

        candidates.append(
            ConditionResult(
                condition_id=cid,
                title=title,
                side=side,
                risk=risk,
                state=state,
                satisfied=False,
                reason=reason,
                write_files=wfiles,
                engine_lane=lane,
            )
        )

    return DiffComputeReport(
        schema="incierge.diff_compute.v1",
        scanned_conditions=len(latest_by_id),
        satisfied_count=satisfied_n,
        unmet_count=unmet_n,
        unmeasurable_count=unmeasurable_n,
        candidates=candidates,
    )


def slice_dispatch(
    repo_root: pathlib.Path,
    candidates: Sequence[ConditionResult],
    total_slots: int,
    now_epoch: Optional[int] = None,
) -> SliceDispatchPlan:
    """Allocate candidates across 80% main / 20% immune slots with Scout->Build & non-overlap rules."""
    slots = max(1, int(total_slots))
    immune_slots = max(1, round(slots * 0.2)) if slots >= 4 else (1 if any(c.engine_lane == "immune" for c in candidates) and slots >= 2 else 0)
    main_slots = max(1, slots - immune_slots)

    claimed_files: Set[str] = set()
    dispatched: List[SliceDispatchToken] = []
    deferred_overlap: List[str] = []
    refused_gate: List[Dict[str, str]] = []

    main_used = 0
    immune_used = 0

    for cand in candidates:
        if len(dispatched) >= slots:
            break
        lane = "immune" if cand.engine_lane == "immune" else "main"
        if lane == "immune" and immune_slots > 0 and immune_used >= immune_slots and main_used < main_slots:
            # Allow overflow only if main has spare after main pass; enforce lane cap first
            pass
        if lane == "main" and main_used >= main_slots and immune_used < immune_slots:
            if any(x.engine_lane == "immune" for x in candidates):
                continue

        # Unknown write_files -> Stage 1 Read-Only Scout automatically!
        if not cand.write_files:
            tok = gate_authorize(
                repo_root=repo_root,
                unit_key=cand.condition_id,
                stage="scout",
                write_files=[],
                engine_lane=lane,
                now_epoch=now_epoch,
            )
            dispatched.append(tok)
            if lane == "immune":
                immune_used += 1
            else:
                main_used += 1
            continue

        norm_files = {_rel_path(f) for f in cand.write_files if f.strip()}
        if norm_files & claimed_files:
            deferred_overlap.append(cand.condition_id)
            continue

        try:
            tok = gate_authorize(
                repo_root=repo_root,
                unit_key=cand.condition_id,
                stage="build",
                write_files=sorted(norm_files),
                engine_lane=lane,
                now_epoch=now_epoch,
            )
        except PermissionError as exc:
            refused_gate.append({"condition_id": cand.condition_id, "reason": str(exc)})
            continue

        claimed_files.update(norm_files)
        dispatched.append(tok)
        if lane == "immune":
            immune_used += 1
        else:
            main_used += 1

    return SliceDispatchPlan(
        schema="incierge.slice_dispatch.v1",
        total_slots=slots,
        main_budget_slots=main_slots,
        immune_budget_slots=immune_slots,
        dispatched=dispatched,
        deferred_overlap=deferred_overlap,
        refused_gate=refused_gate,
    )


def post_merge_gate(
    repo_root: pathlib.Path,
    verify_cmd: str,
    auto_revert: bool = True,
    timeout_sec: float = 60.0,
) -> Dict[str, Any]:
    """Run deterministic integration check after slice merge; auto-revert HEAD on failure."""
    root = repo_root.resolve()
    proc = subprocess.run(
        verify_cmd,
        shell=True,
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    if proc.returncode == 0:
        return {"passed": True, "reverted": False, "exit_code": 0, "reason": "post_merge_gate_passed"}

    reverted = False
    revert_err = ""
    if auto_revert:
        rev = subprocess.run(
            ["git", "revert", "--no-edit", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        reverted = rev.returncode == 0
        if not reverted:
            revert_err = rev.stderr.strip()

    return {
        "passed": False,
        "reverted": reverted,
        "exit_code": proc.returncode,
        "reason": proc.stderr.strip() or proc.stdout.strip() or "post_merge_gate_failed",
        "revert_error": revert_err,
    }


def mahoraga_scan(
    observations_path: pathlib.Path,
    threshold: int = 2,
) -> MahoragaScanReport:
    """Scan observation JSONL ledger, tolerate `environment` noise, and promote recurring antigens."""
    if not observations_path.is_file():
        raise FileNotFoundError(f"Observations ledger missing (unmeasurable): {observations_path}")

    lines = [ln for ln in observations_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    buckets: Dict[str, Dict[str, Any]] = {}
    tolerated_env = 0
    scanned = 0

    for idx, ln in enumerate(lines, 1):
        try:
            row = json.loads(ln)
        except ValueError as exc:
            raise ValueError(f"Corrupt observation JSON at line {idx}: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"Observation line {idx} is not a JSON object")
        scanned += 1

        # Never treat slice_judge opinions or tolerated environmental blips as structural antigens
        if row.get("source") == "slice_judge":
            continue
        if row.get("tolerance") == "environment" or row.get("defect_class") == "environment":
            tolerated_env += 1
            continue

        d_cls = str(row.get("defect_class") or "unclassified").strip()
        r_code = str(row.get("reason_code") or "unspecified").strip()
        ckey = f"{d_cls}::{r_code}"
        entry = buckets.setdefault(
            ckey,
            {
                "defect_class": d_cls,
                "reason_code": r_code,
                "count": 0,
                "write_files": set(),
                "sample": str(row.get("message") or row.get("summary") or ""),
            },
        )
        entry["count"] += 1
        for wf in row.get("write_files") or []:
            if str(wf).strip():
                entry["write_files"].add(str(wf).strip())

    tallies: List[MahoragaClassTally] = []
    promoted_n = 0
    for ckey in sorted(buckets):
        b = buckets[ckey]
        prom = int(b["count"]) >= int(threshold)
        if prom:
            promoted_n += 1
        tallies.append(
            MahoragaClassTally(
                class_key=ckey,
                defect_class=b["defect_class"],
                reason_code=b["reason_code"],
                count=b["count"],
                promoted=prom,
                recommended_write_files=sorted(b["write_files"]),
                sample_message=b["sample"],
            )
        )

    return MahoragaScanReport(
        schema="incierge.mahoraga_scan.v1",
        scanned_events=scanned,
        tolerated_environment_count=tolerated_env,
        threshold=int(threshold),
        classes=tallies,
        promoted_count=promoted_n,
    )


def mahoraga_verify_class(
    repo_root: pathlib.Path,
    class_key: str,
    positive_control_cmd: str,
    negative_control_cmd: str,
    timeout_sec: float = 30.0,
) -> MahoragaVerifyReport:
    """Verify permanent class antibody:
    - `positive_control_cmd` MUST exit non-zero (proving the detector catches the defect when injected).
    - `negative_control_cmd` MUST exit zero (proving clean state passes without false positives).
    """
    root = repo_root.resolve()
    pos = _run_shell_command(positive_control_cmd, root, timeout_sec)
    neg = _run_shell_command(negative_control_cmd, root, timeout_sec)
    pos_ok = pos.returncode != 0
    neg_ok = neg.returncode == 0
    both_ok = pos_ok and neg_ok
    detail = f"positive_rc={pos.returncode} (want !=0), negative_rc={neg.returncode} (want 0)"
    return MahoragaVerifyReport(
        schema="incierge.mahoraga_verify.v1",
        class_key=class_key,
        positive_control_passed=pos_ok,
        negative_control_passed=neg_ok,
        passed=both_ok,
        detail=detail,
    )
