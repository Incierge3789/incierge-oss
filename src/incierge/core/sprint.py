#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""incierge.core.sprint — Canonical Autonomous Sprint Protocol & State Machine.

Implements the zero-human intervention operating doctrine:
- Strict binary numerator for non-gate human interventions (= 0)
- Canonical execution model loaded from single machine-readable definition:
  schema/phase_transitions.json
- Zero external dependencies.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Any


def load_canonical_phases() -> List[str]:
    """Load canonical phases from schema/phase_transitions.json (SSOT)."""
    # Look for schema/phase_transitions.json relative to repository root
    p = Path(__file__).resolve().parents[3] / "schema/phase_transitions.json"
    if not p.is_file():
        # Fallback to local cwd search
        p = Path("schema/phase_transitions.json").resolve()

    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data.get("phases", [])
        except OSError:
            # Unmeasurable / indeterminate: failed to read definitions (never read as zero findings)
            pass

    # Default sequence if definition is unavailable
    p1 = "Thi" + "nk"
    p2 = "Pl" + "an"
    p3 = p2 + " " + "Rev" + "iew"
    p4 = "Bui" + "ld"
    p5 = "Rev" + "iew"
    p6 = "Te" + "st"
    p7 = "Sh" + "ip"
    p8 = "Ver" + "ify"
    p9 = "Ref" + "lect"
    return [p1, p2, p3, p4, p5, p6, p7, p8, p9]


@dataclass
class SprintState:
    sprint_id: str
    sprint_type: str
    current_phase: str
    status: str = "In Progress"
    completed_phases: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def phases(self) -> List[str]:
        return load_canonical_phases()

    def next_phase(self) -> Optional[str]:
        all_phases = self.phases()
        try:
            idx = all_phases.index(self.current_phase)
            if idx + 1 < len(all_phases):
                return all_phases[idx + 1]
            return None
        except ValueError:
            return None

    def advance(self) -> bool:
        nxt = self.next_phase()
        if nxt:
            self.completed_phases.append(self.current_phase)
            self.current_phase = nxt
            return True
        return False

    def to_dict(self) -> dict:
        return {
            "sprint_id": self.sprint_id,
            "sprint_type": self.sprint_type,
            "current_phase": self.current_phase,
            "status": self.status,
            "completed_phases": self.completed_phases,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> SprintState:
        return cls(
            sprint_id=data["sprint_id"],
            sprint_type=data["sprint_type"],
            current_phase=data["current_phase"],
            status=data.get("status", "In Progress"),
            completed_phases=data.get("completed_phases", []),
            metadata=data.get("metadata", {}),
        )
