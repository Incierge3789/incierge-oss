# Open-Core Architecture & Licensing Boundary

`incierge` follows an **Open-Core two-tier model** so that individual developers
and engineering teams receive the complete, unrestricted autonomous operating
engine under **Apache License 2.0**, while multi-organization agreement and
automated model-manufacturing capabilities remain separately licensed.

---

## Tier 1 — Apache-2.0 Open-Source Core (Included in This Repository)

The following components, for governing autonomous coding agents on your own
repositories and machines, are published here under **Apache-2.0**:

| Subsystem | Module / Path | License |
|---|---|---|
| **6-Runner Capacity Planner** (`claude`, `codex`, `cursor`, `agy`, `muse`, `gemma`) | `src/incierge/capacity/` | Apache-2.0 |
| **Cross-Review Admission Check (3-round budget, timeout floor)** | `src/incierge/review/` | Apache-2.0 |
| **Runtime Hook Dispatcher & Multi-Client Hook/MCP Installer** | `src/incierge/harness/` | Apache-2.0 |
| **7-Tool Guard MCP Server & Hash-Chained Decision Log** | `src/incierge/guard/` | Apache-2.0 |
| **Desired-State Loop (`diff` / `authorize` / `dispatch` / `mahoraga-scan` / `verify-class`)** | `src/incierge/loop/` | Apache-2.0 |
| **Optional Rust Kernel (`diff-compute`, `mahoraga-scan`) & Python Bridge** | `crates/incierge-kernel/`, `src/incierge/kernel/` | Apache-2.0 |
| **Lexical Command Sandbox, Git Lock Broker, HTTP Model Adapters (incl. local) & Rule-5 Gate** | `src/incierge/{sandbox,broker,adapter,gate}/` | Apache-2.0 |
| **Forensic Content Scanner & Pre-Registered Leak Prevention** | `scripts/scan_forensic.py`, `docs/prereg.scan.md` | Apache-2.0 |

You may use, modify, embed, and run Tier 1 inside private or commercial software
organizations free of charge under the terms of `LICENSE` and `TRADEMARK.md`.

---

## Tier 2 — Enterprise & Manufacturing Extensions (Outside This Repository)

The following upper-tier extensions are **not** distributed under Apache-2.0 and
are governed by **Functional Source License (`FSL-1.1-Apache-2.0`)** or separate
commercial non-exclusive snapshot agreements:

1. **Multi-Organization Consensus & Audit Layer (`accord`)**: Cross-organization
   agreement reconciliation, multi-party incident ledgers, and compliance audit
   report packs.
2. **Automated Custom Classifier Manufacturing Pipeline (`auto_model_pipeline`)**:
   End-to-end telemetry decontamination, corpus synthesis, classifier training,
   and falsifiability holdout promotion pipelines.
3. **Multi-Host Fleet Substrate Orchestration**: Cross-machine read-only
   substrate sealing and sanitized outbox relay across dedicated compute clusters.
