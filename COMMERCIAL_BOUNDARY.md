# Open-Core Architecture & Licensing Boundary

`incierge` follows an **Open-Core model** so that individual developers and
engineering teams receive the complete, unrestricted autonomous operating engine
under **Apache License 2.0**. Two continuous-operation commands are published in
this repository under the **Functional Source License (`FSL-1.1-Apache-2.0`)** and
need a license key (Pro, below), while multi-organization agreement and automated
model-manufacturing capabilities remain separately licensed and are not in this
repository.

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
| **Optional Rust Kernel (`diff-compute`, `mahoraga-scan`) & Python Bridge** | `crates/incierge-kernel/` (`lib.rs`, `bin/incierge_kernel.rs`), `src/incierge/kernel/` | Apache-2.0 |
| **Kernel subsystems: capability state machine, identity authority, capacity ledger, dispatch ranking, Done gate, beads gate, supervisor, message-bus protocol, desired-state loop engine (`native_loop`) and the `incierge-cap` binary** | `crates/incierge-kernel/src/{state_machine,identity,capacity,dispatch_rank,done_gate,gate,supervisor,bus_protocol}.rs`, `crates/incierge-kernel/src/bin/incierge_cap.rs`, `crates/incierge-kernel/data/model_catalog.json` | Apache-2.0 |
| **Direct Slice Executor (one signed dispatch token, isolated worktree, write-set enforcement) & Outcome-Contract Reader** | `src/incierge/loop/slice_worker.py`, `src/incierge/loop/outcome_contract.py` | Apache-2.0 |
| **Patch Quarantine (`incierge quarantine check`, model-free, any number of `--check` commands)** | `src/incierge/quarantine.py` | Apache-2.0 |
| **One-shot Rollback Reflex (`incierge rollback`, model-free, uncommitted work is never discarded)** | `src/incierge/rollback.py` | Apache-2.0 |
| **Offline License Verifier (`incierge license verify`, Ed25519, stdlib only, embedded keyring)** | `src/incierge/licensing.py` | Apache-2.0 |
| **Lexical Command Sandbox, Git Lock Broker, HTTP Model Adapters (incl. local) & Rule-5 Gate** | `src/incierge/{sandbox,broker,adapter,gate}/` | Apache-2.0 |
| **Forensic Content Scanner & Pre-Registered Leak Prevention** | `scripts/scan_forensic.py`, `docs/prereg.scan.md` | Apache-2.0 |

You may use, modify, embed, and run Tier 1 inside private or commercial software
organizations free of charge under the terms of `LICENSE` and `TRADEMARK.md`. Every file
of this repository that is not under `src/incierge/pro/` is Tier 1 and Apache-2.0.

---

## Pro — Continuous-Operation Commands (In This Repository, FSL-1.1-Apache-2.0)

Everything under **`src/incierge/pro/`** is licensed under the **Functional Source
License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-Apache-2.0`)**, the full text
of which is in `src/incierge/pro/LICENSE-FSL`. The source is readable, you may use it for
your own internal use, and each version converts to Apache-2.0 two years after its
release. Running these commands requires a valid license key
(`INCIERGE_LICENSE_KEY`, checked offline by `incierge license verify`); without one they
exit with status 2 and say how to get a license.

| Command | Module / Path | License |
|---|---|---|
| **Deterministic oracle stage of the quarantine** (`incierge quarantine check --oracles`: invariance, conservation and metamorphic oracles judged on the base tree and on the patched tree, LLM-free) | `src/incierge/pro/oracles.py` | FSL-1.1-Apache-2.0 |
| **Continuous rollback reflex** (`incierge rollback watch --interval S`) | `src/incierge/pro/watch.py` | FSL-1.1-Apache-2.0 |
| **The license gate** that guards the two commands above | `src/incierge/pro/gate.py` | FSL-1.1-Apache-2.0 |

The one-shot forms, `incierge quarantine check` (with your own `--check` commands) and
`incierge rollback --probe ... --known-good ...`, are **not** Pro: they stay in Tier 1
under Apache-2.0.

Purchase:

- Pro — Monthly: https://checkout.stripe.com/c/pay/prctbl_1UintcCWjv1lGxMYaWooK9xh/prctblitm_VkIUMQSKZljBqm
- Pro — Yearly: https://checkout.stripe.com/c/pay/prctbl_1UintcCWjv1lGxMYaWooK9xh/prctblitm_VkIUVfzKblDBns
- Team — Monthly: https://checkout.stripe.com/c/pay/prctbl_1UinvGCWjv1lGxMYnFEiKOWS/prctblitm_VkIWFSM0qegU39
- Team — Yearly: https://checkout.stripe.com/c/pay/prctbl_1UinvGCWjv1lGxMYnFEiKOWS/prctblitm_VkIWQ8zEo7V930
- Billing Portal (cancel, receipts, billing management): https://billing.stripe.com/p/login/7sY00i25H5whdQvg1n8ww00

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
