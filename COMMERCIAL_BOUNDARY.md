# Licensing Boundary

Everything in this repository is licensed under the **Apache License 2.0**: every
source file, every command, every document. There is no paid tier, no license key
that unlocks a feature, and no purchase path. `incierge` is an OS / runtime security
toolkit: lightweight process/worktree isolation, deterministic patch quarantine,
model-free auto-rollback, and offline cryptographic verification primitives.

---

## What This Repository Contains (All Apache-2.0)

| Subsystem | Module / Path | License |
|---|---|---|
| **6-Runner Capacity Planner** (`claude`, `codex`, `cursor`, `agy`, `muse`, `gemma`) | `src/incierge/capacity/` | Apache-2.0 |
| **Cross-Review Admission Check (3-round budget, timeout floor)** | `src/incierge/review/` | Apache-2.0 |
| **Runtime Hook Dispatcher & Multi-Client Hook/MCP Installer** | `src/incierge/harness/` | Apache-2.0 |
| **7 Guard Tools (local stdio IPC adapter) & Hash-Chained Decision Log** | `src/incierge/guard/` | Apache-2.0 |
| **Desired-State Loop (`diff` / `authorize` / `dispatch` / `mahoraga-scan` / `verify-class`)** | `src/incierge/loop/` | Apache-2.0 |
| **Optional Rust Kernel (`diff-compute`, `mahoraga-scan`) & Python Bridge** | `crates/incierge-kernel/` (`lib.rs`, `bin/incierge_kernel.rs`), `src/incierge/kernel/` | Apache-2.0 |
| **Kernel subsystems: capability state machine, identity authority, capacity ledger, dispatch ranking, Done gate, beads gate, supervisor, message-bus protocol, desired-state loop engine (`native_loop`) and the `incierge-cap` binary** | `crates/incierge-kernel/src/{state_machine,identity,capacity,dispatch_rank,done_gate,gate,supervisor,bus_protocol}.rs`, `crates/incierge-kernel/src/bin/incierge_cap.rs`, `crates/incierge-kernel/data/model_catalog.json` | Apache-2.0 |
| **Direct Slice Executor (one signed dispatch token, isolated worktree, write-set enforcement) & Outcome-Contract Reader** | `src/incierge/loop/slice_worker.py`, `src/incierge/loop/outcome_contract.py` | Apache-2.0 |
| **Patch Quarantine (`incierge quarantine check`, model-free, any number of `--check` commands)** | `src/incierge/quarantine.py` | Apache-2.0 |
| **One-shot Rollback Reflex (`incierge rollback`, model-free, uncommitted work is never discarded)** | `src/incierge/rollback.py` | Apache-2.0 |
| **Deterministic Oracle Stage of the Quarantine (`incierge quarantine check --oracles`: invariance, conservation and metamorphic oracles judged on the base tree and on the patched tree, LLM-free)** | `src/incierge/oracles.py` | Apache-2.0 |
| **Continuous Rollback Reflex (`incierge rollback watch --interval S`, model-free)** | `src/incierge/rollback_watch.py` | Apache-2.0 |
| **Offline Ed25519 Signature-Verification Primitive (`incierge license verify`, stdlib only, embedded public key; optional, no command requires it)** | `src/incierge/licensing.py` | Apache-2.0 |
| **Lexical Command Sandbox, Git Lock Broker, HTTP Model Adapters (incl. local) & Rule-5 Gate** | `src/incierge/{sandbox,broker,adapter,gate}/` | Apache-2.0 |
| **Forensic Content Scanner & Pre-Registered Leak Prevention** | `scripts/scan_forensic.py`, `docs/prereg.scan.md` | Apache-2.0 |

You may use, modify, embed, and run all of it inside private or commercial software
organizations free of charge under the terms of `LICENSE` and `TRADEMARK.md`.

`incierge license verify` is kept as a primitive: it checks an Ed25519 signature on
a token against the public key embedded in `src/incierge/licensing.py`, offline. No
other command calls it or depends on its result.

---

## Outside This Repository

Nothing outside this repository is needed to build, run or test anything in it.
