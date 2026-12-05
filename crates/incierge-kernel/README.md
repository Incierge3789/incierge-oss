# incierge-kernel

The optional native Rust kernel of [incierge](https://github.com/Incierge3789/incierge-oss): desired-state
`diff-compute`, the recurring-defect scan, the capability state machine, identity, the capacity ledger, dispatch
ranking, the Done gate, the supervisor and the message-bus protocol. The Python package falls back to a pure
standard-library engine when this binary is absent; both are tested against each other.

Build and test from the repository root:

```
cargo build --release
cargo test --workspace
```

Licensed under the Apache License 2.0 (see `LICENSE`).
