# Copies from the private system (Japanese)

Five files here came from the private repository at commit
`aa1a5a68e27b3992a26386edc301e898b8887153` (2026-08-15T06:59:46+09:00). Two are
in Japanese, which is the language the system is operated in. Two further
Japanese documents in this directory, `ARCHITECTURE.md` and `ADR-0003-naming.md`,
were copies once; they described a layout of the private system rather than
this repository, so they were replaced by short documents written for this
repository and are no longer copies.

They are copies rather than translations on purpose. A translated operating
document is a second definition point, and the translated one is the one that
stops being updated. Where an English explanation was needed it was written as
its own document (`docs/architecture.md`, `docs/goal.md`,
`docs/ledger_schema.md`, `docs/disclosure.md`) that refers to these rather than
restating them.

## None of them is verbatim any more, and that is stated rather than glossed

An open-world audit — one that ignored the pattern table and asked what a
stranger could infer — found that the copies published private path structure
and an internal identifier namespace that the curated English documents had
deliberately kept out. `docs/disclosure.md` rule **D5** says structure is
private, so the strings were removed.

Removing them costs the verbatim claim for those files. Keeping the claim would
have cost the boundary. The table below records which is which, so the claim
that survives is the one that is true.

### Verbatim — the published bytes equal the source bytes (0 files)

None. The one file that used to be verbatim (`docs/ja/guard_positive_tests.md`) had three internal work-item identifiers replaced by plain wording and moved to the table below.

### Adapted — declared changes only, everything else byte-identical (5 files)

| path | sha256 of the **source** | sha256 as **published** | what changed, and why |
|---|---|---|---|
| `docs/ja/guard_positive_tests.md` | `8bdb96629e361db7dcc094edf27fd7b3e97973fd08a4ef7e12a60b8f5ed23102` | `6e70d9bb12414a73eab69a1dd86722d3eef58098f606de94d7fc5e026db7ab22` | three internal work-item identifiers replaced by plain wording (D5) |
| `docs/ja/DISPOSITION.md` | `eb14cfb62e6bbcdcea7e0be6271e4fba56ce659740f76ef518f26aa3e9974f68` | `44ee7d2f70e5c33c438f51dcd43d983957b4b0677751ba6d92b365675c6067ac` | one private record path removed, and six internal work-item identifiers replaced by plain description (D5). **The measurements were kept** — see below |
| `schema/emit_reason_codes.yaml` | `277910b32753b8ef76cfb99d149da54f1a4d30322b241993cf68b3806b1a1171` | `a917f7144bc1828bb128f919c45112825f607cc8896d81e0028235fe1456ef70` | one doctrine path replaced by the doctrine's name, and one internal failure identifier removed from a comment (D5); comments, docstrings and messages translated to English afterwards (the published digest was updated, the source digest is unchanged) |
| `scripts/tautological_control_gate.py` | `ee8366eb7f835369e6bea77ea85158dfc1eab8a1d9e03e5bb51cdd7a1c090a14` | `c02e27e0cbe487ec76a6c536bdffa04f11cb4159c2e465869f7a00ffb83f990a` | two glob patterns naming private lanes removed from `CONTROL_GLOBS`; the remaining one is the only path that exists here anyway; one internal failure identifier removed from a heading and a message (D5); comments, docstrings and messages translated to English afterwards (the published digest was updated, the source digest is unchanged) |
| `scripts/tests/test_tautological_control_gate.py` | `024cc321a97ed6f9ab90e8fda4f4be13b52af70198876c6fcd69039fcd063632` | `2048a81949c40177e9c192deedccfaa4ed1eac9be30e0d5f50b7e030faeff261` | internal work-item identifiers removed from its docstring and a section heading (D5); comments, docstrings and messages translated to English afterwards (the published digest was updated, the source digest is unchanged) |

Nothing was removed from these files except structure. **No measurement, no
threshold and no conclusion was cut.** The direction was deliberate: the
disclosure line says measured values and registered criteria are public, so the
correct repair for the divergence between these copies and the English ledger
was to **raise the ledger**, not to trim the copies. `NR-005` in
`ledger/negative_results.jsonl` now carries the numbers that only existed here.

`scripts/tests/test_disclosure_parity.py` fails if that divergence reopens.

## Reading notes

- Internal cross-references in these documents point at things that are not part
  of this publication. That is expected; they are copies of documents from a
  larger repository, not documents written for this one. Where such a reference
  was a **path**, it was replaced.
- `guard_positive_tests.md` is the most directly useful of them even without
  Japanese: the second table lists guards whose firing has **never been
  observed**, which are treated as absent rather than as working. That table is
  the one that would be missing from a document written to look good.
- `DISPOSITION.md` records why two lines of work were closed, including one
  closed as unfit for its substrate rather than as a failure to reach a
  threshold. Three of the five entries in `ledger/negative_results.jsonl`
  correspond to it.
