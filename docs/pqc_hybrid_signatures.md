# Hybrid ML-DSA + Ed25519 signature verification (crypto-agility)

Status: verification primitive only. Nothing here signs, generates keys, or calls the network. The package keeps
`dependencies = []`: ML-DSA (FIPS 204) is implemented in pure Python in `incierge.mldsa`, the algorithm registry and
the composite rule in `incierge.crypto_agility`, and `incierge.licensing` is wired to both.

## Algorithm ids and sizes (bytes)

| id | public key | signature |
|---|---|---|
| `ed25519` | 32 | 64 |
| `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` | 1312 / 1952 / 2592 | 2420 / 3309 / 4627 |
| `ml-dsa-44+ed25519` / `ml-dsa-65+ed25519` / `ml-dsa-87+ed25519` | pq + 32 | pq + 64 |

Lengths are exact; any other length is rejected before any cryptography runs. Composite key and signature are the
fixed-length concatenation, ML-DSA component first.

## Message layout (domain separation)

For composite id `A` and application message `M`, both components sign the same bytes:

    M_A = "INCIERGE-HYBRID-SIG-V1" 0x00 || u8(len(A)) || A (ASCII) || u32be(len(M)) || M

The ML-DSA component additionally uses the FIPS 204 context string `ctx = A`, so its signed message is
`M' = 0x00 || u8(len(A)) || A || M_A`. Standalone ids sign the raw `M` with an empty context (unchanged from before).

Effects: an Ed25519 component signature does not verify as a plain `ed25519` signature over `M`; an ML-DSA component
does not verify as a plain `ml-dsa-*` signature; a signature made for one composite id fails under another. Each of
these is asserted in `tests/test_pqc_hybrid.py` next to a positive control showing the same bytes verify under the
exact layout.

## Combination rule and reason codes

A composite is valid only if every component verifies (AND). All components are evaluated and reported in
`VerifyResult.components`, so a test can show that `{"ml-dsa-65": True, "ed25519": False}` is rejected by the
combination rule. `verify` never raises; it returns `VerifyResult(ok, reason, alg, components, detail)`.

`unknown_algorithm`, `bad_input_type`, `missing_component_signature`, `missing_component_key`, `wrong_key_length`,
`wrong_signature_length`, `component_signature_invalid`, `policy_downgrade`, `alg_mismatch`
(`malformed_signature_container` is returned by the container parser's callers as `malformed_signature`).

Downgrade: `key_alg` (what the key entry is registered for) being a composite while the presented `alg` is not (for
example a valid Ed25519-only or ML-DSA-only signature) is `policy_downgrade`; `require_hybrid=True` does the same
without a key entry. Other disagreements are `alg_mismatch`.

## ML-DSA verifier (`incierge.mldsa`)

FIPS 204 Algorithm 3 (`verify`, `verify_detailed`: pure interface, context at most 255 bytes) and Algorithm 8
(`verify_internal*`: takes M' directly). Decoding follows the standard: exact pk/signature lengths, `HintBitUnpack`
rejections (`malformed_hint`), `||z||_inf < gamma1 - beta` (`z_norm_bound`), `c_tilde` comparison.
Pure-Python timing on the development machine: about 3 to 6 ms per verification.

Tests: official NIST ACVP sigVer vectors (selected cases, source URL and file sha256 recorded in
`tests/fixtures/nist_acvp_mldsa_sigver_fips204.json`; both the pure and internal interfaces, passing and failing
cases), RFC 8032 Ed25519 vectors, and cross-checks against the `cryptography` package, which is used by the tests
only and skipped if absent. The externalMu and preHash ACVP groups are not covered by this verifier.

### Project Wycheproof conformance

`tests/test_wycheproof.py` runs the vendored [Project Wycheproof](https://github.com/C2SP/wycheproof) vectors
(`testvectors_v1/`, upstream revision `c0cfeee0654850a5f407628a00381e6e685227cd`, Apache-2.0; source, licence and the
SHA-256 of every file are in `tests/fixtures/wycheproof/`) through every verify path: `licensing.ed25519_verify`,
`ed25519_verify_pure`, `crypto_agility.verify("ed25519", ...)` and `mldsa.verify` for ML-DSA-44 / 65 / 87 (with the
vector's context string). Policy: `valid` must verify, `invalid` must be rejected, and `acceptable` must be rejected as
well (strict policy).

| file | valid | invalid | acceptable | false accept | false reject | unsupported |
|---|---|---|---|---|---|---|
| `ed25519_test.json` | 117 | 64 | 29 (8 `SmallOrderPublicKey`, 21 `MixedOrderPublicKey`) | 0 | 0 | 0 |
| `mldsa_44_verify_test.json` | 77 | 103 | 0 | 0 | 0 | 0 |
| `mldsa_65_verify_test.json` | 79 | 131 | 0 | 0 | 0 | 0 |
| `mldsa_87_verify_test.json` | 71 | 170 | 0 | 0 | 0 | 0 |

The edge classes the files carry (`SignatureMalleability` for non-canonical S, `SmallOrderPublicKey`,
`MixedOrderPublicKey`, `InvalidEncoding`, `SignatureWithGarbage`, `TruncatedSignature`, `CompressedSignature`,
`InvalidSignature`; for ML-DSA `InvalidHintsEncoding`, `InfinityNormViolation`, `InvalidContext`, wrong key and
signature lengths, `ZeroPublicKey`, boundary cases) are asserted individually. The first run found 29 false accepts
under the strict policy: all 29 `acceptable` Ed25519 vectors, whose public key is a small-order or mixed-order point
(including the identity key, with which any message verifies without the private key). The verifier now rejects any
public key that is not a non-identity point of the prime-order subgroup; no `valid` vector changed.

## License token

Payload `alg` may be any registered id. Keyring value: a hex string (Ed25519, unchanged) or
`{"alg": "<id>", "key": "<hex>"}`. The token's `alg` must equal the key entry's algorithm: a hybrid-registered key
rejects an `ed25519` token (`policy_downgrade`), an unknown alg is `alg_mismatch`. For a composite `alg` the
signature part is `b64url( u16be(len_pq) || pq_sig || u16be(len_ed) || ed_sig )` over the same signed text as before
(`"inc_lic_v1_" + payload_b64url`, wrapped as `M_A`); truncation or trailing bytes is `malformed_signature`, an empty
component is `bad_signature` with detail `missing_component_signature`. The embedded production keyring is not
changed by this feature.
