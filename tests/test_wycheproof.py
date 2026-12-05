#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Project Wycheproof conformance (vendored vectors, tests/fixtures/wycheproof/SOURCE.md).

Every vector goes through the repo's verify paths. Policy: `valid` must verify; `invalid` must be rejected;
`acceptable` must be REJECTED too (strict policy: false accepts == 0). A vector shape the verifier cannot consume is
counted as `unsupported` with a reason, never counted as passed. Every negative assertion has a positive control that
uses the same harness, so a rejection cannot come from a broken harness."""
import collections
import json
import pathlib
import sys
import unittest

import importlib.util

HERE = pathlib.Path(__file__).resolve().parent


def _load_helper():
    spec = importlib.util.spec_from_file_location("_gitrepo", str(HERE / "_gitrepo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load_helper()
from incierge import crypto_agility as ca  # noqa: E402
from incierge import licensing as lic  # noqa: E402
from incierge import mldsa  # noqa: E402

WY = HERE / "fixtures" / "wycheproof"
FILES = {"ed25519_test.json": "ed25519", "mldsa_44_verify_test.json": "ml-dsa-44",
         "mldsa_65_verify_test.json": "ml-dsa-65", "mldsa_87_verify_test.json": "ml-dsa-87"}


def load(name):
    return json.loads((WY / name).read_text(encoding="utf-8"))


def _hex(s):
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def verifiers(alg):
    """Every verify path the repo exposes for this algorithm: callables (pk, msg, sig, ctx) -> bool."""
    if alg == "ed25519":
        return {"licensing.ed25519_verify": lambda pk, m, s, c: lic.ed25519_verify(pk, m, s),
                "licensing.ed25519_verify_pure": lambda pk, m, s, c: lic.ed25519_verify_pure(pk, m, s),
                "crypto_agility.verify": lambda pk, m, s, c: ca.verify("ed25519", pk, m, s).ok}
    return {"mldsa.verify": lambda pk, m, s, c: mldsa.verify(alg, pk, m, s, c)}


def run_file(name, path_name=None):
    """-> (stats, failures). stats[result] = {n, accepted, rejected, unsupported}; flags of acceptable vectors
    are counted in stats['acceptable_flags']."""
    doc = load(name)
    alg = FILES[name]
    fn = verifiers(alg)[path_name or next(iter(verifiers(alg)))]
    stats = collections.defaultdict(lambda: collections.Counter())
    flags = collections.Counter()
    unsupported = collections.Counter()
    failures = []
    for grp in doc["testGroups"]:
        pk = grp["publicKey"]["pk"] if isinstance(grp["publicKey"], dict) else grp["publicKey"]
        pkb = _hex(pk)
        for t in grp["tests"]:
            res = t["result"]
            msg, sig, ctx = _hex(t["msg"]), _hex(t["sig"]), _hex(t.get("ctx", ""))
            if pkb is None or msg is None or sig is None or ctx is None:
                # undecodable hex cannot be handed to the verifier as bytes: counted, never passed
                stats[res]["unsupported"] += 1
                unsupported["undecodable hex"] += 1
                continue
            ok = fn(pkb, msg, sig, ctx)
            stats[res]["n"] += 1
            stats[res]["accepted" if ok else "rejected"] += 1
            if res == "acceptable":
                for f in t["flags"]:
                    flags[f] += 1
            if (res == "valid") != ok:
                failures.append((name, t["tcId"], res, ok, t["flags"], t["comment"]))
    return stats, flags, unsupported, failures


class WycheproofTests(unittest.TestCase):
    def test_vector_files_are_the_pinned_bytes(self):
        import hashlib
        sums = dict(line.split("  ")[::-1] for line in (WY / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(sums), set(FILES))
        for fname, digest in sums.items():
            self.assertEqual(hashlib.sha256((WY / fname).read_bytes()).hexdigest(), digest, fname)

    def test_vector_files_are_exempt_from_line_ending_conversion(self):
        # The pinned digests hold only if checkout never rewrites the bytes; .gitattributes marks the vectors -text.
        import shutil
        import subprocess
        git = shutil.which("git")
        root = HERE.parent
        if git is None or not (root / ".git").exists():
            self.skipTest("not a git checkout (sdist or wheel): no checkout conversion can apply")
        names = sorted(FILES) + ["SHA256SUMS"]
        out = subprocess.run([git, "check-attr", "text", "--", *(f"tests/fixtures/wycheproof/{n}" for n in names)],
                             cwd=root, capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(len(out), len(names))
        for line in out:
            self.assertTrue(line.endswith(": text: unset"), line)
        # Negative control: an ordinary text file keeps the default, so the check is not vacuously true.
        ctl = subprocess.run([git, "check-attr", "text", "--", "README.md"], cwd=root, capture_output=True,
                             text=True, check=True).stdout.strip()
        self.assertFalse(ctl.endswith(": text: unset"), ctl)

    def test_every_vector_every_path(self):
        total = collections.Counter()
        for fname, alg in FILES.items():
            declared = load(fname)["numberOfTests"]
            for path_name in verifiers(alg):
                stats, flags, unsupported, failures = run_file(fname, path_name)
                n = sum(s["n"] + s["unsupported"] for s in stats.values())
                self.assertEqual(n, declared, "every declared vector must be seen: %s" % fname)
                self.assertFalse(unsupported, (fname, dict(unsupported)))
                # valid: all verify (false rejects 0); invalid + acceptable: all rejected (false accepts 0)
                self.assertEqual(stats["valid"]["rejected"], 0, (fname, path_name, failures))
                self.assertEqual(stats["invalid"]["accepted"], 0, (fname, path_name, failures))
                self.assertEqual(stats["acceptable"]["accepted"], 0, (fname, path_name, failures))
                self.assertEqual(failures, [])
                self.assertGreater(stats["valid"]["accepted"], 0, "positive control: some vector must verify")
                self.assertGreater(stats["invalid"]["rejected"], 0, "negative control: some vector must be rejected")
                total[fname] += 1
                print("wycheproof %-26s %-30s valid=%d/%d invalid=%d/%d acceptable=%d/%d rejected  flags(acceptable)=%s" % (
                    fname, path_name, stats["valid"]["accepted"], stats["valid"]["n"],
                    stats["invalid"]["rejected"], stats["invalid"]["n"],
                    stats["acceptable"]["rejected"], stats["acceptable"]["n"], dict(flags)), file=sys.stderr)
        self.assertEqual(set(total), set(FILES))

    def test_ed25519_edge_classes_are_present_and_rejected(self):
        """Malleability (non-canonical S), small-order keys, garbage / truncated signatures, invalid encodings."""
        doc = load("ed25519_test.json")
        want = {"SignatureMalleability", "SmallOrderPublicKey", "SignatureWithGarbage", "TruncatedSignature",
                "InvalidEncoding", "InvalidSignature", "CompressedSignature", "MixedOrderPublicKey"}
        seen = collections.defaultdict(list)
        for grp in doc["testGroups"]:
            pk = _hex(grp["publicKey"]["pk"])
            for t in grp["tests"]:
                for f in t["flags"]:
                    if f in want:
                        seen[f].append(lic.ed25519_verify(pk, _hex(t["msg"]), _hex(t["sig"])))
        self.assertEqual(set(seen), want)
        for f, outcomes in seen.items():
            self.assertFalse(any(outcomes), "%s accepted" % f)

    def test_mldsa_context_vectors_are_consumed(self):
        """Vectors carrying a context string are run with that context (8 per parameter set that has them), the
        too-long context is rejected, and the same signature fails under an empty context (positive + negative)."""
        for fname, alg in FILES.items():
            if alg == "ed25519":
                continue
            doc = load(fname)
            with_ctx = [(grp, t) for grp in doc["testGroups"] for t in grp["tests"] if "ctx" in t]
            self.assertTrue(with_ctx, fname)
            good = [(grp, t) for grp, t in with_ctx if t["result"] == "valid"]
            for grp, t in good:
                pk, m, s, c = _hex(grp["publicKey"]), _hex(t["msg"]), _hex(t["sig"]), _hex(t["ctx"])
                self.assertTrue(mldsa.verify(alg, pk, m, s, c), (fname, t["tcId"]))
                if c:
                    self.assertFalse(mldsa.verify(alg, pk, m, s, b""), (fname, t["tcId"], "ctx ignored?"))
            for grp, t in with_ctx:
                if "InvalidContext" in t["flags"]:
                    self.assertFalse(mldsa.verify(alg, _hex(grp["publicKey"]), _hex(t["msg"]), _hex(t["sig"]), _hex(t["ctx"])))

    def test_harness_detects_a_false_accept(self):
        """Control for the harness itself: a verifier that accepts everything must produce failures."""
        orig = verifiers
        try:
            globals()["verifiers"] = lambda alg: {"accept-all": lambda *a: True}
            stats, _f, _u, failures = run_file("ed25519_test.json", "accept-all")
        finally:
            globals()["verifiers"] = orig
        self.assertGreater(stats["invalid"]["accepted"], 0)
        self.assertTrue(failures)


if __name__ == "__main__":
    unittest.main(verbosity=2)
