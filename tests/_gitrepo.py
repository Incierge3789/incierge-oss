#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared helpers of the quarantine / rollback / slice tests: throw-away git repositories and an ephemeral signer."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from incierge import licensing as lic  # noqa: E402

GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@localhost", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@localhost", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)


def git(repo, *args, check=True):
    cp = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=GIT_ENV)
    if check and cp.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), cp.stderr))
    return cp.stdout.strip()


def make_repo(files=None):
    """A new repository with one commit holding ``files`` ({path: text}); returns its path."""
    d = pathlib.Path(tempfile.mkdtemp(prefix="incierge-test-repo-"))
    subprocess.run(["git", "init", "-q", "-b", "main", str(d)], check=True, env=GIT_ENV)
    for rel, text in (files or {"README.md": "hello\n"}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="")
    git(d, "add", "-A")
    git(d, "commit", "-q", "-m", "base")
    return d


def commit_file(repo, rel, text, msg="change"):
    p = pathlib.Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


def ed_pub_and_sign(seed: bytes):
    """TEST-ONLY Ed25519 signer: every key is ephemeral, no private key exists in the repository."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = lic._compress(lic._mul(a, lic._B))

    def sign(msg: bytes) -> bytes:
        r = lic._h512_int(prefix, msg) % lic._L
        rb = lic._compress(lic._mul(r, lic._B))
        k = lic._h512_int(rb, pub, msg) % lic._L
        return rb + int.to_bytes((r + k * a) % lic._L, 32, "little")
    return pub, sign


PUB, SIGN = ed_pub_and_sign(hashlib.sha256(b"incierge-oss-test-ephemeral-1").digest())
KEYRING = {"test-k1": PUB.hex()}


def mint(now, tier="pro", exp_delta=86400, sign=SIGN, key_id="test-k1"):
    claims = {"sub": "cus_test", "tier": tier, "seats": 1, "iat": int(now) - 100, "exp": int(now) + exp_delta,
              "alg": "ed25519", "key_id": key_id}
    p = lic.b64url_encode(json.dumps(claims).encode())
    return lic.TOKEN_PREFIX + p + "." + lic.b64url_encode(sign((lic.TOKEN_PREFIX + p).encode()))
