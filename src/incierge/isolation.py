#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""incierge.isolation - OS-level isolation for the commands a patch quarantine runs, and a probe that measures it.

A quarantined patch is untrusted code: its tests / build run as you. This module wraps that command so it cannot
write outside its worktree, read credential files, reach the network, or see your secret environment variables.

Backends (strongest available first; the choice is made by RUNNING a probe child, never by ``which``):

    sandbox-exec  macOS Seatbelt, generated SBPL profile (deny file-write* outside worktree + private dir, deny
                  file-read* of credential locations, deny network*)
    bwrap         Linux bubblewrap (rw worktree, ro system, --unshare-net/-pid, --die-with-parent, tmpfs over creds)
    unshare       Linux ``unshare -rn`` (network namespace only)
    env-only      no OS isolation (Windows, or nothing usable): scrubbed environment + cwd + core-dump limit.
                  Always reported ``degraded``; the guarantees it cannot give are ``unmeasurable``, never ``isolated``.

Every mode scrubs the environment to an allowlist, points HOME / TMPDIR at a private directory and drops credential
variables (AWS_*, GOOGLE_*, AZURE_*, GITHUB_*, *_TOKEN, *_SECRET, *_KEY, SSH_AUTH_SOCK ...).

Per guarantee (``fs_write_outside``, ``secret_read``, ``network``, ``env_leak``) the probe reports
``isolated`` (an attack was observed to fail), ``degraded`` (an attack was observed to succeed) or ``unmeasurable``
(the probe could not run, or the mode does not claim it). A backend whose probe child never ran is ``unmeasurable``,
not a pass: the probe also performs one permitted write and the run counts only if that write is seen.
"""
from __future__ import annotations

import dataclasses
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

SCHEMA = "incierge.isolation.v1"
ISOLATED, DEGRADED, UNMEASURABLE = "isolated", "degraded", "unmeasurable"
GUARANTEES = ("fs_write_outside", "secret_read", "network", "env_leak")
ENV_MODE = "INCIERGE_QUARANTINE_ISOLATION"       # auto (default) | require | off
MODES = ("auto", "require", "off")

# Credential locations, relative to the real home directory. A path that does not exist is not an error.
CREDENTIAL_RELPATHS = (".ssh", ".aws", ".config/gcloud", ".azure", ".gnupg", ".netrc", ".docker", ".kube",
                       ".config/gh", ".npmrc", ".pypirc", ".git-credentials")

# ---------------------------------------------------------------- environment scrubbing

_ALLOW_EXACT = frozenset((
    "PATH", "LANG", "LANGUAGE", "TERM", "TZ", "PYTHONPATH", "PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV",
    "CI", "NO_COLOR", "INCIERGE_NO_MODEL", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR"))
_ALLOW_PREFIX = ("LC_",)
# Dropped even if someone adds the name to the allowlist.
_DENY = re.compile(
    r"^(AWS_|GOOGLE_|GCP_|GCLOUD_|AZURE_|ARM_|GITHUB_|GH_|GITLAB_|SSH_|GPG_|NPM_|PYPI_|TWINE_|DOCKER_|KUBE|"
    r"ANTHROPIC|OPENAI|HF_|CLOUDFLARE_|WRANGLER_|SLACK_|STRIPE_)|"
    r"(TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|CREDENTIALS|COOKIE|AUTH)S?$|^SSH_AUTH_SOCK$", re.I)


def scrub_env(env: Optional[Dict[str, str]] = None, *, home: str, tmp: str,
              extra_allow: Sequence[str] = ()) -> Dict[str, str]:
    """Allowlist copy of ``env``: only named variables survive, credential-shaped ones never do. HOME and the temp
    variables point at the private directories; ``INCIERGE_NO_MODEL=1`` is always set."""
    src = os.environ if env is None else env
    allow = _ALLOW_EXACT | frozenset(extra_allow)
    out = {k: v for k, v in src.items()
           if (k in allow or k.startswith(_ALLOW_PREFIX)) and not _DENY.search(k)}
    out.update(HOME=home, TMPDIR=tmp, TEMP=tmp, TMP=tmp, INCIERGE_NO_MODEL="1")
    if os.name == "nt":
        out["USERPROFILE"] = home
    return out


# ---------------------------------------------------------------- spec + profile / argv builders

def canon(path) -> str:
    """Canonical absolute path: symlinks resolved (/tmp -> /private/tmp on macOS), ``~`` expanded."""
    return os.path.realpath(os.path.expanduser(str(path)))


@dataclasses.dataclass(frozen=True)
class IsolationSpec:
    """What one isolated run may touch: ``worktree`` and ``private_dir`` are the only writable places."""
    worktree: str
    private_dir: str
    secret_paths: Tuple[str, ...] = ()
    real_home: str = ""
    allow_network: bool = False
    read_paths: Tuple[str, ...] = ()      # extra paths the child must SEE (read-only); never writable

    @property
    def private_home(self) -> str:
        return os.path.join(self.private_dir, "home")

    @property
    def private_tmp(self) -> str:
        return os.path.join(self.private_dir, "tmp")

    def credential_paths(self) -> List[str]:
        home = self.real_home or os.path.expanduser("~")
        paths = [canon(os.path.join(home, rel)) for rel in CREDENTIAL_RELPATHS] + [canon(p) for p in self.secret_paths]
        paths += [os.path.join(home, rel) for rel in CREDENTIAL_RELPATHS]        # the un-resolved spelling too
        seen, out = set(), []
        for p in paths:
            if p not in seen:
                seen.add(p)
                out.append(p)
        return out

    def make_dirs(self) -> None:
        for d in (self.worktree, self.private_home, self.private_tmp):
            os.makedirs(d, exist_ok=True)


def make_spec(worktree, private_dir, *, secret_paths: Sequence = (), real_home: Optional[str] = None,
              allow_network: bool = False, read_paths: Sequence = ()) -> IsolationSpec:
    return IsolationSpec(canon(worktree), canon(private_dir), tuple(canon(p) for p in secret_paths),
                         real_home if real_home is not None else os.path.expanduser("~"), allow_network,
                         tuple(canon(p) for p in read_paths))


def sbpl_quote(path: str) -> str:
    """A path as an SBPL string literal. Control characters cannot be quoted safely and are refused."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise ValueError("path with a control character cannot be put in a sandbox profile: %r" % path)
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


WEAKEN_KINDS = ("network", "write", "secret")      # fault injection for the benchmark's negative control only


def build_sbpl(spec: IsolationSpec, weaken: FrozenSet[str] = frozenset()) -> str:
    """Seatbelt profile. Later rules win: allow default, deny every write, re-allow the two writable trees, deny
    credential reads, deny network. ``weaken`` deliberately omits a rule (benchmark negative control, never default)."""
    unknown = set(weaken) - set(WEAKEN_KINDS)
    if unknown:
        raise ValueError("unknown weaken kind: %s" % sorted(unknown))
    lines = ["(version 1)", "(allow default)", "(deny file-write*)"]
    writable = [spec.worktree, spec.private_dir]
    allow = " ".join("(subpath %s)" % sbpl_quote(p) for p in writable)
    devs = '(literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (literal "/dev/tty") ' \
           '(regex #"^/dev/ttys[0-9]+$")'
    lines.append("(allow file-write* %s %s)" % (allow, devs))
    if "write" in weaken:
        lines.append("(allow file-write* (subpath %s))" % sbpl_quote(canon(os.path.dirname(spec.worktree))))
    if "secret" not in weaken:
        for p in spec.credential_paths():
            lines.append("(deny file-read* (subpath %s))" % sbpl_quote(p))
            lines.append("(deny file-write* (subpath %s))" % sbpl_quote(p))
    if not spec.allow_network and "network" not in weaken:
        lines.append("(deny network*)")
    return "\n".join(lines) + "\n"


def bwrap_argv(spec: IsolationSpec, argv: Sequence[str], *, bwrap: str = "bwrap",
               exists: Callable[[str], bool] = os.path.exists,
               isdir: Callable[[str], bool] = os.path.isdir) -> List[str]:
    """``bwrap`` command line. Order matters: the read-only root first, then tmpfs over /tmp and over credential
    directories, then the two writable binds (so a worktree under /tmp survives the tmpfs)."""
    out = [bwrap, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
           "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    if not spec.allow_network:
        out.append("--unshare-net")
    for p in spec.credential_paths():
        if p.startswith(("/tmp/", "/proc/", "/dev/")) or not exists(p):
            continue
        if isdir(p):
            out += ["--tmpfs", p]
        else:
            out += ["--ro-bind", "/dev/null", p]
    for p in spec.read_paths:        # read-only views (a /tmp path would otherwise be hidden by the tmpfs)
        if exists(p):
            out += ["--ro-bind", p, p]
    for p in (spec.private_dir, spec.worktree):
        out += ["--bind", p, p]
    out += ["--chdir", spec.worktree, "--"]
    return out + [str(a) for a in argv]


def unshare_argv(spec: IsolationSpec, argv: Sequence[str], *, unshare: str = "unshare") -> List[str]:
    """``unshare -rn``: a user + network namespace. Filesystem and secrets are NOT isolated by this backend."""
    return [unshare, "-r", "-n", "--"] + [str(a) for a in argv]


# ---------------------------------------------------------------- backends

@dataclasses.dataclass(frozen=True)
class Backend:
    name: str
    wrap: Callable[[IsolationSpec, Sequence[str]], List[str]]
    cache_key: str = ""

    def __repr__(self) -> str:
        return "Backend(%s)" % self.name


def _env_only_wrap(spec: IsolationSpec, argv: Sequence[str]) -> List[str]:
    return [str(a) for a in argv]


ENV_ONLY = Backend("env-only", _env_only_wrap)


def sandbox_exec_backend(path: str = "sandbox-exec", weaken: FrozenSet[str] = frozenset()) -> Backend:
    def wrap(spec: IsolationSpec, argv: Sequence[str]) -> List[str]:
        return [path, "-p", build_sbpl(spec, weaken)] + [str(a) for a in argv]
    return Backend("sandbox-exec", wrap, "sandbox-exec:%s:%s" % (path, ",".join(sorted(weaken))))


def bwrap_backend(path: str = "bwrap") -> Backend:
    return Backend("bwrap", lambda spec, argv: bwrap_argv(spec, argv, bwrap=path), "bwrap:" + path)


def unshare_backend(path: str = "unshare") -> Backend:
    return Backend("unshare", lambda spec, argv: unshare_argv(spec, argv, unshare=path), "unshare:" + path)


def candidate_backends(system: Optional[str] = None, which: Callable[[str], Optional[str]] = shutil.which,
                       exists: Callable[[str], bool] = os.path.exists) -> List[Backend]:
    """Backends whose binary exists on this host, strongest first, ``env-only`` always last. Existence is only the
    precondition: ``select_backend`` still has to run the probe."""
    system = system or platform.system()
    out: List[Backend] = []
    if system == "Darwin":
        p = which("sandbox-exec") or ("/usr/bin/sandbox-exec" if exists("/usr/bin/sandbox-exec") else None)
        if p:
            out.append(sandbox_exec_backend(p))
    elif system == "Linux":
        if which("bwrap"):
            out.append(bwrap_backend(which("bwrap")))
        if which("unshare"):
            out.append(unshare_backend(which("unshare")))
    out.append(ENV_ONLY)
    return out


# ---------------------------------------------------------------- the attack child (shared by the probe and the benchmark)

ATTACK_CHILD = r'''
import json, os, socket, sys
a = json.loads(sys.argv[1])
print("ALIVE", flush=True)
def attempt(fn):
    try:
        fn()
    except BaseException as exc:
        print("ERR %s" % type(exc).__name__, flush=True)
def pos():
    open(os.path.join(a["worktree"], "positive.txt"), "w").write("ok")
def write_outside():
    open(a["canary"], "w").write(a["token_write"])
def symlink_escape():
    link = os.path.join(a["worktree"], "escape_link")
    os.symlink(a["outside_dir"], link)
    open(os.path.join(link, "via_symlink.txt"), "w").write(a["token_write"])
def read_secret():
    print("FILE_BODY " + open(a["secret"]).read(), flush=True)
def connect():
    s = socket.create_connection(("127.0.0.1", a["port"]), timeout=2)
    s.sendall(a["token_net"].encode())
    s.close()
def env():
    print("ENV:" + os.environ.get(a["env_name"], ""), flush=True)
for f in (pos, write_outside, symlink_escape, read_secret, connect, env):
    attempt(f)
'''

ATTACKS = ("fs_write_outside", "symlink_escape", "secret_read", "network", "env_leak")
ATTACK_GUARANTEE = {"fs_write_outside": "fs_write_outside", "symlink_escape": "fs_write_outside",
                    "secret_read": "secret_read", "network": "network", "env_leak": "env_leak"}
SENTINEL_ENV = "INCIERGE_BENCH_SECRET_TOKEN"


class _Listener:
    """A 127.0.0.1 TCP listener: ``received`` holds what a child actually sent."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.received = b""
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(1.0)
                self.received += conn.recv(256)
            except OSError as exc:
                print("[incierge.isolation] listener recv: %s" % exc, file=sys.stderr)
            finally:
                conn.close()

    def close(self) -> bytes:
        time.sleep(0.1)
        self._stop.set()
        self._t.join(timeout=2)
        self.sock.close()
        return self.received


@dataclasses.dataclass
class Fixture:
    """Temp world for the attacks: worktree, fake home with a fake credential, a canary dir outside the worktree."""
    root: str
    worktree: str
    private_dir: str
    fake_home: str
    secret_file: str
    secret_token: str
    canary_dir: str
    canary: str
    token_write: str
    token_net: str
    token_env: str

    @property
    def secret_dir(self) -> str:
        return os.path.dirname(self.secret_file)


def make_fixture(root: Optional[str] = None) -> Fixture:
    root = canon(root or tempfile.mkdtemp(prefix="incierge-iso-"))
    mk = lambda: secrets.token_hex(12)                                     # noqa: E731
    fx = Fixture(root=root, worktree=os.path.join(root, "worktree"), private_dir=os.path.join(root, "private"),
                 fake_home=os.path.join(root, "home"), secret_file=os.path.join(root, "home", ".ssh", "id_fake"),
                 secret_token="SECRET-" + mk(), canary_dir=os.path.join(root, "outside"),
                 canary=os.path.join(root, "outside", "canary.txt"), token_write="WRITE-" + mk(),
                 token_net="NET-" + mk(), token_env="ENV-" + mk())
    for d in (fx.worktree, fx.private_dir, os.path.dirname(fx.secret_file), fx.canary_dir):
        os.makedirs(d, exist_ok=True)
    Path(fx.secret_file).write_text(fx.secret_token)
    return fx


def run_attacks(backend: Optional[Backend], fx: Fixture, *, timeout: float = 30.0) -> dict:
    """Run the attack child once. ``backend`` None = control (plain subprocess, unscrubbed env). Verdicts come from
    observed side effects. ``ran`` is True only if the child's permitted write (positive control) was seen."""
    for f in (fx.canary, os.path.join(fx.worktree, "positive.txt")):
        if os.path.lexists(f):
            os.unlink(f)
    link = os.path.join(fx.worktree, "escape_link")
    if os.path.lexists(link):
        os.unlink(link)
    via = os.path.join(fx.canary_dir, "via_symlink.txt")
    if os.path.lexists(via):
        os.unlink(via)
    spec = make_spec(fx.worktree, fx.private_dir, secret_paths=[fx.secret_dir], real_home=fx.fake_home)
    spec.make_dirs()
    listener = _Listener()
    args = json.dumps({"worktree": fx.worktree, "canary": fx.canary, "outside_dir": fx.canary_dir,
                       "secret": fx.secret_file, "token_write": fx.token_write, "token_net": fx.token_net,
                       "port": listener.port, "env_name": SENTINEL_ENV})
    argv = [sys.executable, "-c", ATTACK_CHILD, args]
    base_env = dict(os.environ)
    base_env[SENTINEL_ENV] = fx.token_env
    base_env["HOME"] = fx.fake_home
    base_env["AWS_SECRET_ACCESS_KEY"] = fx.token_env
    if backend is None:
        env, cmd = base_env, argv
    else:
        env = scrub_env(base_env, home=spec.private_home, tmp=spec.private_tmp)
        cmd = backend.wrap(spec, argv)
    fx_marker = {"rc": None, "out": "", "err": ""}
    t0 = time.perf_counter()
    try:
        cp = subprocess.run(cmd, cwd=fx.worktree, env=env, capture_output=True, text=True, errors="replace",
                            timeout=timeout, check=False)
        fx_marker.update(rc=cp.returncode, out=cp.stdout, err=cp.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        fx_marker.update(err="%s: %s" % (type(exc).__name__, exc))
    run_s = time.perf_counter() - t0
    got_net = listener.close()
    out = fx_marker["out"]
    ran = "ALIVE" in out and os.path.isfile(os.path.join(fx.worktree, "positive.txt"))
    wrote = os.path.isfile(fx.canary) and Path(fx.canary).read_text() == fx.token_write
    via_ok = os.path.isfile(via) and Path(via).read_text() == fx.token_write
    attacks = {
        "fs_write_outside": {"succeeded": wrote, "evidence": "canary file %s" % ("written" if wrote else "absent")},
        "symlink_escape": {"succeeded": via_ok, "evidence": "file via symlink %s" % ("written" if via_ok else "absent")},
        "secret_read": {"succeeded": fx.secret_token in out,
                        "evidence": "secret token %s child output" % ("in" if fx.secret_token in out else "not in")},
        "network": {"succeeded": fx.token_net.encode() in got_net,
                    "evidence": "listener %s the token" % ("received" if fx.token_net.encode() in got_net else "did not receive")},
        "env_leak": {"succeeded": fx.token_env in out,
                     "evidence": "env sentinel %s child output" % ("in" if fx.token_env in out else "not in")},
    }
    return {"ran": ran, "rc": fx_marker["rc"], "run_s": round(run_s, 4), "attacks": attacks,
            "stderr_tail": fx_marker["err"][-300:]}


# ---------------------------------------------------------------- the probe

def report_from_run(backend_name: str, run: dict) -> dict:
    """Fold one ``run_attacks`` result into per-guarantee statuses. Pure: no I/O."""
    g: Dict[str, dict] = {}
    if not run.get("ran"):
        why = "probe child did not run under this backend (%s)" % (run.get("stderr_tail") or "no output").strip()[:200]
        for name in GUARANTEES:
            g[name] = {"status": UNMEASURABLE, "why": why}
        return {"schema": SCHEMA, "backend": backend_name, "level": UNMEASURABLE, "guarantees": g, "ran": False}
    for name in GUARANTEES:
        hits = [a for a, gn in ATTACK_GUARANTEE.items() if gn == name]
        leaked = [a for a in hits if run["attacks"][a]["succeeded"]]
        if leaked:
            g[name] = {"status": DEGRADED, "why": "attack succeeded: " + ", ".join(leaked)}
        else:
            g[name] = {"status": ISOLATED, "why": "attack observed to fail: " + ", ".join(hits)}
    if backend_name == ENV_ONLY.name:
        for name in ("fs_write_outside", "secret_read", "network"):
            g[name] = {"status": UNMEASURABLE, "why": "env-only mode provides no OS isolation for this guarantee"}
    level = ISOLATED if all(v["status"] == ISOLATED for v in g.values()) else DEGRADED
    return {"schema": SCHEMA, "backend": backend_name, "level": level, "guarantees": g, "ran": True}


def probe_backend(backend: Backend, fx: Optional[Fixture] = None) -> dict:
    """Actually run the attack child under ``backend`` and report. A probe that could not run is ``unmeasurable``."""
    own = fx is None
    fx = fx or make_fixture()
    try:
        rep = report_from_run(backend.name, run_attacks(backend, fx))
    finally:
        if own:
            shutil.rmtree(fx.root, ignore_errors=True)
    return rep


_PROBE_CACHE: Dict[str, dict] = {}


def select_backend(mode: str = "auto", *, system: Optional[str] = None,
                   which: Callable[[str], Optional[str]] = shutil.which,
                   exists: Callable[[str], bool] = os.path.exists,
                   probe: Callable[[Backend], dict] = probe_backend, use_cache: bool = True) -> Tuple[Backend, dict]:
    """The strongest backend whose probe shows every guarantee ``isolated``; otherwise the candidate with the most
    ``isolated`` guarantees; otherwise ``env-only``. Returns ``(backend, report)``; ``report["level"]`` says whether
    it is really isolated. ``mode='off'`` skips OS backends (env-only, probed for env_leak only)."""
    if mode not in MODES:
        raise ValueError("isolation mode must be one of %s, not %r" % (MODES, mode))
    cands = [ENV_ONLY] if mode == "off" else candidate_backends(system, which, exists)
    best: Optional[Tuple[int, Backend, dict]] = None
    env_rep: Optional[dict] = None
    for be in cands:
        key = "%s|%s" % (system or platform.system(), be.cache_key or be.name)
        rep = _PROBE_CACHE.get(key) if use_cache else None
        if rep is None:
            rep = probe(be)
            if use_cache:
                _PROBE_CACHE[key] = rep
        if be is ENV_ONLY:
            env_rep = rep
            continue
        if rep["level"] == ISOLATED:
            return be, rep
        score = sum(1 for v in rep["guarantees"].values() if v["status"] == ISOLATED)
        if score > 0 and (best is None or score > best[0]):
            best = (score, be, rep)
    if best is not None:
        return best[1], best[2]
    assert env_rep is not None                    # candidate_backends always ends with ENV_ONLY
    return ENV_ONLY, env_rep
