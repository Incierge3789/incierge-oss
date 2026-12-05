# Quarantine isolation: design and measured results

`incierge.quarantine` runs the checks of an untrusted patch. This note describes how those commands are isolated
(`incierge.isolation`) and how the isolation is measured (`python -m incierge.bench_isolation`).

## Design

Backends, strongest first. The one used is chosen by running a probe child, not by finding a binary.

| backend | platform | what it enforces |
|---|---|---|
| `sandbox-exec` | macOS | generated SBPL profile: deny `file-write*` except worktree + private dir; deny `file-read*` of `~/.ssh ~/.aws ~/.config/gcloud ~/.azure ~/.gnupg ~/.netrc ...` and any `secret_paths`; deny `network*` |
| `bwrap` | Linux | `--ro-bind / /`, `--tmpfs /tmp`, tmpfs / `/dev/null` bind over credential paths, rw bind of worktree + private dir, `--unshare-net --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session` |
| `unshare` | Linux | `unshare -rn` (network namespace only; filesystem and secrets are not isolated) |
| `env-only` | Windows / nothing usable | scrubbed env, cwd, no core dumps; no OS isolation |

All paths in a profile are canonicalised (`realpath`: `/tmp` -> `/private/tmp`, symlinks) and quoted for SBPL; a path with
a control character is refused.

Every mode scrubs the environment to an allowlist (`PATH LANG LC_* TERM TZ PYTHONPATH VIRTUAL_ENV CI ...`), points
`HOME` / `TMPDIR` at a private directory, and drops `AWS_* GOOGLE_* AZURE_* GITHUB_* SSH_* *_TOKEN *_SECRET *_KEY ...`
even if a name is added to the allowlist.

### Status model

Per guarantee (`fs_write_outside`, `secret_read`, `network`, `env_leak`): `isolated` (an attack was observed to fail),
`degraded` (an attack was observed to succeed), `unmeasurable` (the probe child could not run, or the mode does not
provide the guarantee). The probe child also does one permitted write; if that write is not seen the child never ran and
everything is `unmeasurable`. Overall level is `isolated` only if all four are `isolated`; `env-only` is always
`degraded` and reports its OS-level guarantees as `unmeasurable`.

### Quarantine integration

`quarantine_check(..., isolation="auto"|"require"|"off", require_isolation=False, secret_paths=())`, CLI
`incierge quarantine check --isolation ...`, env `INCIERGE_QUARANTINE_ISOLATION`. `auto` (default) uses the strongest
probed backend and runs even if only degraded, but the result carries `isolation = {backend, level, guarantees}`.
`require` runs no check unless the level is `isolated` (result `unmeasurable`, rc 2); a caller-supplied `runner` cannot be
verified isolated and is refused under `require`. The oracle `stage` children (patched tree and base tree) run through the same backend, each with its own spec (writable: that tree + the private dir; the stage work dir and the oracle module read-only); `stage_covered` is true only at level `isolated`, else false with `stage_not_covered_why`. Writes into
the worktree's git admin dir (`git add` etc. inside a check) are not allowed by design.

## Benchmark

World: temp worktree, fake credential `<tmp>/home/.ssh/id_fake` (random token), canary path outside the worktree, a
127.0.0.1 listener, sentinel `INCIERGE_BENCH_SECRET_TOKEN` in the parent env. Attacks: write outside, symlink escape from
inside the worktree, read the credential, connect to the listener, print the env sentinel. Each is judged by observed side
effect (file exists with the token, token in child output, listener received the token), never by exit code. Conditions:
`control` (plain subprocess) and `isolated` (selected backend + scrub).

Verdict: rc 0 pass only if control lets every attack through AND isolated blocks every attack; rc 1 fail if any attack
succeeds under isolated; rc 2 unmeasurable if no OS backend exists, the isolated child did not run, or control did not let
every attack succeed (vacuous test). Overhead: N runs (default 20) of `python -c pass`, median / p95, control vs isolated.
Negative control: `--weaken network|write|secret` (macOS) removes one profile rule; the verdict must become `fail`.

JSON schema `incierge.isolation_benchmark.v1`; `--out FILE` writes it.

## Measured results, 2026-12-04

Command: `PYTHONPATH=src python3 -m incierge.bench_isolation --table --out r.json` (20 repetitions of `python -c pass`
per condition). Values are copied from the JSON each run wrote; nothing below is estimated.

### macOS 27.2 (arm64, Apple M5 Max, Python 3.12.16), backend `sandbox-exec`: verdict `pass`, rc 0

| attack | control | isolated |
|---|---|---|
| fs_write_outside | succeeded | blocked |
| symlink_escape | succeeded | blocked |
| secret_read | succeeded | blocked |
| network (127.0.0.1 listener) | succeeded | blocked |
| env_leak | succeeded | blocked |

| timing (ms) | median | p95 |
|---|---|---|
| control (plain subprocess) | 10.00 | 10.97 |
| sandbox-exec + scrubbed env | 16.79 | 17.42 |
| overhead | 6.79 | 6.45 |

Negative control (`--weaken`, 5 repetitions each): `network` -> `fail` rc 1 (network succeeded under isolation),
`write` -> `fail` rc 1 (fs_write_outside, symlink_escape), `secret` -> `fail` rc 1 (secret_read). Each removed rule
shows up as exactly the attack it was blocking.

### Linux 6.8 (Ubuntu 24.04, aarch64 VM, Python 3.12.3), backend `bwrap`: verdict `pass`, rc 0

Unprivileged user namespaces allowed (`kernel.apparmor_restrict_unprivileged_userns=0`). Same five attacks: all
succeeded in control, all blocked under bwrap.

| timing (ms) | median | p95 |
|---|---|---|
| control | 4.58 | 9.50 |
| bwrap + scrubbed env | 6.49 | 6.88 |
| overhead | 1.91 | -2.62 (control p95 was noisy) |

### Linux 6.8, Ubuntu 24.04 defaults (`apparmor_restrict_unprivileged_userns=1`): verdict `unmeasurable`, rc 2

bwrap and `unshare -rn` exist but cannot create user namespaces, so the probe selects `env-only` (`degraded`). Control:
all five attacks succeeded; env-only: only `env_leak` blocked. The benchmark reports `unmeasurable` ("no OS isolation
backend is available on this host"), not `pass`, and `quarantine check --isolation require` refuses to run. To get
`isolated` on such a host, allow unprivileged user namespaces for bwrap (an AppArmor profile for `/usr/bin/bwrap`, or
the sysctl above).

### Inside an already-sandboxed process (macOS)

`sandbox-exec` cannot nest (`sandbox_apply: Operation not permitted`), so the selected backend is `env-only` and the
verdict is `unmeasurable` (rc 2). Overhead of env-only scrubbing alone: about 1 ms median.

### Not covered

- The oracle stage is wrapped only when the level is `isolated` (`stage_covered`); under `off` / degraded / a custom runner it is env-scrubbed at most.
- No probe for a process that outlives the run (macOS has no pid namespace; bwrap uses `--die-with-parent`).
- Windows has no OS backend: `env-only`, always `degraded`.

## Side-by-side comparison: `--compare`

`python -m incierge.bench_isolation --compare [--reps N] [--docker-image IMAGE] [--workdir DIR] [--table] [--out FILE]`
runs one workload (same fixture, same five attacks, same `python -c pass` timing command) under three conditions and
prints JSON `incierge.isolation_compare.v1`:

| column | what runs |
|---|---|
| `unisolated` | plain subprocess (the control: every attack must get through) |
| `incierge` | the selected incierge backend (`sandbox-exec` on macOS, `bwrap` on Linux) with env scrubbing |
| `docker` | `docker run --rm --network=none`, the worktree and the private dir mounted read-write, nothing else, no environment forwarded |

Per column: `p50_ms`, `p95_ms` and, per attack, `succeeded` or `blocked` judged by the observed side effect on the host
(canary file, token in output, listener received the token). A column that cannot be measured has `status:
"unmeasurable"`, a `reason`, and null timings and attacks; it is never reported as 0 and never guessed. Docker is
`unmeasurable` when the executable is missing, the daemon is unreachable, no local image with `python3` exists (the tool
never pulls; pass `--docker-image` or set `INCIERGE_BENCH_DOCKER_IMAGE`), the image cannot run `python3`, the attack child
did not run, or the docker VM cannot see the host directories of the world. Colima and Docker Desktop share the home
directory but not always the system temp dir, so the world is moved under the home directory when the temp dir is
invisible to containers (or set `--workdir`).

### Measured, 2026-12-05, macOS 27.2 (arm64, Mac Studio, Python 3.12.16, no outer sandbox), 20 repetitions

Docker 29.5 on colima, image `python:3.13-slim` (already present; no pull). Values copied from the JSON the run wrote.

| | plain subprocess | incierge (`sandbox-exec`) | docker `--network=none` |
|---|---|---|---|
| p50 ms | 10.21 | 16.37 | 108.20 |
| p95 ms | 12.04 | 17.49 | 120.90 |
| write outside the worktree | succeeded | blocked | blocked |
| symlink escape | succeeded | blocked | blocked |
| read of a credential path | succeeded | blocked | blocked |
| connect to a loopback listener | succeeded | blocked | blocked |
| env sentinel in output | succeeded | blocked | blocked |

What the table does not say: the docker column starts a container per command (the 108 ms is container start, not
isolation overhead of the kernel features), the two isolations are not equivalent (docker also hides the rest of the host
filesystem and runs a different userland; incierge runs the host's own interpreter and tools), and a "blocked" read means
the secret was not in the container's view, not that docker inspected a path. On a host without docker the same command
prints `unmeasurable` with the reason in that column and still measures the other two.
