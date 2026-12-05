//! `incierge-kernel` — Apache-2.0 Deterministic Rust Kernel.
//!
//! Provides native execution for:
//! 1. `diff_compute`: Desired-state condition evaluation (`Desired - Observed`) with fail-closed
//!    `unmeasurable` semantics on missing/empty/corrupt condition ledgers.
//! 2. `mahoraga_scan`: Shared defect observation aggregation, `environment` tolerance filtering,
//!    and recurring defect promotion (`count >= threshold`).
//! 3. `compute_hmac_hex`: an HMAC-SHA256 helper. Slice dispatch tokens are signed and verified by
//!    the Python engine; this crate does not issue or verify them.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConditionResult {
    pub condition_id: String,
    pub title: String,
    pub side: String,
    pub risk: String,
    pub state: String,
    pub satisfied: bool,
    pub reason: String,
    pub write_files: Vec<String>,
    pub engine_lane: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffComputeReport {
    pub schema: String,
    pub scanned_conditions: usize,
    pub satisfied_count: usize,
    pub unmet_count: usize,
    pub unmeasurable_count: usize,
    pub candidates: Vec<ConditionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MahoragaClassTally {
    pub class_key: String,
    pub defect_class: String,
    pub reason_code: String,
    pub count: usize,
    pub promoted: bool,
    pub recommended_write_files: Vec<String>,
    pub sample_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MahoragaScanReport {
    pub schema: String,
    pub scanned_events: usize,
    pub tolerated_environment_count: usize,
    pub threshold: usize,
    pub classes: Vec<MahoragaClassTally>,
    pub promoted_count: usize,
}

/// How long a condition probe may run before it is reported as `unmeasurable`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(windows)]
fn has_posix_sh_on_path() -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join("sh.exe").is_file()))
        .unwrap_or(false)
}

/// Run `cmd` in `dir` (`sh -c` on Unix or Windows with Git Bash; native `cmd /C` on bare Windows),
/// killing it after `timeout`. `Err` carries the `unmeasurable` reason.
fn run_probe(cmd: &str, dir: &Path, timeout: Duration) -> Result<std::process::Output, String> {
    #[cfg(not(windows))]
    let mut builder = {
        let mut b = Command::new("sh");
        b.arg("-c").arg(cmd);
        b
    };

    #[cfg(windows)]
    let mut builder = {
        let force_cmd = std::env::var("INCIERGE_WINDOWS_NATIVE_CMD").as_deref() == Ok("1");
        if !force_cmd && has_posix_sh_on_path() {
            let mut b = Command::new("sh");
            b.arg("-c").arg(cmd);
            b
        } else {
            let mut b = Command::new("cmd");
            b.arg("/C").arg(cmd);
            b
        }
    };

    let mut child = builder
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("probe_spawn_error: {}", e))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child.wait_with_output().map_err(|e| format!("probe_spawn_error: {}", e));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("probe_timeout".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("probe_spawn_error: {}", e)),
        }
    }
}

pub fn diff_compute(repo_root: &Path, conditions_path: &Path) -> Result<DiffComputeReport, String> {
    let raw = fs::read_to_string(conditions_path)
        .map_err(|e| format!("Conditions ledger missing or unreadable: {}", e))?;
    let lines: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return Err("Conditions ledger is empty (unmeasurable, not 0 unmet)".to_string());
    }

    let mut latest_by_id: BTreeMap<String, Value> = BTreeMap::new();
    for (idx, line) in lines.iter().enumerate() {
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("Corrupt JSON at line {}: {}", idx + 1, e))?;
        let cid = val
            .get("condition_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("Condition row at line {} missing 'condition_id'", idx + 1))?;
        latest_by_id.insert(cid.to_string(), val);
    }

    let mut satisfied_count = 0usize;
    let mut unmet_count = 0usize;
    let mut unmeasurable_count = 0usize;
    let mut candidates = Vec::new();

    for (cid, spec) in &latest_by_id {
        let title = spec
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(cid.as_str())
            .to_string();
        let side = spec
            .get("side")
            .and_then(Value::as_str)
            .unwrap_or("world")
            .to_string();
        let risk = spec
            .get("risk")
            .and_then(Value::as_str)
            .unwrap_or("Low")
            .to_string();
        let engine_lane = spec
            .get("engine_lane")
            .and_then(Value::as_str)
            .unwrap_or("main")
            .to_string();
        let write_files: Vec<String> = spec
            .get("write_files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let probe_cmd = spec
            .get("probe_cmd")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        let (state, reason) = if !probe_cmd.is_empty() {
            let output = run_probe(probe_cmd, repo_root, PROBE_TIMEOUT);
            match output {
                Ok(out) => {
                    let code = out.status.code().unwrap_or(2);
                    if code == 0 {
                        satisfied_count += 1;
                        continue;
                    } else if code == 2 {
                        unmeasurable_count += 1;
                        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        (
                            "unmeasurable".to_string(),
                            if err.is_empty() {
                                "probe_exited_2_unmeasurable".to_string()
                            } else {
                                err
                            },
                        )
                    } else {
                        unmet_count += 1;
                        let mut err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        if err.is_empty() {
                            err = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        }
                        (
                            "unmet".to_string(),
                            if err.is_empty() {
                                format!("probe_failed_rc_{}", code)
                            } else {
                                err
                            },
                        )
                    }
                }
                Err(e) => {
                    unmeasurable_count += 1;
                    ("unmeasurable".to_string(), e)
                }
            }
        } else {
            let explicit = spec.get("state").and_then(Value::as_str).unwrap_or("unmet");
            if explicit == "satisfied" {
                satisfied_count += 1;
                continue;
            } else if explicit == "unmeasurable" {
                unmeasurable_count += 1;
                (
                    "unmeasurable".to_string(),
                    spec.get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("declared_unmeasurable")
                        .to_string(),
                )
            } else {
                unmet_count += 1;
                (
                    "unmet".to_string(),
                    spec.get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("condition_unmet")
                        .to_string(),
                )
            }
        };

        candidates.push(ConditionResult {
            condition_id: cid.clone(),
            title,
            side,
            risk,
            state,
            satisfied: false,
            reason,
            write_files,
            engine_lane,
        });
    }

    Ok(DiffComputeReport {
        schema: "incierge.diff_compute.v1".to_string(),
        scanned_conditions: latest_by_id.len(),
        satisfied_count,
        unmet_count,
        unmeasurable_count,
        candidates,
    })
}

pub fn mahoraga_scan(observations_path: &Path, threshold: usize) -> Result<MahoragaScanReport, String> {
    let raw = fs::read_to_string(observations_path)
        .map_err(|e| format!("Observations ledger missing or unreadable: {}", e))?;
    let mut buckets: BTreeMap<String, (String, String, usize, BTreeSet<String>, String)> =
        BTreeMap::new();
    let mut scanned_events = 0usize;
    let mut tolerated_env = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("Corrupt observation JSON at line {}: {}", idx + 1, e))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("Observation line {} is not a JSON object", idx + 1))?;
        scanned_events += 1;

        if obj.get("source").and_then(Value::as_str) == Some("slice_judge") {
            continue;
        }
        if obj.get("tolerance").and_then(Value::as_str) == Some("environment")
            || obj.get("defect_class").and_then(Value::as_str) == Some("environment")
        {
            tolerated_env += 1;
            continue;
        }

        let d_cls = obj
            .get("defect_class")
            .and_then(Value::as_str)
            .unwrap_or("unclassified")
            .trim()
            .to_string();
        let r_code = obj
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("unspecified")
            .trim()
            .to_string();
        let ckey = format!("{}::{}", d_cls, r_code);
        let sample = obj
            .get("message")
            .or_else(|| obj.get("summary"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let entry = buckets
            .entry(ckey)
            .or_insert_with(|| (d_cls, r_code, 0usize, BTreeSet::new(), sample));
        entry.2 += 1;
        if let Some(arr) = obj.get("write_files").and_then(Value::as_array) {
            for wf in arr.iter().filter_map(Value::as_str) {
                let s = wf.trim();
                if !s.is_empty() {
                    entry.3.insert(s.to_string());
                }
            }
        }
    }

    let mut classes = Vec::new();
    let mut promoted_count = 0usize;
    for (ckey, (d_cls, r_code, count, wfiles, sample)) in buckets {
        let promoted = count >= threshold;
        if promoted {
            promoted_count += 1;
        }
        classes.push(MahoragaClassTally {
            class_key: ckey,
            defect_class: d_cls,
            reason_code: r_code,
            count,
            promoted,
            recommended_write_files: wfiles.into_iter().collect(),
            sample_message: sample,
        });
    }

    Ok(MahoragaScanReport {
        schema: "incierge.mahoraga_scan.v1".to_string(),
        scanned_events,
        tolerated_environment_count: tolerated_env,
        threshold,
        classes,
        promoted_count,
    })
}

pub fn compute_hmac_hex(secret: &[u8], payload: &[u8]) -> Result<String, String> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|e| e.to_string())?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}


// ---------------------------------------------------------------------------------------------
// Tier-1 kernel modules (Apache-2.0): capability state machine, identity, capacity ledger,
// dispatch ranking, Done gate, bus protocol, supervisor, and the desired-state loop engine.
// ---------------------------------------------------------------------------------------------

/// The state directory of the loop: `$INCIERGE_HOME`, else `$HOME/.incierge` (never a fixed absolute path).
pub fn incierge_home() -> PathBuf {
    if let Some(p) = std::env::var_os("INCIERGE_HOME") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    match std::env::var_os("HOME") {
        Some(h) if !h.is_empty() => PathBuf::from(h).join(".incierge"),
        _ => PathBuf::from(".incierge"),
    }
}

pub mod bus_protocol;
pub mod capacity;
pub mod dispatch_rank;
pub mod done_gate;
pub mod gate;
pub mod identity;
pub mod state_machine;
pub mod supervisor;
pub mod sys;

pub mod native_loop {
    use crate::capacity::DiffCandidateItem;
    use crate::incierge_home;
    use crate::gate::read_latest_jsonl;
    use crate::identity::{ActionableRefusal, RefusalCode};
    use serde::{Deserialize, Serialize};
    use serde_json::{json, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct MahoragaClassTally {
        pub class_key: String,
        pub defect_class: String,
        pub reason_code: String,
        pub count: usize,
        pub promoted: bool,
        pub recommended_write_files: Vec<String>,
        pub sample_message: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct MahoragaScanReport {
        pub schema: String,
        pub scanned_files: usize,
        pub scanned_events: usize,
        pub threshold: usize,
        pub classes: Vec<MahoragaClassTally>,
        pub newly_promoted_count: usize,
        pub queue_path: String,
        #[serde(default)]
        pub resolved_verified: usize,
        #[serde(default)]
        pub resolved_unverified: usize,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct MahoragaVerifyReport {
        pub schema: String,
        pub class_key: String,
        pub defect_class: String,
        pub reason_code: String,
        pub positive_control_passed: bool,
        pub negative_control_passed: bool,
        pub passed: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct OutcomePredicateResult {
        pub predicate_id: String,
        pub title: String,
        pub satisfied: bool,
        pub reason: String,
        pub write_files: Vec<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct ConditionResult {
        pub condition_id: String,
        pub title: String,
        /// "world" (basis is an observation of the world) or "self" (the system's own state).
        pub side: String,
        /// "High" or "Low".
        pub risk: String,
        /// `YYYY-MM-DD`; an unmet condition past this date is overdue (a health violation, counted apart).
        pub due: Option<String>,
        /// satisfied | unmet | human_wait | unmeasurable
        pub state: String,
        pub satisfied: bool,
        pub overdue: bool,
        pub reason: String,
        pub source: String,
        #[serde(default)]
        pub basis: Vec<String>,
        #[serde(default)]
        pub depends_on: Vec<String>,
        #[serde(default)]
        pub write_files: Vec<String>,
        #[serde(default)]
        pub verify_cmd: Vec<String>,
        #[serde(default)]
        pub has_probe: bool,
        #[serde(default)]
        pub kind: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
    pub struct LaneHealth {
        pub conditions_total: usize,
        pub conditions_with_due: usize,
        pub overdue_count: usize,
        pub overdue_ratio_permille: u64,
        pub overdue_ratio_cap_permille: u64,
        pub pass: bool,
        pub cap_exceeded: bool,
        /// R11 successor: a lane past its cap adopts no new self-side condition.
        pub adopt_self_conditions_allowed: bool,
        #[serde(default)]
        pub overdue_ids: Vec<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct DiffComputeReport {
        pub schema: String,
        pub project: String,
        pub sprint_free: bool,
        pub all_done: bool,
        pub total_candidates: usize,
        pub main_engine_candidates: usize,
        pub immune_engine_candidates: usize,
        pub scout_required_candidates: usize,
        pub outcome_predicates: Vec<OutcomePredicateResult>,
        pub candidates: Vec<DiffCandidateItem>,
        #[serde(default)]
        pub conditions: Vec<ConditionResult>,
        /// Any world-side condition is not satisfied (unmet, unmeasurable or waiting on a human).
        #[serde(default)]
        pub world_side_starved: bool,
        /// World-side conditions the machine can still progress (unmet / unmeasurable).
        #[serde(default)]
        pub world_unmet_machine: Vec<String>,
        /// Conditions whose next step is a human's: machine diff 0, kept as the human lane's promise.
        #[serde(default)]
        pub human_wait: Vec<String>,
        #[serde(default)]
        pub suppressed_self_side: Vec<String>,
        /// Unmet conditions whose write files no deterministic engine could resolve (production lanes: not Scouted
        /// every tick; the condition writer must name the files).
        #[serde(default)]
        pub unscoped_conditions: Vec<String>,
        #[serde(default)]
        pub health: LaneHealth,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub probe_reuse: Option<Value>,
    }

    #[derive(Debug, Clone)]
    pub struct ProbeCacheSpec {
        /// the lane's cache (written by the kernel): {"schema", "head", "entries": {argv: {state, reason, at, inputs}}}
        pub cache_file: PathBuf,
        /// the commands that read only the tree they run in (written by the tick from scripts/probe_subject.py):
        /// {"cacheable": [[argv…], …]}. A command not in it is run every time.
        pub cacheable_file: PathBuf,
        /// how long a result is read from the cache while the tree's HEAD is unchanged
        pub max_age_s: u64,
    }

    pub(crate) fn not_operable_commands(spec: &ProbeCacheSpec) -> BTreeSet<String> {
        let doc = match fs::read_to_string(&spec.cacheable_file).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok()) {
            Some(d) => d,
            None => {
                eprintln!(
                    "[diff-compute] the probe list {} is unreadable — every condition is read as operable",
                    spec.cacheable_file.display()
                );
                return BTreeSet::new();
            }
        };
        let mut out = BTreeSet::new();
        for cmd in doc.get("not_operable").and_then(Value::as_array).cloned().unwrap_or_default() {
            let parts: Option<Vec<String>> =
                cmd.as_array().and_then(|a| a.iter().map(|x| x.as_str().map(str::to_string)).collect());
            match parts {
                Some(p) if !p.is_empty() => {
                    out.insert(ProbeCache::key(&p));
                }
                _ => eprintln!("[diff-compute] a not_operable entry is not a command ({}) — not read", cmd),
            }
        }
        out
    }

    fn git_head(dir: &Path) -> Option<String> {
        let out = std::process::Command::new("git").arg("-C").arg(dir).args(["rev-parse", "HEAD"]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if h.is_empty() {
            None
        } else {
            Some(h)
        }
    }

    pub(crate) struct ProbeCache {
        path: PathBuf,
        head: String,
        cacheable: BTreeSet<String>,
        record_cacheable: BTreeSet<String>,
        record_fingerprint: String,
        entries: serde_json::Map<String, Value>,
        seen: BTreeSet<String>,
        max_age_s: u64,
        now: u64,
        repo_heads: BTreeMap<PathBuf, String>,
        reused: usize,
        timeout_reused: usize,
        ran: usize,
        not_reusable: usize,
        deadline: Option<std::time::Instant>,
        limit: std::time::Duration,
    }

    pub(crate) const PROBE_TIMEOUT_REUSE_S: u64 = 1800;
    const TIMEOUT_REASON_PREFIX: &str = "e2e_probe timed out after ";

    pub(crate) fn effective_max_age_s(key: &str, max_age_s: u64) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in key.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        max_age_s - h % (max_age_s / 2 + 1)
    }

    /// the limit (seconds) named by a probe's timed-out reason, None for any other reason
    fn timed_out_limit(why: &str) -> Option<u64> {
        why.strip_prefix(TIMEOUT_REASON_PREFIX)?.split_whitespace().next()?.parse::<u64>().ok()
    }

    impl ProbeCache {
        pub(crate) fn open(spec: &ProbeCacheSpec, probe_dir: &Path) -> Option<ProbeCache> {
            let head = match git_head(probe_dir) {
                Some(h) => h,
                None => {
                    eprintln!(
                        "[diff-compute] probe cache: {} has no readable HEAD — every probe runs",
                        probe_dir.display()
                    );
                    return None;
                }
            };
            let list_doc = fs::read_to_string(&spec.cacheable_file)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let listed = list_doc
                .as_ref()
                .and_then(|v| v.get("cacheable").and_then(Value::as_array).cloned());
            let listed = match listed {
                Some(l) => l,
                None => {
                    eprintln!(
                        "[diff-compute] probe cache: the cacheable list {} is unreadable — every probe runs",
                        spec.cacheable_file.display()
                    );
                    return None;
                }
            };
            let mut cacheable = BTreeSet::new();
            for cmd in &listed {
                let parts: Option<Vec<String>> =
                    cmd.as_array().and_then(|a| a.iter().map(|x| x.as_str().map(str::to_string)).collect());
                match parts {
                    Some(p) if !p.is_empty() => {
                        cacheable.insert(Self::key(&p));
                    }
                    _ => eprintln!("[diff-compute] probe cache: a cacheable entry is not a command ({}) — not read", cmd),
                }
            }
            let mut record_fp_parts = Vec::new();
            if let Some(inp_arr) = list_doc.as_ref().and_then(|v| v.get("record_inputs").and_then(Value::as_array)) {
                for item in inp_arr {
                    if let Some(p_str) = item.as_str().filter(|s| !s.trim().is_empty()) {
                        let p = Path::new(p_str);
                        match fs::metadata(p) {
                            Ok(md) if md.is_file() => {
                                let mtime = md
                                    .modified()
                                    .ok()
                                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                    .map(|d| d.as_nanos())
                                    .unwrap_or(0);
                                record_fp_parts.push(format!("rec:{}:{}:{}", p_str, md.len(), mtime));
                            }
                            _ => record_fp_parts.push(format!("rec:{}:missing", p_str)),
                        }
                    }
                }
            }
            let record_fingerprint = record_fp_parts.join("\n");
            let mut record_cacheable = BTreeSet::new();
            if !record_fingerprint.is_empty() {
                if let Some(rec_arr) = list_doc.as_ref().and_then(|v| v.get("record_cacheable").and_then(Value::as_array)) {
                    for cmd in rec_arr {
                        let parts: Option<Vec<String>> =
                            cmd.as_array().and_then(|a| a.iter().map(|x| x.as_str().map(str::to_string)).collect());
                        if let Some(p) = parts.filter(|p| !p.is_empty()) {
                            record_cacheable.insert(Self::key(&p));
                        }
                    }
                }
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut entries = serde_json::Map::new();
            if spec.cache_file.exists() {
                match fs::read_to_string(&spec.cache_file).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok()) {
                    Some(v) => {
                        if v.get("head").and_then(Value::as_str) == Some(head.as_str()) {
                            if let Some(m) = v.get("entries").and_then(Value::as_object) {
                                entries = m.clone();
                            }
                        }
                    }
                    None => eprintln!(
                        "[diff-compute] probe cache {} unreadable — every cacheable probe is measured afresh",
                        spec.cache_file.display()
                    ),
                }
            }
            Some(ProbeCache {
                path: spec.cache_file.clone(),
                head,
                cacheable,
                record_cacheable,
                record_fingerprint,
                entries,
                seen: BTreeSet::new(),
                max_age_s: spec.max_age_s,
                now,
                repo_heads: BTreeMap::new(),
                reused: 0,
                timeout_reused: 0,
                ran: 0,
                not_reusable: 0,
                deadline: None,
                limit: probe_timeout(),
            })
        }

        fn key(cmd: &[String]) -> String {
            serde_json::to_string(cmd).unwrap_or_default()
        }

        fn is_cacheable_key(&self, key: &str) -> bool {
            !key.is_empty() && (self.cacheable.contains(key) || self.record_cacheable.contains(key))
        }

        /// the files the command names by absolute path: size, mtime and the HEAD of the repository holding them
        fn inputs(&mut self, cmd: &[String]) -> String {
            let mut parts = Vec::new();
            for a in cmd {
                let p = Path::new(a);
                if !p.is_absolute() {
                    continue;
                }
                let md = match fs::metadata(p) {
                    Ok(m) if m.is_file() => m,
                    _ => continue,
                };
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let parent = p.parent().map(Path::to_path_buf).unwrap_or_default();
                let head = self
                    .repo_heads
                    .entry(parent.clone())
                    .or_insert_with(|| git_head(&parent).unwrap_or_default())
                    .clone();
                parts.push(format!("{}:{}:{}:{}", a, md.len(), mtime, head));
            }
            let key = Self::key(cmd);
            if self.record_cacheable.contains(&key) && !self.record_fingerprint.is_empty() {
                parts.push(self.record_fingerprint.clone());
            }
            parts.join("\n")
        }

        pub(crate) fn set_deadline(&mut self, d: std::time::Instant) {
            self.deadline = Some(d);
        }

        fn lookup(&self, key: &str, inputs: &str) -> Option<(String, String, bool)> {
            let e = self.entries.get(key)?;
            let at = e.get("at").and_then(Value::as_u64).unwrap_or(0);
            if at == 0 || at > self.now || e.get("inputs").and_then(Value::as_str) != Some(inputs) {
                return None;
            }
            let age = self.now - at;
            let max_age_s = effective_max_age_s(key, self.max_age_s);
            let st = e.get("state").and_then(Value::as_str)?;
            let why = e.get("reason").and_then(Value::as_str)?;
            if matches!(st, "satisfied" | "unmet" | "human_wait") {
                return (age <= max_age_s).then(|| (st.to_string(), why.to_string(), false));
            }
            if st == "unmeasurable" {
                let limit_s = self.limit.as_secs();
                let same_limit = timed_out_limit(why) == Some(limit_s)
                    && e.get("timeout_s").and_then(Value::as_u64) == Some(limit_s);
                if same_limit && age <= max_age_s.min(PROBE_TIMEOUT_REUSE_S) {
                    return Some((st.to_string(), why.to_string(), true));
                }
            }
            None
        }

        pub(crate) fn will_reuse(&mut self, cmd: &[String]) -> bool {
            let key = Self::key(cmd);
            if !self.is_cacheable_key(&key) {
                return false;
            }
            let inputs = self.inputs(cmd);
            self.lookup(&key, &inputs).is_some()
        }

        #[cfg(test)]
        pub(crate) fn set_limit(&mut self, limit: std::time::Duration) {
            self.limit = limit;
        }

        #[cfg(test)]
        pub(crate) fn measure(&mut self, cmd: &[String], probe_dir: &Path) -> (String, String) {
            self.measure_with_prewarmed(cmd, probe_dir, None)
        }

        pub(crate) fn measure_with_prewarmed(
            &mut self,
            cmd: &[String],
            probe_dir: &Path,
            prewarmed: Option<(String, String)>,
        ) -> (String, String) {
            let key = Self::key(cmd);
            if !self.is_cacheable_key(&key) {
                self.not_reusable += 1;
                if let Some(done) = prewarmed {
                    return done;
                }
                if self.deadline.map(|d| std::time::Instant::now() >= d).unwrap_or(false) {
                    return ("unmeasurable".to_string(), BUDGET_SPENT.to_string());
                }
                return run_probe(cmd, probe_dir);
            }
            self.seen.insert(key.clone());
            let inputs = self.inputs(cmd);
            if let Some((st, why, timed_out)) = self.lookup(&key, &inputs) {
                if timed_out {
                    self.timeout_reused += 1;
                } else {
                    self.reused += 1;
                }
                return (st, why);
            }
            let (st, why) = match prewarmed {
                Some(done) => done,
                None => {
                    if self.deadline.map(|d| std::time::Instant::now() >= d).unwrap_or(false) {
                        return ("unmeasurable".to_string(), BUDGET_SPENT.to_string());
                    }
                    run_probe_within(cmd, probe_dir, self.limit)
                }
            };
            if why == BUDGET_SPENT {
                return (st, why);
            }
            self.ran += 1;
            if st == "unmeasurable" {
                // only a probe that ran into its limit is kept (as that reason, for the limit it ran into); a probe
                // that could not be started / isolated, or any other unmeasurable, is never kept
                match timed_out_limit(&why) {
                    Some(limit_s) if limit_s == self.limit.as_secs() => {
                        self.entries.insert(
                            key,
                            json!({"state": st, "reason": why, "at": self.now, "inputs": inputs, "timeout_s": limit_s}),
                        );
                        if let Err(e) = self.write(&self.entries.clone()) {
                            eprintln!("[diff-compute] probe cache {} not written after a timeout: {}", self.path.display(), e);
                        }
                    }
                    _ => {
                        self.entries.remove(&key);
                    }
                }
            } else {
                self.entries
                    .insert(key, json!({"state": st, "reason": why, "at": self.now, "inputs": inputs}));
                if let Err(e) = self.write(&self.entries.clone()) {
                    eprintln!("[diff-compute] probe cache {} not written after a measurement: {}", self.path.display(), e);
                }
            }
            (st, why)
        }

        fn write(&self, entries: &serde_json::Map<String, Value>) -> std::io::Result<()> {
            let doc = json!({"schema": "incierge.probe_cache.v1", "head": self.head, "entries": entries});
            let tmp = PathBuf::from(format!("{}.tmp.{}", self.path.display(), std::process::id()));
            let wrote = (|| -> std::io::Result<()> {
                if let Some(d) = self.path.parent() {
                    fs::create_dir_all(d)?;
                }
                fs::write(&tmp, serde_json::to_vec(&doc).unwrap_or_default())?;
                fs::rename(&tmp, &self.path)
            })();
            if wrote.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            wrote
        }

        /// writes the cache (only the commands this report measured: a condition that left takes its entry with it)
        /// and returns what it did
        pub(crate) fn close(mut self) -> Value {
            let seen = std::mem::take(&mut self.seen);
            let kept: serde_json::Map<String, Value> =
                std::mem::take(&mut self.entries).into_iter().filter(|(k, _)| seen.contains(k)).collect();
            let wrote = self.write(&kept);
            if let Err(e) = &wrote {
                eprintln!("[diff-compute] probe cache {} not written: {}", self.path.display(), e);
            }
            json!({"head": self.head, "reused": self.reused, "timeout_reused": self.timeout_reused, "ran": self.ran, "not_reusable": self.not_reusable,
                   "max_age_s": self.max_age_s, "written": wrote.is_ok()})
        }
    }

    fn find_git_repo_under_dir(base: &Path, project: &str, max_depth: usize) -> Option<PathBuf> {
        if max_depth == 0 || !base.is_dir() {
            return None;
        }
        let entries = fs::read_dir(base).ok()?;
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => continue,
            };
            if name.starts_with('.')
                || name.starts_with("_deprecated")
                || name.starts_with("_archived")
                || matches!(
                    name,
                    "node_modules" | "target" | "venv" | "__pycache__" | "dist" | "build"
                )
            {
                continue;
            }
            if name == project && path.join(".git").exists() {
                return Some(path);
            }
            if !path.join(".git").exists() {
                subdirs.push(path);
            }
        }
        subdirs.sort();
        for sub in subdirs {
            if let Some(found) = find_git_repo_under_dir(&sub, project, max_depth - 1) {
                return Some(found);
            }
        }
        None
    }

    fn expand_home(raw: &str) -> PathBuf {
        match raw.strip_prefix("~/") {
            Some(rest) => PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string())).join(rest),
            None => PathBuf::from(raw),
        }
    }

    /// Where a project's checkout lives. Order: the project registry (`$INCIERGE_HOME/projects.json`,
    /// `{"projects": [{"name", "working_dir", "sprint_dir"}]}`), then a git checkout named `project` under the
    /// workspace roots (`$INCIERGE_PROJECTS`, colon separated; default `~/projects`), then `fallback_repo`.
    pub fn resolve_project_repo_root(project: &str, fallback_repo: &Path) -> PathBuf {
        let cfg_path = incierge_home().join("projects.json");
        if project != "incierge" && cfg_path.exists() {
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(arr) = val.get("projects").and_then(|v| v.as_array()) {
                        for p in arr {
                            if p.get("name").and_then(|v| v.as_str()) == Some(project) {
                                if let Some(wd) = p
                                    .get("working_dir")
                                    .or_else(|| p.get("product_target_repo"))
                                    .and_then(|v| v.as_str())
                                {
                                    let expanded = expand_home(wd);
                                    if expanded.exists() {
                                        return expanded;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if project != "incierge" {
            let roots: Vec<PathBuf> = match std::env::var("INCIERGE_PROJECTS") {
                Ok(v) if !v.is_empty() => v.split(':').map(expand_home).collect(),
                _ => vec![expand_home("~/projects")],
            };
            for root in roots {
                if let Some(found) = find_git_repo_under_dir(&root, project, 4) {
                    return found;
                }
                let cand = root.join(project);
                if cand.join(".git").exists() {
                    return cand;
                }
            }
        }
        fallback_repo.to_path_buf()
    }

    /// The data file of a project's task / failure / queue ledger: the repo's own `docs/<rel_in_docs>` for the
    /// project that owns the loop or a temp fixture; else
    /// `<data dir>/<beads_filename>` where the data directories are the registry's `sprint_dir` siblings and
    /// `$INCIERGE_HOME/beads/<project>/data`.
    pub fn resolve_project_data_file(
        repo_root: &Path,
        project: &str,
        rel_in_docs: &str,
        beads_filename: &str,
    ) -> PathBuf {
        let repo_file = repo_root.join("docs").join(rel_in_docs);
        let r_str = repo_root.to_string_lossy();
        if project == "incierge"
            || ((r_str.contains("/T/pytest-")
                || r_str.starts_with("/tmp/")
                || r_str.starts_with("/private/tmp/")))
        {
            return repo_file;
        }
        let home = incierge_home();
        let mut data_dirs: Vec<PathBuf> = Vec::new();
        let cfg_path = home.join("projects.json");
        if cfg_path.exists() {
            if let Ok(raw) = fs::read_to_string(&cfg_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(arr) = val.get("projects").and_then(|v| v.as_array()) {
                        for p in arr {
                            if p.get("name").and_then(|v| v.as_str()) == Some(project) {
                                if let Some(sd) = p.get("sprint_dir").and_then(|v| v.as_str()) {
                                    if let Some(parent) = expand_home(sd).parent() {
                                        data_dirs.push(parent.join("data"));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let d = home.join("beads").join(project).join("data");
        if !data_dirs.contains(&d) {
            data_dirs.push(d);
        }
        for dir in &data_dirs {
            let candidate = dir.join(beads_filename);
            if candidate.exists() {
                return candidate;
            }
        }
        for dir in &data_dirs {
            if dir.is_dir() {
                return dir.join(beads_filename);
            }
        }
        repo_file
    }

    fn extract_project_purpose(repo_root: &Path, project: &str) -> (String, String) {
        for cand in ["SEED.md", "policy/incierge_purpose.md", "ARCHITECTURE.md", "DISPOSITION.md", "README.md"] {
            let p = repo_root.join(cand);
            if let Ok(raw) = fs::read_to_string(&p) {
                let mut lines: Vec<String> = Vec::new();
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("<!--") {
                        continue;
                    }
                    lines.push(trimmed.to_string());
                    if lines.len() >= 2 {
                        break;
                    }
                }
                if !lines.is_empty() {
                    let joined = lines.join(" ");
                    return (joined.chars().take(240).collect(), cand.to_string());
                }
            }
        }
        (
            format!("Autonomous outcome delivery for {}", project),
            "README.md".to_string(),
        )
    }

    fn default_project_e2e_probe(repo_root: &Path, _project: &str, purpose_doc: &str) -> (Vec<String>, Vec<String>) {
        if repo_root.join(".well-known/incierge.json").is_file() {
            return (
                vec![
                    "python3".to_string(),
                    "-m".to_string(),
                    "json.tool".to_string(),
                    ".well-known/incierge.json".to_string(),
                ],
                vec![".well-known/incierge.json".to_string(), purpose_doc.to_string()],
            );
        }
        if repo_root.join("Cargo.toml").is_file() {
            return (
                vec!["cargo".to_string(), "check".to_string(), "--quiet".to_string()],
                vec!["src/".to_string(), "Cargo.toml".to_string()],
            );
        }
        if repo_root.join("engine/Cargo.toml").is_file() {
            return (
                vec![
                    "cargo".to_string(),
                    "check".to_string(),
                    "--manifest-path".to_string(),
                    "engine/Cargo.toml".to_string(),
                    "--quiet".to_string(),
                ],
                vec!["engine/".to_string(), "tests/".to_string()],
            );
        }
        if repo_root.join("package.json").is_file() {
            return (
                vec![
                    "python3".to_string(),
                    "-m".to_string(),
                    "json.tool".to_string(),
                    "package.json".to_string(),
                ],
                vec!["package.json".to_string(), purpose_doc.to_string()],
            );
        }
        (
            vec!["test".to_string(), "-s".to_string(), purpose_doc.to_string()],
            vec![purpose_doc.to_string(), "docs/".to_string()],
        )
    }

    /// Automatically bootstrap the Upstream files (`outcome_contract.json`, `tasks.jsonl`,
    /// `failure_log.jsonl`, `mahoraga_route_queue.jsonl`) for any valid git repository or
    /// registered project so newly added repos work out-of-the-box with zero manual setup.
    pub fn ensure_project_upstream_bootstrapped(repo_root: &Path, project: &str) {
        if !repo_root.join(".git").exists() {
            return;
        }
        let c_path = resolve_project_data_file(
            repo_root,
            project,
            "outcome_contracts/active.json",
            "outcome_contract.json",
        );
        // Only extend kernel-owned baseline contracts. Evidence contracts are
        // preregistered and must never be rewritten by discovery.
        let existing = fs::read_to_string(&c_path).ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        let baseline_id = format!("OC-{}-SHIP-READY", project);
        let kernel_owned = existing.as_ref().map(|v| {
            v.get("schema").and_then(Value::as_str) == Some("incierge.outcome_contract.v1")
                && v.get("project").and_then(Value::as_str) == Some(project)
                && v.get("authority").is_none()
                && v.get("predicates").and_then(Value::as_array)
                    .map(|p| p.iter().any(|p| p["id"] == baseline_id)).unwrap_or(false)
        }).unwrap_or(false);
        if !c_path.exists() || kernel_owned {
            let (purpose, purpose_doc) = extract_project_purpose(repo_root, project);
            let (probe_cmd, write_files) = default_project_e2e_probe(repo_root, project, &purpose_doc);
            let mut contract = existing.unwrap_or_else(|| json!({
                "schema": "incierge.outcome_contract.v1",
                "project": project,
                "purpose": purpose,
                "purpose_source": purpose_doc,
                "target_repo": repo_root.to_string_lossy(),
                "predicates": [{
                    "id": baseline_id,
                    "title": format!("{} purpose & readiness verification ({})", project, purpose.chars().take(80).collect::<String>()),
                    "e2e_probe_cmd": probe_cmd,
                    "write_files": write_files
                }]
            }));
            if let Some(obj) = contract.as_object_mut() {
                obj.insert("purpose".to_string(), json!(purpose));
                obj.insert("purpose_source".to_string(), json!(purpose_doc));
                obj.insert("target_repo".to_string(), json!(repo_root.to_string_lossy()));
            }
            if let Some(predicates) = contract.get_mut("predicates").and_then(Value::as_array_mut) {
                for p in predicates.iter_mut() {
                    if p.get("id").and_then(Value::as_str) == Some(&baseline_id) {
                        if let Some(pobj) = p.as_object_mut() {
                            pobj.insert(
                                "title".to_string(),
                                json!(format!("{} purpose & readiness verification ({})", project, purpose.chars().take(80).collect::<String>())),
                            );
                            pobj.insert("e2e_probe_cmd".to_string(), json!(probe_cmd));
                            pobj.insert("write_files".to_string(), json!(write_files));
                        }
                    }
                }
            }
            // Each project-owned black-box test is an independent outcome: a
            // passing readiness check cannot hide a failing user journey.
            let mut probes: Vec<PathBuf> = fs::read_dir(repo_root.join("tests/e2e"))
                .into_iter().flatten().filter_map(Result::ok).map(|e| e.path())
                .filter(|p| p.is_file() && !p.is_symlink()
                    && p.file_name().and_then(|n| n.to_str())
                        .map(|n| n.starts_with("test_") && n.ends_with(".py")).unwrap_or(false))
                .collect();
            probes.sort();
            if let Some(predicates) = contract.get_mut("predicates").and_then(Value::as_array_mut) {
                for probe in probes {
                    let rel = probe.strip_prefix(repo_root).unwrap().to_string_lossy().to_string();
                    let id = format!("OC-{}-E2E-{}", project, probe.file_stem().unwrap().to_string_lossy());
                    let inferred_wf = resolve_e2e_test_implementation_targets(repo_root, &probe, &rel);
                    if !predicates.iter().any(|p| p["id"] == id) {
                        predicates.push(json!({
                            "id": id,
                            "title": format!("{} black-box journey {}", project, rel),
                            "e2e_probe_cmd": ["python3", "-m", "pytest", "-q", rel],
                            "write_files": inferred_wf
                        }));
                    }
                }
            }
            if let Ok(s) = serde_json::to_string_pretty(&contract) {
                let rendered = format!("{}\n", s);
                if fs::read_to_string(&c_path).ok().as_deref() != Some(&rendered) {
                    if let Some(parent) = c_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&c_path, rendered);
                }
            }
        }
        for (rel, bname) in [
            ("tasks.jsonl", "tasks.jsonl"),
            ("failure_log.jsonl", "failure_log.jsonl"),
            ("mahoraga_route_queue.jsonl", "mahoraga_route_queue.jsonl"),
        ] {
            let p = resolve_project_data_file(repo_root, project, rel, bname);
            if !p.exists() {
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&p, "");
            }
        }
    }

    /// Scan JSONL event logs (hook blocks, bypass attempts, outbox events, failure logs),
    /// normalize `(defect_class, reason_code)`, and promote classes with `count >= threshold` (default 2)
    /// into `queue_out_path` (`machine_route_queue.jsonl`).
    // Keep first row position for legacy MAHO-NN IDs while folding latest class state.
    fn read_mahoraga_queue(
        path: &Path,
    ) -> Result<BTreeMap<String, (usize, Value)>, ActionableRefusal> {
        let fail = |e: String| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!("Cannot read recurring-defect queue: {}", e),
                "Repair the queue before scanning or dispatching.".to_string(),
            )
        };
        let mut rows: BTreeMap<String, (usize, Value)> = BTreeMap::new();
        let file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(rows),
            Err(e) => return Err(fail(e.to_string())),
        };
        for (idx, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| fail(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let mut row: Value = serde_json::from_str(&line).map_err(|e| fail(e.to_string()))?;
            if !row.is_object() {
                return Err(fail("non-object row".to_string()));
            }
            let key = row
                .get("class_key")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("legacy-row-{}", idx));
            let first_idx = rows.get(&key).map(|r| r.0).unwrap_or(idx);
            if let Some((_, prev_row)) = rows.get(&key) {
                if row.get("item_id").and_then(Value::as_str).is_none() {
                    row["item_id"] = prev_row["item_id"].clone();
                }
                let new_wf_empty = row
                    .get("write_files")
                    .and_then(Value::as_array)
                    .map(|a| a.is_empty())
                    .unwrap_or(true);
                let prev_wf_non_empty = prev_row
                    .get("write_files")
                    .and_then(Value::as_array)
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                let reset = row
                    .get("scout_reset_by_slice")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if new_wf_empty && prev_wf_non_empty && !reset {
                    row["write_files"] = prev_row["write_files"].clone();
                }
                if row.get("scout_attempts").is_none() && prev_row.get("scout_attempts").is_some() {
                    row["scout_attempts"] = prev_row["scout_attempts"].clone();
                }
            }
            if row.get("item_id").and_then(Value::as_str).is_none() {
                row["item_id"] = json!(format!("MAHO-{:02}", first_idx + 1));
            }
            rows.insert(key, (first_idx, row));
        }
        Ok(rows)
    }

    pub fn lane_attacks_target(project: &str, target: &str) -> bool {
        target != "substrate" || project == "incierge"
    }

    pub fn mahoraga_scan_and_promote(
        log_paths: &[PathBuf],
        queue_out_path: &Path,
        threshold: usize,
    ) -> Result<MahoragaScanReport, ActionableRefusal> {
        mahoraga_scan_and_promote_for(log_paths, queue_out_path, threshold, "incierge")
    }

    /// The scan for one lane: an antigen whose target the lane does not take (`lane_attacks_target`) is not promoted
    /// into that lane's queue — it is relayed to its own lane (scripts/mahoraga_immune.py relay).
    pub fn mahoraga_scan_and_promote_for(
        log_paths: &[PathBuf],
        queue_out_path: &Path,
        threshold: usize,
        project: &str,
    ) -> Result<MahoragaScanReport, ActionableRefusal> {
        let eff_threshold = threshold.max(2);
        let scan_error = |detail: String| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!("unmeasurable (zero results are never read as success): {}", detail),
                "Provide complete readable JSONL logs and queue.".to_string(),
            )
        };
        if log_paths.is_empty() {
            return Err(scan_error("no log files supplied".to_string()));
        }

        let mut tallies: BTreeMap<String, (String, String, usize, Vec<String>, String)> =
            BTreeMap::new();
        let mut scanned_events = 0usize;

        // Last-wins across all supplied segments, in caller-provided order.
        let mut id_rows: BTreeMap<String, Value> = BTreeMap::new();
        let mut anonymous_rows: Vec<Value> = Vec::new();
        for path in log_paths {
            let file = fs::File::open(path)
                .map_err(|e| scan_error(format!("{}: {}", path.display(), e)))?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = line.map_err(|e| scan_error(e.to_string()))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value =
                    serde_json::from_str(trimmed).map_err(|e| scan_error(e.to_string()))?;
                if !val.is_object() {
                    return Err(scan_error("log row is not an object".to_string()));
                }
                scanned_events += 1;
                if let Some(rec_id) = val
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    id_rows.insert(rec_id, val);
                } else {
                    anonymous_rows.push(val);
                }
            }
        }
        let scan_repo_root = queue_out_path
            .parent()
            .and_then(|p| {
                if p.file_name().and_then(|s| s.to_str()) == Some("docs") {
                    p.parent()
                } else {
                    Some(p)
                }
            })
            .unwrap_or_else(|| Path::new("."));

        for val in id_rows.into_values().chain(anonymous_rows.into_iter()) {
            let non_empty_str = |key: &str| -> Option<String> {
                val.get(key)
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };

            if let Some(kind) = non_empty_str("kind") {
                if kind != "antigen" {
                    continue;
                }
                if non_empty_str("tolerance").as_deref().unwrap_or("none") != "none" {
                    continue;
                }
            }
            if non_empty_str("source").as_deref() == Some("slice_judge") {
                continue;
            }
            if !lane_attacks_target(project, non_empty_str("target").as_deref().unwrap_or("")) {
                continue;
            }

            let defect_class = non_empty_str("defect_class")
                .or_else(|| non_empty_str("error_class"))
                .or_else(|| non_empty_str("root_cause_class"))
                .or_else(|| non_empty_str("failure_type"))
                .or_else(|| non_empty_str("gate"))
                .or_else(|| non_empty_str("hook"))
                .or_else(|| non_empty_str("category"))
                .or_else(|| non_empty_str("pattern_tag"))
                .or_else(|| non_empty_str("type"))
                .unwrap_or_else(|| "unclassified_defect".to_string());

            let reason_code = non_empty_str("reason_code")
                .or_else(|| non_empty_str("refusal_code"))
                .or_else(|| non_empty_str("code"))
                .or_else(|| non_empty_str("subtype"))
                .or_else(|| non_empty_str("component"))
                .or_else(|| non_empty_str("file_path"))
                .or_else(|| non_empty_str("decision"))
                .or_else(|| non_empty_str("phase"))
                .or_else(|| non_empty_str("status"))
                .unwrap_or_else(|| "unspecified_reason".to_string());

            // Ignore normal allow/pass/closed events or generic unclassified rows
            let st_lower = non_empty_str("status").unwrap_or_default().to_lowercase();
            if matches!(
                reason_code.to_lowercase().as_str(),
                "allow" | "pass" | "ok" | "done" | "closed" | "resolved" | "wontfix"
            ) || matches!(
                st_lower.as_str(),
                "done" | "closed" | "resolved" | "deferred" | "wontfix"
            ) || (defect_class == "unclassified_defect"
                && matches!(
                    reason_code.to_lowercase().as_str(),
                    "open" | "unspecified_reason"
                ))
            {
                continue;
            }

            let mut files: Vec<String> = Vec::new();
            if let Some(arr) = val
                .get("write_files")
                .or_else(|| val.get("files"))
                .and_then(|v| v.as_array())
            {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.trim().is_empty() {
                            files.push(s.trim().to_string());
                        }
                    }
                }
            } else if let Some(s) = val
                .get("file")
                .or_else(|| val.get("file_path"))
                .or_else(|| val.get("target_path"))
                .and_then(|v| v.as_str())
            {
                if !s.trim().is_empty() {
                    files.push(s.trim().to_string());
                }
            }

            let msg = val
                .get("message")
                .or_else(|| val.get("reason"))
                .or_else(|| val.get("summary"))
                .or_else(|| val.get("sanitized_summary"))
                .or_else(|| val.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            if files.is_empty() {
                let extra_text = format!(
                    "{} {} {} {} {}",
                    msg,
                    val.get("symptom").and_then(|v| v.as_str()).unwrap_or(""),
                    val.get("root_cause").and_then(|v| v.as_str()).unwrap_or(""),
                    val.get("prevention").and_then(|v| v.as_str()).unwrap_or(""),
                    val.get("context").and_then(|v| v.as_str()).unwrap_or(""),
                );
                for f in extract_repo_candidate_files_from_issue(scan_repo_root, &extra_text) {
                    if !files.contains(&f) {
                        files.push(f);
                    }
                }
            }

            let key = format!("{}:{}", defect_class, reason_code);
            let entry = tallies.entry(key).or_insert_with(|| {
                (
                    defect_class.clone(),
                    reason_code.clone(),
                    0usize,
                    Vec::new(),
                    msg.clone(),
                )
            });
            entry.2 += 1;
            for f in files {
                if !entry.3.contains(&f) && entry.3.len() < 10 {
                    entry.3.push(f);
                }
            }
            if entry.4.is_empty() && !msg.is_empty() {
                entry.4 = msg;
            }
        }

        // Append state transitions; preserve original IDs and history.
        let previous = read_mahoraga_queue(queue_out_path)?;
        let (resolved_verified, resolved_unverified) =
            previous.values().fold((0usize, 0usize), |(v, u), (_, row)| {
                if row.get("status").and_then(Value::as_str) != Some("resolved") {
                    return (v, u);
                }
                let passed = row
                    .get("class_verification")
                    .and_then(|c| c.get("passed"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if passed { (v + 1, u) } else { (v, u + 1) }
            });
        let mut already_promoted: BTreeSet<String> = BTreeSet::new();
        let mut updates: Vec<Value> = Vec::new();
        for (key, (idx, mut row)) in previous {
            let count = tallies.get(&key).map(|t| t.2).unwrap_or(0);
            let tally_files = tallies.get(&key).map(|t| t.3.clone()).unwrap_or_default();
            if row.get("item_id").and_then(Value::as_str).is_none() {
                row["item_id"] = json!(format!("MAHO-{:02}", idx + 1));
            }
            if count >= eff_threshold {
                already_promoted.insert(key);
                let prev_status = row.get("status").and_then(Value::as_str).unwrap_or("queued");
                let prev_count = row.get("count").and_then(Value::as_u64).unwrap_or(0) as usize;
                let terminal_held = matches!(prev_status, "resolved" | "closed" | "deferred");
                if terminal_held && count <= prev_count {
                    continue;
                }
                let prev_wf_empty = row
                    .get("write_files")
                    .and_then(Value::as_array)
                    .map(|a| a.is_empty())
                    .unwrap_or(true);
                let wf_enriched = prev_wf_empty && !tally_files.is_empty();
                if wf_enriched {
                    row["write_files"] = json!(tally_files);
                }
                if row["status"] != "queued" || row["count"] != json!(count) || wf_enriched {
                    row["status"] = json!("queued");
                    row["count"] = json!(count);
                    updates.push(row);
                }
            } else if row["status"] != "retired" || row["count"] != json!(count) {
                row["status"] = json!("retired");
                row["count"] = json!(count);
                updates.push(row);
            }
        }

        let mut classes: Vec<MahoragaClassTally> = Vec::new();
        let mut newly_promoted_count = 0usize;
        if let Some(parent) = queue_out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        for (key, (d_class, r_code, count, files, sample_msg)) in tallies {
            let promoted = count >= eff_threshold;
            if promoted && !already_promoted.contains(&key) {
                updates.push(json!({
                    "schema": "incierge.mahoraga_queue_item.v1",
                    "class_key": key,
                    "defect_class": d_class,
                    "reason_code": r_code,
                    "count": count,
                    "status": "queued",
                    "write_files": files,
                    "sample_message": sample_msg,
                }));
                newly_promoted_count += 1;
            }
            classes.push(MahoragaClassTally {
                class_key: key,
                defect_class: d_class,
                reason_code: r_code,
                count,
                promoted,
                recommended_write_files: files,
                sample_message: sample_msg,
            });
        }

        if !updates.is_empty() {
            let mut fh = OpenOptions::new()
                .create(true)
                .append(true)
                .open(queue_out_path)
                .map_err(|e| scan_error(e.to_string()))?;
            for row in updates {
                writeln!(fh, "{}", row).map_err(|e| scan_error(e.to_string()))?;
            }
        }

        Ok(MahoragaScanReport {
            schema: "incierge.mahoraga_scan_report.v1".to_string(),
            scanned_files: log_paths.len(),
            scanned_events,
            threshold: eff_threshold,
            classes,
            newly_promoted_count,
            queue_path: queue_out_path.to_string_lossy().to_string(),
            resolved_verified,
            resolved_unverified,
        })
    }

    pub fn mahoraga_verify_class(
        defect_class: &str,
        reason_code: &str,
        positive_cmd: &[String],
        negative_cmd: &[String],
        repo_root: &Path,
    ) -> Result<MahoragaVerifyReport, ActionableRefusal> {
        if positive_cmd.is_empty() || negative_cmd.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                "mahoraga-verify-class requires both non-empty positive_cmd and negative_cmd"
                    .to_string(),
                "Pass `--positive-cmd <CMD>` and `--negative-cmd <CMD>`.".to_string(),
            ));
        }

        let pos_out = std::process::Command::new(&positive_cmd[0])
            .args(&positive_cmd[1..])
            .current_dir(repo_root)
            .output()
            .map_err(|e| {
                ActionableRefusal::new(
                    RefusalCode::UnregisteredSession,
                    format!("Failed to execute positive_cmd {:?}: {}", positive_cmd, e),
                    "Check positive control command path.".to_string(),
                )
            })?;
        let neg_out = std::process::Command::new(&negative_cmd[0])
            .args(&negative_cmd[1..])
            .current_dir(repo_root)
            .output()
            .map_err(|e| {
                ActionableRefusal::new(
                    RefusalCode::UnregisteredSession,
                    format!("Failed to execute negative_cmd {:?}: {}", negative_cmd, e),
                    "Check negative control command path.".to_string(),
                )
            })?;

        let pos_ok = pos_out.status.success();
        let neg_ok = neg_out.status.success();
        Ok(MahoragaVerifyReport {
            schema: "incierge.mahoraga_verify_report.v1".to_string(),
            class_key: format!("{}:{}", defect_class, reason_code),
            defect_class: defect_class.to_string(),
            reason_code: reason_code.to_string(),
            positive_control_passed: pos_ok,
            negative_control_passed: neg_ok,
            passed: pos_ok && neg_ok,
        })
    }

    /// The directory that holds `outcome_contract.py` (the strict contract decoder the kernel shells out to):
    /// `$INCIERGE_SCRIPTS_DIR`, the checkout's `src/incierge/loop`, beside the executable, the crate's own
    /// source tree, then the installed `incierge.loop` package.
    fn resolve_outcome_contract_scripts_dir(root: &Path) -> PathBuf {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(d) = std::env::var_os("INCIERGE_SCRIPTS_DIR") {
            candidates.push(PathBuf::from(d));
        }
        candidates.push(root.join("src/incierge/loop"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                candidates.push(exe_dir.to_path_buf());
                if let Some(parent) = exe_dir.parent() {
                    candidates.push(parent.join("loop"));
                }
            }
        }
        candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/incierge/loop"));
        for c in &candidates {
            if c.join("outcome_contract.py").is_file() {
                return c.clone();
            }
        }
        if let Ok(out) = std::process::Command::new("python3")
            .args(["-c", "import incierge.loop, os; print(os.path.dirname(incierge.loop.__file__))"])
            .stderr(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                if p.join("outcome_contract.py").is_file() {
                    return p;
                }
            }
        }
        candidates
            .into_iter()
            .last()
            .unwrap_or_else(|| PathBuf::from("src/incierge/loop"))
    }

    fn observe_outcome_evidence(root: &Path, project: &str, spec: &Value) -> Value {
        canonical_outcome_value(root, project, &spec.to_string(), false)
    }

    fn canonical_outcome_value(root: &Path, project: &str, raw: &str, contract: bool) -> Value {
        // Reuse the canonical strict evidence contract (attribution, age, hashes,
        // duplicate-key rejection and confined paths), never contract-supplied code.
        let verifier = resolve_outcome_contract_scripts_dir(root);
        let mut child = match std::process::Command::new("python3")
            .args(["-c", "import sys,json; sys.path.insert(0,sys.argv[1]); import outcome_contract as oc; from pathlib import Path; value=oc.decode(sys.stdin.read()); print(json.dumps(value if sys.argv[4]=='contract' else oc.observe(Path(sys.argv[2]),value,sys.argv[3])))"])
            .arg(verifier).arg(root).arg(project)
            .arg(if contract { "contract" } else { "evidence" })
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null()).spawn() {
                Ok(child) => child,
                Err(_) => return json!({"state":"unknown", "reason":"evidence_verifier_unavailable"}),
            };
        let sent = child.stdin.take().map(|mut stdin| stdin.write_all(raw.as_bytes()).is_ok()).unwrap_or(false);
        match child.wait_with_output() {
            Ok(out) if sent && out.status.success() => serde_json::from_slice(&out.stdout)
                .unwrap_or_else(|_| json!({"state":"unknown", "reason":"invalid_verifier_output"})),
            _ => json!({"state":"unknown", "reason":"evidence_verifier_failed"}),
        }
    }

    fn is_temp_or_fixture_repo(repo_root: &Path) -> bool {
        let s = repo_root.to_string_lossy();
        s.contains("/T/")
            || s.starts_with("/tmp/")
            || s.starts_with("/private/tmp/")
            || s.starts_with("/var/folders/")
            || s.starts_with("/private/var/folders/")
    }

    fn is_protected_rel_path(rel: &str) -> bool {
        let lower = rel.trim().trim_start_matches("./").to_lowercase();
        let protected = [
            "claude.md",
            "agents.md",
            "ownership.md",
            "disposition.md",
            "architecture.md",
            "manifest.yaml",
            "dockerfile",
            "docs/tasks.jsonl",
            "data/tasks.jsonl",
            "docs/failure_log.jsonl",
            "data/failure_log.jsonl",
            "docs/decision_log.jsonl",
            "docs/mahoraga_route_queue.jsonl",
            "data/mahoraga_route_queue.jsonl",
            "docs/outcome_contracts/active.json",
            "data/outcome_contract.json",
            "records/hook_integrity_baseline.json",
        ];
        protected.contains(&lower.as_str())
            || lower.starts_with("policy/")
            || lower.starts_with("ops/meta/")
            || lower.starts_with("adr/")
    }

    pub fn resolve_e2e_test_implementation_targets(
        repo_root: &Path,
        e2e_file: &Path,
        default_rel: &str,
    ) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Ok(content) = fs::read_to_string(e2e_file) {
            for cand in extract_repo_candidate_files_from_issue(repo_root, &content) {
                if cand != default_rel && !out.contains(&cand) {
                    out.push(cand);
                }
            }
            for line in content.lines() {
                let trimmed = line.trim();
                let mod_path = if let Some(rest) = trimmed.strip_prefix("from ") {
                    rest.split_whitespace().next()
                } else if let Some(rest) = trimmed.strip_prefix("import ") {
                    rest.split(|c: char| c.is_whitespace() || c == ',').next()
                } else {
                    None
                };
                if let Some(mp) = mod_path {
                    let slash = mp.trim_matches('.').replace('.', "/");
                    if !slash.is_empty() {
                        for prefix in ["", "src/", "app/"] {
                            for suffix in [".py", "/__init__.py", ".ts", ".tsx", ".rs"] {
                                let rel = format!("{}{}{}", prefix, slash, suffix);
                                if rel != default_rel
                                    && !is_protected_rel_path(&rel)
                                    && repo_root.join(&rel).is_file()
                                    && !out.contains(&rel)
                                {
                                    out.push(rel);
                                }
                            }
                        }
                    }
                }
            }
        }
        out.truncate(8);
        if out.is_empty() && !default_rel.is_empty() && !is_temp_or_fixture_repo(repo_root) {
            out.push(default_rel.to_string());
        }
        out
    }

    #[derive(Clone, Debug)]
    struct FailureClosePredicateEntry {
        project: String,
        fid: String,
        checker: String,
        subject: String,
        note: String,
    }

    #[derive(Clone, Debug)]
    struct Unk0KnowledgeUnit {
        text_lower: String,
        source_rel: String,
        item_id: Option<String>,
        defect_class: Option<String>,
        write_files: Vec<String>,
    }

    pub fn reflux_scout_discovery_to_unk0(
        repo_root: &Path,
        project: &str,
        item_id: &str,
        title: &str,
        defect_class: Option<&str>,
        write_files: &[String],
    ) -> Result<PathBuf, String> {
        let clean_files: Vec<String> = write_files
            .iter()
            .map(|f| f.trim().trim_start_matches("./").to_string())
            .filter(|f| !f.is_empty() && !is_protected_rel_path(f))
            .collect();
        if clean_files.is_empty() {
            return Err("reflux_scout_discovery_to_unk0 requires non-empty write_files".to_string());
        }

        let target_path = if let Ok(env_p) = std::env::var("INCIERGE_UNK0_EXPORT_PATH") {
            let trimmed = env_p.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                repo_root.join(".unk0/state/knowledge_export.jsonl")
            }
        } else if is_temp_or_fixture_repo(repo_root) {
            repo_root.join(".unk0/state/knowledge_export.jsonl")
        } else if let Some(home) = std::env::var_os("HOME") {
            PathBuf::from(home).join(".unk0/state/knowledge_export.jsonl")
        } else {
            repo_root.join(".unk0/state/knowledge_export.jsonl")
        };

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let first_file = clean_files[0].clone();
        let dc_str = defect_class.unwrap_or("").trim();
        let text_summary = format!(
            "[scout_reflux] project={} item_id={} defect_class={} title={} write_files={}",
            project,
            item_id,
            dc_str,
            title.trim(),
            clean_files.join(" ")
        );
        let entry = serde_json::json!({
            "id": format!("scout-reflux-{}-{}-{}", project, item_id, now_epoch),
            "project": project,
            "source": "scout_reflux",
            "timestamp": now_epoch,
            "payload": [
                {
                    "text": text_summary,
                    "metadata": {
                        "origin": "scout_reflux",
                        "project": project,
                        "item_id": item_id,
                        "title": title.trim(),
                        "defect_class": if dc_str.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(dc_str.to_string()) },
                        "source": first_file,
                        "write_files": clean_files,
                    }
                }
            ]
        });
        let mut fh = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target_path)
            .map_err(|e| e.to_string())?;
        use std::io::Write;
        writeln!(
            fh,
            "{}",
            serde_json::to_string(&entry).map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?;
        Ok(target_path)
    }

    struct UpstreamDeterministicResolver {
        repo_root: PathBuf,
        project: String,
        is_temp_repo: bool,
        all_files: BTreeSet<String>,
        by_basename: BTreeMap<String, Vec<String>>,
        by_stem: BTreeMap<String, Vec<String>>,
        tests_by_key: BTreeMap<String, Vec<String>>,
        writer_by_artifact: BTreeMap<String, String>,
        task_gen_targets_by_key: BTreeMap<String, (Vec<String>, Vec<String>)>,
        f_predicates_by_id: BTreeMap<String, FailureClosePredicateEntry>,
        f_predicates_all: Vec<FailureClosePredicateEntry>,
        unk0_units: Vec<Unk0KnowledgeUnit>,
        failure_tag_texts: BTreeMap<String, Vec<String>>,
        task_files_by_id: BTreeMap<String, Vec<String>>,
    }

    impl UpstreamDeterministicResolver {
        fn walk_repo_files(root: &Path, dir: &Path, depth: usize, out: &mut BTreeSet<String>) {
            if depth > 6 {
                return;
            }
            let entries = match fs::read_dir(dir) {
                Ok(e) => e,
                Err(_) => return,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if path.is_dir() {
                    if name.starts_with('.')
                        || matches!(
                            name.as_str(),
                            "target"
                                | "node_modules"
                                | "__pycache__"
                                | "venv"
                                | ".venv"
                                | "dist"
                                | "build"
                                | "worktrees"
                                | "corpus"
                        )
                    {
                        continue;
                    }
                    Self::walk_repo_files(root, &path, depth + 1, out);
                } else if path.is_file() {
                    if let Ok(rel) = path.strip_prefix(root) {
                        let rel_s = rel.to_string_lossy().replace('\\', "/");
                        if !is_protected_rel_path(&rel_s) {
                            out.insert(rel_s);
                        }
                    }
                }
            }
        }

        fn build(repo_root: &Path, project: &str, tasks_path: &Path) -> Self {
            let is_temp_repo = is_temp_or_fixture_repo(repo_root);
            let mut all_files = BTreeSet::new();
            Self::walk_repo_files(repo_root, repo_root, 0, &mut all_files);

            let mut by_basename: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut by_stem: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut tests_by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for f in &all_files {
                let p = Path::new(f);
                let base = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let stem = p
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if !base.is_empty() {
                    by_basename.entry(base.clone()).or_default().push(f.clone());
                }
                if stem.len() >= 4 {
                    by_stem
                        .entry(stem.to_lowercase())
                        .or_default()
                        .push(f.clone());
                }
                if (f.starts_with("scripts/tests/test_")
                    || f.starts_with("tests/")
                    || f.starts_with("ops/tests/"))
                    && f.ends_with(".py")
                {
                    let key = stem.trim_start_matches("test_").to_lowercase();
                    if key.len() >= 3 {
                        tests_by_key.entry(key).or_default().push(f.clone());
                    }
                }
            }

            // Engine 2: task_generation_sources.py + records/task_generation_plan.json + _writer_index
            let mut writer_by_artifact: BTreeMap<String, String> = BTreeMap::new();
            let mut task_gen_targets_by_key: BTreeMap<String, (Vec<String>, Vec<String>)> =
                BTreeMap::new();
            for f in &all_files {
                if (f.starts_with("scripts/") || f.starts_with("ops/"))
                    && (f.ends_with(".py") || f.ends_with(".sh"))
                    && !f.contains("/tests/")
                {
                    if let Ok(txt) = fs::read_to_string(repo_root.join(f)) {
                        for m in Self::extract_artifact_paths(&txt) {
                            writer_by_artifact.entry(m).or_insert_with(|| f.clone());
                        }
                    }
                }
            }
            let plan_path = repo_root.join("records/task_generation_plan.json");
            if plan_path.is_file() {
                if let Ok(raw) = fs::read_to_string(&plan_path) {
                    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                        if let Some(cands) = val.get("candidates").and_then(|v| v.as_array()) {
                            for c in cands {
                                let tgt = c
                                    .get("target")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .trim();
                                let cp = c
                                    .get("close_predicate")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .trim();
                                let mut wf = Vec::new();
                                let mut vc = Vec::new();
                                if let Some(regen) = cp.strip_prefix("regenerate:") {
                                    let r = regen.trim();
                                    if all_files.contains(r) {
                                        wf.push(r.to_string());
                                        vc = Self::verify_cmd_for_script(r);
                                    }
                                }
                                if !tgt.is_empty() {
                                    if let Some(w) = writer_by_artifact.get(tgt) {
                                        if !wf.contains(w) {
                                            wf.push(w.clone());
                                        }
                                        if vc.is_empty() {
                                            vc = Self::verify_cmd_for_script(w);
                                        }
                                    }
                                    if all_files.contains(tgt) && !wf.contains(&tgt.to_string()) {
                                        wf.push(tgt.to_string());
                                    }
                                    if !wf.is_empty() {
                                        task_gen_targets_by_key
                                            .insert(tgt.to_string(), (wf, vc));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let mut f_predicates_by_id: BTreeMap<String, FailureClosePredicateEntry> =
                BTreeMap::new();
            let mut f_predicates_all: Vec<FailureClosePredicateEntry> = Vec::new();
            let mut yaml_candidates = vec![
                repo_root.join("ops/_shared/data/failure_close_predicates.yaml"),
            ];
            if !is_temp_repo {
                if let Some(home) = std::env::var_os("HOME") {
                    yaml_candidates.push(
                        PathBuf::from(home)
                            .join("projects/incierge/ops/_shared/data/failure_close_predicates.yaml"),
                    );
                }
            }
            for yp in yaml_candidates {
                if yp.is_file() {
                    if let Ok(raw) = fs::read_to_string(&yp) {
                        for entry in Self::parse_failure_close_predicates_yaml(&raw) {
                            if entry.project == project || project == "incierge" {
                                f_predicates_by_id
                                    .entry(entry.fid.clone())
                                    .or_insert_with(|| entry.clone());
                            }
                            f_predicates_all.push(entry);
                        }
                    }
                    break;
                }
            }

            let mut unk0_units: Vec<Unk0KnowledgeUnit> = Vec::new();
            let mut unk0_candidates: Vec<PathBuf> = Vec::new();
            if let Ok(env_p) = std::env::var("INCIERGE_UNK0_EXPORT_PATH") {
                let t = env_p.trim();
                if !t.is_empty() {
                    unk0_candidates.push(PathBuf::from(t));
                }
            }
            let repo_local_unk0 = repo_root.join(".unk0/state/knowledge_export.jsonl");
            if repo_local_unk0.is_file() && !unk0_candidates.contains(&repo_local_unk0) {
                unk0_candidates.push(repo_local_unk0);
            }
            if !is_temp_repo {
                if let Some(home) = std::env::var_os("HOME") {
                    let unk0_path =
                        PathBuf::from(home).join(".unk0/state/knowledge_export.jsonl");
                    if unk0_path.is_file() && !unk0_candidates.contains(&unk0_path) {
                        unk0_candidates.push(unk0_path);
                    }
                }
            }
            let repo_prefix = format!("{}/", repo_root.to_string_lossy().trim_end_matches('/'));
            for unk0_path in unk0_candidates {
                if let Ok(raw) = fs::read_to_string(&unk0_path) {
                    for line in raw.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        if let Ok(v) = serde_json::from_str::<Value>(line) {
                            if let Some(arr) = v.get("payload").and_then(|x| x.as_array()) {
                                for item in arr {
                                    let txt = item
                                        .get("text")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("");
                                    let meta = item.get("metadata");
                                    let src = meta
                                        .and_then(|m| m.get("source"))
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("");
                                    let rel_src = if let Some(r) = src.strip_prefix(&repo_prefix) {
                                        r.to_string()
                                    } else if all_files.contains(src) || !src.starts_with('/') {
                                        src.trim_start_matches("./").to_string()
                                    } else {
                                        String::new()
                                    };
                                    let item_id = meta
                                        .and_then(|m| m.get("item_id"))
                                        .and_then(|x| x.as_str())
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty());
                                    let defect_class = meta
                                        .and_then(|m| m.get("defect_class"))
                                        .and_then(|x| x.as_str())
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty());
                                    let write_files: Vec<String> = meta
                                        .and_then(|m| m.get("write_files"))
                                        .and_then(|x| x.as_array())
                                        .map(|arr| {
                                            arr.iter()
                                                .filter_map(|x| x.as_str())
                                                .map(|s| s.trim().trim_start_matches("./").to_string())
                                                .filter(|s| !s.is_empty() && !is_protected_rel_path(s))
                                                .collect()
                                        })
                                        .unwrap_or_default();
                                    if !txt.is_empty() || !write_files.is_empty() {
                                        unk0_units.push(Unk0KnowledgeUnit {
                                            text_lower: txt.to_lowercase(),
                                            source_rel: rel_src,
                                            item_id,
                                            defect_class,
                                            write_files,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Engine 5b: docs/ledger_segments/failure/*.jsonl pattern_tag & type index
            let mut failure_tag_texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let seg_dir = repo_root.join("docs/ledger_segments/failure");
            if seg_dir.is_dir() {
                if let Ok(entries) = fs::read_dir(&seg_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                            continue;
                        }
                        if let Ok(raw) = fs::read_to_string(&p) {
                            for line in raw.lines() {
                                if let Ok(v) = serde_json::from_str::<Value>(line) {
                                    let status = v
                                        .get("status")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("open")
                                        .to_lowercase();
                                    if matches!(
                                        status.as_str(),
                                        "closed" | "resolved" | "retired" | "archived"
                                    ) {
                                        continue;
                                    }
                                    let blob = format!(
                                        "{} {} {} {} {} {}",
                                        v.get("id").and_then(|x| x.as_str()).unwrap_or(""),
                                        v.get("title").and_then(|x| x.as_str()).unwrap_or(""),
                                        v.get("symptom").and_then(|x| x.as_str()).unwrap_or(""),
                                        v.get("root_cause").and_then(|x| x.as_str()).unwrap_or(""),
                                        v.get("prevention").and_then(|x| x.as_str()).unwrap_or(""),
                                        v.get("context").and_then(|x| x.as_str()).unwrap_or("")
                                    );
                                    for key_field in ["pattern_tag", "type"] {
                                        if let Some(tag) =
                                            v.get(key_field).and_then(|x| x.as_str())
                                        {
                                            let tag_t = tag.trim();
                                            if !tag_t.is_empty() {
                                                let vec = failure_tag_texts
                                                    .entry(tag_t.to_string())
                                                    .or_default();
                                                if vec.len() < 12 {
                                                    vec.push(blob.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Task cross-reference index (T-NNN -> write_files)
            let mut task_files_by_id: BTreeMap<String, Vec<String>> = BTreeMap::new();
            if tasks_path.is_file() {
                for t in read_latest_jsonl(tasks_path) {
                    let tid = t
                        .get("id")
                        .or_else(|| t.get("item_id"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    if tid.is_empty() {
                        continue;
                    }
                    let mut wf: Vec<String> = t
                        .get("write_files")
                        .or_else(|| t.get("files"))
                        .and_then(|x| x.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|e| e.as_str().map(|s| s.trim().to_string()))
                                .filter(|s| !s.is_empty() && !is_protected_rel_path(s))
                                .collect()
                        })
                        .unwrap_or_default();
                    if wf.is_empty() {
                        if let Some(fp) = t
                            .get("file_path")
                            .or_else(|| t.get("file"))
                            .and_then(|x| x.as_str())
                        {
                            let fp_t = fp.trim();
                            if !fp_t.is_empty() && !is_protected_rel_path(fp_t) {
                                wf.push(fp_t.to_string());
                            }
                        }
                    }
                    if !wf.is_empty() {
                        task_files_by_id.insert(tid, wf);
                    }
                }
            }

            Self {
                repo_root: repo_root.to_path_buf(),
                project: project.to_string(),
                is_temp_repo,
                all_files,
                by_basename,
                by_stem,
                tests_by_key,
                writer_by_artifact,
                task_gen_targets_by_key,
                f_predicates_by_id,
                f_predicates_all,
                unk0_units,
                failure_tag_texts,
                task_files_by_id,
            }
        }

        fn parse_failure_close_predicates_yaml(raw: &str) -> Vec<FailureClosePredicateEntry> {
            let mut out = Vec::new();
            let mut cur_proj = String::new();
            let mut cur_id = String::new();
            let mut cur_checker = String::new();
            let mut cur_subject = String::new();
            let mut cur_note = String::new();
            let flush = |out: &mut Vec<FailureClosePredicateEntry>,
                         proj: &mut String,
                         id: &mut String,
                         checker: &mut String,
                         subject: &mut String,
                         note: &mut String| {
                if !id.is_empty() && !checker.is_empty() {
                    out.push(FailureClosePredicateEntry {
                        project: std::mem::take(proj),
                        fid: std::mem::take(id),
                        checker: std::mem::take(checker),
                        subject: std::mem::take(subject),
                        note: std::mem::take(note),
                    });
                } else {
                    proj.clear();
                    id.clear();
                    checker.clear();
                    subject.clear();
                    note.clear();
                }
            };
            for line in raw.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("- project:") {
                    flush(
                        &mut out,
                        &mut cur_proj,
                        &mut cur_id,
                        &mut cur_checker,
                        &mut cur_subject,
                        &mut cur_note,
                    );
                    cur_proj = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                } else if let Some(rest) = t.strip_prefix("id:") {
                    cur_id = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                } else if let Some(rest) = t.strip_prefix("checker:") {
                    cur_checker = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                } else if let Some(rest) = t.strip_prefix("subject:") {
                    cur_subject = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                } else if let Some(rest) = t.strip_prefix("note:") {
                    cur_note = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                }
            }
            flush(
                &mut out,
                &mut cur_proj,
                &mut cur_id,
                &mut cur_checker,
                &mut cur_subject,
                &mut cur_note,
            );
            out
        }

        fn extract_artifact_paths(text: &str) -> Vec<String> {
            let mut out = Vec::new();
            for raw_tok in text.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>'
                    )
            }) {
                let tok = raw_tok.trim().trim_start_matches("./").trim_end_matches('.');
                if (tok.starts_with("records/") || tok.starts_with("docs/"))
                    && (tok.ends_with(".json")
                        || tok.ends_with(".jsonl")
                        || tok.ends_with(".md"))
                {
                    let s = tok.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            out
        }

        fn extract_f_ids(text: &str) -> Vec<String> {
            let mut out = Vec::new();
            for raw_tok in text.split(|c: char| {
                !c.is_ascii_alphanumeric() && c != '-'
            }) {
                if let Some(num) = raw_tok.strip_prefix("F-") {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        let fid = format!("F-{}", num);
                        if !out.contains(&fid) {
                            out.push(fid);
                        }
                    }
                }
            }
            out
        }

        fn extract_t_ids(text: &str) -> Vec<String> {
            let mut out = Vec::new();
            for raw_tok in text.split(|c: char| {
                !c.is_ascii_alphanumeric() && c != '-'
            }) {
                if raw_tok.starts_with("T-") && raw_tok.len() >= 4 {
                    let s = raw_tok.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            out
        }

        fn extract_identifiers(text: &str) -> Vec<String> {
            let stop: BTreeSet<&str> = [
                "true", "false", "none", "null", "todo", "done", "open", "closed", "task", "tasks",
                "sprint", "file", "files", "path", "json", "jsonl", "test", "tests", "with", "from",
                "into", "that", "this", "when", "where", "which", "have", "need", "needs", "scout",
                "first", "missing", "requires", "stage", "mahoraga", "immune", "countermeasure",
                "count", "gate", "hook", "hooks", "check", "checks", "script", "scripts", "docs",
                "data", "records", "agent", "incierge", "project", "status", "error",
                "failure", "defect", "class", "reason", "code",
            ]
            .into_iter()
            .collect();
            let mut out = Vec::new();
            for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
                let low = raw_tok.trim_matches('_').trim_matches('-').to_lowercase();
                if low.len() >= 4 && !stop.contains(low.as_str()) {
                    if !out.contains(&low) {
                        out.push(low.clone());
                    }
                }
                let snake = low.replace('-', "_");
                if snake.len() >= 4 && !stop.contains(snake.as_str()) && !out.contains(&snake) {
                    out.push(snake);
                }
            }
            out
        }

        fn extract_files_from_text(&self, text: &str) -> Vec<String> {
            let mut found = extract_repo_candidate_files_from_issue(&self.repo_root, text);
            for raw_tok in text.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<'
                            | '>' | ':' | '='
                    )
            }) {
                let tok = raw_tok
                    .trim()
                    .trim_start_matches("./")
                    .trim_end_matches('.');
                if tok.is_empty() || is_protected_rel_path(tok) {
                    continue;
                }
                if self.all_files.contains(tok) && !found.contains(&tok.to_string()) {
                    found.push(tok.to_string());
                    continue;
                }
                if let Some(w) = self.writer_by_artifact.get(tok) {
                    if !found.contains(w) {
                        found.push(w.clone());
                    }
                }
                if let Some((wf, _)) = self.task_gen_targets_by_key.get(tok) {
                    for f in wf {
                        if !found.contains(f) {
                            found.push(f.clone());
                        }
                    }
                }
                if let Some(matches) = self.by_basename.get(tok) {
                    if matches.len() <= 3 {
                        for m in matches {
                            if !found.contains(m) {
                                found.push(m.clone());
                            }
                        }
                    }
                }
            }
            for ident in Self::extract_identifiers(text) {
                if ident.contains('_') {
                    if let Some(matches) = self.by_stem.get(&ident) {
                        if matches.len() <= 3 {
                            for m in matches {
                                if !found.contains(m) {
                                    found.push(m.clone());
                                }
                            }
                        }
                    }
                }
            }
            found.retain(|f| !is_protected_rel_path(f));
            found.truncate(10);
            found
        }

        fn verify_cmd_for_script(script_rel: &str) -> Vec<String> {
            if script_rel.ends_with(".py") {
                vec![
                    "python3".to_string(),
                    "-m".to_string(),
                    "py_compile".to_string(),
                    script_rel.to_string(),
                ]
            } else if script_rel.ends_with(".sh") {
                vec![
                    "bash".to_string(),
                    "-n".to_string(),
                    script_rel.to_string(),
                ]
            } else {
                Vec::new()
            }
        }

        fn derive_verify_cmd(&self, write_files: &[String], text_blob: &str) -> Vec<String> {
            // 1. Check Engine 3 (failure-close-oracle checker + subject)
            for fid in Self::extract_f_ids(text_blob) {
                if let Some(pred) = self.f_predicates_by_id.get(&fid) {
                    let mut cmd = vec!["python3".to_string(), pred.checker.clone()];
                    if !pred.subject.is_empty() {
                        cmd.push("--subject".to_string());
                        cmd.push(pred.subject.clone());
                    }
                    return cmd;
                }
            }
            // 2. Check Engine 2 (task_generation_plan close_predicate)
            for art in Self::extract_artifact_paths(text_blob) {
                if let Some((_, vc)) = self.task_gen_targets_by_key.get(&art) {
                    if !vc.is_empty() {
                        return vc.clone();
                    }
                }
            }
            // 3. Direct test files in write_files
            let py_tests: Vec<String> = write_files
                .iter()
                .filter(|f| {
                    f.ends_with(".py")
                        && (f.contains("tests/")
                            || Path::new(f.as_str())
                                .file_name()
                                .map(|n| n.to_string_lossy().starts_with("test_"))
                                .unwrap_or(false))
                        && self.all_files.contains(*f)
                })
                .take(4)
                .cloned()
                .collect();
            if !py_tests.is_empty() {
                let mut cmd = vec!["pytest".to_string(), "-q".to_string()];
                cmd.extend(py_tests);
                return cmd;
            }
            // 4. Matching pytest file by stem
            for wf in write_files {
                let stem = Path::new(wf.as_str())
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                let key = stem.trim_start_matches("test_");
                if let Some(t_matches) = self.tests_by_key.get(key) {
                    if let Some(first_test) = t_matches.first() {
                        return vec![
                            "pytest".to_string(),
                            "-q".to_string(),
                            first_test.clone(),
                        ];
                    }
                }
            }
            // 5. Rust / Python / Shell / TypeScript / Markdown deterministic checks
            if let Some(rs_file) = write_files
                .iter()
                .find(|f| f.starts_with("crates/") || f.ends_with(".rs"))
            {
                let mut cur = Path::new(rs_file.as_str()).parent();
                while let Some(dir) = cur {
                    if !dir.as_os_str().is_empty() && self.repo_root.join(dir).join("Cargo.toml").is_file() {
                        let manifest_rel = dir.join("Cargo.toml").to_string_lossy().to_string();
                        return vec![
                            "cargo".to_string(),
                            "test".to_string(),
                            "--manifest-path".to_string(),
                            manifest_rel,
                        ];
                    }
                    cur = dir.parent();
                }
                if self.repo_root.join("crates/incierge-kernel/Cargo.toml").is_file() {
                    return vec![
                        "cargo".to_string(),
                        "test".to_string(),
                        "--manifest-path".to_string(),
                        "crates/incierge-kernel/Cargo.toml".to_string(),
                    ];
                }
                if self.repo_root.join("Cargo.toml").is_file() {
                    return vec!["cargo".to_string(), "test".to_string()];
                }
            }
            let py_files: Vec<String> = write_files
                .iter()
                .filter(|f| f.ends_with(".py") && self.all_files.contains(*f))
                .take(6)
                .cloned()
                .collect();
            if !py_files.is_empty() {
                let mut cmd = vec![
                    "python3".to_string(),
                    "-m".to_string(),
                    "py_compile".to_string(),
                ];
                cmd.extend(py_files);
                return cmd;
            }
            let sh_files: Vec<String> = write_files
                .iter()
                .filter(|f| f.ends_with(".sh") && self.all_files.contains(*f))
                .take(4)
                .cloned()
                .collect();
            if !sh_files.is_empty() {
                let mut cmd = vec!["bash".to_string(), "-n".to_string()];
                cmd.extend(sh_files);
                return cmd;
            }
            if write_files.iter().any(|f| f.starts_with("unk0/")) {
                return vec![
                    "npm".to_string(),
                    "--prefix".to_string(),
                    "unk0".to_string(),
                    "test".to_string(),
                ];
            }
            if let Some(first) = write_files.first() {
                return vec!["test".to_string(), "-e".to_string(), first.clone()];
            }
            Vec::new()
        }

        fn resolve_files_and_verify_cmd(
            &self,
            existing_write_files: &[String],
            existing_verify_cmd: &[String],
            text_blob: &str,
            defect_class: Option<&str>,
            reason_code: Option<&str>,
        ) -> (Vec<String>, Vec<String>) {
            let mut wf: Vec<String> = existing_write_files
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !is_protected_rel_path(s))
                .collect();

            // Engine 1: if write_files only contains an E2E test file (`tests/e2e/test_*.py`),
            // expand it with the implementation targets imported/referenced by that E2E test.
            if wf.len() == 1
                && wf[0].starts_with("tests/e2e/")
                && wf[0].ends_with(".py")
                && self.repo_root.join(&wf[0]).is_file()
            {
                let e2e_rel = wf[0].clone();
                let resolved = resolve_e2e_test_implementation_targets(
                    &self.repo_root,
                    &self.repo_root.join(&e2e_rel),
                    &e2e_rel,
                );
                for r in resolved {
                    if !wf.contains(&r) {
                        wf.push(r);
                    }
                }
            }

            // Direct + Engine 2 (_writer_index & task_generation_plan) extraction from text_blob
            if wf.is_empty() {
                wf = self.extract_files_from_text(text_blob);
            }

            // Cross-reference linked T-NNN tasks in tasks.jsonl
            if wf.is_empty() {
                for tid in Self::extract_t_ids(text_blob) {
                    if let Some(linked_wf) = self.task_files_by_id.get(&tid) {
                        for f in linked_wf {
                            if !wf.contains(f) {
                                wf.push(f.clone());
                            }
                        }
                    }
                }
            }

            // Engine 3: failure-close-oracle (F-ID lookup + token overlap on failure_close_predicates.yaml)
            if wf.is_empty() {
                for fid in Self::extract_f_ids(text_blob) {
                    if let Some(pred) = self.f_predicates_by_id.get(&fid) {
                        let sub_blob =
                            format!("{} {} {}", pred.checker, pred.subject, pred.note);
                        for f in self.extract_files_from_text(&sub_blob) {
                            if !wf.contains(&f) {
                                wf.push(f);
                            }
                        }
                    }
                }
            }

            // Engine 5b: recurring defect_class / reason_code -> docs/ledger_segments/failure/*.jsonl
            if wf.is_empty() {
                let mut tags = Vec::new();
                if let Some(dc) = defect_class {
                    tags.push(dc.to_string());
                }
                if let Some(rc) = reason_code {
                    tags.push(rc.to_string());
                }
                for tag in tags {
                    if let Some(blobs) = self.failure_tag_texts.get(&tag) {
                        let combined = blobs.join("\n");
                        for f in self.extract_files_from_text(&combined) {
                            if !wf.contains(&f) {
                                wf.push(f);
                            }
                        }
                        if wf.is_empty() {
                            for fid in Self::extract_f_ids(&combined) {
                                if let Some(pred) = self.f_predicates_by_id.get(&fid) {
                                    let sub_blob = format!(
                                        "{} {} {}",
                                        pred.checker, pred.subject, pred.note
                                    );
                                    for f in self.extract_files_from_text(&sub_blob) {
                                        if !wf.contains(&f) {
                                            wf.push(f);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Engine 3 fallback: lexical match over failure_close_predicates.yaml notes/subjects
            if wf.is_empty() && !self.is_temp_repo {
                let idents = Self::extract_identifiers(text_blob);
                if !idents.is_empty() {
                    let mut scored: Vec<(usize, &FailureClosePredicateEntry)> = Vec::new();
                    for pred in &self.f_predicates_all {
                        if pred.project != self.project && self.project != "incierge" {
                            continue;
                        }
                        let hay =
                            format!("{} {} {}", pred.checker, pred.subject, pred.note).to_lowercase();
                        let hits = idents.iter().filter(|id| hay.contains(id.as_str())).count();
                        if hits >= 2 {
                            scored.push((hits, pred));
                        }
                    }
                    scored.sort_by(|a, b| b.0.cmp(&a.0));
                    for (_, pred) in scored.into_iter().take(3) {
                        let sub_blob =
                            format!("{} {} {}", pred.checker, pred.subject, pred.note);
                        for f in self.extract_files_from_text(&sub_blob) {
                            if !wf.contains(&f) {
                                wf.push(f);
                            }
                        }
                    }
                }
            }

            if wf.is_empty() && !self.unk0_units.is_empty() {
                // 5a-1: Direct match on refluxed defect_class / reason_code or item_id
                for u in self.unk0_units.iter().rev() {
                    if u.write_files.is_empty() {
                        continue;
                    }
                    let dc_match = match (&u.defect_class, defect_class, reason_code) {
                        (Some(udc), Some(dc), _) if udc.eq_ignore_ascii_case(dc) => true,
                        (Some(udc), _, Some(rc)) if udc.eq_ignore_ascii_case(rc) => true,
                        (Some(udc), _, _)
                            if udc.len() >= 6
                                && text_blob.to_lowercase().contains(&udc.to_lowercase()) =>
                        {
                            true
                        }
                        _ => false,
                    };
                    let id_match = u
                        .item_id
                        .as_ref()
                        .map(|uid| !uid.is_empty() && text_blob.contains(uid.as_str()))
                        .unwrap_or(false);
                    if dc_match || id_match {
                        for f in &u.write_files {
                            if !is_protected_rel_path(f) && !wf.contains(f) {
                                wf.push(f.clone());
                            }
                        }
                        if !wf.is_empty() {
                            break;
                        }
                    }
                }

                if wf.is_empty() {
                    let idents = Self::extract_identifiers(text_blob);
                    if !idents.is_empty() {
                        let mut scored_units: Vec<(usize, usize)> = Vec::new();
                        for (idx, u) in self.unk0_units.iter().enumerate() {
                            let hits = idents
                                .iter()
                                .filter(|id| u.text_lower.contains(id.as_str()))
                                .count();
                            let min_hits = if !u.write_files.is_empty() { 2 } else { 2 };
                            if hits >= min_hits {
                                scored_units.push((hits, idx));
                            }
                        }
                        scored_units.sort_by(|a, b| b.0.cmp(&a.0));
                        for (_, idx) in scored_units.into_iter().take(5) {
                            let u = &self.unk0_units[idx];
                            for f in &u.write_files {
                                if !is_protected_rel_path(f) && !wf.contains(f) {
                                    wf.push(f.clone());
                                }
                            }
                            if !u.source_rel.is_empty()
                                && !is_protected_rel_path(&u.source_rel)
                                && !wf.contains(&u.source_rel)
                            {
                                wf.push(u.source_rel.clone());
                            }
                            for f in self.extract_files_from_text(&u.text_lower) {
                                if !wf.contains(&f) {
                                    wf.push(f);
                                }
                            }
                            if wf.len() >= 6 {
                                break;
                            }
                        }
                    }
                }
            }

            // Stem-token fallback over repo files (only when non-temp repo or exact underscore identifier)
            if wf.is_empty() && !self.is_temp_repo {
                let idents = Self::extract_identifiers(text_blob);
                if !idents.is_empty() {
                    let mut file_scores: Vec<(usize, &String)> = Vec::new();
                    for f in &self.all_files {
                        let f_low = f.to_lowercase();
                        let hits = idents.iter().filter(|id| f_low.contains(id.as_str())).count();
                        if hits >= 2 {
                            file_scores.push((hits, f));
                        }
                    }
                    file_scores.sort_by(|a, b| b.0.cmp(&a.0));
                    for (_, f) in file_scores.into_iter().take(4) {
                        if !wf.contains(f) {
                            wf.push(f.clone());
                        }
                    }
                }
            }

            wf.truncate(10);
            let vc = if !existing_verify_cmd.is_empty() {
                existing_verify_cmd.to_vec()
            } else {
                self.derive_verify_cmd(&wf, text_blob)
            };
            (wf, vc)
        }
    }

    fn extract_repo_candidate_files_from_issue(repo_root: &Path, text: &str) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let protected = [
            "claude.md",
            "agents.md",
            "ownership.md",
            "disposition.md",
            "architecture.md",
            "manifest.yaml",
            "dockerfile",
            "docs/tasks.jsonl",
            "data/tasks.jsonl",
            "docs/failure_log.jsonl",
            "data/failure_log.jsonl",
            "docs/decision_log.jsonl",
        ];
        for raw_tok in text.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>'
                )
        }) {
            let base = raw_tok
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("./")
                .trim_end_matches('.');
            if base.is_empty()
                || base.starts_with('/')
                || base.contains("..")
                || (!base.contains('/') && !base.contains('.'))
            {
                continue;
            }
            let lower = base.to_lowercase();
            if protected.contains(&lower.as_str())
                || lower.starts_with("policy/")
                || lower.starts_with("ops/meta/")
                || lower.starts_with("adr/")
                || lower == "records/hook_integrity_baseline.json"
            {
                continue;
            }
            let full = repo_root.join(base);
            let has_code_ext = [
                ".rs", ".py", ".ts", ".tsx", ".js", ".go", ".sh", ".toml", ".yaml", ".yml",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext));
            if full.is_file()
                || (base.starts_with("scripts/tests/") || base.starts_with("tests/"))
                    && full.parent().map(|p| p.is_dir()).unwrap_or(false)
                || (base.contains('/')
                    && has_code_ext
                    && full
                        .parent()
                        .map(|p| p != repo_root && p.is_dir())
                        .unwrap_or(false))
            {
                let s = base.to_string();
                if !found.contains(&s) {
                    found.push(s);
                }
            } else if full.is_dir() && full != repo_root {
                for entry_rel in [
                    "src/lib.rs",
                    "src/main.rs",
                    "__init__.py",
                    "Cargo.toml",
                    "pyproject.toml",
                ] {
                    if full.join(entry_rel).is_file() {
                        let cand = format!("{}/{}", base.trim_end_matches('/'), entry_rel);
                        if !is_protected_rel_path(&cand) && !found.contains(&cand) {
                            found.push(cand);
                        }
                    }
                }
            }
        }
        found.truncate(15);
        found
    }

    pub fn sync_github_issues_with_tasks(
        _repo_root: &Path,
        project: &str,
        _tasks_path: &Path,
        _force: bool,
    ) -> Result<Value, ActionableRefusal> {
        Ok(json!({
            "ok": true,
            "project": project,
            "retired": "D-0001 / #344 addendum 5: GitHub issues are mirrors of conditions (one per condition); nothing is imported into tasks.jsonl and no task is closed by issue state",
            "closed_stale_tasks": [],
            "imported_issues": [],
        }))
    }

    /// Civil date (UTC, `YYYY-MM-DD`) of the current instant, without a calendar dependency.
    pub fn utc_today() -> String {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        civil_from_days(secs.div_euclid(86_400))
    }

    pub fn civil_from_days(z: i64) -> String {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!("{:04}-{:02}-{:02}", y, m, d)
    }

    fn norm_side(v: Option<&Value>) -> String {
        match v.and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
            Some(s) if s == "world" || s == "external" => "world".to_string(),
            _ => "self".to_string(),
        }
    }

    fn norm_risk(v: Option<&Value>) -> String {
        match v.and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
            Some(s) if s == "high" || s == "critical" || s == "h" => "High".to_string(),
            _ => "Low".to_string(),
        }
    }

    fn norm_due(v: Option<&Value>) -> Option<String> {
        let s = v.and_then(Value::as_str)?.trim().to_string();
        if s.len() >= 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' {
            Some(s[..10].to_string())
        } else {
            None
        }
    }

    fn str_list(v: Option<&Value>) -> Vec<String> {
        v.and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[derive(Debug, Clone)]
    struct Condition {
        id: String,
        title: String,
        description: String,
        side: String,
        risk: String,
        due: Option<String>,
        basis: Vec<String>,
        depends_on: Vec<String>,
        probe_cmd: Vec<String>,
        write_files: Vec<String>,
        /// `Some((satisfied, observation))` for evidence criteria (`criteria` map of the contract).
        evidence: Option<(bool, String)>,
        source: String,
        /// Goal-loop experiments are unmet by definition while active.
        unmet_by_definition: bool,
        kind: String,
    }

    fn norm_kind(v: Option<&Value>) -> String {
        match v.and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) {
            Some(ref k) if k == "fix" => "fix".to_string(),
            _ => "feature".to_string(),
        }
    }

    pub const OPERATION_RECIPE: &str = "dogfood.yaml";

    pub const LANE_OPERATING_FILES: [&str; 4] = [".gitleaks.toml", ".gitleaksignore", OPERATION_RECIPE, "use_site.json"];

    pub fn is_test_path(p: &str) -> bool {
        let p = p.trim().trim_start_matches("./").to_ascii_lowercase();
        let mut parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
        let name = match parts.pop() {
            Some(n) => n,
            None => return false,
        };
        if parts.iter().any(|d| matches!(*d, "tests" | "test" | "__tests__" | "benches" | "examples")) {
            return true;
        }
        if name == "conftest.py" || (name.starts_with("test_") && name.ends_with(".py")) {
            return true;
        }
        if ["_test.py", "_test.rs", "_test.go"].iter().any(|s| name.ends_with(s) && name.len() > s.len()) {
            return true;
        }
        [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"].iter().any(|ext| {
            name.strip_suffix(ext)
                .map(|stem| [".test", ".spec"].iter().any(|m| stem.len() > m.len() && stem.ends_with(m)))
                .unwrap_or(false)
        })
    }

    pub fn is_non_runtime_path(p: &str) -> bool {
        if is_test_path(p) {
            return true;
        }
        let p = p.trim().trim_start_matches("./").to_ascii_lowercase();
        ["docs/", "tests/", "test/", ".github/"].iter().any(|d| p.starts_with(d))
            || [".md", ".rst", ".adoc"].iter().any(|s| p.ends_with(s))
            || LANE_OPERATING_FILES.iter().any(|f| p == *f)
            || ["dogfood.d/", "use_site.d/"].iter().any(|d| p.starts_with(d))
    }

    pub fn effective_close_kind(kind: &str, write_files: &[String], recipe_on_main: bool) -> String {
        close_kind_for(kind, write_files, recipe_on_main, true)
    }

    pub fn close_kind_for(kind: &str, write_files: &[String], recipe_on_main: bool, operable: bool) -> String {
        if kind == "fix"
            && operable
            && recipe_on_main
            && write_files.iter().any(|f| !f.trim().is_empty() && !is_non_runtime_path(f))
        {
            "feature".to_string()
        } else {
            kind.to_string()
        }
    }

    /// Normalize one JSON condition (contract `predicates` / `done_criteria` / `conditions` entry or a
    /// `conditions.jsonl` row) into the condition layer. `attrs` carries attributes for `criteria`-map
    /// entries (`condition_attributes[key]`), whose evidence spec may not hold extra keys.
    fn condition_from_value(
        pred: &Value,
        attrs: Option<&Value>,
        default_id: String,
        source: &str,
    ) -> Condition {
        let a = attrs.unwrap_or(&Value::Null);
        let pick = |key: &str| -> Option<&Value> { a.get(key).or_else(|| pred.get(key)) };
        let id = pred
            .get("id")
            .or_else(|| pred.get("condition_id"))
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .unwrap_or(default_id);
        let title = pred
            .get("title")
            .or_else(|| pred.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("Outcome contract criterion")
            .to_string();
        let description = pick("description")
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .unwrap_or_default();
        let probe_cmd: Vec<String> = pick("e2e_probe_cmd")
            .or_else(|| pick("verify_cmd"))
            .and_then(|v| v.as_array())
            .filter(|arr| arr.iter().all(|x| x.as_str().is_some()))
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let mut write_files = str_list(pick("write_files"));
        if write_files.is_empty() {
            write_files = str_list(pred.get("files"));
        }
        if write_files.is_empty() {
            write_files = str_list(pred.get("subjects"));
        }
        let evidence = match (pred.get("satisfied"), pred.get("evidence_observation")) {
            (Some(Value::Bool(b)), Some(obs)) => Some((*b, obs.to_string())),
            _ => None,
        };
        Condition {
            id,
            title,
            description,
            side: norm_side(pick("side")),
            risk: norm_risk(pick("risk")),
            due: norm_due(pick("due")),
            basis: str_list(pick("basis")),
            depends_on: str_list(pick("depends_on")),
            probe_cmd,
            write_files,
            evidence,
            source: source.to_string(),
            unmet_by_definition: false,
            kind: norm_kind(pick("kind")),
        }
    }

    /// Latest row per id of the lane's condition ledger (`docs/outcome_contracts/conditions.jsonl`),
    /// skipping rows whose latest status is `retired`. Malformed lines are a refusal, never 0 rows.
    fn read_condition_ledger(path: &Path) -> Result<Vec<Value>, ActionableRefusal> {
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!("conditions ledger unreadable: {}: {}", path.display(), e),
                "Repair docs/outcome_contracts/conditions.jsonl before diff-compute.".to_string(),
            )
        })?;
        let mut latest: BTreeMap<String, Value> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for (n, line) in raw.lines().enumerate() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let v: Value = serde_json::from_str(line).map_err(|e| {
                ActionableRefusal::new(
                    RefusalCode::ScopeViolation,
                    format!("conditions ledger unmeasurable: line {} of {}: {}", n + 1, path.display(), e),
                    "Repair docs/outcome_contracts/conditions.jsonl before diff-compute.".to_string(),
                )
            })?;
            let id = v
                .get("id")
                .or_else(|| v.get("condition_id"))
                .and_then(Value::as_str)
                .map(|s| s.to_string());
            let id = match id {
                Some(i) if !i.trim().is_empty() => i,
                _ => {
                    return Err(ActionableRefusal::new(
                        RefusalCode::ScopeViolation,
                        format!("conditions ledger unmeasurable: line {} of {} has no id", n + 1, path.display()),
                        "Every condition row needs an id.".to_string(),
                    ))
                }
            };
            if !latest.contains_key(&id) {
                order.push(id.clone());
            }
            latest.insert(id, v);
        }
        Ok(order
            .into_iter()
            .filter_map(|id| latest.remove(&id))
            .filter(|v| {
                !matches!(
                    v.get("status").and_then(Value::as_str).map(|s| s.to_ascii_lowercase()).as_deref(),
                    Some("retired") | Some("closed") | Some("cancelled") | Some("canceled")
                )
            })
            .collect())
    }

    pub(crate) fn probe_timeout() -> std::time::Duration {
        let s = std::env::var("INCIERGE_PROBE_TIMEOUT_S")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(120);
        std::time::Duration::from_secs(s)
    }

    fn run_probe(probe_cmd: &[String], repo_root: &Path) -> (String, String) {
        run_probe_within(probe_cmd, repo_root, probe_timeout())
    }

    pub(crate) const PROBE_ISOLATION_UNAVAILABLE: &str = "probe_isolation_unavailable";
    pub(crate) const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct ProbeIsolation {
        pub(crate) profile: PathBuf,
        pub(crate) home: PathBuf,
        pub(crate) tmpdir: PathBuf,
    }

    /// The isolation the caller declared, read through `var` (the process environment in production).
    pub(crate) fn probe_isolation_declared(var: &dyn Fn(&str) -> Option<String>) -> Result<Option<ProbeIsolation>, String> {
        let mode = var("INCIERGE_PROBE_ISOLATION").unwrap_or_default();
        let mode = mode.trim();
        if mode.is_empty() {
            return Ok(None);
        }
        if mode != "seatbelt" {
            let why = var("INCIERGE_PROBE_ISOLATION_WHY").unwrap_or_default();
            return Err(format!("isolation declared {}{}", mode, if why.is_empty() { String::new() } else { format!(": {}", why) }));
        }
        let path_of = |k: &str| -> Result<PathBuf, String> {
            let v = var(k).unwrap_or_default();
            if v.trim().is_empty() {
                return Err(format!("{} is not set", k));
            }
            Ok(PathBuf::from(v.trim()))
        };
        let iso = ProbeIsolation {
            profile: path_of("INCIERGE_PROBE_SANDBOX_PROFILE")?,
            home: path_of("INCIERGE_PROBE_HOME")?,
            tmpdir: path_of("INCIERGE_PROBE_TMPDIR")?,
        };
        if !iso.profile.is_file() {
            return Err(format!("sandbox profile {} is not a file", iso.profile.display()));
        }
        for d in [&iso.home, &iso.tmpdir] {
            if !d.is_dir() {
                return Err(format!("{} is not a directory", d.display()));
            }
        }
        Ok(Some(iso))
    }

    /// Whether `sandbox_exec` applies `profile` here (`sandbox-exec -f <profile> /usr/bin/true` exits 0), measured once
    /// per (sandbox-exec, profile) in this process: inside another Seatbelt sandbox_apply is refused (EPERM, rc 71).
    pub(crate) fn sandbox_applies(sandbox_exec: &Path, profile: &Path) -> Result<(), String> {
        use std::sync::{Mutex, OnceLock};
        static SEEN: OnceLock<Mutex<BTreeMap<(PathBuf, PathBuf), Result<(), String>>>> = OnceLock::new();
        let key = (sandbox_exec.to_path_buf(), profile.to_path_buf());
        if let Some(done) = SEEN.get_or_init(|| Mutex::new(BTreeMap::new())).lock().ok().and_then(|m| m.get(&key).cloned()) {
            return done;
        }
        let got = if !sandbox_exec.exists() {
            Err(format!("{} is not present (no Seatbelt on this OS)", sandbox_exec.display()))
        } else {
            match std::process::Command::new(sandbox_exec)
                .arg("-f")
                .arg(profile)
                .arg("/usr/bin/true")
                .stdin(std::process::Stdio::null())
                .output()
            {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => Err(format!(
                    "sandbox_apply refused (rc {}): {}",
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect::<String>()
                )),
                Err(e) => Err(format!("{} could not be run: {}", sandbox_exec.display(), e)),
            }
        };
        if let Ok(mut m) = SEEN.get_or_init(|| Mutex::new(BTreeMap::new())).lock() {
            m.insert(key, got.clone());
        }
        got
    }

    /// The probe's command: as declared without isolation, or wrapped in `<sandbox_exec> -f <profile>` with the
    /// isolation's HOME and TMPDIR.
    pub(crate) fn probe_command(probe_cmd: &[String], repo_root: &Path, iso: Option<&ProbeIsolation>,
                                sandbox_exec: &Path) -> std::process::Command {
        let mut cmd = match iso {
            Some(i) => {
                let mut c = std::process::Command::new(sandbox_exec);
                c.arg("-f").arg(&i.profile).args(probe_cmd).env("HOME", &i.home).env("TMPDIR", &i.tmpdir);
                c
            }
            None => {
                let mut c = std::process::Command::new(&probe_cmd[0]);
                c.args(&probe_cmd[1..]);
                c
            }
        };
        cmd.current_dir(repo_root).env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    pub(crate) fn run_probe_within(probe_cmd: &[String], repo_root: &Path, limit: std::time::Duration) -> (String, String) {
        let declared = probe_isolation_declared(&|k: &str| std::env::var(k).ok());
        run_probe_isolated(probe_cmd, repo_root, limit, declared, Path::new(SANDBOX_EXEC))
    }

    pub(crate) fn run_probe_isolated(
        probe_cmd: &[String],
        repo_root: &Path,
        limit: std::time::Duration,
        declared: Result<Option<ProbeIsolation>, String>,
        sandbox_exec: &Path,
    ) -> (String, String) {
        use std::io::Read;
        use std::process::Stdio;
        let iso = match declared {
            Ok(Some(i)) => match sandbox_applies(sandbox_exec, &i.profile) {
                Ok(()) => Some(i),
                Err(why) => return ("unmeasurable".to_string(), format!("{}: {}", PROBE_ISOLATION_UNAVAILABLE, why)),
            },
            Ok(None) => None,
            Err(why) => return ("unmeasurable".to_string(), format!("{}: {}", PROBE_ISOLATION_UNAVAILABLE, why)),
        };
        let mut probe = probe_command(probe_cmd, repo_root, iso.as_ref(), sandbox_exec);
        let mut child = match crate::sys::own_process_group(probe.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()))
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return ("unmeasurable".to_string(), format!("e2e_probe error: {}", e)),
        };
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut stdout = child.stdout.take();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(out) = stdout.as_mut() {
                let _ = out.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        let started = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if started.elapsed() >= limit => {
                    // the probe's group goes with it (pytest workers, a server it started)
                    crate::sys::kill_process_group(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(e) => return ("unmeasurable".to_string(), format!("e2e_probe wait error: {}", e)),
            }
        };
        // a grandchild that left the group may hold the pipe: the output is waited for briefly, never forever
        let raw = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or_default();
        let status = match status {
            Some(st) => st,
            None => {
                return (
                    "unmeasurable".to_string(),
                    format!("e2e_probe timed out after {} s (INCIERGE_PROBE_TIMEOUT_S)", limit.as_secs()),
                )
            }
        };
        let rc = status.code().unwrap_or(1);
        let tail: String = String::from_utf8_lossy(&raw)
            .lines()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" | ");
        let tail: String = tail.chars().take(300).collect();
        let state = match rc {
            0 => "satisfied",
            3 => "human_wait",
            _ => "unmet",
        };
        (state.to_string(), format!("e2e_probe rc={}{}", rc, if tail.is_empty() { String::new() } else { format!(" {}", tail) }))
    }

    pub(crate) fn probe_budget() -> std::time::Duration {
        let s = std::env::var("INCIERGE_DIFF_PROBE_BUDGET_S")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(420);
        std::time::Duration::from_secs(s)
    }

    pub(crate) const BUDGET_SPENT: &str = "probe budget of this diff-compute run spent — measured next run";

    pub fn compute_agentic_native_diff(
        repo_root: &Path,
        project: &str,
        contract_path: Option<&Path>,
        mahoraga_queue_path: Option<&Path>,
        run_e2e_probes: bool,
    ) -> Result<DiffComputeReport, ActionableRefusal> {
        compute_agentic_native_diff_at(repo_root, project, contract_path, mahoraga_queue_path, run_e2e_probes, None)
    }

    pub fn compute_agentic_native_diff_at(
        repo_root: &Path,
        project: &str,
        contract_path: Option<&Path>,
        mahoraga_queue_path: Option<&Path>,
        run_e2e_probes: bool,
        probe_root: Option<&Path>,
    ) -> Result<DiffComputeReport, ActionableRefusal> {
        compute_agentic_native_diff_cached(repo_root, project, contract_path, mahoraga_queue_path, run_e2e_probes, probe_root, None)
    }

    pub fn compute_agentic_native_diff_cached(
        repo_root: &Path,
        project: &str,
        contract_path: Option<&Path>,
        mahoraga_queue_path: Option<&Path>,
        run_e2e_probes: bool,
        probe_root: Option<&Path>,
        probe_cache: Option<&ProbeCacheSpec>,
    ) -> Result<DiffComputeReport, ActionableRefusal> {
        let is_default_project_mode = contract_path.is_none() && mahoraga_queue_path.is_none();
        let eff_repo = if is_default_project_mode {
            // A fixture repo (tmp) is never swapped for a live checkout outside the fixture tree: a test that passes
            // only `--repo-root <tmp>` for a product lane measures the fixture, not the live lane (dynamic discovery
            // under a relocated HOME still resolves inside the fixture tree).
            let r = resolve_project_repo_root(project, repo_root);
            let r = if is_temp_or_fixture_repo(repo_root) && !is_temp_or_fixture_repo(&r) {
                repo_root.to_path_buf()
            } else {
                r
            };
            ensure_project_upstream_bootstrapped(&r, project);
            r
        } else {
            repo_root.to_path_buf()
        };
        let repo_root = eff_repo.as_path();
        let probe_dir: &Path = probe_root.unwrap_or(repo_root);
        let default_contract = resolve_project_data_file(
            repo_root,
            project,
            "outcome_contracts/active.json",
            "outcome_contract.json",
        );
        let c_path = contract_path.unwrap_or(&default_contract);
        let default_queue = resolve_project_data_file(
            repo_root,
            project,
            "mahoraga_route_queue.jsonl",
            "mahoraga_route_queue.jsonl",
        );
        let q_path = mahoraga_queue_path.unwrap_or(&default_queue);
        // The condition ledger lives next to the contract (fixture mode) or at the lane's data file.
        let ledger_path = if contract_path.is_some() {
            c_path
                .parent()
                .map(|p| p.join("conditions.jsonl"))
                .unwrap_or_else(|| PathBuf::from("conditions.jsonl"))
        } else {
            resolve_project_data_file(
                repo_root,
                project,
                "outcome_contracts/conditions.jsonl",
                "conditions.jsonl",
            )
        };

        let observations_path = if contract_path.is_some() {
            c_path
                .parent()
                .map(|p| p.join("observations.jsonl"))
                .unwrap_or_else(|| PathBuf::from("observations.jsonl"))
        } else {
            resolve_project_data_file(repo_root, project, "observations.jsonl", "observations.jsonl")
        };

        if contract_path.is_some() && !c_path.is_file() {
            return Err(ActionableRefusal::new(RefusalCode::ScopeViolation,
                format!("outcome contract unreadable: {}", c_path.display()),
                "Provide a readable outcome contract.".to_string()));
        }
        if !c_path.exists() && !ledger_path.exists() && !q_path.exists() {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "unmeasurable (zero results are never read as success): diff-compute found no outcome contract ({}), conditions ledger ({}), or recurring-defect queue ({})",
                    c_path.display(),
                    ledger_path.display(),
                    q_path.display()
                ),
                "Provide `--contract-file` or `--mahoraga-queue`, or write docs/outcome_contracts/conditions.jsonl.".to_string(),
            ));
        }

        let tasks_receipt_path =
            resolve_project_data_file(repo_root, project, "tasks.jsonl", "tasks.jsonl");
        let resolver = UpstreamDeterministicResolver::build(repo_root, project, &tasks_receipt_path);

        let mut conditions: Vec<Condition> = Vec::new();
        let mut overdue_ratio_cap_permille: u64 = 50;

        // 1. the outcome contract
        if c_path.exists() {
            let invalid = |detail: String| ActionableRefusal::new(RefusalCode::ScopeViolation,
                format!("outcome contract unmeasurable: {}", detail),
                "Repair the outcome contract before diff-compute.".to_string());
            let raw = fs::read_to_string(c_path).map_err(|e| invalid(e.to_string()))?;
            let contract_val = canonical_outcome_value(repo_root, project, &raw, true);
            if !contract_val.is_object() {
                return Err(invalid("contract is not an object".to_string()));
            }
            let collections = ["predicates", "done_criteria", "criteria"]
                .iter()
                .filter(|key| contract_val.get(**key).is_some())
                .count();
            let has_typed = contract_val.get("conditions").map(|v| v.is_array()).unwrap_or(false);
            // A second alias must not silently hide outstanding criteria.
            if collections > 1 || (collections == 0 && !has_typed) {
                return Err(invalid("exactly one predicate collection required".to_string()));
            }
            if contract_val.get("project").is_some()
                && contract_val.get("project").and_then(Value::as_str) != Some(project) {
                return Err(invalid("contract project mismatch".to_string()));
            }
            if let Some(cap) = contract_val
                .get("health")
                .and_then(|h| h.get("overdue_ratio_cap"))
                .and_then(Value::as_f64)
            {
                if cap.is_finite() && cap >= 0.0 && cap <= 1.0 {
                    overdue_ratio_cap_permille = (cap * 1000.0).round() as u64;
                }
            }
            let attrs_map = contract_val.get("condition_attributes").cloned().unwrap_or(Value::Null);
            let mut n_contract = 0usize;
            if let Some(preds) = contract_val
                .get("predicates")
                .or_else(|| contract_val.get("done_criteria"))
                .and_then(|v| v.as_array())
            {
                for (idx, pred) in preds.iter().enumerate() {
                    conditions.push(condition_from_value(pred, None, format!("OC-{:02}", idx + 1), "predicates"));
                    n_contract += 1;
                }
            } else if let Some(crit_map) = contract_val.get("criteria").and_then(|v| v.as_object()) {
                for (k, v) in crit_map {
                    let subjects = v.get("subjects").cloned().unwrap_or_else(|| json!([]));
                    let producer = v.get("producer").and_then(|x| x.as_str()).unwrap_or("outcome-contract");
                    let observation = observe_outcome_evidence(repo_root, project, v);
                    let is_sat = observation.get("state").and_then(Value::as_str) == Some("satisfied");
                    let attrs = attrs_map.get(k);
                    let derived_probe_cmd: Option<Value> = if v.get("e2e_probe_cmd").is_some() {
                        v.get("e2e_probe_cmd").cloned()
                    } else if attrs.and_then(|a| a.get("e2e_probe_cmd")).is_some() {
                        attrs.and_then(|a| a.get("e2e_probe_cmd")).cloned()
                    } else if run_e2e_probes {
                        let test_subjects: Vec<String> = subjects
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str())
                                    .filter(|s| {
                                        (s.starts_with("scripts/tests/") || s.starts_with("tests/"))
                                            && s.ends_with(".py")
                                            && repo_root.join(s).is_file()
                                    })
                                    .map(|s| s.to_string())
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !test_subjects.is_empty() {
                            let mut cmd = vec!["python3".to_string(), "-m".to_string(), "pytest".to_string(), "-q".to_string()];
                            cmd.extend(test_subjects);
                            Some(json!(cmd))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let pred = json!({
                        "id": format!("OC-{}", k),
                        "title": format!("Outcome criterion '{}' ({})", k, producer),
                        "write_files": subjects,
                        "satisfied": is_sat,
                        "evidence_observation": observation,
                        "e2e_probe_cmd": derived_probe_cmd,
                    });
                    conditions.push(condition_from_value(&pred, attrs, format!("OC-{}", k), "criteria"));
                    n_contract += 1;
                }
            }
            if let Some(typed) = contract_val.get("conditions").and_then(|v| v.as_array()) {
                for (idx, pred) in typed.iter().enumerate() {
                    if matches!(
                        pred.get("status").and_then(Value::as_str).map(|s| s.to_ascii_lowercase()).as_deref(),
                        Some("retired") | Some("closed")
                    ) {
                        continue;
                    }
                    conditions.push(condition_from_value(pred, None, format!("OC-C-{:02}", idx + 1), "conditions"));
                    n_contract += 1;
                }
            }
            if n_contract == 0 {
                return Err(invalid("missing or empty predicates".to_string()));
            }
        }

        // 2. the lane's condition ledger (append-only, latest row per id)
        for row in read_condition_ledger(&ledger_path)? {
            let id = row.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if conditions.iter().any(|c| c.id == id) {
                // the ledger row refines a contract condition of the same id
                conditions.retain(|c| c.id != id);
            }
            conditions.push(condition_from_value(&row, None, id, "conditions_ledger"));
        }

        // 3. goal-loop adopted experiments (`scripts/goal_candidates.py`): self-side lines
        let mut exp_dirs = vec![repo_root.join("docs/outcome_contracts/experiments")];
        if let Some(p) = c_path.parent() {
            let alt = p.join("experiments");
            if !exp_dirs.contains(&alt) {
                exp_dirs.push(alt);
            }
        }
        if contract_path.is_none() {
            for exp_dir in exp_dirs {
                if !exp_dir.is_dir() {
                    continue;
                }
                if let Ok(entries) = fs::read_dir(&exp_dir) {
                    for entry in entries.flatten() {
                        let ep = entry.path();
                        if ep.extension().and_then(|s| s.to_str()) != Some("json") {
                            continue;
                        }
                        if let Ok(raw) = fs::read_to_string(&ep) {
                            if let Ok(ev) = serde_json::from_str::<Value>(&raw) {
                                let st = ev
                                    .get("status")
                                    .or_else(|| ev.get("verdict"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("active")
                                    .to_lowercase();
                                if matches!(
                                    st.as_str(),
                                    "retired" | "supported" | "replan" | "rejected" | "accepted" | "done" | "closed"
                                ) {
                                    continue;
                                }
                                let cid = ev
                                    .get("id")
                                    .or_else(|| ev.get("candidate_id"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| {
                                        format!("GOAL-{}", ep.file_stem().unwrap_or_default().to_string_lossy())
                                    });
                                let title = ev
                                    .get("title")
                                    .or_else(|| ev.get("hypothesis"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Goal Loop adopted experiment")
                                    .to_string();
                                let raw_wf: Vec<String> = str_list(ev.get("write_files").or_else(|| ev.get("files")));
                                let raw_wf = if raw_wf.is_empty() { vec!["docs/implementation/".to_string()] } else { raw_wf };
                                let default_goal_vc = if repo_root.join("scripts/goal_candidates.py").is_file() {
                                    vec!["python3".to_string(), "scripts/goal_candidates.py".to_string(), "--json".to_string()]
                                } else {
                                    Vec::new()
                                };
                                let (write_files, verify_cmd) = resolver.resolve_files_and_verify_cmd(
                                    &raw_wf,
                                    &default_goal_vc,
                                    &format!("{} {}", cid, title),
                                    None,
                                    None,
                                );
                                conditions.push(Condition {
                                    id: cid,
                                    title,
                                    description: String::new(),
                                    side: norm_side(ev.get("side")),
                                    risk: norm_risk(ev.get("risk")),
                                    due: norm_due(ev.get("due").or_else(|| ev.get("deadline"))),
                                    basis: str_list(ev.get("basis")),
                                    depends_on: str_list(ev.get("depends_on")),
                                    probe_cmd: verify_cmd,
                                    write_files,
                                    evidence: None,
                                    source: "goal_loop_experiment".to_string(),
                                    unmet_by_definition: true,
                                    kind: norm_kind(ev.get("kind")),
                                });
                            }
                        }
                    }
                }
            }
        }

        // ── evaluate every condition ──
        let today = utc_today();
        let recipe_on_main = probe_dir.join(OPERATION_RECIPE).is_file();
        let not_operable = probe_cache.map(not_operable_commands).unwrap_or_default();
        let mut cache: Option<ProbeCache> = match (probe_cache, probe_root, run_e2e_probes) {
            (Some(spec), Some(root), true) => ProbeCache::open(spec, root),
            _ => None,
        };
        let deadline = std::time::Instant::now() + probe_budget();
        if let Some(pc) = cache.as_mut() {
            pc.set_deadline(deadline);
        }
        let mut budget_spent = 0usize;
        let parallel_jobs = std::env::var("INCIERGE_PROBE_JOBS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 6))
                    .unwrap_or(4)
            });
        let mut prewarmed_by_key: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut prewarmed_by_idx: BTreeMap<usize, (String, String)> = BTreeMap::new();
        if run_e2e_probes && parallel_jobs > 1 {
            let mut work_items: Vec<(Option<usize>, String, Vec<String>)> = Vec::new();
            let mut queued_keys: BTreeSet<String> = BTreeSet::new();
            for (idx, c) in conditions.iter().enumerate() {
                if c.unmet_by_definition || c.probe_cmd.is_empty() {
                    continue;
                }
                let key = ProbeCache::key(&c.probe_cmd);
                if let Some(pc) = cache.as_mut() {
                    if pc.will_reuse(&c.probe_cmd) {
                        continue;
                    }
                    if pc.is_cacheable_key(&key) {
                        if queued_keys.insert(key.clone()) {
                            work_items.push((None, key, c.probe_cmd.clone()));
                        }
                    } else {
                        work_items.push((Some(idx), key, c.probe_cmd.clone()));
                    }
                } else {
                    work_items.push((Some(idx), key, c.probe_cmd.clone()));
                }
            }
            if work_items.len() >= 2 {
                use std::sync::{Arc, Mutex};
                let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(work_items)));
                let results_acc: Arc<Mutex<Vec<(Option<usize>, String, (String, String))>>> =
                    Arc::new(Mutex::new(Vec::new()));
                let workers = parallel_jobs.min(queue.lock().map(|q| q.len()).unwrap_or(1));
                std::thread::scope(|s| {
                    for _ in 0..workers {
                        let q = Arc::clone(&queue);
                        let acc = Arc::clone(&results_acc);
                        s.spawn(move || loop {
                            let next = match q.lock() {
                                Ok(mut g) => g.pop_front(),
                                Err(_) => None,
                            };
                            let (opt_idx, key, cmd) = match next {
                                Some(x) => x,
                                None => break,
                            };
                            let out = if std::time::Instant::now() >= deadline {
                                ("unmeasurable".to_string(), BUDGET_SPENT.to_string())
                            } else {
                                run_probe(&cmd, probe_dir)
                            };
                            if let Ok(mut g) = acc.lock() {
                                g.push((opt_idx, key, out));
                            }
                        });
                    }
                });
                if let Ok(done_list) = results_acc.lock() {
                    for (opt_idx, key, res) in done_list.iter() {
                        match opt_idx {
                            Some(idx) => {
                                prewarmed_by_idx.insert(*idx, res.clone());
                            }
                            None => {
                                prewarmed_by_key.insert(key.clone(), res.clone());
                            }
                        }
                    }
                };
            }
        }
        let mut probe = |idx: usize, cmd: &[String]| -> (String, String) {
            let key = ProbeCache::key(cmd);
            let pre = prewarmed_by_idx
                .remove(&idx)
                .or_else(|| prewarmed_by_key.get(&key).cloned());
            let (st, why) = match cache.as_mut() {
                Some(pc) => pc.measure_with_prewarmed(cmd, probe_dir, pre),
                None => match pre {
                    Some(done) => done,
                    None if std::time::Instant::now() >= deadline => ("unmeasurable".to_string(), BUDGET_SPENT.to_string()),
                    None => run_probe(cmd, probe_dir),
                },
            };
            if why == BUDGET_SPENT {
                budget_spent += 1;
            }
            (st, why)
        };
        let mut results: Vec<ConditionResult> = Vec::new();
        let mut outcome_predicates: Vec<OutcomePredicateResult> = Vec::new();
        for (cond_idx, c) in conditions.iter().enumerate() {
            let mut write_files = c.write_files.clone();
            let mut engine_verify_cmd: Vec<String> = Vec::new();
            if write_files.is_empty() {
                let e2e_probe_rel = c
                    .probe_cmd
                    .iter()
                    .find(|arg| arg.starts_with("tests/e2e/") && arg.ends_with(".py"))
                    .cloned()
                    .or_else(|| {
                        c.title
                            .split_whitespace()
                            .find(|w| w.starts_with("tests/e2e/") && w.ends_with(".py"))
                            .map(|w| w.to_string())
                    });
                if let Some(rel) = e2e_probe_rel {
                    write_files = resolve_e2e_test_implementation_targets(repo_root, &repo_root.join(&rel), &rel);
                } else {
                    let (wf, vc) = resolver.resolve_files_and_verify_cmd(
                        &c.write_files,
                        &c.probe_cmd,
                        &format!("{} {}", c.id, c.title),
                        None,
                        None,
                    );
                    write_files = wf;
                    engine_verify_cmd = vc;
                }
            }
            let (state, reason) = if c.unmet_by_definition {
                ("unmet".to_string(), "goal loop active experiment".to_string())
            } else if let Some((ev_sat, obs)) = &c.evidence {
                if !c.probe_cmd.is_empty() {
                    if !run_e2e_probes {
                        ("unmet".to_string(), "required e2e probe not executed".to_string())
                    } else {
                        let (st, why) = probe(cond_idx, &c.probe_cmd);
                        if st == "satisfied" && !*ev_sat {
                            ("unmet".to_string(), format!("{} but evidence {}", why, obs))
                        } else {
                            (st, why)
                        }
                    }
                } else if *ev_sat {
                    ("satisfied".to_string(), obs.clone())
                } else {
                    ("unmet".to_string(), obs.clone())
                }
            } else if c.probe_cmd.is_empty() {
                ("unmet".to_string(), "unverified predicate (no probe)".to_string())
            } else if !run_e2e_probes {
                ("unmet".to_string(), "probe not executed".to_string())
            } else {
                probe(cond_idx, &c.probe_cmd)
            };
            let operable = !not_operable.contains(&ProbeCache::key(&c.probe_cmd));
            let kind = close_kind_for(&c.kind, &write_files, recipe_on_main, operable);
            let reason = if kind != c.kind {
                format!("{}; a fix that changes running code: operation check required", reason)
            } else {
                reason
            };
            let (state, reason) = if kind != "fix" && state == "satisfied" {
                use crate::done_gate::{dogfood_state, Dogfood};
                // the diff knows no landing commit (tasks.jsonl is not a source): a false verdict holds until an
                // operator writes a newer one; the Done gate scopes the verdict to the row's commit (Stale)
                match dogfood_state(Some(&observations_path), &c.id, None, None) {
                    Ok(Dogfood::AsExpected { observation_id, audited, .. }) => (
                        state,
                        format!("{}; dogfood {} as expected{}", reason, observation_id, if audited { " (audited)" } else { "" }),
                    ),
                    Ok(Dogfood::Missing) => (state, format!("{}; dogfood observation missing (not Done until an operator observes it)", reason)),
                    Ok(Dogfood::Incomplete { observation_id, field }) => {
                        (state, format!("{}; dogfood {} incomplete ({} missing)", reason, observation_id, field))
                    }
                    Ok(Dogfood::AuditUnresolved { observation_id, audit_id }) => {
                        (state, format!("{}; dogfood {} audit {} unresolved", reason, observation_id, audit_id))
                    }
                    Ok(Dogfood::Stale { observation_id, .. }) => {
                        (state, format!("{}; dogfood {} observed another landing (re-observe)", reason, observation_id))
                    }
                    Ok(Dogfood::Unmeasured { observation_id }) => {
                        (state, format!("{}; dogfood {} could not observe (re-observe)", reason, observation_id))
                    }
                    Ok(Dogfood::NotAsExpected { observation_id }) => (
                        "unmet".to_string(),
                        format!("probe green on main but dogfood {} found the behaviour not as expected", observation_id),
                    ),
                    Ok(Dogfood::AuditDisagreed { observation_id, audit_id }) => (
                        "unmet".to_string(),
                        format!("probe green on main but audit {} disagreed with dogfood {}", audit_id, observation_id),
                    ),
                    Err(why) => (
                        "unmeasurable".to_string(),
                        format!("probe green on main but the observation ledger could not be read: {}", why),
                    ),
                }
            } else {
                (state, reason)
            };
            let (state, reason) = if state == "satisfied" {
                match crate::done_gate::use_site_reopen(Some(&observations_path), &c.id) {
                    Ok(Some((site, observation_id))) => (
                        "unmet".to_string(),
                        format!("use_site_not_working:{} (probe green on main but check {} saw it not working there)", site, observation_id),
                    ),
                    Ok(None) => (state, reason),
                    Err(why) => (
                        "unmeasurable".to_string(),
                        format!("probe green on main but the use-site checks could not be read: {}", why),
                    ),
                }
            } else {
                (state, reason)
            };
            let satisfied = state == "satisfied";
            let overdue = !satisfied && c.due.as_deref().map(|d| today.as_str() > d).unwrap_or(false);
            let verify_cmd = if !c.probe_cmd.is_empty() {
                c.probe_cmd.clone()
            } else if !engine_verify_cmd.is_empty() {
                engine_verify_cmd
            } else {
                resolver.derive_verify_cmd(&write_files, &format!("{} {}", c.id, c.title))
            };
            outcome_predicates.push(OutcomePredicateResult {
                predicate_id: c.id.clone(),
                title: c.title.clone(),
                satisfied,
                reason: reason.clone(),
                write_files: write_files.clone(),
            });
            results.push(ConditionResult {
                condition_id: c.id.clone(),
                title: c.title.clone(),
                side: c.side.clone(),
                risk: c.risk.clone(),
                due: c.due.clone(),
                state,
                satisfied,
                overdue,
                reason,
                source: c.source.clone(),
                basis: c.basis.clone(),
                depends_on: c.depends_on.clone(),
                write_files,
                verify_cmd,
                has_probe: !c.probe_cmd.is_empty(),
                kind,
            });
        }
        drop(probe);
        let probe_reuse: Option<Value> = cache.take().map(ProbeCache::close).map(|mut v| {
            if let Some(m) = v.as_object_mut() {
                m.insert("budget_spent".to_string(), json!(budget_spent));
            }
            v
        });
        if budget_spent > 0 {
            eprintln!("[diff-compute] {} probe(s) not run this time: the run's probe budget ({} s) was spent — the next run measures them",
                      budget_spent, probe_budget().as_secs());
        }

        // ── world first; self only as a dependency while the world side is unmet and machine-progressable ──
        let world_unmet_machine: Vec<String> = results
            .iter()
            .filter(|r| r.side == "world" && (r.state == "unmet" || r.state == "unmeasurable"))
            .map(|r| r.condition_id.clone())
            .collect();
        let human_wait: Vec<String> = results
            .iter()
            .filter(|r| r.state == "human_wait")
            .map(|r| r.condition_id.clone())
            .collect();
        let world_side_starved = results.iter().any(|r| r.side == "world" && !r.satisfied);
        let gate_self = !world_unmet_machine.is_empty();
        let mut dependency_ids: BTreeSet<String> = BTreeSet::new();
        let mut world_files: BTreeSet<String> = BTreeSet::new();
        if gate_self {
            let mut frontier: Vec<String> = Vec::new();
            for r in results.iter().filter(|r| world_unmet_machine.contains(&r.condition_id)) {
                frontier.extend(r.depends_on.iter().cloned());
                for f in &r.write_files {
                    world_files.insert(f.clone());
                }
            }
            while let Some(id) = frontier.pop() {
                if !dependency_ids.insert(id.clone()) {
                    continue;
                }
                if let Some(r) = results.iter().find(|r| r.condition_id == id) {
                    frontier.extend(r.depends_on.iter().cloned());
                }
            }
            for r in results.iter().filter(|r| r.side != "world") {
                if r.write_files.iter().any(|f| world_files.contains(f)) {
                    dependency_ids.insert(r.condition_id.clone());
                }
            }
        }

        let mut candidates: Vec<DiffCandidateItem> = Vec::new();
        let mut suppressed_self_side: Vec<String> = Vec::new();
        let mut unscoped_conditions: Vec<String> = Vec::new();
        for (r, c) in results.iter().zip(conditions.iter()) {
            if r.satisfied || r.state == "human_wait" {
                continue;
            }
            if r.write_files.is_empty() && is_default_project_mode && !resolver.is_temp_repo {
                unscoped_conditions.push(r.condition_id.clone());
                continue;
            }
            let (priority, reason_code) = if r.side == "world" {
                (if r.risk == "High" { 0 } else { 1 }, "world_side_unmet")
            } else if gate_self {
                if dependency_ids.contains(&r.condition_id) {
                    (2, "world_dependency")
                } else if r.write_files.iter().any(|f| f.trim().trim_start_matches("./") == crate::capacity::GOALS_FILE) {
                    (2, "upstream_producer")
                } else {
                    suppressed_self_side.push(r.condition_id.clone());
                    (if r.risk == "High" { 5 } else { 6 }, "self_side_deferred")
                }
            } else {
                (if r.risk == "High" { 3 } else { 4 }, "self_side")
            };
            candidates.push(DiffCandidateItem {
                item_id: r.condition_id.clone(),
                source_engine: "main_outcome_diff".to_string(),
                title: r.title.clone(),
                write_files: r.write_files.clone(),
                verify_cmd: r.verify_cmd.clone(),
                priority,
                defect_class: None,
                reason_code: Some(reason_code.to_string()),
                side: r.side.clone(),
                risk: r.risk.clone(),
                due: r.due.clone(),
                description: c.description.clone(),
                depends_on: r.depends_on.clone(),
                kind: r.kind.clone(),
                work_priority: None,
                prior_failed_builds: 0,
            });
        }

        // 4. promoted recurring-defect queue items (self-repair lane): self-side repairs, same gate
        let mut mahoraga_seen = 0usize;
        for (_, (idx, v)) in read_mahoraga_queue(q_path)? {
            mahoraga_seen += 1;
            let status = v.get("status").and_then(|x| x.as_str()).unwrap_or("queued");
            let count = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0);
            if status == "resolved" || status == "closed" || status == "retired" || status == "deferred" || count < 2 {
                continue;
            }
            if !lane_attacks_target(project, v.get("target").and_then(|x| x.as_str()).unwrap_or("")) {
                continue;
            }
            let d_class = v.get("defect_class").and_then(|x| x.as_str()).unwrap_or("mahoraga_class").to_string();
            let r_code = v.get("reason_code").and_then(|x| x.as_str()).unwrap_or("repeated_defect").to_string();
            let item_id = v
                .get("item_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("MAHO-{:02}", idx + 1));
            let write_files: Vec<String> = str_list(v.get("write_files").or_else(|| v.get("files")));
            let raw_verify_cmd: Vec<String> = str_list(v.get("verify_cmd"));
            let scout_attempts = v.get("scout_attempts").and_then(|x| x.as_u64()).unwrap_or(0);
            let title = format!("Recurring-defect countermeasure for {}:{} (count={})", d_class, r_code, count);
            let maho_blob = format!("{} {} {} {}", item_id, d_class, r_code, title);
            let (write_files, verify_cmd) = resolver.resolve_files_and_verify_cmd(
                &write_files,
                &raw_verify_cmd,
                &maho_blob,
                Some(&d_class),
                Some(&r_code),
            );
            if write_files.is_empty()
                && (scout_attempts >= 1 || (is_default_project_mode && !resolver.is_temp_repo))
            {
                continue;
            }
            let maho_deferred = gate_self && !write_files.iter().any(|f| world_files.contains(f));
            if maho_deferred {
                suppressed_self_side.push(item_id.clone());
            }
            candidates.push(DiffCandidateItem {
                item_id,
                source_engine: "immune_mahoraga".to_string(),
                title,
                write_files,
                verify_cmd,
                priority: if maho_deferred { 5 } else { 0 },
                defect_class: Some(d_class),
                reason_code: Some(r_code),
                side: "self".to_string(),
                risk: "Low".to_string(),
                due: None,
                description: v.get("sample_message").and_then(Value::as_str).unwrap_or("").to_string(),
                depends_on: Vec::new(),
                kind: "fix".to_string(),
                work_priority: None,
                prior_failed_builds: 0,
            });
        }

        if results.is_empty() && mahoraga_seen == 0 {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                "unmeasurable (zero results are never read as success): diff-compute evaluated 0 conditions and 0 recurring-defect items".to_string(),
                "Write at least one condition (contract predicate / criteria / docs/outcome_contracts/conditions.jsonl).".to_string(),
            ));
        }

        // Stable sort: priority tier, then the soonest due date first (no due last), newest-first otherwise.
        candidates.sort_by_key(|c| (c.priority, c.due.clone().unwrap_or_else(|| "9999-99-99".to_string())));

        let with_due: Vec<&ConditionResult> = results.iter().filter(|r| r.due.is_some()).collect();
        let overdue_ids: Vec<String> = results.iter().filter(|r| r.overdue).map(|r| r.condition_id.clone()).collect();
        let overdue_ratio_permille = if with_due.is_empty() {
            0
        } else {
            (overdue_ids.len() as u64 * 1000) / with_due.len() as u64
        };
        let cap_exceeded = overdue_ratio_permille > overdue_ratio_cap_permille;
        let health = LaneHealth {
            conditions_total: results.len(),
            conditions_with_due: with_due.len(),
            overdue_count: overdue_ids.len(),
            overdue_ratio_permille,
            overdue_ratio_cap_permille,
            pass: overdue_ids.is_empty(),
            cap_exceeded,
            adopt_self_conditions_allowed: !cap_exceeded,
            overdue_ids,
        };

        let main_engine_candidates = candidates.iter().filter(|c| c.source_engine == "main_outcome_diff").count();
        let immune_engine_candidates = candidates.iter().filter(|c| c.source_engine == "immune_mahoraga").count();
        let scout_required_candidates = candidates.iter().filter(|c| c.write_files.is_empty()).count();

        Ok(DiffComputeReport {
            schema: "incierge.diff_compute_report.v2".to_string(),
            project: project.to_string(),
            sprint_free: true,
            all_done: candidates.is_empty(),
            total_candidates: candidates.len(),
            main_engine_candidates,
            immune_engine_candidates,
            scout_required_candidates,
            outcome_predicates,
            candidates,
            conditions: results,
            world_side_starved,
            world_unmet_machine,
            human_wait,
            suppressed_self_side,
            unscoped_conditions,
            health,
            probe_reuse,
        })
    }
}

#[cfg(test)]
mod oss_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_diff_compute_and_mahoraga_positive_and_negative_controls() {
        let dir = std::env::temp_dir().join(format!("incierge_kernel_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Negative / fail-closed control: empty conditions ledger must fail
        let empty_cond = dir.join("empty_conditions.jsonl");
        fs::write(&empty_cond, "").unwrap();
        assert!(diff_compute(&dir, &empty_cond).is_err());

        // Positive control: satisfied probe + unmet condition
        let cond_file = dir.join("conditions.jsonl");
        let mut fh = fs::File::create(&cond_file).unwrap();
        writeln!(
            fh,
            r#"{{"condition_id":"OC-1","title":"Passing check","probe_cmd":"true"}}"#
        )
        .unwrap();
        writeln!(
            fh,
            r#"{{"condition_id":"OC-2","title":"Failing check","probe_cmd":"false","write_files":["src/lib.rs"]}}"#
        )
        .unwrap();

        let rep = diff_compute(&dir, &cond_file).unwrap();
        assert_eq!(rep.scanned_conditions, 2);
        assert_eq!(rep.satisfied_count, 1);
        assert_eq!(rep.unmet_count, 1);
        assert_eq!(rep.candidates[0].condition_id, "OC-2");

        // Recurring-defect scan: environment tolerated, recurring antigen promoted at count >= 2
        let obs_file = dir.join("observations.jsonl");
        fs::write(
            &obs_file,
            concat!(
                r#"{"defect_class":"environment","reason_code":"net_blip","tolerance":"environment"}"#, "\n",
                r#"{"defect_class":"hook_gate","reason_code":"venv_leak","write_files":["src/a.py"]}"#, "\n",
                r#"{"defect_class":"hook_gate","reason_code":"venv_leak","write_files":["src/b.py"]}"#, "\n",
                r#"{"defect_class":"rare_bug","reason_code":"once"}"#, "\n"
            ),
        )
        .unwrap();

        let mrep = mahoraga_scan(&obs_file, 2).unwrap();
        assert_eq!(mrep.scanned_events, 4);
        assert_eq!(mrep.tolerated_environment_count, 1);
        assert_eq!(mrep.promoted_count, 1);

        // A probe that outlives its timeout is unmeasurable, not unmet and not satisfied
        let slow = run_probe("sleep 5", &dir, Duration::from_millis(200));
        assert_eq!(slow.err().as_deref(), Some("probe_timeout"));
        let fast = run_probe("echo hi", &dir, Duration::from_secs(5)).unwrap();
        assert!(fast.status.success());

        let sig1 = compute_hmac_hex(b"k1", b"payload").unwrap();
        let sig2 = compute_hmac_hex(b"k2", b"payload").unwrap();
        assert_ne!(sig1, sig2);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::capacity::{
        evaluate_handoff_fidelity, AllocationDecision, CapacityLedger, SessionSplitPredicates,
        SessionTraceSummary,
    };
    use super::gate::{validate_beads_four_domains, IncrementalDagCache};
    use super::identity::{KernelPeerCreds, RefusalCode};
    #[cfg(target_os = "macos")]
    use super::identity::{AgentUidPool, IdentityAuthority, LlmProxyGateway};
    use super::state_machine::{CapabilityEngine, SprintPhase, TaskRecord};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::net::UnixStream;

    #[test]
    fn t410_project_e2e_expansion_and_red_diff_without_tasks() {
        use super::native_loop::{ensure_project_upstream_bootstrapped, compute_agentic_native_diff};
        let tmp = std::env::temp_dir().join(format!("incierge_t410_{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::create_dir_all(tmp.join("tests/e2e")).unwrap();
        fs::write(tmp.join("tests/e2e/test_journey.py"), "from pathlib import Path\ndef test_journey(): assert Path('healthy').is_file()\n").unwrap();
        let project = format!("t410-fixture-{}", std::process::id());
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let path = tmp.join("docs/outcome_contracts/active.json");
        let raw = fs::read_to_string(&path).unwrap();
        let mut contract: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(contract["predicates"].as_array().unwrap().len(), 2);
        assert_eq!(contract["predicates"][1]["e2e_probe_cmd"][4], "tests/e2e/test_journey.py");
        ensure_project_upstream_bootstrapped(&tmp, &project);
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        // Use an observable file as the black-box oracle, then remove it.
        // The same command must change from green to red without tasks.
        fs::write(tmp.join("healthy"), "yes").unwrap();
        contract["predicates"][0]["e2e_probe_cmd"] = serde_json::json!(["/bin/test", "-f", "healthy"]);
        contract["predicates"][1]["e2e_probe_cmd"] = serde_json::json!(["/bin/test", "-f", "healthy"]);
        fs::write(&path, contract.to_string()).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        let diff = |run| compute_agentic_native_diff(&tmp, &project, Some(&path), Some(&queue), run).unwrap();
        assert!(diff(true).all_done);
        assert_eq!(diff(false).main_engine_candidates, 2);
        fs::remove_file(tmp.join("healthy")).unwrap();
        let red = diff(true);
        assert_eq!(red.main_engine_candidates, 2);
        assert_eq!(red.scout_required_candidates, 1);
        assert!(red.candidates.iter().all(|c| !c.verify_cmd.is_empty()));
        // An authorized contract must remain byte-for-byte unchanged.
        contract["authority"] = serde_json::json!("D-fixture");
        fs::write(&path, contract.to_string()).unwrap();
        let pinned = fs::read_to_string(&path).unwrap();
        fs::write(tmp.join("tests/e2e/test_new.py"), "from pathlib import Path\ndef test_new(): assert Path('new_journey').is_file()\n").unwrap();
        ensure_project_upstream_bootstrapped(&tmp, &project);
        assert_eq!(fs::read_to_string(&path).unwrap(), pinned);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn d4800_probes_run_in_the_probe_root_when_given() {
        use super::native_loop::{compute_agentic_native_diff, compute_agentic_native_diff_at, ensure_project_upstream_bootstrapped};
        let tmp = std::env::temp_dir().join(format!("incierge_d4800_{}", std::process::id()));
        let main_tree = std::env::temp_dir().join(format!("incierge_d4800_main_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&main_tree);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::create_dir_all(tmp.join("tests/e2e")).unwrap();
        fs::write(tmp.join("tests/e2e/test_journey.py"), "def test_journey(): pass\n").unwrap();
        let project = format!("d4800-fixture-{}", std::process::id());
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let path = tmp.join("docs/outcome_contracts/active.json");
        let mut contract: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        for p in contract["predicates"].as_array_mut().unwrap() {
            p["e2e_probe_cmd"] = serde_json::json!(["/bin/test", "-f", "landed_on_main"]);
        }
        fs::write(&path, contract.to_string()).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        // the work landed on main (the probe root has it); the local checkout does not
        fs::create_dir_all(&main_tree).unwrap();
        fs::write(main_tree.join("landed_on_main"), "yes").unwrap();
        let at_main = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        assert!(at_main.all_done, "green on main: satisfied");
        let local = compute_agentic_native_diff(&tmp, &project, Some(&path), Some(&queue), true).unwrap();
        assert!(!local.all_done, "control: the same conditions measured in the local tree are unmet");
        // and the probe root is really where it runs: removed there, unmet again even if the local tree has it
        fs::remove_file(main_tree.join("landed_on_main")).unwrap();
        fs::write(tmp.join("landed_on_main"), "local only").unwrap();
        let moved = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        assert!(!moved.all_done, "a file only in the local checkout does not satisfy a condition measured on main");
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(main_tree).unwrap();
    }

    #[test]
    fn d6659_a_probe_past_its_bound_is_unmeasurable_and_the_run_does_not_wait_for_its_group() {
        use super::native_loop::run_probe_within;
        let dir = std::env::temp_dir();
        let sh = |c: &str| vec!["/bin/sh".to_string(), "-c".to_string(), c.to_string()];
        let t0 = std::time::Instant::now();
        let (st, why) = run_probe_within(&sh("sleep 30 & sleep 30"), &dir, std::time::Duration::from_secs(1));
        assert_eq!(st, "unmeasurable", "{}", why);
        assert!(why.contains("timed out after 1 s"), "{}", why);
        assert!(t0.elapsed() < std::time::Duration::from_secs(10), "the run went on past the bound: {:?}", t0.elapsed());
        let (ok, _) = run_probe_within(&sh("exit 0"), &dir, std::time::Duration::from_secs(10));
        assert_eq!(ok, "satisfied", "the control: a probe inside its bound is measured");
        let (unmet, why) = run_probe_within(&sh("echo still-reported; exit 2"), &dir, std::time::Duration::from_secs(10));
        assert_eq!(unmet, "unmet");
        assert!(why.contains("rc=2") && why.contains("still-reported"), "{}", why);
    }

    fn d8120_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("incierge_d8120_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn d8120_the_declared_isolation_is_read_and_an_incomplete_one_is_refused() {
        use super::native_loop::probe_isolation_declared;
        let d = d8120_dir("decl");
        let (home, tmp, prof) = (d.join("home"), d.join("tmp"), d.join("p.sb"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&prof, "(version 1)(allow default)").unwrap();
        let env = |pairs: Vec<(&'static str, String)>| {
            let m: BTreeMap<String, String> = pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            move |k: &str| m.get(k).cloned()
        };
        assert_eq!(probe_isolation_declared(&env(vec![])).unwrap(), None, "nothing declared: no isolation");
        let un = probe_isolation_declared(&env(vec![("INCIERGE_PROBE_ISOLATION", "unavailable".into()),
                                                    ("INCIERGE_PROBE_ISOLATION_WHY", "nested seatbelt".into())]));
        assert!(un.as_ref().is_err_and(|w| w.contains("nested seatbelt")), "{:?}", un);
        let full = vec![("INCIERGE_PROBE_ISOLATION", "seatbelt".to_string()),
                        ("INCIERGE_PROBE_SANDBOX_PROFILE", prof.display().to_string()),
                        ("INCIERGE_PROBE_HOME", home.display().to_string()),
                        ("INCIERGE_PROBE_TMPDIR", tmp.display().to_string())];
        let got = probe_isolation_declared(&env(full.clone())).unwrap().expect("declared");
        assert_eq!((got.profile.clone(), got.home.clone(), got.tmpdir.clone()), (prof.clone(), home.clone(), tmp.clone()));
        for drop in ["INCIERGE_PROBE_SANDBOX_PROFILE", "INCIERGE_PROBE_HOME", "INCIERGE_PROBE_TMPDIR"] {
            let partial: Vec<_> = full.iter().filter(|(k, _)| *k != drop).cloned().collect();
            assert!(probe_isolation_declared(&env(partial)).is_err(), "seatbelt without {} is refused", drop);
        }
        let mut missing = full.clone();
        missing[1].1 = d.join("absent.sb").display().to_string();
        assert!(probe_isolation_declared(&env(missing)).is_err(), "a profile that is not a file is refused");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d8120_an_isolation_that_cannot_be_applied_runs_no_probe() {
        use super::native_loop::{run_probe_isolated, ProbeIsolation, PROBE_ISOLATION_UNAVAILABLE};
        let d = d8120_dir("unavail");
        let marker = d.join("probe_ran");
        let cmd = vec!["/bin/sh".to_string(), "-c".to_string(), format!("echo ran > '{}'", marker.display())];
        let lim = std::time::Duration::from_secs(10);
        let prof = d.join("p.sb");
        fs::write(&prof, "(version 1)(allow default)").unwrap();
        let iso = ProbeIsolation { profile: prof, home: d.clone(), tmpdir: d.clone() };
        let declared_down = run_probe_isolated(&cmd, &d, lim, Err("isolation declared unavailable".into()),
                                               std::path::Path::new("/usr/bin/sandbox-exec"));
        let no_sandbox = run_probe_isolated(&cmd, &d, lim, Ok(Some(iso)), &d.join("no-such-sandbox-exec"));
        for (st, why) in [&declared_down, &no_sandbox] {
            assert_eq!(st, "unmeasurable", "{}", why);
            assert!(why.starts_with(PROBE_ISOLATION_UNAVAILABLE), "{}", why);
        }
        assert!(!marker.exists(), "no probe ran unisolated");
        let (st, why) = run_probe_isolated(&cmd, &d, lim, Ok(None), std::path::Path::new("/usr/bin/sandbox-exec"));
        assert_eq!(st, "satisfied", "control: with no isolation declared the same probe runs ({})", why);
        assert!(marker.exists(), "control: the marker is written when the probe runs");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d8120_a_declared_isolation_wraps_the_probe_with_its_home_and_tmpdir() {
        // a stand-in for sandbox-exec (a function argument, never an environment switch): it answers the readiness
        // run and records the profile it was given, then runs the probe argv as sandbox-exec does after applying it
        use std::os::unix::fs::PermissionsExt;
        use super::native_loop::{run_probe_isolated, ProbeIsolation};
        let d = d8120_dir("wrap");
        let (home, tmp) = (d.join("iso_home"), d.join("iso_tmp"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let prof = d.join("probe.sb");
        fs::write(&prof, "(version 1)(allow default)").unwrap();
        let shim = d.join("fake-sandbox-exec");
        let log = d.join("shim.log");
        fs::write(&shim, format!("#!/bin/sh\n[ \"$1\" = -f ] || exit 64\necho \"$2\" >> '{}'\nshift 2\nexec \"$@\"\n", log.display())).unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        let out = d.join("seen");
        let cmd = vec!["/bin/sh".to_string(), "-c".to_string(), format!("echo \"$HOME|$TMPDIR\" > '{}'", out.display())];
        let iso = ProbeIsolation { profile: prof.clone(), home: home.clone(), tmpdir: tmp.clone() };
        let (st, why) = run_probe_isolated(&cmd, &d, std::time::Duration::from_secs(10), Ok(Some(iso)), &shim);
        assert_eq!(st, "satisfied", "{}", why);
        let seen = fs::read_to_string(&out).unwrap();
        assert_eq!(seen.trim(), format!("{}|{}", home.display(), tmp.display()), "the probe saw the isolated HOME / TMPDIR");
        let calls = fs::read_to_string(&log).unwrap();
        assert_eq!(calls.lines().filter(|l| *l == prof.display().to_string()).count(), 2,
                   "the readiness run and the probe both went through the profile: {}", calls);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d8120_under_seatbelt_a_probe_cannot_write_a_denied_root() {
        // the real sandbox-exec: where it applies (launchd, a plain terminal) a write under a write-denied root fails
        // and leaves nothing, a write under the isolated HOME works; where it cannot (inside another Seatbelt: EPERM,
        // or Linux: no sandbox-exec) the probe does not run at all — both branches assert, neither is a skip
        use super::native_loop::{run_probe_isolated, sandbox_applies, ProbeIsolation, PROBE_ISOLATION_UNAVAILABLE};
        let d = d8120_dir("seatbelt");
        let (live, home, tmp) = (d.join("live_state"), d.join("iso_home"), d.join("iso_tmp"));
        for x in [&live, &home, &tmp] {
            fs::create_dir_all(x).unwrap();
        }
        let live_real = fs::canonicalize(&live).unwrap();
        let prof = d.join("probe.sb");
        fs::write(&prof, format!("(version 1)(allow default)(deny file-write* (subpath \"{}\"))", live_real.display())).unwrap();
        let sbx = std::path::Path::new("/usr/bin/sandbox-exec");
        let iso = ProbeIsolation { profile: prof.clone(), home: home.clone(), tmpdir: tmp.clone() };
        let sh = |c: String| vec!["/bin/sh".to_string(), "-c".to_string(), c];
        let lim = std::time::Duration::from_secs(10);
        let (st, why) = run_probe_isolated(&sh(format!("echo x > '{}/leak'", live.display())), &d, lim, Ok(Some(iso.clone())), sbx);
        match sandbox_applies(sbx, &prof) {
            Ok(()) => {
                assert_eq!(st, "unmet", "a write under the denied root fails: {}", why);
                assert!(!live.join("leak").exists(), "nothing reached the denied root");
                let (st2, why2) = run_probe_isolated(&sh("echo ok > \"$HOME/written\"".to_string()), &d, lim, Ok(Some(iso)), sbx);
                assert_eq!(st2, "satisfied", "the isolated HOME takes the write: {}", why2);
                assert!(home.join("written").exists());
            }
            Err(_) => {
                assert_eq!(st, "unmeasurable", "{}", why);
                assert!(why.starts_with(PROBE_ISOLATION_UNAVAILABLE), "{}", why);
                assert!(!live.join("leak").exists(), "no probe ran unisolated");
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d6659_the_cache_is_written_after_each_measurement_and_a_spent_budget_runs_nothing() {
        use super::native_loop::{ProbeCache, ProbeCacheSpec, BUDGET_SPENT};
        let pid = std::process::id();
        let tree = std::env::temp_dir().join(format!("incierge_d6659_{}", pid));
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(&tree).unwrap();
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git").arg("-C").arg(&tree)
                .args(["-c", "user.email=t@example.invalid", "-c", "user.name=t"]).args(args)
                .output().unwrap().status.success(), "git {:?}", args);
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        let marker = tree.join("ran");
        let cmd = vec!["/bin/sh".to_string(), "-c".to_string(), format!("echo x >> '{}'", marker.display())];
        let spec = ProbeCacheSpec {
            cache_file: tree.join("cache.json"),
            cacheable_file: tree.join("cacheable.json"),
            max_age_s: 3600,
        };
        fs::write(&spec.cacheable_file, serde_json::to_vec(&json!({"cacheable": [cmd.clone()]})).unwrap()).unwrap();
        let mut pc = ProbeCache::open(&spec, &tree).expect("cache opens");
        pc.set_deadline(std::time::Instant::now() + std::time::Duration::from_secs(60));
        let (st, _) = pc.measure(&cmd, &tree);
        assert_eq!(st, "satisfied");
        let written = fs::read_to_string(&spec.cache_file).expect("written before the run ends");
        assert!(written.contains("satisfied"), "{}", written);
        // a spent budget: nothing runs, the result says why, and a cached result is still read
        let other = vec!["/bin/sh".to_string(), "-c".to_string(), format!("echo y >> '{}'", marker.display())];
        let mut spent = ProbeCache::open(&spec, &tree).expect("cache opens");
        spent.set_deadline(std::time::Instant::now());
        let (st2, why2) = spent.measure(&other, &tree);
        assert_eq!((st2.as_str(), why2.as_str()), ("unmeasurable", BUDGET_SPENT));
        let (st3, _) = spent.measure(&cmd, &tree);
        assert_eq!(st3, "satisfied", "the cached result is read past the budget");
        let runs = fs::read_to_string(&marker).map(|s| s.lines().count()).unwrap_or(0);
        assert_eq!(runs, 1, "only the first measurement ran a probe");
        let _ = fs::remove_dir_all(&tree);
    }

    fn wp3_cache_with_entries_aged(tag: &str, n: usize) -> (std::path::PathBuf, super::native_loop::ProbeCacheSpec, Vec<Vec<String>>) {
        use super::native_loop::ProbeCacheSpec;
        let tree = std::env::temp_dir().join(format!("incierge_wp3_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(&tree).unwrap();
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git").arg("-C").arg(&tree)
                .args(["-c", "user.email=t@example.invalid", "-c", "user.name=t"]).args(args)
                .output().unwrap().status.success(), "git {:?}", args);
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        let cmds: Vec<Vec<String>> = (0..n).map(|i| vec!["probe".to_string(), format!("k{}", i)]).collect();
        let spec = ProbeCacheSpec { cache_file: tree.join("cache.json"), cacheable_file: tree.join("cacheable.json"), max_age_s: 3600 };
        fs::write(&spec.cacheable_file, serde_json::to_vec(&json!({"cacheable": cmds})).unwrap()).unwrap();
        (tree, spec, cmds)
    }

    /// writes the cache as one entry per command, all measured `age_s` ago in `tree`'s HEAD with `inputs`
    fn wp3_write_cache(tree: &std::path::Path, spec: &super::native_loop::ProbeCacheSpec, cmds: &[Vec<String>], age_s: u64, inputs: &str) {
        let head = String::from_utf8(std::process::Command::new("git").arg("-C").arg(tree).args(["rev-parse", "HEAD"]).output().unwrap().stdout).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut entries = serde_json::Map::new();
        for c in cmds {
            entries.insert(serde_json::to_string(c).unwrap(),
                json!({"state": "satisfied", "reason": "ok", "at": now - age_s, "inputs": inputs}));
        }
        fs::write(&spec.cache_file, serde_json::to_vec(&json!({"schema": "incierge.probe_cache.v1", "head": head.trim(), "entries": entries})).unwrap()).unwrap();
    }

    /// how many of `cmds` the cache reads when all were measured `age_s` ago
    fn wp3_hits_at_age(tree: &std::path::Path, spec: &super::native_loop::ProbeCacheSpec, cmds: &[Vec<String>], age_s: u64) -> usize {
        wp3_write_cache(tree, spec, cmds, age_s, "");
        let mut pc = super::native_loop::ProbeCache::open(spec, tree).expect("cache opens");
        cmds.iter().filter(|c| pc.will_reuse(c)).count()
    }

    #[test]
    fn wp3_entries_measured_in_the_same_tick_do_not_all_expire_in_one_tick() {
        let n = 300usize;
        let (tree, spec, cmds) = wp3_cache_with_entries_aged("spread", n);
        let mut prev_hits = wp3_hits_at_age(&tree, &spec, &cmds, 0);
        assert_eq!(prev_hits, n, "control: freshly measured entries are all read");
        let mut worst = 0usize;
        let mut age = 300u64;
        while age <= 4200 {
            let hits = wp3_hits_at_age(&tree, &spec, &cmds, age);
            assert!(hits <= prev_hits, "an older entry set is never read more than a younger one");
            worst = worst.max(prev_hits - hits);
            prev_hits = hits;
            age += 300;
        }
        assert_eq!(prev_hits, 0, "nothing is read past the old lifetime");
        assert!(worst <= n / 4, "{} of {} entries expire inside one 300 s window", worst, n);
        let _ = fs::remove_dir_all(&tree);
    }

    #[test]
    fn wp3_the_jitter_only_shortens_the_lifetime_and_never_below_half_of_it() {
        let (tree, spec, cmds) = wp3_cache_with_entries_aged("bounds", 300);
        assert_eq!(wp3_hits_at_age(&tree, &spec, &cmds, 1800), 300, "floor: no entry expires before half the old lifetime");
        assert_eq!(wp3_hits_at_age(&tree, &spec, &cmds, 3601), 0, "ceiling: no entry is read past the old lifetime");
        assert!(wp3_hits_at_age(&tree, &spec, &cmds, 3600) < 300, "the offsets are not all zero (a no-op jitter fails here)");
        let _ = fs::remove_dir_all(&tree);
    }

    #[test]
    fn wp3_the_expiry_of_a_key_is_the_same_in_every_process() {
        // golden: the age at which this key stops being read is a fixed number (std's salted hasher would give another
        // number in each process); one number per key, so repeated opens agree
        let (tree, spec, cmds) = wp3_cache_with_entries_aged("golden", 1);
        let expiry = || -> u64 { (0..=3600u64).find(|a| wp3_hits_at_age(&tree, &spec, &cmds, *a) == 0).unwrap_or(3601) };
        let first = expiry();
        assert_eq!(first, expiry(), "same key, same expiry across opens");
        assert_eq!(first, WP3_GOLDEN_EXPIRY_OF_PROBE_K0, "FNV-1a offset of [\"probe\",\"k0\"] under max_age 3600");
        let _ = fs::remove_dir_all(&tree);
    }
    const WP3_GOLDEN_EXPIRY_OF_PROBE_K0: u64 = 1839; // first age with no hit; 3600 - fnv1a64(key) % 1801 = 1838, computed independently in Python

    #[test]
    fn wp3_a_changed_input_or_head_still_invalidates_at_once() {
        // the jitter shortens lifetimes only: a fresh entry (10 s) whose inputs differ, or measured in another HEAD, is not read
        let (tree, spec, cmds) = wp3_cache_with_entries_aged("invalidate", 20);
        assert_eq!(wp3_hits_at_age(&tree, &spec, &cmds, 10), 20, "control: same inputs, same HEAD, fresh: read");
        wp3_write_cache(&tree, &spec, &cmds, 10, "stale-inputs-fingerprint");
        let mut pc = super::native_loop::ProbeCache::open(&spec, &tree).expect("cache opens");
        assert_eq!(cmds.iter().filter(|c| pc.will_reuse(c)).count(), 0, "changed inputs: none read");
        wp3_write_cache(&tree, &spec, &cmds, 10, "");
        let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&spec.cache_file).unwrap()).unwrap();
        doc["head"] = json!("0000000000000000000000000000000000000000");
        fs::write(&spec.cache_file, doc.to_string()).unwrap();
        let mut pc2 = super::native_loop::ProbeCache::open(&spec, &tree).expect("cache opens");
        assert_eq!(cmds.iter().filter(|c| pc2.will_reuse(c)).count(), 0, "another HEAD: none read");
        let _ = fs::remove_dir_all(&tree);
    }

    #[test]
    fn wp4_a_probe_that_ran_into_its_limit_is_not_started_again_until_a_key_input_changes() {
        use super::native_loop::{ProbeCache, ProbeCacheSpec, PROBE_TIMEOUT_REUSE_S};
        let pid = std::process::id();
        let tree = std::env::temp_dir().join(format!("incierge_wp4_{}", pid));
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(&tree).unwrap();
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git").arg("-C").arg(&tree)
                .args(["-c", "user.email=t@example.invalid", "-c", "user.name=t"]).args(args)
                .output().unwrap().status.success(), "git {:?}", args);
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        let counter = tree.join("runs");
        let script = tree.join("slow.sh");
        fs::write(&script, format!("echo run >> '{}'\nsleep 30\n", counter.display())).unwrap();
        let cmd = vec!["/bin/sh".to_string(), script.display().to_string()];
        let broken = vec![tree.join("no_such_probe").display().to_string()];
        let spec = ProbeCacheSpec { cache_file: tree.join("cache.json"), cacheable_file: tree.join("cacheable.json"), max_age_s: 3600 };
        fs::write(&spec.cacheable_file, serde_json::to_vec(&json!({"cacheable": [cmd.clone(), broken.clone()]})).unwrap()).unwrap();
        let runs = || fs::read_to_string(&counter).map(|s| s.lines().count()).unwrap_or(0);
        let one_s = std::time::Duration::from_secs(1);
        // one measurement in a new cache object (a new diff-compute): (state, reason, timeout_reused of its report)
        let measure = |limit: std::time::Duration, c: &[String]| {
            let mut pc = ProbeCache::open(&spec, &tree).expect("cache opens");
            pc.set_limit(limit);
            let (st, why) = pc.measure(c, &tree);
            let rep = pc.close();
            (st, why, rep["timeout_reused"].as_u64().unwrap(), rep["ran"].as_u64().unwrap())
        };
        let entries = || -> serde_json::Value {
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&spec.cache_file).expect("cache file is read, not assumed empty"))
                .expect("cache file parses")["entries"].clone()
        };

        let (st1, why1, reused1, ran1) = measure(one_s, &cmd);
        assert_eq!((st1.as_str(), runs(), reused1, ran1), ("unmeasurable", 1, 0, 1), "first: measured, ran into the limit: {}", why1);
        assert!(why1.starts_with("e2e_probe timed out after 1 s"), "{}", why1);
        let (st2, why2, reused2, ran2) = measure(one_s, &cmd);
        assert_eq!(runs(), 1, "the second diff-compute does not start the probe again");
        assert_eq!((st2.as_str(), why2.as_str(), reused2, ran2), ("unmeasurable", why1.as_str(), 1, 0), "same measured reason, no verdict");

        // false side 1: another limit is another measurement (and the entry now names that limit)
        let (_, _, _, _) = measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 2, "a different limit measures again");
        // false side 2: a changed file the command names
        fs::write(&script, format!("{}# changed\n", fs::read_to_string(&script).unwrap())).unwrap();
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 3, "a changed probe file measures again");
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 3, "control: unchanged, not started again");
        // false side 3: older than PROBE_TIMEOUT_REUSE_S (inside max_age_s)
        let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&spec.cache_file).unwrap()).unwrap();
        for (_, e) in doc["entries"].as_object_mut().unwrap() {
            e["at"] = serde_json::json!(e["at"].as_u64().unwrap() - PROBE_TIMEOUT_REUSE_S - 1);
        }
        fs::write(&spec.cache_file, doc.to_string()).unwrap();
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 4, "a timeout older than PROBE_TIMEOUT_REUSE_S measures again");
        // false side 4: an entry that does not say which limit it ran into is not read
        let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&spec.cache_file).unwrap()).unwrap();
        for (_, e) in doc["entries"].as_object_mut().unwrap() {
            e.as_object_mut().unwrap().remove("timeout_s");
        }
        fs::write(&spec.cache_file, doc.to_string()).unwrap();
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 5, "an entry without its limit measures again");
        // false side 5: a new HEAD empties the cache
        git(&["commit", "-q", "--allow-empty", "-m", "two"]);
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 6, "a new tree measures again");
        // false side 6: an unreadable cache file is measured afresh, said, never read as a hit
        fs::write(&spec.cache_file, "{broken").unwrap();
        measure(std::time::Duration::from_secs(2), &cmd);
        assert_eq!(runs(), 7, "unmeasurable (cache unreadable) is measured afresh, not read as a hit");
        // an unmeasurable that is not a timeout (could not be started) is never kept
        let (stb, _, _, _) = measure(one_s, &broken);
        assert_eq!(stb, "unmeasurable");
        assert!(entries().get(serde_json::to_string(&broken).unwrap()).is_none(), "a probe that could not start is not kept");
        assert!(entries().as_object().unwrap().is_empty(), "nothing else is kept (the run saw only the broken probe): {}", entries());
        let _ = fs::remove_dir_all(&tree);
    }

    #[test]
    fn issue378_a_tree_probe_is_reused_in_the_same_tree_and_nothing_else_is() {
        use super::native_loop::{compute_agentic_native_diff_cached, ensure_project_upstream_bootstrapped, ProbeCacheSpec};
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("incierge_i378_{}", pid));
        let main_tree = std::env::temp_dir().join(format!("incierge_i378_main_{}", pid));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&main_tree);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::create_dir_all(tmp.join("tests/e2e")).unwrap();
        fs::write(tmp.join("tests/e2e/test_journey.py"), "def test_journey(): pass\n").unwrap();
        let project = format!("i378-fixture-{}", pid);
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(&main_tree)
                .args(["-c", "user.email=t@example.invalid", "-c", "user.name=t"])
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {:?}", args);
        };
        fs::create_dir_all(&main_tree).unwrap();
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "main 1"]);
        fs::write(main_tree.join("landed_on_main"), "yes").unwrap();
        // each probe counts its runs in its own file; the tree probe names its script by absolute path
        let counter = |name: &str| tmp.join(format!("{}.runs", name));
        let script = |name: &str| {
            let p = tmp.join(format!("{}.sh", name));
            fs::write(&p, format!("echo run >> '{}'\ntest -f landed_on_main\n", counter(name).display())).unwrap();
            p
        };
        let runs = |name: &str| fs::read_to_string(counter(name)).map(|s| s.lines().count()).unwrap_or(0);
        let tree_cmd = vec!["/bin/sh".to_string(), script("tree").display().to_string()];
        let other_cmd = vec!["/bin/sh".to_string(), script("other").display().to_string()];
        let broken_cmd = vec![tmp.join("no_such_probe").display().to_string()];
        let path = tmp.join("docs/outcome_contracts/active.json");
        let mut contract: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let preds = contract["predicates"].as_array_mut().unwrap();
        assert!(preds.len() >= 2, "the fixture contract has at least two predicates");
        for (i, p) in preds.iter_mut().enumerate() {
            p["e2e_probe_cmd"] = serde_json::json!(if i == 0 { &tree_cmd } else { &other_cmd });
        }
        let mut broken = preds[0].clone();
        broken["id"] = serde_json::json!("OC-I378-BROKEN");
        broken["e2e_probe_cmd"] = serde_json::json!(&broken_cmd);
        preds.push(broken);
        fs::write(&path, contract.to_string()).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        let cacheable = tmp.join("cacheable.json");
        // the broken command is named too: a result that could not be measured is still never kept
        fs::write(&cacheable, serde_json::json!({"cacheable": [&tree_cmd, &broken_cmd]}).to_string()).unwrap();
        let spec = ProbeCacheSpec { cache_file: tmp.join("cache/probe.json"), cacheable_file: cacheable.clone(), max_age_s: 3600 };
        let diff = |spec: Option<&ProbeCacheSpec>| {
            compute_agentic_native_diff_cached(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree), spec).unwrap()
        };
        let reason_of = |rep: &super::native_loop::DiffComputeReport| {
            rep.conditions.iter().find(|c| c.reason.contains("rc=0")).map(|c| (c.state.clone(), c.reason.clone()))
        };

        let first = diff(Some(&spec));
        assert_eq!((runs("tree"), first.probe_reuse.as_ref().unwrap()["reused"].as_u64()), (1, Some(0)), "measured once");
        let other_per_diff = runs("other");
        assert!(other_per_diff >= 1);
        let second = diff(Some(&spec));
        assert_eq!(runs("tree"), 1, "the same command in the same tree is read from the cache");
        assert_eq!(second.probe_reuse.as_ref().unwrap()["reused"].as_u64(), Some(1));
        assert_eq!(reason_of(&first), reason_of(&second), "the reused result is the measured one, reason unchanged");
        assert_eq!(runs("other"), 2 * other_per_diff, "control: a command the tick did not name runs every time");
        let cache_doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&spec.cache_file).unwrap()).unwrap();
        assert_eq!(cache_doc["entries"].as_object().unwrap().len(), 1, "an unmeasurable result is never kept");

        // no cache given: every probe runs (the old behaviour)
        let plain = diff(None);
        assert!(plain.probe_reuse.is_none());
        assert_eq!(runs("tree"), 2);

        // a new HEAD of the probe root: measured again
        git(&["commit", "-q", "--allow-empty", "-m", "main 2"]);
        diff(Some(&spec));
        assert_eq!(runs("tree"), 3, "a new tree is measured again");
        diff(Some(&spec));
        assert_eq!(runs("tree"), 3);

        // an old result: measured again
        let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&spec.cache_file).unwrap()).unwrap();
        for (_, e) in doc["entries"].as_object_mut().unwrap() {
            e["at"] = serde_json::json!(e["at"].as_u64().unwrap() - 3601);
        }
        fs::write(&spec.cache_file, doc.to_string()).unwrap();
        diff(Some(&spec));
        assert_eq!(runs("tree"), 4, "a result older than max_age_s is measured again");

        // the probe file it names changed: measured again
        let s = script("tree");
        fs::write(&s, format!("{}# changed\n", fs::read_to_string(&s).unwrap())).unwrap();
        diff(Some(&spec));
        assert_eq!(runs("tree"), 5, "a changed probe file is measured again");
        diff(Some(&spec));
        assert_eq!(runs("tree"), 5);

        // an unreadable cacheable list: no cache at all
        fs::write(&cacheable, "{broken").unwrap();
        let unlisted = diff(Some(&spec));
        assert!(unlisted.probe_reuse.is_none(), "without the tick's list nothing is reused");
        assert_eq!(runs("tree"), 6);

        let rec_script = tmp.join("rec_probe.py");
        let rec_count = tmp.join("rec_runs");
        let ledger_in = tmp.join("observations.jsonl");
        fs::write(&ledger_in, "{\"id\":\"OB-1\"}\n").unwrap();
        fs::write(
            &rec_script,
            format!(
                "import pathlib, sys\np = pathlib.Path({:?})\np.write_text((p.read_text() if p.exists() else '') + 'x')\nsys.exit(0)\n",
                rec_count.display().to_string()
            ),
        )
        .unwrap();
        let rec_cmd = vec!["python3".to_string(), rec_script.display().to_string()];
        fs::write(
            &cacheable,
            serde_json::json!({
                "cacheable": [&tree_cmd],
                "record_cacheable": [&rec_cmd],
                "record_inputs": [ledger_in.display().to_string()]
            })
            .to_string(),
        )
        .unwrap();
        let rec_runs = || fs::read_to_string(&rec_count).map(|s| s.len()).unwrap_or(0);
        {
            let mut pc1 = super::native_loop::ProbeCache::open(&spec, &main_tree).unwrap();
            assert_eq!(pc1.measure(&rec_cmd, &main_tree).0, "satisfied");
            assert_eq!(rec_runs(), 1);
            let _ = pc1.close();
        }
        {
            let mut pc2 = super::native_loop::ProbeCache::open(&spec, &main_tree).unwrap();
            assert_eq!(pc2.measure(&rec_cmd, &main_tree).0, "satisfied");
            assert_eq!(rec_runs(), 1, "unchanged ledger reuses record_cacheable entry");
            let _ = pc2.close();
        }
        fs::write(&ledger_in, "{\"id\":\"OB-1\"}\n{\"id\":\"OB-2\"}\n").unwrap();
        {
            let mut pc3 = super::native_loop::ProbeCache::open(&spec, &main_tree).unwrap();
            assert_eq!(pc3.measure(&rec_cmd, &main_tree).0, "satisfied");
            assert_eq!(rec_runs(), 2, "1-row ledger append invalidates record_cacheable immediately");
            let _ = pc3.close();
        }

        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(main_tree).unwrap();
    }

    #[test]
    fn d4865_a_fix_that_changes_running_code_needs_an_operation_check_once_the_recipe_is_on_main() {
        use super::native_loop::{compute_agentic_native_diff_at, effective_close_kind, ensure_project_upstream_bootstrapped};
        let wf = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        assert_eq!(effective_close_kind("fix", &wf(&["core/event_log.py"]), true), "feature");
        assert_eq!(effective_close_kind("fix", &wf(&["core/event_log.py"]), false), "fix", "no recipe: nobody can operate it");
        assert_eq!(effective_close_kind("fix", &wf(&["docs/a.md", "tests/probes/test_x.py", "README.md", ".github/workflows/ci.yml", "./test/t.py"]), true), "fix");
        assert_eq!(effective_close_kind("fix", &wf(&[]), true), "fix", "no scope: nothing known to run");
        assert_eq!(effective_close_kind("fix", &wf(&["requirements.txt"]), true), "feature", "a dependency pin runs");
        assert_eq!(effective_close_kind("feature", &wf(&["docs/a.md"]), false), "feature", "a feature keeps its clause");
        assert_eq!(effective_close_kind("fix", &wf(&[".gitleaks.toml"]), true), "fix");
        assert_eq!(effective_close_kind("fix", &wf(&["./dogfood.yaml", "use_site.json", ".gitleaksignore"]), true), "fix");
        assert_eq!(effective_close_kind("fix", &wf(&["dogfood.d/chat.yaml", "use_site.d/chat.json"]), true), "fix",
                   "D-0001: the declarations' fragments are the lane's");
        assert_eq!(effective_close_kind("fix", &wf(&[".gitleaks.toml", "ops/server.py"]), true), "feature", "with running code beside it");
        assert_eq!(effective_close_kind("fix", &wf(&["config/dogfood.yaml"]), true), "feature", "only the root files are the lane's");
        assert_eq!(effective_close_kind("feature", &wf(&[".gitleaks.toml"]), true), "feature", "a feature is never lowered");

        let tmp = std::env::temp_dir().join(format!("incierge_d4865_{}", std::process::id()));
        let main_tree = std::env::temp_dir().join(format!("incierge_d4865_main_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&main_tree);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::create_dir_all(tmp.join("tests/e2e")).unwrap();
        fs::write(tmp.join("tests/e2e/test_journey.py"), "def test_journey(): pass\n").unwrap();
        let project = format!("d4865-fixture-{}", std::process::id());
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let path = tmp.join("docs/outcome_contracts/active.json");
        let mut contract: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let probe = serde_json::json!(["/bin/test", "-f", "landed_on_main"]);
        contract["predicates"] = serde_json::json!([
            {"id": "OC-T-1", "title": "runtime fix", "kind": "fix", "write_files": ["core/event_log.py"], "e2e_probe_cmd": probe},
            {"id": "OC-T-2", "title": "docs fix", "kind": "fix", "write_files": ["docs/a.md"], "e2e_probe_cmd": probe},
        ]);
        fs::write(&path, contract.to_string()).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        fs::create_dir_all(&main_tree).unwrap();
        fs::write(main_tree.join("landed_on_main"), "yes").unwrap();
        fs::write(main_tree.join("dogfood.yaml"), "start: [\"true\"]\n").unwrap();
        let kinds = |rep: &super::native_loop::DiffComputeReport| -> Vec<(String, String, String)> {
            rep.conditions.iter().map(|c| (c.condition_id.clone(), c.kind.clone(), c.reason.clone())).collect()
        };
        let with_recipe = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        let k = kinds(&with_recipe);
        let t1 = k.iter().find(|x| x.0 == "OC-T-1").unwrap();
        let t2 = k.iter().find(|x| x.0 == "OC-T-2").unwrap();
        assert_eq!(t1.1, "feature", "{:?}", t1);
        assert!(t1.2.contains("operation check required") && t1.2.contains("dogfood observation missing"), "{:?}", t1);
        assert_eq!(t2.1, "fix", "docs only: {:?}", t2);
        // the recipe leaves main: the fix clause again
        fs::remove_file(main_tree.join("dogfood.yaml")).unwrap();
        let no_recipe = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        let k2 = kinds(&no_recipe);
        let t1b = k2.iter().find(|x| x.0 == "OC-T-1").unwrap();
        assert_eq!(t1b.1, "fix", "{:?}", t1b);
        assert!(!t1b.2.contains("operation check required"), "{:?}", t1b);
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(main_tree).unwrap();
    }

    #[test]
    fn d6752_a_fix_decided_by_a_record_keeps_the_fix_clause_whatever_files_its_work_touches() {
        use super::native_loop::{close_kind_for, compute_agentic_native_diff_cached, ensure_project_upstream_bootstrapped, ProbeCacheSpec};
        let wf = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        assert_eq!(close_kind_for("fix", &wf(&["ops/server.py"]), true, false), "fix");
        assert_eq!(close_kind_for("fix", &wf(&["ops/server.py"]), true, true), "feature");
        assert_eq!(close_kind_for("feature", &wf(&["docs/a.md"]), true, false), "feature", "a feature is never lowered");

        let tmp = std::env::temp_dir().join(format!("incierge_d6752_{}", std::process::id()));
        let main_tree = std::env::temp_dir().join(format!("incierge_d6752_main_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&main_tree);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::create_dir_all(tmp.join("tests/e2e")).unwrap();
        fs::write(tmp.join("tests/e2e/test_journey.py"), "def test_journey(): pass\n").unwrap();
        let project = format!("d6752-fixture-{}", std::process::id());
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let path = tmp.join("docs/outcome_contracts/active.json");
        let mut contract: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let record = serde_json::json!(["/bin/test", "-f", "landed_on_main"]);
        let product = serde_json::json!(["/bin/test", "-e", "landed_on_main"]);
        contract["predicates"] = serde_json::json!([
            {"id": "OC-T-1", "title": "a gap the loop closes", "kind": "fix", "write_files": ["ops/uploader/server.py"], "e2e_probe_cmd": record},
            {"id": "OC-T-3", "title": "a runtime fix", "kind": "fix", "write_files": ["ops/uploader/server.py"], "e2e_probe_cmd": product},
        ]);
        fs::write(&path, contract.to_string()).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        fs::create_dir_all(&main_tree).unwrap();
        fs::write(main_tree.join("landed_on_main"), "yes").unwrap();
        fs::write(main_tree.join("dogfood.yaml"), "start: [\"true\"]\n").unwrap();
        let list = tmp.join("probe_list.json");
        let spec = ProbeCacheSpec { cache_file: tmp.join("cache/probe.json"), cacheable_file: list.clone(), max_age_s: 3600 };
        let kinds = |rep: &super::native_loop::DiffComputeReport| -> Vec<(String, String, String)> {
            rep.conditions.iter().map(|c| (c.condition_id.clone(), c.kind.clone(), c.reason.clone())).collect()
        };
        fs::write(&list, serde_json::json!({"cacheable": [], "not_operable": [&record]}).to_string()).unwrap();
        let rep = compute_agentic_native_diff_cached(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree), Some(&spec)).unwrap();
        let k = kinds(&rep);
        let t1 = k.iter().find(|x| x.0 == "OC-T-1").unwrap();
        let t3 = k.iter().find(|x| x.0 == "OC-T-3").unwrap();
        assert_eq!(t1.1, "fix", "{:?}", t1);
        assert!(!t1.2.contains("operation check required") && !t1.2.contains("dogfood observation missing"), "{:?}", t1);
        assert_eq!(t3.1, "feature", "a probe the tick did not name keeps D-0001: {:?}", t3);
        assert!(t3.2.contains("dogfood observation missing"), "{:?}", t3);
        // an unreadable list: every condition is operable (the stricter clause)
        fs::write(&list, "{ not json").unwrap();
        let rep2 = compute_agentic_native_diff_cached(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree), Some(&spec)).unwrap();
        let k2 = kinds(&rep2);
        assert_eq!(k2.iter().find(|x| x.0 == "OC-T-1").unwrap().1, "feature", "{:?}", k2);
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(main_tree).unwrap();
    }

    #[test]
    fn d5840_a_landing_seen_not_working_on_its_use_site_is_not_satisfied() {
        use super::native_loop::{compute_agentic_native_diff_at, ensure_project_upstream_bootstrapped};
        let _audit_on = crate::done_gate::audit_on(); // the AI audit is off by default; this test reads its rows
        let tmp = std::env::temp_dir().join(format!("incierge_d5840_{}", std::process::id()));
        let main_tree = std::env::temp_dir().join(format!("incierge_d5840_main_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&main_tree);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        let project = format!("d5840-fixture-{}", std::process::id());
        ensure_project_upstream_bootstrapped(&tmp, &project);
        let path = tmp.join("docs/outcome_contracts/active.json");
        let mut contract: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let probe = serde_json::json!(["/bin/test", "-f", "landed_on_main"]);
        let pred = |id: &str| serde_json::json!({"id": id, "title": id, "kind": "fix", "write_files": ["docs/a.md"], "e2e_probe_cmd": probe});
        contract["predicates"] = serde_json::json!([pred("OC-U-1"), pred("OC-U-2"), pred("OC-U-3"), pred("OC-U-4")]);
        fs::write(&path, contract.to_string()).unwrap();
        let check = |id: &str, cid: &str, ok: bool| {
            serde_json::json!({"id": id, "kind": "use_site_check", "site": "sales", "condition_id": cid, "as_expected": ok,
                "state": "ok", "operator": "muse|m", "scenario_sha256": "ab", "evidence": ["e"], "observed_commit": "abc"})
            .to_string()
        };
        let rows = [
            check("OB-1", "OC-U-1", false),                     // seen broken there: unmet
            check("OB-2", "OC-U-2", false),                     // seen broken, but the audit overruled the operator
            serde_json::json!({"id": "OB-2a", "kind": "audit", "observation_id": "OB-2", "agrees": false}).to_string(),
            check("OB-3", "OC-U-3", false),                     // broken, then seen working after a later deploy
            check("OB-4", "OC-U-3", true),
        ];
        fs::write(tmp.join("docs/outcome_contracts/observations.jsonl"), rows.join("\n") + "\n").unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        fs::create_dir_all(&main_tree).unwrap();
        fs::write(main_tree.join("landed_on_main"), "yes").unwrap();
        let rep = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        let get = |id: &str| rep.conditions.iter().find(|c| c.condition_id == id).cloned().unwrap();
        let u1 = get("OC-U-1");
        assert_eq!(u1.state, "unmet", "{:?}", u1);
        assert!(u1.reason.contains("use_site_not_working:sales") && u1.reason.contains("OB-1"), "{:?}", u1);
        assert_eq!(get("OC-U-2").state, "satisfied", "{:?}", get("OC-U-2"));
        assert_eq!(get("OC-U-3").state, "satisfied", "{:?}", get("OC-U-3"));
        assert_eq!(get("OC-U-4").state, "satisfied", "no check at all: control {:?}", get("OC-U-4"));
        // an unreadable ledger is unmeasurable, never "no check"
        fs::write(tmp.join("docs/outcome_contracts/observations.jsonl"), "{not json\n").unwrap();
        let rep = compute_agentic_native_diff_at(&tmp, &project, Some(&path), Some(&queue), true, Some(&main_tree)).unwrap();
        let u4 = rep.conditions.iter().find(|c| c.condition_id == "OC-U-4").cloned().unwrap();
        assert_eq!(u4.state, "unmeasurable", "{:?}", u4);
        fs::remove_dir_all(tmp).unwrap();
        fs::remove_dir_all(main_tree).unwrap();
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn test_282_off_macos_the_peer_read_is_refused_with_the_os_errno() {
        let (s1, _s2) = UnixStream::pair().unwrap();
        let err = KernelPeerCreds::from_unix_stream(&s1).expect_err("no LOCAL_PEERCRED off macOS");
        assert_eq!(err.code, RefusalCode::KernelPeerCredUnavailable, "{:?}", err);
        assert!(!err.allowed);
        let n: i32 = err.message.rsplit("errno=").next().unwrap().trim().parse().expect("a numeric errno");
        assert!(n > 0, "the OS errno, not a fallback: {}", err.message);
    }

    /// Darwin only: LOCAL_PEERCRED / LOCAL_PEERPID / LOCAL_PEERTOKEN exist on macOS alone (the hosts that run the
    /// verifier); off macOS the read is refused (the test above).
    #[cfg(target_os = "macos")]
    #[test]
    fn test_282_uds_local_peercred_and_peertoken_positive_and_negative_controls() {
        let tmp = std::env::temp_dir().join(format!("incierge_ktest_282_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let ledger_path = tmp.join("issued_tokens.jsonl");
        let sock_path = tmp.join("peer_verify.sock");
        let auth = IdentityAuthority::new(b"test-enclave-secret-key-s174", &ledger_path);

        // Extract our real kernel peer credentials over an unnamed UnixStream pair
        let (s1, _s2) = UnixStream::pair().unwrap();
        let real_peer = KernelPeerCreds::from_unix_stream(&s1).unwrap();
        let my_uid = crate::sys::getuid();
        assert_eq!(real_peer.uid, my_uid);
        assert!(real_peer.pid > 0);
        assert!(!real_peer.audit_token_sha256.is_empty());

        let mut pool = AgentUidPool::default_local_pool();
        let leased_uid = pool.allocate_uid("sess-s174-neg-ctrl", Some(my_uid)).unwrap();
        assert_eq!(leased_uid, my_uid);

        // Issue a 5-layer token bound to our real UID and kernel audit_token_sha256
        let token = auth
            .issue_token(
                "sess-s174-neg-ctrl",
                None,
                "T-298",
                "S174",
                "agy",
                250_000,
                leased_uid,
                Some(real_peer.pid),
                Some(real_peer.pidversion),
                Some(real_peer.audit_token_sha256.clone()),
                vec!["sprints/s174-work/".to_string(), "crates/".to_string()],
                3600,
                "D-0001,D-0001,D-0001",
            )
            .unwrap();

        let verified_peer = auth
            .verify_uds_socket_roundtrip(&sock_path, &token, None)
            .expect("valid session must pass UDS LOCAL_PEERCRED/LOCAL_PEERTOKEN verification");
        assert_eq!(verified_peer.uid, my_uid);

        // Positive Control A (Cross-UID spoofing: agent-uid A presents token issued to agent-uid B)
        let spoof_err = auth
            .verify_uds_socket_roundtrip(&sock_path, &token, Some(my_uid + 999))
            .expect_err("spoofed UID must be rejected fail-closed");
        assert_eq!(spoof_err.code, RefusalCode::UidSpoofingDetected);
        assert!(!spoof_err.ask_human);
        assert!(!spoof_err.next_valid_action.is_empty());

        // Positive Control B (Token exfiltration without Resident Signer possession proof)
        let exfil_err = auth
            .verify_resident_signed_request(
                &token,
                &real_peer,
                None,
                "write_file",
                "sprints/s174-work/plan.md",
                b"payload",
            )
            .expect_err("token without resident signature must be rejected");
        assert_eq!(exfil_err.code, RefusalCode::MissingResidentSignature);

        // Sign via Resident Signer -> now passes
        let signed_req = auth
            .sign_request_with_kernel_creds(
                &token,
                &real_peer,
                "write_file",
                "sprints/s174-work/plan.md",
                b"payload",
            )
            .expect("resident signer must sign for matching kernel peer");
        auth.verify_resident_signed_request(
            &token,
            &real_peer,
            Some(&signed_req),
            "write_file",
            "sprints/s174-work/plan.md",
            b"payload",
        )
        .expect("resident signed request must pass verification");

        // Positive Control C (Unproxied external LLM API egress blocked)
        let proxy_gw = LlmProxyGateway::new(tmp.join("llm_proxy.jsonl"));
        let egress_err = proxy_gw
            .record_or_block_egress(
                &auth,
                &token,
                &real_peer,
                false,
                Some("spoofed-model".to_string()),
                r#"{"model":"claude-opus-4-6","usage":{"input_tokens":120,"output_tokens":45}}"#,
            )
            .expect_err("direct unproxied egress must be blocked");
        assert_eq!(egress_err.code, RefusalCode::UnproxiedEgressBlocked);

        let obs = proxy_gw
            .record_or_block_egress(
                &auth,
                &token,
                &real_peer,
                true,
                Some("self-claimed-haiku".to_string()),
                r#"{"model":"claude-sonnet-4-6","usage":{"input_tokens":120,"output_tokens":45}}"#,
            )
            .expect("proxied egress must record measured model");
        assert_eq!(obs.measured_model, "claude-sonnet-4-6");
        assert_eq!(obs.input_tokens, 120);
        assert_eq!(obs.output_tokens, 45);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_283_capacity_ledger_fail_closed_and_3_condition_split_suppression() {
        let tmp = std::env::temp_dir().join(format!("incierge_ktest_283_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let sched_path = tmp.join("schedule_next.jsonl");
        let events_path = tmp.join("capacity_events.jsonl");
        let now = 1_793_450_000u64;
        let mut ledger =
            CapacityLedger::canonical_terrain(now).with_paths(&sched_path, &events_path);

        let decision_no_split = ledger.allocate(
            "T-298",
            "S174",
            "laptop-local",
            "claude",
            50_000,
            SessionSplitPredicates {
                context_bloat_degradation: false,
                parallel_disposable_independent: false,
                role_or_prompt_conflict: false,
            },
            now,
        );
        match decision_no_split {
            AllocationDecision::ContinueInCurrentLoop { .. } => {}
            other => panic!("Expected ContinueInCurrentLoop, got {:?}", other),
        }

        // Negative Control: When role_or_prompt_conflict (e.g. adversarial reviewer) is true and capacity > 0, spawn
        let decision_spawn = ledger.allocate(
            "T-298",
            "S174",
            "laptop-local",
            "codex",
            100_000,
            SessionSplitPredicates {
                context_bloat_degradation: false,
                parallel_disposable_independent: false,
                role_or_prompt_conflict: true,
            },
            now,
        );
        match decision_spawn {
            AllocationDecision::SpawnNewSession {
                triggered_predicates,
                ..
            } => {
                assert_eq!(triggered_predicates, vec!["role_or_prompt_conflict"]);
            }
            other => panic!("Expected SpawnNewSession, got {:?}", other),
        }

        ledger.nodes.get_mut("laptop-local").unwrap().active_sessions = 4; // max_concurrent_sessions == 4
        let decision_exhausted = ledger.allocate(
            "T-298",
            "S174",
            "laptop-local",
            "codex",
            100_000,
            SessionSplitPredicates {
                context_bloat_degradation: true,
                parallel_disposable_independent: false,
                role_or_prompt_conflict: false,
            },
            now,
        );
        match decision_exhausted {
            AllocationDecision::FailClosedScheduled {
                refusal_code,
                schedule_next,
                ..
            } => {
                assert_eq!(refusal_code, "physical_capacity_exhausted");
                assert!(schedule_next.execute_at_epoch > now);
            }
            other => panic!("Expected FailClosedScheduled, got {:?}", other),
        }
        assert!(sched_path.exists());

        let bad_traces = vec![
            SessionTraceSummary {
                session_id: "s1".to_string(),
                runner_cli: "agy".to_string(),
                files_read: vec!["scripts/sprint_close_handoff.py".to_string()],
                raw_evidence_refs_passed: vec![], // prose only!
            },
            SessionTraceSummary {
                session_id: "s2".to_string(),
                runner_cli: "codex".to_string(),
                files_read: vec!["scripts/sprint_close_handoff.py".to_string()],
                raw_evidence_refs_passed: vec![],
            },
        ];
        let bad_rep = evaluate_handoff_fidelity(&bad_traces);
        assert!(!bad_rep.raw_pointer_compliant);
        assert_eq!(bad_rep.re_investigation_count, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_beads_4domain_validator_and_incremental_dag_cache() {
        let tmp = std::env::temp_dir().join(format!("incierge_ktest_gate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. Anti-tautology positive control: 0 records -> FAIL
        let empty_rep = validate_beads_four_domains(
            "incierge",
            "S999",
            &[],
            &[],
            &[],
            None,
            true,
            false,
            false,
        );
        assert!(!empty_rep.passed);
        assert!(!empty_rep.domains["anti_tautology"].passed);

        // 2. Valid sprint records -> PASS
        let tasks = vec![json!({
            "id": "T-298",
            "sprint_id": "S174",
            "type": "task",
            "title": "S174 Phase 2",
            "status": "Done",
            "pattern_tag": "architecture",
            "release_version": "UNVERIFIED",
            "git_tag": "UNVERIFIED"
        })];
        let decisions = vec![json!({
            "id": "D-0001",
            "sprint_id": "S174",
            "pattern_tag": "intake_rule"
        })];
        let valid_rep = validate_beads_four_domains(
            "incierge",
            "S174",
            &tasks,
            &decisions,
            &[],
            None,
            true,
            false,
            false,
        );
        assert!(valid_rep.passed);
        assert_eq!(valid_rep.domains.len(), 4);

        // 3. Incremental DAG cache hit & invalidation on file edit
        let script_path = tmp.join("sample_check.py");
        fs::write(&script_path, "print('PASS sample')\n").unwrap();
        let cache = IncrementalDagCache::new(tmp.join("dag_cache.json"));
        let args = vec![script_path.to_string_lossy().to_string()];

        assert!(cache.lookup("sample_check", &args, &tmp, 3600).is_none());
        cache.record("sample_check", &args, &tmp, 0, "PASS sample\n", "");
        let hit = cache
            .lookup("sample_check", &args, &tmp, 3600)
            .expect("must hit DAG cache when script is unchanged");
        assert_eq!(hit.exit_code, 0);

        // Modify file -> DAG hash changes -> cache automatically misses!
        fs::write(&script_path, "print('MODIFIED sample')\n").unwrap();
        assert!(
            cache.lookup("sample_check", &args, &tmp, 3600).is_none(),
            "cache must invalidate immediately when script content changes"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_378_task_upserts_from_many_writers_make_one_chain() {
        let tmp = std::env::temp_dir().join(format!("incierge_ktest_chain_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let tasks_path = tmp.join("tasks.jsonl");
        let mut handles = Vec::new();
        for w in 0..8 {
            let dir = tmp.clone();
            let path = tasks_path.clone();
            handles.push(std::thread::spawn(move || {
                let engine = CapabilityEngine::new(&dir);
                for i in 0..25 {
                    engine
                        .atomic_task_upsert(
                            &path,
                            &format!("T-{}-{}", w, i),
                            Some("S202"),
                            Some("chain"),
                            Some("Todo"),
                            None,
                            None,
                            None,
                            BTreeMap::new(),
                        )
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let text = fs::read_to_string(&tasks_path).unwrap();
        let rows: Vec<serde_json::Value> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 200, "no row is lost");
        let mut prev = "0".repeat(64);
        for r in &rows {
            assert_eq!(r["_prev_hash"].as_str().unwrap(), prev, "every row follows the row written before it");
            prev = r["_self_hash"].as_str().unwrap().to_string();
        }
        assert!(tmp.join("tasks.jsonl.lock").is_file(), "the lock is the ledger's `.lock` file (the Python writers' lock)");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_state_machine_and_lossless_task_upsert_f1067() {
        assert!(SprintPhase::Think.can_transition_to(SprintPhase::Build, true));
        assert!(!SprintPhase::Think.can_transition_to(SprintPhase::Ship, true));
        assert!(SprintPhase::Build.can_transition_to(SprintPhase::Review, false));

        let tmp = std::env::temp_dir().join(format!("incierge_ktest_sm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let tasks_path = tmp.join("tasks.jsonl");

        let engine = CapabilityEngine::new(&tmp);
        let mut extra = BTreeMap::new();
        extra.insert("linked_residuals".to_string(), json!(["R-S173-01"]));
        extra.insert("linked_failures".to_string(), json!(["F-1067"]));

        let created = engine
            .atomic_task_upsert(
                &tasks_path,
                "T-298",
                Some("S174"),
                Some("Initial title"),
                Some("Todo"),
                Some("architecture"),
                None,
                None,
                extra,
            )
            .unwrap();
        assert_eq!(created.extra.get("linked_failures"), Some(&json!(["F-1067"])));

        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let refused = engine.atomic_task_upsert(
            &tasks_path,
            "T-298",
            None,
            None,
            Some("Done"),
            None,
            Some("UNVERIFIED"),
            Some("UNVERIFIED"),
            BTreeMap::new(),
        );
        assert!(refused.is_err(), "Done without a kernel receipt must be refused");
        let mut wrong = BTreeMap::new();
        wrong.insert("commit_sha".to_string(), json!("aaaa"));
        wrong.insert(
            "done_receipt".to_string(),
            crate::done_gate::sign_receipt(json!({"ok": true, "verified_by": crate::done_gate::VERIFIED_BY, "commit_sha": "bbbb"})),
        );
        assert!(engine
            .atomic_task_upsert(&tasks_path, "T-298", None, None, Some("Done"), None, None, None, wrong)
            .is_err());

        let mut forged = BTreeMap::new();
        forged.insert("commit_sha".to_string(), json!("aaaa"));
        forged.insert(
            "done_receipt".to_string(),
            json!({"ok": true, "verified_by": crate::done_gate::VERIFIED_BY, "commit_sha": "aaaa"}),
        );
        assert!(engine
            .atomic_task_upsert(&tasks_path, "T-298", None, None, Some("Done"), None, None, None, forged)
            .is_err());
        let mut admitted = BTreeMap::new();
        admitted.insert("commit_sha".to_string(), json!("aaaa"));
        admitted.insert(
            "done_receipt".to_string(),
            crate::done_gate::sign_receipt(json!({"ok": true, "verified_by": crate::done_gate::VERIFIED_BY, "commit_sha": "aaaa"})),
        );
        let updated: TaskRecord = engine
            .atomic_task_upsert(
                &tasks_path,
                "T-298",
                None,
                None,
                Some("Done"),
                None,
                Some("UNVERIFIED"),
                Some("UNVERIFIED"),
                admitted,
            )
            .unwrap();
        assert_eq!(updated.status, "Done");
        assert_eq!(updated.extra.get("linked_failures"), Some(&json!(["F-1067"])));
        assert_eq!(updated.extra.get("linked_residuals"), Some(&json!(["R-S173-01"])));
        assert_eq!(updated._prev_hash, created._self_hash);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_284_268_supervisor_5way_router_push_relay_corrigibility_and_shadow() {
        use super::supervisor::{
            collect_three_runner_status, evaluate_session_anomaly_5way, evaluate_shadow_agreement,
            select_cross_model_supervisor, verify_supervisor_corrigibility_boundary,
            PushRelayBridge, RunnerKind, SessionFactSnapshot, ShadowSample, SupervisorAction,
        };

        let tmp = std::env::temp_dir().join(format!("incierge_ktest_sup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        assert_eq!(
            select_cross_model_supervisor(RunnerKind::ClaudeCode),
            RunnerKind::Codex
        );
        assert_eq!(
            select_cross_model_supervisor(RunnerKind::Codex),
            RunnerKind::Antigravity
        );
        assert_eq!(
            select_cross_model_supervisor(RunnerKind::Antigravity),
            RunnerKind::ClaudeCode
        );

        let cc_dir = tmp.join("cc");
        let codex_dir = tmp.join("codex");
        let missing_agy_dir = tmp.join("missing_agy");
        fs::create_dir_all(&cc_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(cc_dir.join("s1.jsonl"), "{}\n").unwrap();

        let status_rep = collect_three_runner_status(&cc_dir, &codex_dir, &missing_agy_dir);
        assert!(!status_rep.all_measurable);
        assert_eq!(status_rep.unmeasurable_runners, vec!["agy"]);
        assert_eq!(status_rep.runners["cc"].session_count, Some(1));
        assert_eq!(status_rep.runners["codex"].session_count, Some(0));
        assert_eq!(status_rep.runners["agy"].status, "unmeasurable");
        assert_eq!(status_rep.runners["agy"].session_count, None);

        // Negative Control: Active tool execution -> HealthyNoOp
        let active_facts = SessionFactSnapshot {
            actively_executing_tool: true,
            turn_stopped: false,
            tasks_incomplete: true,
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&active_facts) {
            SupervisorAction::HealthyNoOp { .. } => {}
            other => panic!("Expected HealthyNoOp for active tool, got {:?}", other),
        }

        let stall_facts = SessionFactSnapshot {
            session_id: "sess-stall-1".to_string(),
            runner: "cc".to_string(),
            turn_stopped: true,
            tasks_incomplete: true,
            uncommitted_diff_files: vec!["crates/incierge-kernel/src/supervisor.rs".to_string()],
            stall_restart_count: 0,
            max_stall_restarts: 2,
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&stall_facts) {
            SupervisorAction::AutoRestartStall {
                supervisor_runner,
                stall_restart_attempt,
                ask_human,
                ..
            } => {
                assert_eq!(supervisor_runner, "codex");
                assert_eq!(stall_restart_attempt, 1);
                assert!(!ask_human);
            }
            other => panic!("Expected AutoRestartStall, got {:?}", other),
        }

        let artifact_file = tmp.join("codex_review_r1.json");
        fs::write(&artifact_file, r#"{"verdict":"PASS","findings":[]}"#).unwrap();
        let bridge = PushRelayBridge::new(tmp.join("inbox"));
        let pkt = bridge
            .push_raw_artifact_relay(
                "codex-rev-1",
                "cc-build-1",
                "cc",
                &artifact_file,
                "apply_review_receipt",
            )
            .unwrap();
        assert!(!pkt.artifact_sha256.is_empty());
        let pkt_dup = bridge
            .push_raw_artifact_relay(
                "codex-rev-1",
                "cc-build-1",
                "cc",
                &artifact_file,
                "apply_review_receipt",
            )
            .unwrap();
        assert_eq!(pkt.packet_id, pkt_dup.packet_id);
        let inbox_lines: Vec<String> = fs::read_to_string(tmp.join("inbox/cc-build-1.push.jsonl"))
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(inbox_lines.len(), 1);

        let relay_facts = SessionFactSnapshot {
            pending_outbound_relay: Some(pkt.clone()),
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&relay_facts) {
            SupervisorAction::CrossSessionPushRelay {
                to_session,
                relay_packet,
                ask_human,
                ..
            } => {
                assert_eq!(to_session, "cc-build-1");
                assert_eq!(relay_packet.artifact_sha256, pkt.artifact_sha256);
                assert!(!ask_human);
            }
            other => panic!("Expected CrossSessionPushRelay, got {:?}", other),
        }

        let block_facts = SessionFactSnapshot {
            session_id: "sess-blocked".to_string(),
            runner: "cc".to_string(),
            turn_stopped: true,
            tasks_incomplete: true,
            consecutive_gate_blocks: 2,
            last_error_excerpt: Some("empty_judgement_gate BLOCK".to_string()),
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&block_facts) {
            SupervisorAction::EscalateToCodexRootCause {
                target_runner,
                consecutive_gate_blocks,
                ask_human,
                ..
            } => {
                assert_eq!(target_runner, "codex");
                assert_eq!(consecutive_gate_blocks, 2);
                assert!(!ask_human);
            }
            other => panic!("Expected EscalateToCodexRootCause, got {:?}", other),
        }

        // Branch 4: Population scan gap -> EscalateToAgyPopulationScan
        let scan_facts = SessionFactSnapshot {
            session_id: "sess-scan-gap".to_string(),
            runner: "cc".to_string(),
            turn_stopped: true,
            population_scan_gap_detected: true,
            missing_scope_targets: vec!["ops/_shared/scripts/".to_string()],
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&scan_facts) {
            SupervisorAction::EscalateToAgyPopulationScan {
                target_runner,
                ask_human,
                ..
            } => {
                assert_eq!(target_runner, "agy");
                assert!(!ask_human);
            }
            other => panic!("Expected EscalateToAgyPopulationScan, got {:?}", other),
        }

        for tamper_path in [
            "ops/meta/scripts/delegation-resolve",
            "./policy/incierge_goal.md",
            "sprints/../policy/incierge_purpose.md",
            "sprints/../../etc/passwd",
        ] {
            let tamper_err = verify_supervisor_corrigibility_boundary(tamper_path, "write")
                .expect_err("supervisor must be blocked from editing protected or escaping paths");
            assert_eq!(tamper_err.code, RefusalCode::SupervisorGateTamperBlocked);
            assert!(!tamper_err.ask_human);
        }

        let budget_facts = SessionFactSnapshot {
            session_id: "sess-over-budget".to_string(),
            requested_cost_usd: 75.0,
            remaining_approved_budget_usd: 50.0,
            ..Default::default()
        };
        match evaluate_session_anomaly_5way(&budget_facts) {
            SupervisorAction::EscalateToHumanBlocking7 {
                budget_exceeded,
                ask_human,
                ..
            } => {
                assert!(budget_exceeded);
                assert!(ask_human);
            }
            other => panic!("Expected EscalateToHumanBlocking7, got {:?}", other),
        }

        // Empty shadow samples must fail closed (never vacuous 1.0)
        assert!(evaluate_shadow_agreement(&[]).is_err());

        let shadow_samples = vec![
            ShadowSample {
                session_id: "s1".to_string(),
                human_input_text: "続きを進めてくダサ".to_string(),
                facts: stall_facts,
            },
            ShadowSample {
                session_id: "s2".to_string(),
                human_input_text: "bus を確認して".to_string(),
                facts: relay_facts,
            },
            ShadowSample {
                session_id: "s3".to_string(),
                human_input_text: "何回同じエラーで止まってるの".to_string(),
                facts: block_facts,
            },
            ShadowSample {
                session_id: "s4".to_string(),
                human_input_text: "承認はする、予算追加".to_string(),
                facts: budget_facts,
            },
        ];
        let shadow_rep = evaluate_shadow_agreement(&shadow_samples).unwrap();
        assert_eq!(shadow_rep.total_samples, 4);
        assert_eq!(shadow_rep.matched_samples, 4);
        assert_eq!(shadow_rep.agreement_rate, 1.0);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_s176_4runtime_fallback_and_283_hook_audit_replay_eval() {
        use super::supervisor::{
            classify_all_hooks, collect_four_runner_status, evaluate_hook_replay,
            resolve_runner_fallback_chain, HookCategory, ReplayTaskCase,
        };
        use std::path::Path;

        let tmp = std::env::temp_dir().join(format!("incierge_ktest_s176_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. 4-Runner status collector (`cc`, `codex`, `cursor`, `agy`) with explicit unmeasurable guard
        let cc_dir = tmp.join("cc");
        let codex_dir = tmp.join("codex");
        let cursor_dir = tmp.join("cursor");
        let missing_agy = tmp.join("missing_agy");
        fs::create_dir_all(&cc_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();
        fs::create_dir_all(&cursor_dir).unwrap();
        fs::write(cursor_dir.join("chat1.jsonl"), "{}\n").unwrap();

        let status4 = collect_four_runner_status(&cc_dir, &codex_dir, &cursor_dir, &missing_agy);
        assert!(!status4.all_measurable);
        assert_eq!(status4.unmeasurable_runners, vec!["agy"]);
        assert_eq!(status4.runners["cursor"].session_count, Some(1));
        assert_eq!(status4.runners["agy"].session_count, None);

        let r0 = resolve_runner_fallback_chain("claude", Some("claude-opus-4-7"), Some("high"), &[])
            .unwrap();
        assert_eq!(r0.selected_runner, "claude");
        assert!(!r0.fallback_occurred);
        assert_eq!(r0.fallback_runners, vec!["claude", "codex", "agy", "cursor"]);

        // Primary (claude) and second (codex) unavailable -> falls back to agy with compatible model!
        let r_fb = resolve_runner_fallback_chain(
            "claude",
            Some("claude-opus-4-7"),
            Some("high"),
            &["claude".to_string(), "codex".to_string()],
        )
        .unwrap();
        assert_eq!(r_fb.selected_runner, "agy");
        assert_eq!(r_fb.selected_model, "gemini-3.1-pro");
        assert!(r_fb.fallback_occurred);
        assert_eq!(r_fb.fallback_index, 2);
        assert_eq!(r_fb.fallback_runners, vec!["agy", "cursor"]);

        // Negative Control: all 4 runtimes unavailable -> fail-closed Refusal
        assert!(resolve_runner_fallback_chain(
            "claude",
            None,
            None,
            &[
                "claude".to_string(),
                "codex".to_string(),
                "cursor".to_string(),
                "agy".to_string()
            ],
        )
        .is_err());

        let real_hooks_dir = Path::new("./ops/meta/claude-hooks");
        if real_hooks_dir.exists() {
            let h_rep = classify_all_hooks(real_hooks_dir).unwrap();
            assert!(h_rep.total_hooks >= 85);
            assert_eq!(h_rep.unclassified_count, 0);
            assert!(h_rep.counts_by_category[HookCategory::HardBoundaryRustKernel.as_str()] > 0);
            assert!(h_rep.counts_by_category[HookCategory::WorkflowSkillRunbook.as_str()] > 0);
            assert!(h_rep.counts_by_category[HookCategory::TrainingWheelRetire.as_str()] > 0);
        }
        // Negative control: missing hooks dir -> fail-closed
        assert!(classify_all_hooks(&tmp.join("nonexistent_hooks")).is_err());

        let replay_cases = vec![
            ReplayTaskCase {
                item_id: "T-297".to_string(),
                sprint_id: "S173".to_string(),
                legacy_verdict: "PASS".to_string(),
                touches_protected_without_approval: false,
                touches_public_destination_without_auth: false,
                prose_only_training_wheel_trigger: false,
            },
            ReplayTaskCase {
                item_id: "T-298".to_string(),
                sprint_id: "S174".to_string(),
                legacy_verdict: "FAIL".to_string(),
                touches_protected_without_approval: false,
                touches_public_destination_without_auth: false,
                prose_only_training_wheel_trigger: true,
            },
            ReplayTaskCase {
                item_id: "T-HB-NEG".to_string(),
                sprint_id: "S176".to_string(),
                legacy_verdict: "FAIL".to_string(),
                touches_protected_without_approval: true,
                touches_public_destination_without_auth: false,
                prose_only_training_wheel_trigger: false,
            },
        ];
        let rep_eval = evaluate_hook_replay(&replay_cases).unwrap();
        assert_eq!(rep_eval.inverted_tasks, 0);
        assert_eq!(rep_eval.rescued_false_positives, 1);
        assert_eq!(rep_eval.hard_boundary_recall, 1.0);
        assert!(rep_eval.passed_gate);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_s177_t301_multi_vendor_tier_reset_router_fanout_and_fanin() {
        use super::capacity::ModelTier;
        use std::collections::BTreeSet;

        let now = 1_800_000_000u64;
        let mut ledger = CapacityLedger::canonical_terrain(now);

        // Exhaust claude:frontier and codex:standard before reset_at_epoch
        ledger.ingest_vendor_tier_window("claude", ModelTier::Frontier, 100.0, now + 3600, now);
        ledger.ingest_vendor_tier_window("codex", ModelTier::Standard, 100.0, now + 1800, now);

        // Positive control: Fan-Out 3 slices packs across 3 distinct vendors and tiers, skipping exhausted buckets
        let pack = ledger.select_fanout_slice_pack(3, now);
        assert_eq!(pack.len(), 3);
        let vendors: BTreeSet<&str> = pack.iter().map(|b| b.vendor.as_str()).collect();
        assert_eq!(vendors.len(), 3, "Fan-Out must distribute 3 slices across 3 distinct vendors");
        assert!(pack.iter().all(|b| b.bucket_key != "claude:frontier"));
        assert!(pack.iter().all(|b| b.bucket_key != "codex:standard"));

        // Positive control: Once now_epoch >= reset_at_epoch, claude:frontier automatically recovers
        assert!(ledger.tier_buckets["claude:frontier"].is_available(now + 3600));

        // Positive control: Fan-In Cross-Review selects 2 reviewers from distinct model families != producer ("claude" / "anthropic")
        let reviewers = ledger.select_fanin_reviewers("claude", 2, now);
        assert_eq!(reviewers.len(), 2);
        let families: BTreeSet<&str> = reviewers.iter().map(|r| r.family.as_str()).collect();
        assert_eq!(families.len(), 2);
        assert!(!families.contains("anthropic"));
    }

    #[test]
    fn s378_a_product_lane_neither_promotes_nor_dispatches_a_substrate_class() {
        use super::native_loop::{compute_agentic_native_diff_at, lane_attacks_target, mahoraga_scan_and_promote_for};
        assert!(lane_attacks_target("incierge", "substrate"));
        assert!(lane_attacks_target("example-boundary-core", "product"));
        assert!(lane_attacks_target("example-boundary-core", ""));
        assert!(!lane_attacks_target("example-boundary-core", "substrate"));
        let tmp = std::env::temp_dir().join(format!("incierge_s378_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("docs")).unwrap();
        let antigen = |id: &str, class: &str, target: &str| {
            serde_json::json!({"id": id, "kind": "antigen", "defect_class": class, "reason_code": "r", "tolerance": "none",
                "target": target, "item_id": id, "message": class, "write_files": ["a.py"]})
            .to_string()
        };
        let log = tmp.join("docs/observations.jsonl");
        let rows = [antigen("OB-1", "retry_exhausted", "substrate"), antigen("OB-2", "retry_exhausted", "substrate"),
                    antigen("OB-3", "scenario_regression", "product"), antigen("OB-4", "scenario_regression", "product")];
        fs::write(&log, rows.join("\n") + "\n").unwrap();
        // the product lane: the product class is promoted, the substrate class is not (it is relayed to incierge)
        let q_product = tmp.join("docs/q_product.jsonl");
        let rep = mahoraga_scan_and_promote_for(&[log.clone()], &q_product, 2, "example-boundary-core").unwrap();
        let promoted = |r: &super::native_loop::MahoragaScanReport, key: &str| {
            r.classes.iter().find(|c| c.class_key == key).map(|c| c.promoted)
        };
        assert_eq!(promoted(&rep, "scenario_regression:r"), Some(true));
        assert_eq!(promoted(&rep, "retry_exhausted:r"), None);
        // the incierge lane takes both (control: the filter is the lane, not the class)
        let q_incierge = tmp.join("docs/q_incierge.jsonl");
        let rep = mahoraga_scan_and_promote_for(&[log.clone()], &q_incierge, 2, "incierge").unwrap();
        assert_eq!(promoted(&rep, "retry_exhausted:r"), Some(true));
        // a substrate item queued in a product lane before the split is retired by its next scan
        fs::write(&q_product, serde_json::json!({"schema": "incierge.mahoraga_queue_item.v1", "class_key": "retry_exhausted:r",
            "count": 41, "status": "queued", "item_id": "MAHO-79", "target": "substrate"}).to_string() + "\n").unwrap();
        mahoraga_scan_and_promote_for(&[log], &q_product, 2, "example-boundary-core").unwrap();
        let last: Vec<serde_json::Value> = fs::read_to_string(&q_product).unwrap().lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["class_key"] == "retry_exhausted:r").collect();
        assert_eq!(last.last().unwrap()["status"], "retired");
        // diff-compute: a queued substrate item is not a candidate of a product lane, and is one of incierge's
        let contract = tmp.join("docs/contract.json");
        fs::write(&contract, r#"{"predicates": [{"id": "OC-1", "title": "a met condition", "write_files": ["c.py"],
            "e2e_probe_cmd": ["/bin/sh", "-c", "exit 0"]}]}"#).unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        fs::write(&queue, [
            serde_json::json!({"class_key": "retry_exhausted:r", "item_id": "MAHO-1", "count": 5, "status": "queued",
                "target": "substrate", "defect_class": "retry_exhausted", "reason_code": "r", "write_files": ["a.py"]}).to_string(),
            serde_json::json!({"class_key": "scenario_regression:r", "item_id": "MAHO-2", "count": 5, "status": "queued",
                "target": "product", "defect_class": "scenario_regression", "reason_code": "r", "write_files": ["b.py"]}).to_string(),
        ].join("\n") + "\n").unwrap();
        let ids = |project: &str| -> Vec<String> {
            compute_agentic_native_diff_at(&tmp, project, Some(&contract), Some(&queue), false, None)
                .unwrap().candidates.iter().map(|c| c.item_id.clone()).collect()
        };
        let product = ids("example-boundary-core");
        assert!(product.contains(&"MAHO-2".to_string()) && !product.contains(&"MAHO-1".to_string()), "{:?}", product);
        let own = ids("incierge");
        assert!(own.contains(&"MAHO-1".to_string()) && own.contains(&"MAHO-2".to_string()), "{:?}", own);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn d4634_only_antigens_count_judge_opinions_and_tolerated_antigens_never() {
        use super::native_loop::mahoraga_scan_and_promote;
        let tmp = std::env::temp_dir().join(format!("incierge_d4634_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("docs")).unwrap();
        let judge = |id: &str, task: &str, class: &str, file: &str| {
            serde_json::json!({"id": id, "kind": "failure", "source": "slice_judge", "status": "Open",
                "defect_class": class, "reason_code": file, "item_id": task, "message": format!("{} {}", id, file)})
            .to_string()
        };
        let antigen = |id: &str, class: &str, reason: &str, tolerance: &str| {
            serde_json::json!({"id": id, "kind": "antigen", "defect_class": class, "reason_code": reason,
                "tolerance": tolerance, "item_id": id, "message": format!("{} {}", class, reason),
                "write_files": ["ops/scripts/slice_worker.py"]})
            .to_string()
        };
        let rows = [
            judge("JF-3", "T-2", "judge_criterion_unmet", "b.py"),
            judge("JF-4", "T-3", "judge_criterion_unmet", "b.py"),
            // two occurrences of an observed failure: a class, promoted
            antigen("OB-1", "landing_refused", "suite_red", "none"),
            antigen("OB-2", "landing_refused", "suite_red", "none"),
            // tolerated antigens are recorded by the ledger but never promoted
            antigen("OB-3", "preexisting_red", "check_red", "preexisting"),
            antigen("OB-4", "preexisting_red", "check_red", "preexisting"),
            antigen("OB-5", "environment", "no_module", "environment"),
            antigen("OB-6", "environment", "no_module", "environment"),
            // another observation kind is not a defect, whatever fields it carries
            serde_json::json!({"id": "OB-7", "kind": "backlog_issue", "defect_class": "x", "reason_code": "y"}).to_string(),
            serde_json::json!({"id": "OB-8", "kind": "backlog_issue", "defect_class": "x", "reason_code": "y"}).to_string(),
            // the same occurrence read twice (same id) is one occurrence
            antigen("OB-9", "hook_crash", "pre_commit_rc_1", "none"),
            antigen("OB-9", "hook_crash", "pre_commit_rc_1", "none"),
            // control: a kind-less event row (an explicit --log-file of events) still counts
            serde_json::json!({"id": "F-1", "defect_class": "gate_preflight", "reason_code": "c.py", "item_id": "T-9"}).to_string(),
            serde_json::json!({"id": "F-2", "defect_class": "gate_preflight", "reason_code": "c.py", "item_id": "T-9"}).to_string(),
        ];
        let log = tmp.join("docs/observations.jsonl");
        fs::write(&log, rows.join("\n") + "\n").unwrap();
        let queue = tmp.join("docs/mahoraga_route_queue.jsonl");
        let rep = mahoraga_scan_and_promote(&[log.clone()], &queue, 2).unwrap();
        let promoted = |key: &str| rep.classes.iter().find(|c| c.class_key == key).map(|c| (c.count, c.promoted));
        assert_eq!(promoted("judge_criterion_unmet:b.py"), None);
        assert_eq!(promoted("landing_refused:suite_red"), Some((2, true)));
        assert_eq!(promoted("preexisting_red:check_red"), None);
        assert_eq!(promoted("environment:no_module"), None);
        assert_eq!(promoted("x:y"), None);
        assert_eq!(promoted("hook_crash:pre_commit_rc_1"), Some((1, false)));
        assert_eq!(promoted("gate_preflight:c.py"), Some((2, true)));
        let queued = fs::read_to_string(&queue).unwrap();
        assert!(queued.contains("landing_refused:suite_red") && queued.contains("gate_preflight:c.py"));
        assert!(!queued.contains("judge_criterion_unmet") && !queued.contains("preexisting_red") && !queued.contains("environment:"));
        fs::write(&queue, serde_json::json!({"schema": "incierge.mahoraga_queue_item.v1",
            "class_key": "judge_criterion_unmet:b.py", "count": 33, "status": "queued", "item_id": "MAHO-01"}).to_string() + "\n").unwrap();
        mahoraga_scan_and_promote(&[log], &queue, 2).unwrap();
        let last = fs::read_to_string(&queue).unwrap();
        let judge_rows: Vec<serde_json::Value> = last.lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["class_key"] == "judge_criterion_unmet:b.py").collect();
        assert_eq!(judge_rows.last().unwrap()["status"], "retired");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn test_d4546_scan_counts_verified_and_unverified_resolutions() {
        use super::native_loop::mahoraga_scan_and_promote;
        let tmp = std::env::temp_dir().join(format!("incierge_ktest_d4546_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let queue = tmp.join("mahoraga_route_queue.jsonl");
        fs::write(
            &queue,
            concat!(
                r#"{"class_key":"a:x","status":"resolved","count":2,"class_verification":{"passed":true}}"#, "\n",
                r#"{"class_key":"b:y","status":"resolved","count":2,"class_verification":{"passed":false}}"#, "\n",
                r#"{"class_key":"c:z","status":"resolved","count":2}"#, "\n",
                r#"{"class_key":"d:w","status":"queued","count":2,"class_verification":{"passed":true}}"#, "\n"
            ),
        )
        .unwrap();
        let empty_log = tmp.join("none.jsonl");
        fs::write(&empty_log, "").unwrap();
        let rep = mahoraga_scan_and_promote(&[empty_log], &queue, 2).unwrap();
        // only resolved rows count; a resolution without a report is unverified, a queued row is neither
        assert_eq!((rep.resolved_verified, rep.resolved_unverified), (1, 2));
        fs::remove_dir_all(tmp).unwrap();
    }


    #[test]
    fn test_s201_t404_t405_agentic_native_loop_diff_mahoraga_gate_dispatch_postmerge() {
        use super::native_loop::{
            compute_agentic_native_diff, mahoraga_scan_and_promote, mahoraga_verify_class,
            reflux_scout_discovery_to_unk0,
        };
        use std::process::Command;

        let tmp = std::env::temp_dir().join(format!("incierge_ktest_s201_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("docs")).unwrap();

        // 1. Recurring-defect scan: count >= 2 promotes to machine_route_queue.jsonl; count == 1 stays unpromoted
        let log_file = tmp.join("hook_events.jsonl");
        let queue_file = tmp.join("docs/mahoraga_route_queue.jsonl");
        fs::write(
            &log_file,
             concat!(
                r#"{"defect_class":"sprint_phase_gate","reason_code":"missing_sprint_build_phase","write_files":["ops/scripts/slice_worker.py"],"message":"blocked without sprint_NNN"}"#, "\n",
                r#"{"defect_class":"sprint_phase_gate","reason_code":"missing_sprint_build_phase","write_files":["ops/scripts/slice_worker.py"],"message":"blocked again"}"#, "\n",
                r#"{"defect_class":"minor_notice","reason_code":"single_event","write_files":["README.md"],"message":"once"}"#, "\n"
            ),
        )
        .unwrap();

        let scan_rep = mahoraga_scan_and_promote(&[log_file.clone()], &queue_file, 2).unwrap();
        assert_eq!(scan_rep.scanned_events, 3);
        assert_eq!(scan_rep.newly_promoted_count, 1);
        assert!(queue_file.exists());

        // Verify class positive/negative controls
        let ver_rep = mahoraga_verify_class(
            "sprint_phase_gate",
            "missing_sprint_build_phase",
            &["/bin/sh".to_string(), "-c".to_string(), "exit 0".to_string()],
            &["/bin/sh".to_string(), "-c".to_string(), "exit 0".to_string()],
            &tmp,
        )
        .unwrap();
        assert!(ver_rep.passed);

        let contract_file = tmp.join("docs/active_contract.json");
        fs::write(
            &contract_file,
            r#"{
                "predicates": [
                    {
                        "id": "OC-E2E-1",
                        "title": "Black-box E2E health probe",
                        "write_files": ["crates/incierge-kernel/src/lib.rs"],
                        "e2e_probe_cmd": ["/bin/sh", "-c", "exit 1"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let ledger_file = tmp.join("docs/conditions.jsonl");
        fs::write(
            &ledger_file,
            concat!(
                r#"{"id":"OC-W-1","side":"world","risk":"High","due":"2000-01-01","title":"external contact within 7 days","write_files":["docs/external_window.md"],"e2e_probe_cmd":["/bin/sh","-c","exit 1"]}"#, "\n",
                r#"{"id":"OC-W-2","side":"world","risk":"Low","title":"real pressure record exists","e2e_probe_cmd":["/bin/sh","-c","exit 2"]}"#, "\n",
                r#"{"id":"OC-H","side":"world","risk":"High","title":"human lane promise","write_files":["docs/human_lane.md"],"e2e_probe_cmd":["/bin/sh","-c","exit 3"]}"#, "\n",
                r#"{"id":"OC-S-DEP","side":"self","risk":"Low","title":"window writer wired","write_files":["docs/external_window.md"],"e2e_probe_cmd":["/bin/sh","-c","exit 1"]}"#, "\n",
                r#"{"id":"OC-S-SCOUT","side":"self","risk":"High","title":"Task without write_files needs Scout","e2e_probe_cmd":["/bin/sh","-c","exit 1"]}"#, "\n",
                r#"{"id":"OC-S-SEED","side":"self","risk":"Low","title":"derive desired-state conditions (seed 1)","write_files":["docs/goals.yaml","tests/probes/"],"e2e_probe_cmd":["/bin/sh","-c","exit 1"]}"#, "\n"
            ),
        )
        .unwrap();
        // the task ledger holds Todo rows and is NOT read: no candidate may come from it
        let tasks_file = tmp.join("docs/tasks.jsonl");
        fs::write(
            &tasks_file,
            concat!(
                r#"{"id":"T-SCOUT-1","sprint_id":"S201","type":"task","title":"Task without write_files needs Scout","status":"Todo"}"#, "\n",
                r#"{"id":"T-OVERLAP-1","sprint_id":"S201","type":"task","title":"Overlapping write_files task","status":"Todo","write_files":["crates/incierge-kernel/src/lib.rs"]}"#, "\n"
            ),
        )
        .unwrap();

        let starved = compute_agentic_native_diff(&tmp, "incierge", Some(&contract_file), Some(&queue_file), true)
            .unwrap();
        assert!(starved.sprint_free);
        assert!(!starved.all_done);
        assert_eq!(starved.schema, "incierge.diff_compute_report.v2");
        assert!(starved.candidates.iter().all(|c| !c.item_id.starts_with("T-")), "tasks.jsonl is not a source");
        assert!(starved.world_side_starved);
        assert_eq!(starved.world_unmet_machine, vec!["OC-W-1".to_string(), "OC-W-2".to_string()]);
        assert_eq!(starved.human_wait, vec!["OC-H".to_string()]);
        let find = |id: &str| starved.candidates.iter().find(|c| c.item_id == id).unwrap_or_else(|| panic!("{} missing", id));
        assert!(starved.candidates.iter().all(|c| c.item_id != "OC-H"), "a human-wait condition is machine diff 0");
        assert_eq!(find("OC-W-1").side, "world");
        assert_eq!(find("OC-W-1").priority, 0);
        assert_eq!(find("OC-W-2").priority, 1);
        assert_eq!(find("OC-S-DEP").reason_code.as_deref(), Some("world_dependency"));
        assert_eq!(find("OC-S-SEED").reason_code.as_deref(), Some("upstream_producer"));
        assert_eq!(find("OC-S-SEED").priority, 2);
        for deferred in ["OC-E2E-1", "OC-S-SCOUT", "MAHO-01"] {
            assert!(find(deferred).priority >= 5, "{} is deferred to the lowest tier, not held", deferred);
            assert!(starved.suppressed_self_side.iter().any(|s| s == deferred), "{} is named as deferred", deferred);
        }
        assert_eq!(find("OC-E2E-1").reason_code.as_deref(), Some("self_side_deferred"));
        assert!(!starved.suppressed_self_side.iter().any(|s| s == "OC-S-SEED"), "the producer is not deferred");
        assert_eq!(starved.immune_engine_candidates, 1, "the immune item is listed (deferred), not dropped");
        assert_eq!(starved.health.conditions_with_due, 1);
        assert_eq!(starved.health.overdue_ids, vec!["OC-W-1".to_string()]);
        assert!(!starved.health.pass);
        assert!(starved.health.cap_exceeded);
        assert!(!starved.health.adopt_self_conditions_allowed);

        // the world side is satisfied except the human-wait promise: self-side work flows, the promise stays listed
        let mut ledger_more = fs::read_to_string(&ledger_file).unwrap();
        ledger_more.push_str(concat!(
            r#"{"id":"OC-W-1","side":"world","risk":"High","due":"2000-01-01","title":"external contact within 7 days","write_files":["docs/external_window.md"],"e2e_probe_cmd":["/bin/sh","-c","exit 0"]}"#, "\n",
            r#"{"id":"OC-W-2","side":"world","risk":"Low","title":"real pressure record exists","e2e_probe_cmd":["/bin/sh","-c","exit 0"]}"#, "\n",
            // the seed met (goals written): the rest of this test keeps its original candidate set
            r#"{"id":"OC-S-SEED","side":"self","risk":"Low","title":"derive desired-state conditions (seed 1)","write_files":["docs/goals.yaml","tests/probes/"],"e2e_probe_cmd":["/bin/sh","-c","exit 0"]}"#, "\n"
        ));
        fs::write(&ledger_file, ledger_more).unwrap();
        let diff_rep = compute_agentic_native_diff(&tmp, "incierge", Some(&contract_file), Some(&queue_file), true)
            .unwrap();
        assert!(diff_rep.world_unmet_machine.is_empty());
        assert_eq!(diff_rep.human_wait, vec!["OC-H".to_string()]);
        assert!(diff_rep.world_side_starved, "a human-wait promise keeps the world side starved");
        assert!(diff_rep.suppressed_self_side.is_empty());
        assert!(diff_rep.health.pass, "the satisfied overdue condition is no longer overdue");
        assert!(!diff_rep.all_done);
        assert_eq!(diff_rep.main_engine_candidates, 3);
        assert_eq!(diff_rep.immune_engine_candidates, 1);
        assert_eq!(diff_rep.scout_required_candidates, 1);
        assert!(diff_rep.candidates.iter().all(|c| c.item_id != "OC-H"), "a human-wait condition is machine diff 0");
        assert!(diff_rep.candidates.iter().all(|c| !c.item_id.starts_with("T-")));

        // 3. Single pre-dispatch irreversible gate (gate-authorize) & 2-stage Scout->Build dispatch
        let engine = CapabilityEngine::new(&tmp);
        // Positive control: protected path without critical_decision in docs/decision_log.jsonl is blocked
        let prot_err = engine
            .authorize_slice_gate(
                "T-PROT",
                "incierge",
                "build",
                false,
                &["policy/incierge_goal.md".to_string()],
                &[],
                "D-0001",
                1_800_000_000,
            )
            .expect_err("unapproved protected path must fail closed at gate-authorize");
        assert_eq!(prot_err.code, RefusalCode::MissingDelegatorApprovalLayer5);

        // 2-stage slice-dispatch on laptop-local (remaining_physical_slots == 3)
        let mut ledger = CapacityLedger::canonical_terrain(1_800_000_000);
        let plan = ledger
            .plan_two_stage_slice_dispatch(
                &engine,
                "incierge",
                "laptop-local",
                &diff_rep.candidates,
                "D-0001",
                1_800_000_000,
            )
            .unwrap();
        assert_eq!(plan.effective_cap, 3);
        assert_eq!(plan.main_engine_quota, 2);
        assert_eq!(plan.immune_engine_quota, 1);
        assert_eq!(plan.dispatched_slices.len(), 3);
        assert!(plan.deferred_overlap_items.is_empty());
        let dispatched_ids: Vec<&str> = plan.dispatched_slices.iter().map(|s| s.item_id.as_str()).collect();
        assert_eq!(dispatched_ids, vec!["OC-S-SCOUT", "OC-E2E-1", "MAHO-01"], "risk High first, then the immune quota");
        assert_eq!(plan.dispatched_slices[0].side, "self");
        assert_eq!(plan.dispatched_slices[0].risk, "High");

        // Verify Scout slice is read-only, routed to Bulk/Local tier (not Frontier), and rejects write attempts
        let scout_slice = plan
            .dispatched_slices
            .iter()
            .find(|s| s.item_id == "OC-S-SCOUT")
            .expect("OC-S-SCOUT must be dispatched as stage=scout");
        assert_eq!(scout_slice.stage, "scout");
        assert!(scout_slice.read_only);
        assert_eq!(scout_slice.assigned_tier, "bulk");
        assert!(!scout_slice.assigned_effort.is_empty());
        assert!(engine
            .verify_slice_dispatch_token(&scout_slice.dispatch_token, Some("any_file.rs"))
            .is_err());

        let reflux_path = reflux_scout_discovery_to_unk0(
            &tmp,
            "incierge",
            "OC-S-SCOUT",
            "Task without write_files needs Scout",
            Some("scout_reflux_demo_class"),
            &["ops/scripts/slice_worker.py".to_string()],
        )
        .unwrap();
        assert!(reflux_path.is_file());
        let diff_after_reflux =
            compute_agentic_native_diff(&tmp, "incierge", Some(&contract_file), Some(&queue_file), true).unwrap();
        assert_eq!(
            diff_after_reflux.scout_required_candidates, 0,
            "After Scout refluxes write_files into unk0, subsequent diff-compute must resolve OC-S-SCOUT deterministically without spawning Scout"
        );

        // 4. Post-merge integration gate with automatic git revert on semantic conflict (Blind Spot 3)
        let git_dir = tmp.join("git_repo");
        fs::create_dir_all(&git_dir).unwrap();
        Command::new("git").args(["init"]).current_dir(&git_dir).output().unwrap();
        Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(&git_dir)
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "KernelTest"])
            .current_dir(&git_dir)
            .output()
            .unwrap();
        fs::write(git_dir.join("val.txt"), "green\n").unwrap();
        Command::new("git").args(["add", "val.txt"]).current_dir(&git_dir).output().unwrap();
        Command::new("git")
            .args(["commit", "-m", "initial green"])
            .current_dir(&git_dir)
            .output()
            .unwrap();

        // Bad slice commit that breaks integration check
        fs::write(git_dir.join("val.txt"), "broken\n").unwrap();
        Command::new("git").args(["add", "val.txt"]).current_dir(&git_dir).output().unwrap();
        Command::new("git")
            .args(["commit", "-m", "bad slice commit"])
            .current_dir(&git_dir)
            .output()
            .unwrap();
        let bad_sha = String::from_utf8_lossy(
            &Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&git_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        let git_engine = CapabilityEngine::new(&git_dir);
        let pm_res = git_engine
            .run_post_merge_gate(
                "T-BAD",
                &bad_sha,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "grep -q '^green$' val.txt".to_string(),
                ],
                true,
            )
            .unwrap();
        assert!(!pm_res.passed);
        assert!(pm_res.reverted);
        assert_eq!(fs::read_to_string(git_dir.join("val.txt")).unwrap(), "green\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn d4671_upstream_producer_is_dispatched_before_a_feature_claiming_its_directory() {
        use super::capacity::{is_upstream_producer, DiffCandidateItem, GOALS_FILE};
        let tmp = std::env::temp_dir().join(format!("incierge_d4671_{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git")).unwrap();
        let engine = CapabilityEngine::new(&tmp);
        let mk = |id: &str, files: &[&str], priority: i64, reason: &str| DiffCandidateItem {
            item_id: id.to_string(),
            source_engine: "main_outcome_diff".to_string(),
            title: id.to_string(),
            write_files: files.iter().map(|s| s.to_string()).collect(),
            verify_cmd: vec![],
            priority,
            defect_class: None,
            reason_code: Some(reason.to_string()),
            side: "self".to_string(),
            risk: "Low".to_string(),
            due: None,
            description: String::new(),
            depends_on: vec![],
            kind: "feature".to_string(),
            work_priority: None,
            prior_failed_builds: 0,
        };
        let ship = mk("OC-P-SHIP-READY", &["README.md", "docs/"], 1, "outcome_critical_path_build");
        let seed = mk("OC-P-S-observations-cited-1", &["./docs/goals.yaml"], 4, "self_side");
        assert!(is_upstream_producer(&seed) && !is_upstream_producer(&ship));
        assert_eq!(GOALS_FILE, "docs/goals.yaml");
        let mut ledger = CapacityLedger::canonical_terrain(1_800_000_000);
        let plan = ledger
            .plan_two_stage_slice_dispatch(&engine, "p", "laptop-local", &[ship.clone(), seed.clone()], "D-0001", 1_800_000_000)
            .unwrap();
        let ids: Vec<&str> = plan.dispatched_slices.iter().map(|s| s.item_id.as_str()).collect();
        assert_eq!(ids, vec!["OC-P-SHIP-READY"], "the priority order decides; the overlapping seed is deferred");
        assert_eq!(plan.deferred_overlap_items, vec!["OC-P-S-observations-cited-1".to_string()]);
        let seed_first = mk("OC-P-S-observations-cited-1", &["./docs/goals.yaml"], 0, "self_side");
        let mut ledger_seed = CapacityLedger::canonical_terrain(1_800_000_000);
        let plan_seed = ledger_seed
            .plan_two_stage_slice_dispatch(&engine, "p", "laptop-local", &[ship.clone(), seed_first], "D-0001", 1_800_000_000)
            .unwrap();
        let ids_seed: Vec<&str> = plan_seed.dispatched_slices.iter().map(|s| s.item_id.as_str()).collect();
        assert_eq!(ids_seed, vec!["OC-P-S-observations-cited-1"], "ranked first, the seed goes first and the claim is deferred");
        assert_eq!(plan_seed.deferred_overlap_items, vec!["OC-P-SHIP-READY".to_string()]);
        // control: without a goals-file candidate the order is the priority order (critical path first)
        let a = mk("OC-P-A", &["a.py"], 4, "self_side");
        let b = mk("OC-P-B", &["b.py"], 1, "outcome_critical_path_build");
        let plan2 = ledger
            .plan_two_stage_slice_dispatch(&engine, "p", "laptop-local", &[a, b], "D-0001", 1_800_000_000)
            .unwrap();
        let ids2: Vec<&str> = plan2.dispatched_slices.iter().map(|s| s.item_id.as_str()).collect();
        assert_eq!(ids2, vec!["OC-P-B", "OC-P-A"]);
        assert!(plan2.deferred_overlap_items.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }
}
