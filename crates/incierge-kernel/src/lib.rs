//! `incierge-kernel` — Apache-2.0 Open-Core Deterministic Rust Kernel.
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
use std::path::Path;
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

#[cfg(test)]
mod tests {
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

        // Mahoraga scan: environment tolerated, recurring antigen promoted at count >= 2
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
