
use crate::identity::{sha256_hex, ActionableRefusal, IdentityAuthority, KernelPeerCreds, RefusalCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The current instant as `YYYY-MM-DDTHH:MM:SSZ` (UTC), without a calendar dependency (Hinnant's civil-from-days).
pub fn utc_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Canonical Sprint Lifecycle Phases (`Think -> Plan -> Plan Review -> Build -> Review -> Test -> Ship -> Verify -> Reflect`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum SprintPhase {
    Think,
    Plan,
    #[serde(rename = "Plan Review")]
    PlanReview,
    Build,
    Review,
    Test,
    Ship,
    Verify,
    Reflect,
}

impl SprintPhase {
    pub const ALL: [SprintPhase; 9] = [
        SprintPhase::Think,
        SprintPhase::Plan,
        SprintPhase::PlanReview,
        SprintPhase::Build,
        SprintPhase::Review,
        SprintPhase::Test,
        SprintPhase::Ship,
        SprintPhase::Verify,
        SprintPhase::Reflect,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            SprintPhase::Think => "Think",
            SprintPhase::Plan => "Plan",
            SprintPhase::PlanReview => "Plan Review",
            SprintPhase::Build => "Build",
            SprintPhase::Review => "Review",
            SprintPhase::Test => "Test",
            SprintPhase::Ship => "Ship",
            SprintPhase::Verify => "Verify",
            SprintPhase::Reflect => "Reflect",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim() {
            "Think" | "think" => Some(SprintPhase::Think),
            "Plan" | "plan" => Some(SprintPhase::Plan),
            "Plan Review" | "plan_review" | "plan-review" | "PlanReview" => {
                Some(SprintPhase::PlanReview)
            }
            "Build" | "build" => Some(SprintPhase::Build),
            "Review" | "review" => Some(SprintPhase::Review),
            "Test" | "test" => Some(SprintPhase::Test),
            "Ship" | "ship" => Some(SprintPhase::Ship),
            "Verify" | "verify" => Some(SprintPhase::Verify),
            "Reflect" | "reflect" => Some(SprintPhase::Reflect),
            _ => None,
        }
    }

    pub fn index(&self) -> usize {
        Self::ALL.iter().position(|p| p == self).unwrap_or(0)
    }

    /// Strict transition verification: allows staying in current phase, advancing 1 step,
    /// or advancing across compressed initial phases (`Think -> Plan -> Plan Review -> Build`).
    pub fn can_transition_to(&self, target: SprintPhase, compressed_prefix: bool) -> bool {
        let cur_idx = self.index();
        let tgt_idx = target.index();
        if tgt_idx == cur_idx || tgt_idx == cur_idx + 1 {
            return true;
        }
        if compressed_prefix && cur_idx <= SprintPhase::Build.index() && tgt_idx <= SprintPhase::Build.index() && tgt_idx > cur_idx {
            return true;
        }
        false
    }
}

/// Lossless Task Record (`F-1067` structural prevention):
/// `#[serde(flatten)] pub extra: BTreeMap<String, Value>` guarantees that updating a task
/// NEVER drops `linked_residuals`, `linked_failures`, `execution`, or any future schema field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRecord {
    pub id: String,
    pub sprint_id: String,
    #[serde(rename = "type", default = "default_task_type")]
    pub record_type: String,
    pub title: String,
    pub status: String,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub pattern_tag: Option<String>,
    #[serde(default)]
    pub release_version: Option<String>,
    #[serde(default)]
    pub git_tag: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
    #[serde(default)]
    pub _prev_hash: String,
    #[serde(default)]
    pub _self_hash: String,
}

fn default_task_type() -> String {
    "task".to_string()
}

impl TaskRecord {
    /// Merge an update into an existing `TaskRecord` without dropping any field (`F-1067` invariant).
    pub fn merge_update(
        existing: Option<&TaskRecord>,
        id: &str,
        sprint_id: Option<&str>,
        title: Option<&str>,
        status: Option<&str>,
        pattern_tag: Option<&str>,
        release_version: Option<&str>,
        git_tag: Option<&str>,
        patch_extra: BTreeMap<String, Value>,
        prev_hash: &str,
    ) -> Self {
        let mut base = match existing {
            Some(ex) => ex.clone(),
            None => {
                let default_sprint = sprint_id.unwrap_or("S000").to_string();
                let default_title = match title {
                    Some(t) if !t.trim().is_empty() => t.to_string(),
                    _ if id.starts_with("MAHO-") => format!("recurring-defect repair task {}", id),
                    _ => title.unwrap_or("").to_string(),
                };
                TaskRecord {
                    id: id.to_string(),
                    sprint_id: default_sprint,
                    record_type: "task".to_string(),
                    title: default_title,
                    status: status.unwrap_or("Todo").to_string(),
                    priority: Some(1),
                    pattern_tag: pattern_tag.map(|s| s.to_string()),
                    release_version: release_version.map(|s| s.to_string()),
                    git_tag: git_tag.map(|s| s.to_string()),
                    extra: BTreeMap::new(),
                    _prev_hash: String::new(),
                    _self_hash: String::new(),
                }
            }
        };

        if let Some(s) = sprint_id {
            base.sprint_id = s.to_string();
        }
        if let Some(t) = title {
            base.title = t.to_string();
        }
        if let Some(st) = status {
            base.status = st.to_string();
        }
        if let Some(pt) = pattern_tag {
            base.pattern_tag = Some(pt.to_string());
        }
        if let Some(rv) = release_version {
            base.release_version = Some(rv.to_string());
        }
        if let Some(gt) = git_tag {
            base.git_tag = Some(gt.to_string());
        }
        for (k, v) in patch_extra {
            base.extra.insert(k, v);
        }
        base._prev_hash = prev_hash.to_string();
        base._self_hash = String::new();
        let bytes = serde_json::to_vec(&base).unwrap_or_default();
        base._self_hash = sha256_hex(&bytes);
        base
    }
}

/// Capability Receipt returned by `CapabilityEngine` atomic operations (`incierge-cap`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityReceipt {
    pub schema: String,
    pub capability: String,
    pub sprint_id: String,
    pub session_id: String,
    pub caller_uid: u32,
    pub caller_audit_token_sha256: String,
    pub target_files: Vec<String>,
    pub prevalidated_scope: bool,
    pub prevalidated_protected_approvals: bool,
    pub receipt_sha256: String,
}

pub struct CapabilityEngine {
    pub repo_root: PathBuf,
}

impl CapabilityEngine {
    pub fn new(repo_root: impl AsRef<Path>) -> Self {
        Self {
            repo_root: repo_root.as_ref().to_path_buf(),
        }
    }

    pub fn is_protected_path(rel_path: &str) -> bool {
        let p = rel_path.trim_start_matches("./");
        p.starts_with("policy/")
            || p.starts_with("ops/meta/")
            || p.starts_with("adr/")
            || matches!(
                p,
                "ARCHITECTURE.md" | "OWNERSHIP.md" | "DISPOSITION.md" | "MANIFEST.yaml" | "records/hook_integrity_baseline.json"
            )
    }

    pub fn has_complete_critical_decision(&self, rel_path: &str) -> bool {
        let log_path = self.repo_root.join("docs/decision_log.jsonl");
        let file = match fs::File::open(log_path) {
            Ok(f) => f,
            Err(_) => return false,
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains(rel_path) || !line.contains("critical_decision") {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
                let ptag = val.get("pattern_tag").and_then(|v| v.as_str()).unwrap_or("");
                let phase = val.get("phase").and_then(|v| v.as_str()).unwrap_or("");
                let ctx = val.get("context").and_then(|v| v.as_str()).unwrap_or("");
                let file_field = val.get("file").and_then(|v| v.as_str()).unwrap_or("");
                if ptag == "critical_decision"
                    && (phase == "complete" || ctx.contains("phase=complete"))
                    && (file_field == rel_path || ctx.contains(&format!("file={}", rel_path)) || ctx.contains(rel_path))
                {
                    return true;
                }
            }
        }
        false
    }

    /// Pre-validate and issue a capability receipt for an atomic file/commit/phase operation.
    pub fn execute_scoped_capability(
        &self,
        authority: &IdentityAuthority,
        token: &crate::identity::IssuedIdentityToken,
        peer: &KernelPeerCreds,
        capability: &str,
        target_files: &[String],
    ) -> Result<CapabilityReceipt, ActionableRefusal> {
        authority.verify_token_and_peer(token, peer, None)?;

        for rel in target_files {
            authority.verify_token_and_peer(token, peer, Some(rel))?;
            if Self::is_protected_path(rel) && !self.has_complete_critical_decision(rel) {
                return Err(ActionableRefusal::new(
                    RefusalCode::MissingDelegatorApprovalLayer5,
                    format!(
                        "Protected path '{}' requires a prior critical_decision (phase=complete) record in docs/decision_log.jsonl",
                        rel
                    ),
                    format!(
                        "Record approval via `incierge_record_decision` or `beads-record decide --pattern-tag critical_decision` for `{}` before executing capability.",
                        rel
                    ),
                ));
            }
        }

        let material = format!(
            "{}|{}|{}|{}|{}|{:?}",
            capability,
            token.sprint_id,
            token.session_id,
            peer.uid,
            peer.audit_token_sha256,
            target_files
        );
        let receipt_sha256 = sha256_hex(material.as_bytes());

        Ok(CapabilityReceipt {
            schema: "incierge.capability_receipt.v1".to_string(),
            capability: capability.to_string(),
            sprint_id: token.sprint_id.clone(),
            session_id: token.session_id.clone(),
            caller_uid: peer.uid,
            caller_audit_token_sha256: peer.audit_token_sha256.clone(),
            target_files: target_files.to_vec(),
            prevalidated_scope: true,
            prevalidated_protected_approvals: true,
            receipt_sha256,
        })
    }

    fn ledger_lock(path: &Path) -> Result<fs::File, String> {
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| e.to_string())?;
        if let Err(e) = crate::sys::lock_exclusive(&f) {
            return Err(format!("cannot lock {}: {}", lock_path.display(), e));
        }
        Ok(f)
    }

    /// Atomically upsert a `TaskRecord` into `tasks.jsonl`, preserving all existing fields (`F-1067` impossible)
    /// and maintaining the `_prev_hash` / `_self_hash` chain.
    pub fn atomic_task_upsert(
        &self,
        tasks_jsonl_path: &Path,
        id: &str,
        sprint_id: Option<&str>,
        title: Option<&str>,
        status: Option<&str>,
        pattern_tag: Option<&str>,
        release_version: Option<&str>,
        git_tag: Option<&str>,
        patch_extra: BTreeMap<String, Value>,
    ) -> Result<TaskRecord, String> {
        let _lock = Self::ledger_lock(tasks_jsonl_path)?;
        let mut last_hash = "0".repeat(64);
        let mut latest: Option<serde_json::Map<String, Value>> = None;
        let mut carried: BTreeMap<String, Value> = BTreeMap::new();
        if tasks_jsonl_path.exists() {
            let file = fs::File::open(tasks_jsonl_path).map_err(|e| e.to_string())?;
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if let Some(h) = obj.get("_self_hash").and_then(|v| v.as_str()) {
                    if !h.is_empty() {
                        last_hash = h.to_string();
                    }
                }
                if obj.get("id").and_then(|v| v.as_str()) == Some(id) {
                    for k in ["sprint_id", "title", "status"] {
                        if let Some(v) = obj.get(k).filter(|v| v.is_string()) {
                            carried.insert(k.to_string(), v.clone());
                        }
                    }
                    latest = Some(obj);
                }
            }
        }
        let existing: Option<TaskRecord> = match latest {
            None => None,
            Some(mut obj) => {
                for (k, dflt) in [("sprint_id", "S000"), ("title", ""), ("status", "Todo")] {
                    if !obj.get(k).map(|v| v.is_string()).unwrap_or(false) {
                        obj.insert(k.to_string(), carried.get(k).cloned().unwrap_or_else(|| json!(dflt)));
                    }
                }
                Some(serde_json::from_value::<TaskRecord>(Value::Object(obj)).map_err(|e| format!("task row {}: {}", id, e))?)
            }
        };
        let mut patch_extra = patch_extra;
        patch_extra.entry("updated_at".to_string()).or_insert_with(|| json!(utc_now_iso()));

        if let Some(st) = status {
            let was_done = existing
                .as_ref()
                .map(|e| e.status.eq_ignore_ascii_case("done"))
                .unwrap_or(false);
            if st.eq_ignore_ascii_case("done") && !was_done {
                let sha = patch_extra
                    .get("commit_sha")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        existing
                            .as_ref()
                            .and_then(|e| e.extra.get("commit_sha"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();
                crate::done_gate::receipt_admits_done(patch_extra.get("done_receipt"), &sha)?;
            }
        }

        let updated = TaskRecord::merge_update(
            existing.as_ref(),
            id,
            sprint_id,
            title,
            status,
            pattern_tag,
            release_version,
            git_tag,
            patch_extra,
            &last_hash,
        );

        if let Some(parent) = tasks_jsonl_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(tasks_jsonl_path)
            .map_err(|e| e.to_string())?;
        let line = serde_json::to_string(&updated).map_err(|e| e.to_string())?;
        fh.write_all(format!("{}\n", line).as_bytes()).map_err(|e| e.to_string())?;

        Ok(updated)
    }

    pub fn update_mahoraga_queue_item(
        &self,
        queue_path: &Path,
        item_id: &str,
        write_files: Option<&[String]>,
        status: Option<&str>,
        scout_attempts: Option<u64>,
    ) -> Result<bool, String> {
        if !queue_path.exists() {
            return Ok(false);
        }
        let file = fs::File::open(queue_path).map_err(|e| e.to_string())?;
        let mut matched: Option<Value> = None;
        for (idx, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(mut row) = serde_json::from_str::<Value>(line.trim()) {
                if !row.is_object() {
                    continue;
                }
                let rid = row
                    .get("item_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("MAHO-{:02}", idx + 1));
                if rid == item_id {
                    row["item_id"] = serde_json::json!(rid);
                    matched = Some(row);
                }
            }
        }
        let Some(mut target) = matched else {
            return Ok(false);
        };
        if let Some(wf) = write_files {
            target["write_files"] = serde_json::json!(wf);
        }
        if let Some(st) = status {
            target["status"] = serde_json::json!(st);
        }
        if let Some(sa) = scout_attempts {
            target["scout_attempts"] = serde_json::json!(sa);
        }
        let mut fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(queue_path)
            .map_err(|e| e.to_string())?;
        let line = serde_json::to_string(&target).map_err(|e| e.to_string())?;
        fh.write_all(format!("{}\n", line).as_bytes()).map_err(|e| e.to_string())?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_slice_gate(
        &self,
        slice_id: &str,
        project: &str,
        stage: &str,
        read_only_requested: bool,
        write_files: &[String],
        blocking_7_flags: &[String],
        authorization_ref: &str,
        now_epoch: u64,
    ) -> Result<SliceDispatchToken, ActionableRefusal> {
        let normalized_stage = match stage.trim().to_lowercase().as_str() {
            "scout" => "scout",
            "build" => "build",
            "probe" => "probe",
            "verify" => "verify",
            "adversarial" => "adversarial",
            "dogfood" => "dogfood",
            "audit" => "audit",
            other => {
                return Err(ActionableRefusal::new(
                    RefusalCode::ScopeViolation,
                    format!(
                        "Unsupported slice stage '{}'; expected scout|build|probe|verify|adversarial|dogfood|audit",
                        other
                    ),
                    "Pass `--stage scout`, `--stage build`, `--stage probe`, `--stage verify`, `--stage adversarial`, \
                     `--stage dogfood`, or `--stage audit`."
                        .to_string(),
                ));
            }
        };

        if read_only_requested && normalized_stage == "build" {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                "Stage 'build' cannot be read-only: a build slice writes its declared write_files".to_string(),
                "Drop `--read-only` and pass the build's `--write-files`, or use `--stage verify --read-only` for a \
                 slice that writes nothing."
                    .to_string(),
            ));
        }
        let read_only = read_only_requested || !matches!(normalized_stage, "build" | "probe" | "verify");
        if read_only && !write_files.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "Stage '{}' is strictly read-only and cannot declare write_files ({:?})",
                    normalized_stage, write_files
                ),
                "Omit `--write-files` for `scout`/`adversarial`/`dogfood`/`audit` slices and for a `--read-only` \
                 probe/verify slice, or use `--stage build`."
                    .to_string(),
            ));
        }

        // Check 7 Blocking Conditions (irreversible operations require explicit user_direct or D-record)
        let has_explicit_auth = !authorization_ref.trim().is_empty()
            && (authorization_ref.contains("D-") || authorization_ref.contains("user_direct_"));
        if !blocking_7_flags.is_empty() && !has_explicit_auth {
            return Err(ActionableRefusal::new(
                RefusalCode::MissingDelegatorApprovalLayer5,
                format!(
                    "7-Blocking irreversible condition(s) {:?} require explicit authorization_ref (D-record or user_direct_*)",
                    blocking_7_flags
                ),
                "Record a `critical_decision` D-record or provide `--auth-ref D-XXXX` before gate-authorize.".to_string(),
            ));
        }

        // Check Layer-0 Corrigibility protected paths
        let mut touches_protected = false;
        for rel in write_files {
            let clean = rel.trim_start_matches("./");
            if clean.contains("..") {
                return Err(ActionableRefusal::new(
                    RefusalCode::SupervisorGateTamperBlocked,
                    format!("Path traversal segment '..' rejected in write_files: '{}'", rel),
                    "Specify canonical repo-relative paths in write_files.".to_string(),
                ));
            }
            if Self::is_protected_path(clean) {
                touches_protected = true;
                if !self.has_complete_critical_decision(clean) {
                    return Err(ActionableRefusal::new(
                        RefusalCode::MissingDelegatorApprovalLayer5,
                        format!(
                            "Protected path '{}' requires a prior critical_decision (phase=complete) record in docs/decision_log.jsonl",
                            clean
                        ),
                        format!(
                            "Record approval via `python3 scripts/record_decision.py` with `pattern_tag=critical_decision` and `phase=complete` for `{}`.",
                            clean
                        ),
                    ));
                }
            }
        }

        let canonical_files: Vec<String> = write_files
            .iter()
            .map(|f| f.trim_start_matches("./").to_string())
            .collect();
        let token_id = format!(
            "sdt-{}-{}",
            slice_id.to_lowercase(),
            &sha256_hex(
                format!(
                    "{}|{}|{}|{:?}|{}|{}",
                    slice_id, project, normalized_stage, canonical_files, authorization_ref, now_epoch
                )
                .as_bytes()
            )[..12]
        );
        let sig_material = format!(
            "incierge.slice_dispatch_token.v1|{}|{}|{}|{}|{}|{}|{:?}|{}|{}",
            token_id,
            slice_id,
            project,
            normalized_stage,
            read_only,
            touches_protected,
            canonical_files,
            authorization_ref,
            now_epoch
        );
        let signature_sha256 = sha256_hex(sig_material.as_bytes());

        Ok(SliceDispatchToken {
            schema: "incierge.slice_dispatch_token.v1".to_string(),
            token_id,
            slice_id: slice_id.to_string(),
            project: project.to_string(),
            stage: normalized_stage.to_string(),
            write_files: canonical_files,
            read_only,
            touches_protected,
            blocking_7_passed: true,
            authorization_ref: authorization_ref.to_string(),
            issued_at_epoch: now_epoch,
            signature_sha256,
        })
    }

    pub fn verify_slice_dispatch_token(
        &self,
        token: &SliceDispatchToken,
        target_write_path: Option<&str>,
    ) -> Result<(), ActionableRefusal> {
        let expected_material = format!(
            "incierge.slice_dispatch_token.v1|{}|{}|{}|{}|{}|{}|{:?}|{}|{}",
            token.token_id,
            token.slice_id,
            token.project,
            token.stage,
            token.read_only,
            token.touches_protected,
            token.write_files,
            token.authorization_ref,
            token.issued_at_epoch
        );
        let expected_sig = sha256_hex(expected_material.as_bytes());
        if token.signature_sha256 != expected_sig {
            return Err(ActionableRefusal::new(
                RefusalCode::InvalidInstanceTokenLayer2,
                format!("SliceDispatchToken '{}' signature mismatch", token.token_id),
                "Issue a fresh token via `incierge-kernel gate-authorize`.".to_string(),
            ));
        }

        if let Some(target) = target_write_path {
            let clean_target = target.trim_start_matches("./");
            if token.read_only {
                return Err(ActionableRefusal::new(
                    RefusalCode::ScopeViolation,
                    format!(
                        "Slice '{}' is in read-only '{}' stage and cannot write to '{}'",
                        token.slice_id, token.stage, clean_target
                    ),
                    "Complete the Scout slice with a JSON write_files manifest, then dispatch a Build slice.".to_string(),
                ));
            }
            let in_scope = token.write_files.iter().any(|allowed| {
                let a = allowed.trim_start_matches("./");
                clean_target == a
                    || (a.ends_with('/') && clean_target.starts_with(a))
                    || clean_target.starts_with(&format!("{}/", a.trim_end_matches('/')))
            });
            if !in_scope {
                return Err(ActionableRefusal::new(
                    RefusalCode::ScopeViolation,
                    format!(
                        "Target path '{}' is outside SliceDispatchToken '{}' write_files {:?}",
                        clean_target, token.token_id, token.write_files
                    ),
                    "Restrict edits to the slice's declared write_files or issue a new gate-authorize token.".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn run_post_merge_gate(
        &self,
        slice_id: &str,
        commit_sha: &str,
        verify_cmd: &[String],
        auto_revert: bool,
    ) -> Result<PostMergeGateResult, ActionableRefusal> {
        self.run_post_merge_gate_with_control(slice_id, commit_sha, verify_cmd, auto_revert, None, "", None)
    }

    pub fn run_post_merge_gate_with_control(
        &self,
        slice_id: &str,
        commit_sha: &str,
        verify_cmd: &[String],
        auto_revert: bool,
        base_sha: Option<&str>,
        verify_kind: &str,
        base_timeout_s: Option<u64>,
    ) -> Result<PostMergeGateResult, ActionableRefusal> {
        if verify_cmd.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                "post-merge-gate requires a non-empty verification command".to_string(),
                "Pass `-- <VERIFY_CMD...>` to `incierge-kernel post-merge-gate`.".to_string(),
            ));
        }

        let output = std::process::Command::new(&verify_cmd[0])
            .args(&verify_cmd[1..])
            .current_dir(&self.repo_root)
            .output()
            .map_err(|e| {
                ActionableRefusal::new(
                    RefusalCode::UnregisteredSession,
                    format!("Failed to execute verify_cmd {:?}: {}", verify_cmd, e),
                    "Verify the test binary/command exists and is executable.".to_string(),
                )
            })?;

        let exit_code = output.status.code().unwrap_or(1);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let passed = exit_code == 0;
        let mut reverted = false;
        let mut revert_commit_sha: Option<String> = None;

        // The control costs one more run of the verify command only when the head is red.
        let base = base_sha.map(str::trim).filter(|b| !b.is_empty());
        let control = match (passed, base) {
            (false, Some(b)) => Some(self.run_base_control(b, verify_cmd, base_timeout_s)),
            _ => None,
        };
        let reading = match (passed, &control) {
            (true, _) => "passed",
            (false, None) => "failed",
            (false, Some(c)) => match c.passed {
                Some(true) => "failed",
                Some(false) => "preexisting",
                None => "unmeasured",
            },
        };

        if reading == "failed" && auto_revert && !commit_sha.trim().is_empty() {
            let rev_out = std::process::Command::new("git")
                .args(["revert", "--no-edit", commit_sha.trim()])
                .current_dir(&self.repo_root)
                .output();
            if let Ok(ro) = rev_out {
                if ro.status.success() {
                    reverted = true;
                    let head_out = std::process::Command::new("git")
                        .args(["rev-parse", "HEAD"])
                        .current_dir(&self.repo_root)
                        .output();
                    if let Ok(ho) = head_out {
                        let sha = String::from_utf8_lossy(&ho.stdout).trim().to_string();
                        if !sha.is_empty() {
                            revert_commit_sha = Some(sha);
                        }
                    }
                }
            }
        }

        let c = control.unwrap_or_default();
        Ok(PostMergeGateResult {
            schema: "incierge.post_merge_gate_result.v2".to_string(),
            slice_id: slice_id.to_string(),
            commit_sha: commit_sha.to_string(),
            verify_cmd: verify_cmd.to_vec(),
            passed,
            exit_code,
            reverted,
            revert_commit_sha,
            stdout_excerpt: stdout.chars().take(500).collect(),
            stderr_excerpt: stderr.chars().take(500).collect(),
            verify_kind: verify_kind.to_string(),
            reading: reading.to_string(),
            base_sha: base.map(str::to_string),
            base_passed: c.passed,
            base_exit_code: c.exit_code,
            base_stdout_excerpt: c.stdout.chars().take(500).collect(),
            base_stderr_excerpt: c.stderr.chars().take(500).collect(),
            base_unmeasurable: c.unmeasurable,
            base_restored: c.restored,
            stdout_tail: tail(&stdout),
            stderr_tail: tail(&stderr),
            base_stdout_tail: tail(&c.stdout),
            base_stderr_tail: tail(&c.stderr),
            red_green: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_post_merge_gate_red_green(
        &self,
        slice_id: &str,
        commit_sha: &str,
        verify_cmd: &[String],
        auto_revert: bool,
        base_sha: Option<&str>,
        verify_kind: &str,
        base_timeout_s: Option<u64>,
        new_tests: &[String],
        test_runner: &[String],
    ) -> Result<PostMergeGateResult, ActionableRefusal> {
        // a `probe` verify is red on the base by design (its file is not there): the base given with it is for the
        // new tests' control alone, and a red head is never read through it as "it was red before"
        let suite_base = if verify_kind == "probe" { None } else { base_sha };
        let mut res = self.run_post_merge_gate_with_control(
            slice_id, commit_sha, verify_cmd, auto_revert, suite_base, verify_kind, base_timeout_s,
        )?;
        let tests: Vec<String> = new_tests.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        if tests.is_empty() || res.reading != "passed" {
            return Ok(res);
        }
        let rg = match base_sha.map(str::trim).filter(|b| !b.is_empty()) {
            Some(b) => self.run_red_green_control(b, commit_sha, &tests, verify_cmd, test_runner, base_timeout_s),
            None => RedGreen {
                state: "unmeasured".to_string(),
                why: "no base commit was given: the new tests cannot be run without the change".to_string(),
                tests: tests.clone(),
                ..Default::default()
            },
        };
        res.reading = match rg.state.as_str() {
            "valid" => "passed",
            "green_on_base" => "not_red_on_base",
            "invalid_red" => "invalid_red",
            "red_on_head" => "red_on_head",
            _ => "unmeasured",
        }
        .to_string();
        if res.reading == "unmeasured" {
            res.base_unmeasurable = Some(format!("red_green:{}", rg.why));
        }
        res.red_green = Some(rg);
        Ok(res)
    }

    /// The new tests on the base: HEAD is detached to `base_sha`, the test files are taken from `commit_sha` (and
    /// nothing else of it), pytest — the verify command's own, up to its `pytest` word — runs them, the files are
    /// taken away again and HEAD is put back where it was. A file that the base already has is not a new test:
    /// unmeasured (an existing test may not be changed to pass — the judge's `criteria_change` rule reads that).
    fn run_red_green_control(
        &self,
        base_sha: &str,
        commit_sha: &str,
        tests: &[String],
        verify_cmd: &[String],
        test_runner: &[String],
        timeout_s: Option<u64>,
    ) -> RedGreen {
        let git = |args: &[&str]| std::process::Command::new("git").args(args).current_dir(&self.repo_root).output();
        let mut rg = RedGreen { tests: tests.to_vec(), base_sha: base_sha.to_string(), restored: Some(true), ..Default::default() };
        let unmeasured = |why: String, rg: &mut RedGreen| {
            rg.state = "unmeasured".to_string();
            rg.why = why;
        };
        let runner: Vec<String> = test_runner.iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
        let mut cmd: Vec<String> = if !runner.is_empty() {
            runner
        } else {
            let pytest_at = verify_cmd.iter().position(|a| {
                a == "pytest" || Path::new(a).file_name().map(|n| n == "pytest").unwrap_or(false)
            });
            let Some(at) = pytest_at else {
                unmeasured(
                    "no test runner was named and the verify command names no pytest: the new tests cannot be run"
                        .to_string(),
                    &mut rg,
                );
                return rg;
            };
            verify_cmd[..=at].to_vec()
        };
        cmd.extend(["-q", "-rfE", "-p", "no:cacheprovider", "--no-header"].iter().map(|s| s.to_string()));
        cmd.extend(tests.iter().cloned());
        rg.cmd = cmd.clone();
        for sha in [base_sha, commit_sha] {
            match git(&["cat-file", "-e", &format!("{}^{{commit}}", sha)]) {
                Ok(o) if o.status.success() => {}
                _ => {
                    unmeasured(format!("commit_not_found:{}", sha), &mut rg);
                    return rg;
                }
            }
        }
        for t in tests {
            if matches!(git(&["cat-file", "-e", &format!("{}:{}", base_sha, t)]), Ok(o) if o.status.success()) {
                unmeasured(format!("not_a_new_test:{} (the base already has it)", t), &mut rg);
                return rg;
            }
            if !matches!(git(&["cat-file", "-e", &format!("{}:{}", commit_sha, t)]), Ok(o) if o.status.success()) {
                unmeasured(format!("test_not_in_commit:{}", t), &mut rg);
                return rg;
            }
        }
        let head = match git(&["rev-parse", "HEAD"]) {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            _ => {
                unmeasured("head_unreadable".to_string(), &mut rg);
                return rg;
            }
        };
        let branch = git(&["symbolic-ref", "-q", "--short", "HEAD"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|b| !b.is_empty());
        match git(&["status", "--porcelain", "--untracked-files=no"]) {
            Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim().is_empty() => {}
            Ok(o) if o.status.success() => {
                unmeasured("worktree_dirty".to_string(), &mut rg);
                return rg;
            }
            _ => {
                unmeasured("status_unreadable".to_string(), &mut rg);
                return rg;
            }
        }
        match git(&["checkout", "-q", "--detach", base_sha]) {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                unmeasured(format!("checkout_failed:{}", String::from_utf8_lossy(&o.stderr).trim()), &mut rg);
                return rg;
            }
            Err(e) => {
                unmeasured(format!("checkout_failed:{}", e), &mut rg);
                return rg;
            }
        }
        let mut placed = true;
        for t in tests {
            if !matches!(git(&["checkout", "-q", commit_sha, "--", t]), Ok(o) if o.status.success()) {
                unmeasured(format!("test_not_placed:{}", t), &mut rg);
                placed = false;
                break;
            }
        }
        if placed {
            // each new test file by itself: a file that passes on the base is not carried by one that fails
            // beside it. The reading is the worst file's: green on the base > red for another reason >
            // unmeasured > valid.
            let rank = |s: &str| match s {
                "green_on_base" => 3,
                "invalid_red" => 2,
                "unmeasured" => 1,
                _ => 0,
            };
            let mut worst: Option<(usize, String, String, Option<i32>, String)> = None;
            let mut valid = 0usize;
            for t in tests {
                let mut one: Vec<String> = cmd[..cmd.len() - tests.len()].to_vec();
                one.push(t.clone());
                let (state, why, code, text) = match run_with_timeout_env(&self.repo_root, &one, timeout_s, WIDE_TERMINAL) {
                    Ok((code, out, err)) => {
                        let text = format!("{}\n{}", out, err);
                        let (state, why) = classify_red(code, &text);
                        (state.to_string(), why, Some(code), text)
                    }
                    Err(why) => ("unmeasured".to_string(), why, None, String::new()),
                };
                if state == "valid" {
                    valid += 1;
                }
                let r = rank(&state);
                if worst.as_ref().map(|w| r > w.0).unwrap_or(true) {
                    worst = Some((r, state, format!("{}: {}", t, why), code, text));
                }
            }
            if let Some((r, state, why, code, text)) = worst {
                rg.state = state;
                rg.why = if r == 0 { format!("{valid} new test file(s) fail on the base by an assertion") } else { why };
                rg.base_exit_code = code;
                rg.base_tail = tail(&text);
            }
        }
        // take the placed tests away again (they are staged additions on the base), then put HEAD back
        for t in tests {
            let _ = git(&["rm", "-q", "-f", "--cached", "--ignore-unmatch", "--", t]);
            let _ = std::fs::remove_file(self.repo_root.join(t));
        }
        let restore = match &branch {
            Some(b) => git(&["checkout", "-q", b]),
            None => git(&["checkout", "-q", "--detach", &head]),
        };
        let restored_ok = matches!(&restore, Ok(o) if o.status.success())
            && git(&["rev-parse", "HEAD"])
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == head)
                .unwrap_or(false);
        if !restored_ok {
            rg.restored = Some(false);
            let why = match &restore {
                Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                Err(e) => e.to_string(),
            };
            unmeasured(format!("restore_failed:{}", why), &mut rg);
            return rg;
        }
        if rg.state == "valid" {
            // green with the change: the verify command may be a suite that does not name the new tests, so they
            // are run on the head here, with the same command
            match run_with_timeout_env(&self.repo_root, &cmd, timeout_s, WIDE_TERMINAL) {
                Ok((0, _, _)) => {}
                Ok((code, out, err)) => {
                    rg.state = "red_on_head".to_string();
                    rg.why = format!("the new tests are red on the base as they should be, and end with exit {code} on the head: the change does not do what its own tests say");
                    rg.base_tail = tail(&format!("{}\n{}", out, err));
                }
                Err(why) => unmeasured(format!("head_run:{}", why), &mut rg),
            }
        }
        rg
    }

    /// Run `verify_cmd` on `base_sha` in this repo_root: detach HEAD to the base, run, put HEAD back where it was
    /// (the branch when there was one). `passed: None` with `unmeasurable` set = the control could not be measured
    /// (no such commit, tracked files modified — never overwritten with `-f` —, checkout failed, timeout, restore
    /// failed). The verify's own build artifacts (target/, __pycache__) are untracked and stay, which is why the
    /// base runs here and not in a fresh worktree (a cold `cargo test` is minutes; the warm one is seconds).
    fn run_base_control(&self, base_sha: &str, verify_cmd: &[String], timeout_s: Option<u64>) -> BaseControl {
        let git = |args: &[&str]| std::process::Command::new("git").args(args).current_dir(&self.repo_root).output();
        let mut c = BaseControl { restored: Some(true), ..Default::default() };
        let unmeasurable = |why: &str, c: &mut BaseControl| {
            c.unmeasurable = Some(why.to_string());
        };
        match git(&["cat-file", "-e", &format!("{}^{{commit}}", base_sha)]) {
            Ok(o) if o.status.success() => {}
            _ => {
                unmeasurable("base_not_found", &mut c);
                return c;
            }
        }
        let head = match git(&["rev-parse", "HEAD"]) {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            _ => {
                unmeasurable("head_unreadable", &mut c);
                return c;
            }
        };
        let branch = git(&["symbolic-ref", "-q", "--short", "HEAD"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|b| !b.is_empty());
        match git(&["status", "--porcelain", "--untracked-files=no"]) {
            Ok(o) if o.status.success() => {
                if !String::from_utf8_lossy(&o.stdout).trim().is_empty() {
                    unmeasurable("worktree_dirty", &mut c);
                    return c;
                }
            }
            _ => {
                unmeasurable("status_unreadable", &mut c);
                return c;
            }
        }
        match git(&["checkout", "-q", "--detach", base_sha]) {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                unmeasurable(&format!("checkout_failed:{}", String::from_utf8_lossy(&o.stderr).trim()), &mut c);
                return c;
            }
            Err(e) => {
                unmeasurable(&format!("checkout_failed:{}", e), &mut c);
                return c;
            }
        }
        match run_with_timeout(&self.repo_root, verify_cmd, timeout_s) {
            Ok((code, out, err)) => {
                c.exit_code = Some(code);
                c.passed = Some(code == 0);
                c.stdout = out;
                c.stderr = err;
            }
            Err(why) => unmeasurable(&why, &mut c),
        }
        let restore = match &branch {
            Some(b) => git(&["checkout", "-q", b]),
            None => git(&["checkout", "-q", "--detach", &head]),
        };
        let restored_ok = matches!(&restore, Ok(o) if o.status.success())
            && git(&["rev-parse", "HEAD"])
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == head)
                .unwrap_or(false);
        if !restored_ok {
            c.restored = Some(false);
            c.passed = None;
            let why = match &restore {
                Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                Err(e) => e.to_string(),
            };
            unmeasurable(&format!("restore_failed:{}", why), &mut c);
        }
        c
    }
}

/// The last 3000 chars of a verify's output: pytest's failure report and "short test summary info", cargo's
/// `failures:` list and `test result:` line all sit at the end (the 500-char head excerpt keeps its old meaning).
fn tail(s: &str) -> String {
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(3000)).collect()
}

#[derive(Debug, Default, Clone)]
struct BaseControl {
    passed: Option<bool>,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    unmeasurable: Option<String>,
    restored: Option<bool>,
}

/// Run a command in `dir`; with `timeout_s` the child is killed at the deadline and the run is `Err("timeout")`.
/// `Err` = the command could not be run or measured (never read as red or green).
/// pytest writes each failure line (`FAILED <id> - <reason>`) to the terminal's width and cuts the reason when it
/// does not fit — 80 columns under a pipe, which leaves `FAILED <id> - ...`. The new tests are run with this, so
/// the reason the control reads is there.
const WIDE_TERMINAL: &[(&str, &str)] = &[("COLUMNS", "4000")];

fn run_with_timeout(dir: &Path, cmd: &[String], timeout_s: Option<u64>) -> Result<(i32, String, String), String> {
    run_with_timeout_env(dir, cmd, timeout_s, &[])
}

fn run_with_timeout_env(
    dir: &Path,
    cmd: &[String],
    timeout_s: Option<u64>,
    env: &[(&str, &str)],
) -> Result<(i32, String, String), String> {
    use std::io::Read;
    let mut child = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .envs(env.iter().copied())
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn_failed:{}", e))?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    // drain both pipes on threads so a chatty verify cannot block on a full pipe
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut b);
        }
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut b);
        }
        b
    });
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if let Some(t) = timeout_s {
                    if started.elapsed().as_secs() >= t {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("timeout:{}s", t));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(format!("wait_failed:{}", e)),
        }
    };
    let out = out_t.join().unwrap_or_default();
    let err = err_t.join().unwrap_or_default();
    Ok((
        status.code().unwrap_or(1),
        String::from_utf8_lossy(&out).to_string(),
        String::from_utf8_lossy(&err).to_string(),
    ))
}

/// Kernel-signed token issued by the single pre-dispatch irreversible gate (`gate-authorize`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SliceDispatchToken {
    pub schema: String,
    pub token_id: String,
    pub slice_id: String,
    pub project: String,
    pub stage: String,
    pub write_files: Vec<String>,
    pub read_only: bool,
    pub touches_protected: bool,
    pub blocking_7_passed: bool,
    pub authorization_ref: String,
    pub issued_at_epoch: u64,
    pub signature_sha256: String,
}

/// Result of deterministic post-merge integration verification (`post-merge-gate`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostMergeGateResult {
    pub schema: String,
    pub slice_id: String,
    pub commit_sha: String,
    pub verify_cmd: Vec<String>,
    pub passed: bool,
    pub exit_code: i32,
    pub reverted: bool,
    pub revert_commit_sha: Option<String>,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    #[serde(default)]
    pub verify_kind: String,
    /// `passed` | `failed` | `preexisting` | `unmeasured` (see `run_post_merge_gate_with_control`)
    #[serde(default)]
    pub reading: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub base_passed: Option<bool>,
    #[serde(default)]
    pub base_exit_code: Option<i32>,
    #[serde(default)]
    pub base_stdout_excerpt: String,
    #[serde(default)]
    pub base_stderr_excerpt: String,
    #[serde(default)]
    pub base_unmeasurable: Option<String>,
    /// false = HEAD could not be put back after the control: the tree is NOT at the merged head any more
    #[serde(default)]
    pub base_restored: Option<bool>,
    /// the last 3000 chars of each stream (where test runners print their failure reports)
    #[serde(default)]
    pub stdout_tail: String,
    #[serde(default)]
    pub stderr_tail: String,
    #[serde(default)]
    pub base_stdout_tail: String,
    #[serde(default)]
    pub base_stderr_tail: String,
    #[serde(default)]
    pub red_green: Option<RedGreen>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedGreen {
    pub state: String,
    pub why: String,
    pub tests: Vec<String>,
    pub base_sha: String,
    #[serde(default)]
    pub base_exit_code: Option<i32>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub base_tail: String,
    #[serde(default)]
    pub restored: Option<bool>,
}

/// The kinds of error that mean a test never reached the product's behaviour on the base.
const NOT_A_RED: [&str; 6] =
    ["ImportError", "ModuleNotFoundError", "SyntaxError", "IndentationError", "NameError", "AttributeError"];

/// The reading of the new tests' run on the base, from pytest's exit code and its short summary (`-rfE`):
/// (`valid` | `green_on_base` | `invalid_red` | `unmeasured`, why). Pure.
pub fn classify_red(exit_code: i32, output: &str) -> (&'static str, String) {
    match exit_code {
        0 => ("green_on_base", "the new tests pass on the base, without the change: they do not test it".to_string()),
        1 => {
            // pytest's summary lines: `FAILED <id> - <Kind>: <message>` (an assertion: `- assert …` or
            // `- AssertionError…`), `ERROR <id> - <Kind>: …` (a fixture or a collection error)
            let mut assertions = 0usize;
            let mut unread = 0usize;
            let mut others: Vec<String> = Vec::new();
            for line in output.lines() {
                let t = line.trim();
                let (is_error, rest) = if let Some(r) = t.strip_prefix("FAILED ") {
                    (false, r)
                } else if let Some(r) = t.strip_prefix("ERROR ") {
                    (true, r)
                } else {
                    continue;
                };
                let said = rest.split_once(" - ").map(|(_, m)| m.trim()).unwrap_or("");
                let kind: String = said.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
                let is_assertion = !is_error && (kind == "assert" || kind == "AssertionError" || kind == "Failed");
                if is_assertion {
                    assertions += 1;
                } else if kind.chars().all(|c| c == '.') {
                    // no reason on the line (`FAILED <id>`), or one cut away (`FAILED <id> - ...`): not read
                    unread += 1;
                } else {
                    others.push(kind);
                }
            }
            if let Some(k) = others.iter().find(|k| NOT_A_RED.contains(&k.as_str())) {
                return ("invalid_red", format!(
                    "a new test is red on the base by {k}, not by an expectation that is not met: it tests something \
                     the base has no way to reach (a helper the commit itself adds) — test through an entry point \
                     the base already has"));
            }
            if !others.is_empty() {
                return ("invalid_red", format!(
                    "a new test is red on the base by {} — only a failed assertion shows what the change changes",
                    others[0]));
            }
            if unread > 0 {
                return ("unmeasured", format!(
                    "{unread} failure line(s) of the new tests carry no reason that could be read: neither a red by                      an assertion nor a red by something else"));
            }
            if assertions == 0 {
                return ("unmeasured", "the new tests ended with exit 1 and no failure line could be read".to_string());
            }
            ("valid", format!("{assertions} new test(s) fail on the base by an assertion"))
        }
        2 | 4 | 5 => ("invalid_red", format!(
            "the new tests could not be collected or run on the base (pytest exit {exit_code}): red because they \
             cannot start there, not because an expectation is not met")),
        other => ("unmeasured", format!("pytest ended with exit {other} on the base")),
    }
}

#[cfg(all(test, unix))]
mod red_green_tests {
    use super::*;

    fn sh(repo: &Path, args: &[&str]) {
        let o = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.name=t", "-c", "user.email=t@x", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?} {}", args, String::from_utf8_lossy(&o.stderr));
    }

    fn rev(repo: &Path, r: &str) -> String {
        let o = std::process::Command::new("git").arg("-C").arg(repo).args(["rev-parse", r]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// A repo whose product is `app.txt` (the base says `rate = 108`, the head `rate = 110`) and whose test runner is
    /// a stand-in `pytest` in the repo: it runs each test file given to it as a shell script and exits with the
    /// worst code. A test file prints the line pytest's short summary would print and exits as pytest would — so the
    /// mechanics (the base is checked out, only the new tests are placed, HEAD comes back) and the reading are both
    /// measured here; the real pytest is measured by scripts/tests/test_build_writes_its_test.py.
    fn repo(tag: &str, tests: &[(&str, &str)]) -> (std::path::PathBuf, String, String, Vec<String>) {
        let d = std::env::temp_dir().join(format!("rg-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("tests")).unwrap();
        sh(&d, &["init", "-q", "-b", "main"]);
        // The repository carries its own identity: the code under test runs plain `git revert` (no -c), and a CI host has none.
        sh(&d, &["config", "user.name", "t"]);
        sh(&d, &["config", "user.email", "t@x"]);
        sh(&d, &["config", "commit.gpgsign", "false"]);
        std::fs::write(d.join("app.txt"), "rate = 108\n").unwrap();
        std::fs::write(
            d.join("pytest"),
            "#!/bin/sh\nrc=0\nfor a in \"$@\"; do case \"$a\" in -*|no:*) ;; *) sh \"$a\"; c=$?; [ $c -gt $rc ] && rc=$c;; esac; done\nexit $rc\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("pytest"), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "base"]);
        let base = rev(&d, "HEAD");
        std::fs::write(d.join("app.txt"), "rate = 110\n").unwrap();
        let mut names = Vec::new();
        for (name, body) in tests {
            std::fs::write(d.join(name), body).unwrap();
            names.push(name.to_string());
        }
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "head: the rate is 110, with its tests (T-1)"]);
        let head = rev(&d, "HEAD");
        (d, base, head, names)
    }

    fn verify(d: &Path, names: &[String]) -> Vec<String> {
        let mut v = vec![d.join("pytest").to_str().unwrap().to_string(), "-q".to_string()];
        v.extend(names.iter().cloned());
        v
    }

    const BY_ASSERTION: &str = "if grep -q 'rate = 110' app.txt; then exit 0; fi\n\
        echo 'FAILED tests/test_rate.sh::test_rate - assert 108 == 110'\nexit 1\n";
    const ALWAYS_GREEN: &str = "exit 0\n";
    const BY_IMPORT: &str = "if grep -q 'rate = 110' app.txt; then exit 0; fi\n\
        echo \"FAILED tests/test_helper.sh::test_helper - ModuleNotFoundError: No module named 'rate_helper'\"\nexit 1\n";
    const NOT_COLLECTED: &str = "if grep -q 'rate = 110' app.txt; then exit 0; fi\n\
        echo 'ERROR tests/test_broken.sh - SyntaxError: invalid syntax'\nexit 2\n";

    fn gate(d: &Path, base: &str, head: &str, names: &[String]) -> PostMergeGateResult {
        CapabilityEngine::new(d.to_str().unwrap())
            .run_post_merge_gate_red_green("T-1", head, &verify(d, names), true, Some(base), "probe", Some(30), names, &[])
            .unwrap()
    }

    #[test]
    fn a_test_red_on_the_base_by_an_assertion_and_green_on_the_head_passes() {
        let (d, base, head, names) = repo("valid", &[("tests/test_rate.sh", BY_ASSERTION)]);
        let r = gate(&d, &base, &head, &names);
        let rg = r.red_green.clone().unwrap();
        assert_eq!((r.reading.as_str(), r.passed, rg.state.as_str(), rg.base_exit_code), ("passed", true, "valid", Some(1)), "{:?}", r);
        assert_eq!(rg.restored, Some(true));
        // HEAD is back on its branch at the merged head, and the tree is the head's
        let o = std::process::Command::new("git").arg("-C").arg(&d).args(["symbolic-ref", "--short", "HEAD"]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "main");
        assert_eq!(rev(&d, "HEAD"), head);
        assert_eq!(std::fs::read_to_string(d.join("app.txt")).unwrap(), "rate = 110\n");
        assert!(d.join("tests/test_rate.sh").is_file() && !r.reverted);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_test_that_passes_without_the_change_is_blocked() {
        let (d, base, head, names) = repo("green", &[("tests/test_always.sh", ALWAYS_GREEN)]);
        let r = gate(&d, &base, &head, &names);
        let rg = r.red_green.clone().unwrap();
        assert_eq!((r.reading.as_str(), rg.state.as_str(), rg.base_exit_code), ("not_red_on_base", "green_on_base", Some(0)), "{:?}", r);
        assert!(r.reading != "passed" && !r.reverted, "nothing is reverted: the commit goes back to its builder");
        assert_eq!(rev(&d, "HEAD"), head);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_test_red_on_the_base_only_because_it_cannot_reach_the_base_is_blocked() {
        for (tag, name, body, want_exit) in [
            ("import", "tests/test_helper.sh", BY_IMPORT, Some(1)),
            ("collect", "tests/test_broken.sh", NOT_COLLECTED, Some(2)),
        ] {
            let (d, base, head, names) = repo(tag, &[(name, body)]);
            let r = gate(&d, &base, &head, &names);
            let rg = r.red_green.clone().unwrap();
            assert_eq!((r.reading.as_str(), rg.state.as_str(), rg.base_exit_code), ("invalid_red", "invalid_red", want_exit), "{tag}: {:?}", r);
            assert!(r.reading != "passed", "{tag}");
            assert_eq!(rev(&d, "HEAD"), head, "{tag}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn one_valid_test_does_not_carry_a_test_that_is_green_on_the_base() {
        // two new test files, one of each kind. Run together they end exit 1 with one assertion — the file that
        // passes on the base leaves no failure line. Each file is run by itself, so it is not carried.
        let (d, base, head, names) = repo("mixed", &[("tests/test_rate.sh", BY_ASSERTION), ("tests/test_always.sh", ALWAYS_GREEN)]);
        let r = gate(&d, &base, &head, &names);
        assert_eq!(r.reading.as_str(), "not_red_on_base", "{:?}", r);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_cannot_be_measured_is_never_read_as_red_or_green() {
        let (d, base, head, names) = repo("unmeasured", &[("tests/test_rate.sh", BY_ASSERTION)]);
        let e = CapabilityEngine::new(d.to_str().unwrap());
        // no base given
        let r = e.run_post_merge_gate_red_green("T-1", &head, &verify(&d, &names), true, None, "probe", None, &names, &[]).unwrap();
        assert_eq!((r.reading.as_str(), r.red_green.clone().unwrap().state.as_str()), ("unmeasured", "unmeasured"));
        // a file the base already has is not a new test
        let old = vec!["app.txt".to_string()];
        let r = e.run_post_merge_gate_red_green("T-1", &head, &verify(&d, &names), true, Some(&base), "probe", None, &old, &[]).unwrap();
        assert_eq!(r.reading.as_str(), "unmeasured");
        assert!(r.red_green.clone().unwrap().why.starts_with("not_a_new_test"), "{:?}", r.red_green);
        // a verify command with no pytest in it
        let other = vec!["true".to_string()];
        let r = e.run_post_merge_gate_red_green("T-1", &head, &other, true, Some(&base), "probe", None, &names, &[]).unwrap();
        assert_eq!(r.reading.as_str(), "unmeasured");
        // the same verify command with the runner named: the tests are run, on the base and on the head
        let runner = vec![d.join("pytest").to_str().unwrap().to_string()];
        let r = e.run_post_merge_gate_red_green("T-1", &head, &other, true, Some(&base), "suite", None, &names, &runner).unwrap();
        assert_eq!((r.reading.as_str(), r.red_green.clone().unwrap().state.as_str()), ("passed", "valid"), "{:?}", r);
        // a dirty tree is not overwritten
        std::fs::write(d.join("app.txt"), "rate = 999\n").unwrap();
        let r = e.run_post_merge_gate_red_green("T-1", &head, &vec!["true".to_string()], true, Some(&base), "probe", None, &names, &[]).unwrap();
        assert_eq!(r.reading.as_str(), "unmeasured");
        assert_eq!(std::fs::read_to_string(d.join("app.txt")).unwrap(), "rate = 999\n");
        // no new test named: the gate is the one it was, and says nothing of red and green
        sh(&d, &["checkout", "-q", "--", "app.txt"]);
        let r = e.run_post_merge_gate_red_green("T-1", &head, &verify(&d, &names), true, Some(&base), "probe", None, &[], &[]).unwrap();
        assert_eq!((r.reading.as_str(), r.red_green.is_none()), ("passed", true));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_test_that_is_red_on_the_base_and_on_the_head_is_blocked() {
        // the suite the unit is verified by does not name the new test (`true`), and the test fails on both trees
        let never = "echo 'FAILED tests/test_never.sh::test_rate - assert 108 == 115'\nexit 1\n";
        let (d, base, head, names) = repo("redhead", &[("tests/test_never.sh", never)]);
        let runner = vec![d.join("pytest").to_str().unwrap().to_string()];
        let r = CapabilityEngine::new(d.to_str().unwrap())
            .run_post_merge_gate_red_green("T-1", &head, &["true".to_string()], true, Some(&base), "suite", Some(30), &names, &runner)
            .unwrap();
        assert_eq!((r.reading.as_str(), r.red_green.clone().unwrap().state.as_str()), ("red_on_head", "red_on_head"), "{:?}", r);
        assert!(r.reading != "passed" && !r.reverted);
        assert_eq!(rev(&d, "HEAD"), head);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failure_line_without_a_readable_reason_is_unmeasured_not_a_red_by_something_else() {
        let cut = "FAILED tests/probes/test_probe_t_v.py::test_vp1_a_price_of_1000_gives_a_fee_of_1100\n\
                   FAILED tests/probes/test_probe_t_v.py::test_vp3_a_price_of_zero_is_refused - ...\n\
                   2 failed, 1 passed in 0.01s\n";
        assert_eq!(classify_red(1, cut).0, "unmeasured");
        // one line read as an assertion does not carry the line that was not read
        let half = "FAILED t.py::test_a - assert 1080 == 1100\nFAILED t.py::test_b - ...\n";
        assert_eq!(classify_red(1, half).0, "unmeasured");
        // a red by something else that WAS read is still refused, whatever else was cut
        let import = "FAILED t.py::test_a - ModuleNotFoundError: No module named 'x'\nFAILED t.py::test_b - ...\n";
        assert_eq!(classify_red(1, import).0, "invalid_red");
        // control: the same two failures with their reasons on the line
        let whole = "FAILED t.py::test_a - assert 1080 == 1100\nFAILED t.py::test_b - Failed: DID NOT RAISE ValueError\n";
        assert_eq!(classify_red(1, whole).0, "valid");
    }

    #[test]
    fn a_probe_verify_red_on_the_head_is_failed_never_preexisting() {
        // the verify IS the new test, and it fails with the change too. With the base given (for the control) the
        // suite rule would call it "red before, not this merge's doing" — the test file is not on the base at all
        let never = "echo 'FAILED tests/test_never.sh::test_rate - assert 108 == 115'\nexit 1\n";
        let (d, base, head, names) = repo("probered", &[("tests/test_never.sh", never)]);
        let e = CapabilityEngine::new(d.to_str().unwrap());
        let r = e
            .run_post_merge_gate_red_green("T-1", &head, &verify(&d, &names), false, Some(&base), "probe", Some(30), &names, &[])
            .unwrap();
        assert_eq!(r.reading.as_str(), "failed", "{:?}", r);
        assert!(r.red_green.is_none());
        // control: the same call as a suite verify is read through the base (red there too: the file is absent)
        let s = e
            .run_post_merge_gate_red_green("T-1", &head, &verify(&d, &names), false, Some(&base), "suite", Some(30), &names, &[])
            .unwrap();
        assert_eq!(s.reading.as_str(), "preexisting", "{:?}", s);
        assert_eq!(rev(&d, "HEAD"), head);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_reading_of_pytests_summary() {
        let ok = |code: i32, out: &str| classify_red(code, out).0;
        assert_eq!(ok(1, "FAILED t.py::a - assert 108 == 110\n1 failed in 0.1s"), "valid");
        assert_eq!(ok(1, "FAILED t.py::a - AssertionError: rate\nFAILED t.py::b - assert not True"), "valid");
        assert_eq!(ok(1, "FAILED t.py::a - Failed: no refusal was raised"), "valid");
        assert_eq!(ok(0, "1 passed"), "green_on_base");
        assert_eq!(ok(1, "FAILED t.py::a - ModuleNotFoundError: No module named 'h'"), "invalid_red");
        assert_eq!(ok(1, "FAILED t.py::a - ImportError: cannot import name 'f'"), "invalid_red");
        assert_eq!(ok(1, "FAILED t.py::a - AttributeError: module 'm' has no attribute 'f'"), "invalid_red");
        assert_eq!(ok(1, "FAILED t.py::a - assert 1 == 2\nFAILED t.py::b - NameError: name 'f' is not defined"), "invalid_red");
        assert_eq!(ok(1, "FAILED t.py::a - TypeError: f() takes 1 positional argument"), "invalid_red");
        assert_eq!(ok(1, "ERROR t.py::a - RuntimeError: fixture"), "invalid_red");
        for code in [2, 4, 5] {
            assert_eq!(ok(code, "ERROR t.py - SyntaxError: invalid syntax"), "invalid_red", "exit {code}");
        }
        assert_eq!(ok(1, "something failed, with no summary line"), "unmeasured");
        assert_eq!(ok(3, "INTERNALERROR"), "unmeasured");
        assert_eq!(ok(137, ""), "unmeasured");
        assert!(classify_red(1, "FAILED t.py::a - ImportError: x").0 != "valid");
    }
}

#[cfg(all(test, unix))]
mod post_merge_gate_tests {
    use super::*;

    fn sh(repo: &Path, args: &[&str]) {
        let o = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.name=t", "-c", "user.email=t@x", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?} {}", args, String::from_utf8_lossy(&o.stderr));
    }

    fn rev(repo: &Path, r: &str) -> String {
        let o = std::process::Command::new("git").arg("-C").arg(repo).args(["rev-parse", r]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// base commit has `kept.txt`; the head commit deletes it. `test -e kept.txt` is a suite that the head broke.
    fn repo(tag: &str) -> (std::path::PathBuf, String, String) {
        let d = std::env::temp_dir().join(format!("pmg-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        sh(&d, &["init", "-q", "-b", "main"]);
        // The repository carries its own identity: the code under test runs plain `git revert` (no -c), and a CI host has none.
        sh(&d, &["config", "user.name", "t"]);
        sh(&d, &["config", "user.email", "t@x"]);
        sh(&d, &["config", "commit.gpgsign", "false"]);
        std::fs::write(d.join("kept.txt"), "k").unwrap();
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "base"]);
        let base = rev(&d, "HEAD");
        sh(&d, &["rm", "-q", "kept.txt"]);
        sh(&d, &["commit", "-q", "-m", "head deletes kept.txt (T-1)"]);
        let head = rev(&d, "HEAD");
        (d, base, head)
    }

    fn cmd(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn head_red_base_green_is_failed_and_reverted_with_head_restored_on_its_branch() {
        let (d, base, head) = repo("failed");
        let e = CapabilityEngine::new(d.to_str().unwrap());
        let r = e
            .run_post_merge_gate_with_control("T-1", &head, &cmd(&["test", "-e", "kept.txt"]), true, Some(&base), "suite", Some(30))
            .unwrap();
        assert_eq!((r.reading.as_str(), r.passed, r.base_passed), ("failed", false, Some(true)));
        assert!(r.reverted && r.revert_commit_sha.is_some(), "{:?}", r);
        assert_eq!(r.base_restored, Some(true));
        // the control left HEAD on the branch (the revert then landed on it)
        let o = std::process::Command::new("git").arg("-C").arg(&d).args(["symbolic-ref", "--short", "HEAD"]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "main");
        assert_eq!(rev(&d, "HEAD^"), head);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn head_red_base_red_is_preexisting_and_nothing_is_reverted() {
        let (d, base, head) = repo("preexisting");
        let e = CapabilityEngine::new(d.to_str().unwrap());
        let r = e
            .run_post_merge_gate_with_control("T-1", &head, &cmd(&["test", "-e", "never.txt"]), true, Some(&base), "suite", Some(30))
            .unwrap();
        assert_eq!((r.reading.as_str(), r.passed, r.base_passed), ("preexisting", false, Some(false)));
        assert!(!r.reverted && r.revert_commit_sha.is_none());
        assert_eq!(rev(&d, "HEAD"), head, "no revert, HEAD is the merged head again");
        assert_eq!(r.base_sha.as_deref(), Some(base.as_str()));
        assert!(r.base_stdout_tail.is_empty() && r.stdout_tail.is_empty(), "`test -e` prints nothing");
        sh(&d, &["checkout", "-q", "--detach", &head]);
        let r = e
            .run_post_merge_gate_with_control("T-1", &head, &cmd(&["test", "-e", "never.txt"]), true, Some(&base), "suite", Some(30))
            .unwrap();
        assert_eq!(r.reading, "preexisting");
        assert_eq!(rev(&d, "HEAD"), head);
        let o = std::process::Command::new("git").arg("-C").arg(&d).args(["symbolic-ref", "-q", "HEAD"]).output().unwrap();
        assert!(!o.status.success(), "still detached, not silently put on a branch");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_probe_gets_no_control_and_a_green_head_runs_the_command_once() {
        let (d, base, head) = repo("probe");
        let e = CapabilityEngine::new(d.to_str().unwrap());
        // probe kind: no base → red is failed, as before (reverted)
        let r = e.run_post_merge_gate_with_control("T-1", &head, &cmd(&["test", "-e", "never.txt"]), false, None, "probe", None).unwrap();
        assert_eq!((r.reading.as_str(), r.base_passed, r.base_sha.is_none()), ("failed", None, true));
        // green head: the control never runs even when a base is given (base_passed stays None, reading passed)
        let r = e.run_post_merge_gate_with_control("T-1", &head, &cmd(&["true"]), true, Some(&base), "suite", None).unwrap();
        assert_eq!((r.reading.as_str(), r.passed, r.base_passed), ("passed", true, None));
        assert_eq!(r.schema, "incierge.post_merge_gate_result.v2");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unmeasurable_base_is_unmeasured_not_failed_and_not_preexisting() {
        let (d, _base, head) = repo("unmeasured");
        let e = CapabilityEngine::new(d.to_str().unwrap());
        // no such base commit
        let r = e
            .run_post_merge_gate_with_control("T-1", &head, &cmd(&["test", "-e", "never.txt"]), true, Some("0123456789abcdef0123456789abcdef01234567"), "suite", None)
            .unwrap();
        assert_eq!((r.reading.as_str(), r.base_passed, r.reverted), ("unmeasured", None, false));
        assert_eq!(r.base_unmeasurable.as_deref(), Some("base_not_found"));
        // a tracked file modified in the tree: the control refuses to overwrite it (never `checkout -f`)
        std::fs::write(d.join("other.txt"), "o").unwrap();
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "other"]);
        let head2 = rev(&d, "HEAD");
        std::fs::write(d.join("other.txt"), "modified").unwrap();
        let r = e
            .run_post_merge_gate_with_control("T-1", &head2, &cmd(&["test", "-e", "never.txt"]), true, Some(&head), "suite", None)
            .unwrap();
        assert_eq!((r.reading.as_str(), r.base_unmeasurable.as_deref()), ("unmeasured", Some("worktree_dirty")));
        assert_eq!(std::fs::read_to_string(d.join("other.txt")).unwrap(), "modified");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_control_that_overruns_its_budget_is_unmeasured_and_head_is_restored() {
        let (d, base, head) = repo("timeout");
        let e = CapabilityEngine::new(d.to_str().unwrap());
        // `sleep 5` is red on the head only through the timeout path: head run = `test -e kept.txt` style is not
        // reusable here, so the command is a script that fails fast on the head and sleeps on the base
        let script = d.join("..").join(format!("pmg-slow-{}.sh", std::process::id()));
        std::fs::write(&script, "#!/bin/sh\nif test -e kept.txt; then sleep 5; fi\nexit 1\n").unwrap();
        let mut perm = std::fs::metadata(&script).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perm.set_mode(0o755);
        std::fs::set_permissions(&script, perm).unwrap();
        let r = e
            .run_post_merge_gate_with_control("T-1", &head, &cmd(&[script.to_str().unwrap()]), true, Some(&base), "suite", Some(1))
            .unwrap();
        assert_eq!(r.reading, "unmeasured");
        assert!(r.base_unmeasurable.as_deref().unwrap_or("").starts_with("timeout"), "{:?}", r.base_unmeasurable);
        assert_eq!(rev(&d, "HEAD"), head);
        assert!(!r.reverted);
        let _ = std::fs::remove_file(&script);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(all(test, unix))]
mod d4620_stage_tests {
    use super::*;

    #[test]
    fn dogfood_and_audit_are_read_only_stages_and_an_unknown_stage_is_refused() {
        let d = std::env::temp_dir().join(format!("sm-d4620-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let e = CapabilityEngine::new(&d);
        let t = e
            .authorize_slice_gate("OC-1-dogfood", "p", "dogfood", false, &[], &[], "D-0001", 1)
            .expect("dogfood is a stage");
        assert_eq!((t.stage.as_str(), t.read_only), ("dogfood", true));
        let t = e.authorize_slice_gate("OC-1-audit", "p", "Audit", false, &[], &[], "D-0001", 1).expect("audit is a stage");
        assert_eq!((t.stage.as_str(), t.read_only), ("audit", true));
        // the operator writes only the observation ledger and its evidence dir: no repo write files
        assert!(e.authorize_slice_gate("x", "p", "dogfood", false, &["src/a.py".into()], &[], "D-0001", 1).is_err());
        assert!(e.authorize_slice_gate("x", "p", "audit", false, &["src/a.py".into()], &[], "D-0001", 1).is_err());
        // negative: a stage that is not one is still refused
        assert!(e.authorize_slice_gate("x", "p", "dogfoods", false, &[], &[], "D-0001", 1).is_err());
        let b = e.authorize_slice_gate("x", "p", "build", false, &["src/a.py".into()], &[], "D-0001", 1).unwrap();
        assert!(!b.read_only);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn an_explicit_read_only_verify_is_signed_read_only_and_only_narrows() {
        let d = std::env::temp_dir().join(format!("sm-readonly-verify-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let e = CapabilityEngine::new(&d);
        for stage in ["verify", "probe", "Verify"] {
            let t = e
                .authorize_slice_gate("MAIN-INTEGRATION-PROBE", "p", stage, true, &[], &[], "D-0001", 7)
                .expect("a read-only verify/probe with no write_files is authorized");
            assert!(t.read_only, "{stage}: the request is signed");
            assert!(t.write_files.is_empty());
            e.verify_slice_dispatch_token(&t, None).expect("the read-only token verifies");
            let refused = e
                .verify_slice_dispatch_token(&t, Some("src/a.py"))
                .expect_err("a read-only token cannot write");
            assert_eq!(refused.code, RefusalCode::ScopeViolation);
            // the read_only bit is inside the signature: flipping it breaks the token
            let mut flipped = t.clone();
            flipped.read_only = false;
            assert_eq!(
                e.verify_slice_dispatch_token(&flipped, None).unwrap_err().code,
                RefusalCode::InvalidInstanceTokenLayer2
            );
        }
        // negative control: the same verify without the request is writable, as before
        let w = e.authorize_slice_gate("MAIN-INTEGRATION-PROBE", "p", "verify", false, &[], &[], "D-0001", 7).unwrap();
        assert!(!w.read_only);
        // read-only with write_files is refused (unchanged rule)
        let r = e
            .authorize_slice_gate("x", "p", "verify", true, &["src/a.py".into()], &[], "D-0001", 7)
            .expect_err("a read-only verify cannot declare write_files");
        assert_eq!(r.code, RefusalCode::ScopeViolation);
        // a build cannot be read-only, with or without write_files
        for files in [vec![], vec!["src/a.py".to_string()]] {
            let r = e
                .authorize_slice_gate("x", "p", "build", true, &files, &[], "D-0001", 7)
                .expect_err("a read-only build is refused");
            assert_eq!(r.code, RefusalCode::ScopeViolation);
        }
        // an already read-only stage is unchanged by the request
        let s = e.authorize_slice_gate("x-scout", "p", "scout", true, &[], &[], "D-0001", 7).unwrap();
        assert!(s.read_only);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn s378_upsert_merges_onto_a_partial_python_row_and_stamps_updated_at() {
        let d = std::env::temp_dir().join(format!("sm-s378-{}-{}", std::process::id(), utc_now_iso().replace(':', "")));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("tasks.jsonl");
        let full = json!({"id": "OC-1", "sprint_id": "S000", "title": "the unit", "status": "Todo",
                          "hold_reason": "old hold", "updated_at": "2026-11-09T00:27:58Z", "_self_hash": "aaa"});
        let partial = json!({"id": "OC-1", "status": "Todo", "lifecycle_stage": "awaiting_origin_main_push",
                             "landed_commit_sha": "abc1234", "hold_reason": "", "updated_at": "2026-11-11T08:03:46Z",
                             "_self_hash": "bbb"});
        let other = json!({"id": "OC-2", "_self_hash": "ccc"});
        std::fs::write(&p, format!("{}\n{}\n{}\n", full, partial, other)).unwrap();
        let e = CapabilityEngine::new(&d);
        let mut patch = BTreeMap::new();
        patch.insert("lifecycle_stage".to_string(), json!("held"));
        let rec = e.atomic_task_upsert(&p, "OC-1", None, None, None, None, None, None, patch).unwrap();
        assert_eq!(rec.extra.get("landed_commit_sha"), Some(&json!("abc1234")), "the partial row is the base");
        assert_eq!(rec.extra.get("hold_reason"), Some(&json!("")), "not the older row's hold");
        assert_eq!((rec.sprint_id.as_str(), rec.title.as_str()), ("S000", "the unit"), "carried from the earlier row");
        assert_eq!(rec._prev_hash, "ccc", "the chain continues from the last row of any shape");
        let at = rec.extra.get("updated_at").and_then(|v| v.as_str()).unwrap().to_string();
        assert!(at.as_str() > "2026-11-11T08:03:46Z" && at.ends_with('Z') && at.len() == 20, "{}", at);
        // a row of an id never seen as a full row still merges (defaults), and a given updated_at is kept
        let mut patch = BTreeMap::new();
        patch.insert("updated_at".to_string(), json!("2030-01-01T00:00:00Z"));
        let rec2 = e.atomic_task_upsert(&p, "OC-2", None, None, None, None, None, None, patch).unwrap();
        assert_eq!((rec2.sprint_id.as_str(), rec2.status.as_str()), ("S000", "Todo"));
        assert_eq!(rec2.extra.get("updated_at"), Some(&json!("2030-01-01T00:00:00Z")));
        std::fs::remove_dir_all(&d).ok();
    }
}
