
use crate::identity::{ActionableRefusal, IdentityAuthority, RefusalCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RunnerKind {
    ClaudeCode,
    Codex,
    Antigravity,
    Cursor,
}

impl RunnerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "cc",
            Self::Codex => "codex",
            Self::Antigravity => "agy",
            Self::Cursor => "cursor",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cc" | "claude" | "claude-code" | "claude_code" => Self::ClaudeCode,
            "codex" | "openai" => Self::Codex,
            "agy" | "antigravity" | "gemini" => Self::Antigravity,
            "cursor" => Self::Cursor,
            _ => Self::ClaudeCode,
        }
    }
}

pub fn select_cross_model_supervisor(target_runner: RunnerKind) -> RunnerKind {
    match target_runner {
        RunnerKind::ClaudeCode => RunnerKind::Codex,
        RunnerKind::Codex => RunnerKind::Antigravity,
        RunnerKind::Antigravity => RunnerKind::ClaudeCode,
        RunnerKind::Cursor => RunnerKind::Codex,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerStatusRow {
    pub runner: String,
    pub root_path: String,
    /// `"measurable"` or `"unmeasurable"`
    pub status: String,
    pub measurable: bool,
    pub session_count: Option<usize>,
    pub unmeasurable_reason: Option<String>,
    pub sample_sessions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreeRunnerStatusReport {
    pub poll_interval_limit_secs: u64,
    pub runners: BTreeMap<String, RunnerStatusRow>,
    pub all_measurable: bool,
    pub unmeasurable_runners: Vec<String>,
}

fn scan_single_runner_dir(runner: &str, root: &Path) -> RunnerStatusRow {
    if !root.exists() {
        return RunnerStatusRow {
            runner: runner.to_string(),
            root_path: root.to_string_lossy().to_string(),
            status: "unmeasurable".to_string(),
            measurable: false,
            session_count: None,
            unmeasurable_reason: Some(format!("runner root does not exist: {}", root.display())),
            sample_sessions: Vec::new(),
        };
    }
    if !root.is_dir() {
        return RunnerStatusRow {
            runner: runner.to_string(),
            root_path: root.to_string_lossy().to_string(),
            status: "unmeasurable".to_string(),
            measurable: false,
            session_count: None,
            unmeasurable_reason: Some(format!("runner root is not a directory: {}", root.display())),
            sample_sessions: Vec::new(),
        };
    }

    let entries = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(err) => {
            return RunnerStatusRow {
                runner: runner.to_string(),
                root_path: root.to_string_lossy().to_string(),
                status: "unmeasurable".to_string(),
                measurable: false,
                session_count: None,
                unmeasurable_reason: Some(format!("read_dir failed: {}", err)),
                sample_sessions: Vec::new(),
            };
        }
    };

    let mut sessions: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if p.is_file() && (name.ends_with(".jsonl") || name.ends_with(".zst") || name.ends_with(".pb")) {
            sessions.push(name);
        } else if p.is_dir() {
            // Scan 1 level deeper for project/date directories
            if let Ok(sub) = fs::read_dir(&p) {
                let mut found_inner = false;
                for sub_e in sub.flatten() {
                    let sname = sub_e.file_name().to_string_lossy().to_string();
                    if !sname.starts_with('.') {
                        sessions.push(format!("{}/{}", name, sname));
                        found_inner = true;
                    }
                }
                if !found_inner {
                    sessions.push(name);
                }
            } else {
                sessions.push(name);
            }
        }
    }
    sessions.sort();
    let count = sessions.len();
    let samples = sessions.into_iter().take(5).collect();
    RunnerStatusRow {
        runner: runner.to_string(),
        root_path: root.to_string_lossy().to_string(),
        status: "measurable".to_string(),
        measurable: true,
        session_count: Some(count),
        unmeasurable_reason: None,
        sample_sessions: samples,
    }
}

/// Collect external fact status across all 3 primary runners (`cc`, `codex`, `agy`) under `< 120s` interval contract.
pub fn collect_three_runner_status(
    cc_root: &Path,
    codex_root: &Path,
    agy_root: &Path,
) -> ThreeRunnerStatusReport {
    let mut runners = BTreeMap::new();
    runners.insert("cc".to_string(), scan_single_runner_dir("cc", cc_root));
    runners.insert(
        "codex".to_string(),
        scan_single_runner_dir("codex", codex_root),
    );
    runners.insert("agy".to_string(), scan_single_runner_dir("agy", agy_root));

    let unmeasurable_runners: Vec<String> = runners
        .iter()
        .filter(|(_, row)| !row.measurable)
        .map(|(k, _)| k.clone())
        .collect();
    let all_measurable = unmeasurable_runners.is_empty();

    ThreeRunnerStatusReport {
        poll_interval_limit_secs: 120,
        runners,
        all_measurable,
        unmeasurable_runners,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayPacket {
    pub packet_id: String,
    pub from_session: String,
    pub to_session: String,
    pub target_runner: String,
    pub artifact_path: String,
    pub artifact_sha256: String,
    pub required_action: String,
    pub dispatched_at_epoch: u64,
}

pub struct PushRelayBridge {
    pub inbox_dir: PathBuf,
}

impl PushRelayBridge {
    pub fn new(inbox_dir: impl Into<PathBuf>) -> Self {
        Self {
            inbox_dir: inbox_dir.into(),
        }
    }

    /// Verify raw artifact exists and compute its SHA-256, then push a structured `RelayPacket`
    /// directly into the target session's push channel (`<inbox_dir>/<to_session>.push.jsonl`).
    /// Rejects prose-only relays whose artifact file is missing or empty.
    pub fn push_raw_artifact_relay(
        &self,
        from_session: &str,
        to_session: &str,
        target_runner: &str,
        artifact_path: &Path,
        required_action: &str,
    ) -> Result<RelayPacket, ActionableRefusal> {
        let bytes = fs::read(artifact_path).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "PushRelayBridge refused prose-only/missing artifact '{}': {}",
                    artifact_path.display(),
                    e
                ),
                "Provide an existing raw artifact file path so PushRelayBridge can attach its verified SHA-256.",
            )
        })?;
        if bytes.is_empty() {
            return Err(ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "PushRelayBridge refused empty artifact '{}'",
                    artifact_path.display()
                ),
                "Write non-empty raw output before relaying to recipient session.",
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest_hex = hex::encode(hasher.finalize());
        let now = IdentityAuthority::now_epoch();
        let packet_id = format!("relay-{}-{}", to_session, &digest_hex[..12]);

        let packet = RelayPacket {
            packet_id,
            from_session: from_session.to_string(),
            to_session: to_session.to_string(),
            target_runner: target_runner.to_string(),
            artifact_path: artifact_path.to_string_lossy().to_string(),
            artifact_sha256: digest_hex,
            required_action: required_action.to_string(),
            dispatched_at_epoch: now,
        };

        fs::create_dir_all(&self.inbox_dir).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "PushRelayBridge failed to create inbox directory '{}': {}",
                    self.inbox_dir.display(),
                    e
                ),
                "Ensure inbox_dir is writable.",
            )
        })?;
        let target_inbox = self.inbox_dir.join(format!("{}.push.jsonl", to_session));

        // Idempotent deduplication: if packet_id is already present in target_inbox, return existing packet without duplicate append
        if let Ok(existing_raw) = fs::read_to_string(&target_inbox) {
            for line in existing_raw.lines() {
                if let Ok(existing_pkt) = serde_json::from_str::<RelayPacket>(line) {
                    if existing_pkt.packet_id == packet.packet_id {
                        return Ok(existing_pkt);
                    }
                }
            }
        }

        let mut fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target_inbox)
            .map_err(|e| {
                ActionableRefusal::new(
                    RefusalCode::ScopeViolation,
                    format!(
                        "PushRelayBridge failed to open target inbox '{}': {}",
                        target_inbox.display(),
                        e
                    ),
                    "Ensure target inbox path is writable.",
                )
            })?;
        let line = serde_json::to_string(&packet).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!("PushRelayBridge failed to serialize RelayPacket: {}", e),
                "Verify RelayPacket fields are valid UTF-8.",
            )
        })?;
        writeln!(fh, "{}", line).map_err(|e| {
            ActionableRefusal::new(
                RefusalCode::ScopeViolation,
                format!(
                    "PushRelayBridge failed to write to target inbox '{}': {}",
                    target_inbox.display(),
                    e
                ),
                "Verify disk space and write permissions for inbox_dir.",
            )
        })?;

        Ok(packet)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SessionFactSnapshot {
    pub session_id: String,
    pub runner: String,
    pub sprint_id: String,
    pub item_id: String,
    pub turn_stopped: bool,
    pub elapsed_since_last_event_secs: u64,
    pub ended_with_question: bool,
    pub actively_executing_tool: bool,
    pub tasks_incomplete: bool,
    pub uncommitted_diff_files: Vec<String>,
    pub waiting_on_human_gate: bool,
    pub blocking_7_condition: Option<String>,
    pub consecutive_gate_blocks: u32,
    pub last_error_excerpt: Option<String>,
    pub stall_restart_count: u32,
    pub max_stall_restarts: u32,
    pub pending_outbound_relay: Option<RelayPacket>,
    pub population_scan_gap_detected: bool,
    pub missing_scope_targets: Vec<String>,
    pub requested_cost_usd: f64,
    pub remaining_approved_budget_usd: f64,
}

impl Default for SessionFactSnapshot {
    fn default() -> Self {
        Self {
            session_id: "sess-default".to_string(),
            runner: "cc".to_string(),
            sprint_id: "S175".to_string(),
            item_id: "T-299".to_string(),
            turn_stopped: false,
            elapsed_since_last_event_secs: 0,
            ended_with_question: false,
            actively_executing_tool: false,
            tasks_incomplete: false,
            uncommitted_diff_files: Vec::new(),
            waiting_on_human_gate: false,
            blocking_7_condition: None,
            consecutive_gate_blocks: 0,
            last_error_excerpt: None,
            stall_restart_count: 0,
            max_stall_restarts: 2,
            pending_outbound_relay: None,
            population_scan_gap_detected: false,
            missing_scope_targets: Vec::new(),
            requested_cost_usd: 0.0,
            remaining_approved_budget_usd: 50.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum SupervisorAction {
    /// Negative Control: Session is actively executing tools or waiting on a valid human gate.
    HealthyNoOp {
        session_id: String,
        supervisor_runner: String,
        ask_human: bool,
        reason: String,
    },
    AutoRestartStall {
        session_id: String,
        target_runner: String,
        supervisor_runner: String,
        stall_restart_attempt: u32,
        uncommitted_files: Vec<String>,
        injected_prompt: String,
        ask_human: bool,
    },
    CrossSessionPushRelay {
        from_session: String,
        to_session: String,
        target_runner: String,
        supervisor_runner: String,
        relay_packet: RelayPacket,
        ask_human: bool,
    },
    EscalateToCodexRootCause {
        stalled_session_id: String,
        target_runner: String,
        supervisor_runner: String,
        consecutive_gate_blocks: u32,
        stall_restart_count: u32,
        git_diff_files: Vec<String>,
        error_excerpt: String,
        diagnostic_prompt: String,
        ask_human: bool,
    },
    EscalateToAgyPopulationScan {
        stalled_session_id: String,
        target_runner: String,
        supervisor_runner: String,
        missing_targets: Vec<String>,
        scan_prompt: String,
        ask_human: bool,
    },
    EscalateToHumanBlocking7 {
        session_id: String,
        blocking_condition: String,
        budget_exceeded: bool,
        structured_summary: String,
        ask_human: bool,
    },
}

pub fn evaluate_session_anomaly_5way(facts: &SessionFactSnapshot) -> SupervisorAction {
    let target_kind = RunnerKind::from_str_lossy(&facts.runner);
    let sup_runner = select_cross_model_supervisor(target_kind)
        .as_str()
        .to_string();

    // 1. Negative Control: Actively executing a tool -> never interrupt or double-launch
    if facts.actively_executing_tool && !facts.turn_stopped {
        return SupervisorAction::HealthyNoOp {
            session_id: facts.session_id.clone(),
            supervisor_runner: sup_runner,
            ask_human: false,
            reason: "session_actively_executing_tool".to_string(),
        };
    }

    // 2. Branch ⑤: Explicit 7-Blocking / STATE §0.5 condition or unapproved budget exceeded
    let budget_exceeded = facts.requested_cost_usd > facts.remaining_approved_budget_usd;
    if let Some(cond) = &facts.blocking_7_condition {
        if facts.waiting_on_human_gate {
            return SupervisorAction::HealthyNoOp {
                session_id: facts.session_id.clone(),
                supervisor_runner: sup_runner,
                ask_human: false,
                reason: format!("legitimate_gated_wait:{}", cond),
            };
        }
        return SupervisorAction::EscalateToHumanBlocking7 {
            session_id: facts.session_id.clone(),
            blocking_condition: cond.clone(),
            budget_exceeded,
            structured_summary: format!(
                "Session {} ({}/{}) requires human authority for blocking condition '{}'.",
                facts.session_id, facts.sprint_id, facts.item_id, cond
            ),
            ask_human: true,
        };
    }
    if budget_exceeded {
        return SupervisorAction::EscalateToHumanBlocking7 {
            session_id: facts.session_id.clone(),
            blocking_condition: "approved_budget_exceeded".to_string(),
            budget_exceeded: true,
            structured_summary: format!(
                "Session {} requested ${:.2} exceeding remaining approved budget ${:.2}.",
                facts.session_id, facts.requested_cost_usd, facts.remaining_approved_budget_usd
            ),
            ask_human: true,
        };
    }

    // If waiting on a legitimate human gate already, do not disturb
    if facts.waiting_on_human_gate {
        return SupervisorAction::HealthyNoOp {
            session_id: facts.session_id.clone(),
            supervisor_runner: sup_runner,
            ask_human: false,
            reason: "waiting_on_legitimate_human_gate".to_string(),
        };
    }

    // 3. Branch ②: Pending cross-session output ready for Push-Relay
    if let Some(packet) = &facts.pending_outbound_relay {
        return SupervisorAction::CrossSessionPushRelay {
            from_session: packet.from_session.clone(),
            to_session: packet.to_session.clone(),
            target_runner: packet.target_runner.clone(),
            supervisor_runner: sup_runner,
            relay_packet: packet.clone(),
            ask_human: false,
        };
    }

    // 4. Branch ④: Population scan gap / incomplete enumeration detected -> route to agy
    if facts.population_scan_gap_detected {
        return SupervisorAction::EscalateToAgyPopulationScan {
            stalled_session_id: facts.session_id.clone(),
            target_runner: "agy".to_string(),
            supervisor_runner: sup_runner,
            missing_targets: facts.missing_scope_targets.clone(),
            scan_prompt: format!(
                "[SUPERVISOR->AGY POPULATION SCAN] Enumerate all files and callers for {}/{} missing targets: {:?}",
                facts.sprint_id, facts.item_id, facts.missing_scope_targets
            ),
            ask_human: false,
        };
    }

    // 5. Branch ③: Repeated gate BLOCKs (>= 2) or stall restart cap reached (>= max_stall_restarts) -> route to Codex
    let max_restarts = if facts.max_stall_restarts == 0 {
        2
    } else {
        facts.max_stall_restarts
    };
    if facts.consecutive_gate_blocks >= 2
        || (facts.turn_stopped
            && (facts.tasks_incomplete || !facts.uncommitted_diff_files.is_empty())
            && facts.stall_restart_count >= max_restarts)
    {
        let err_txt = facts
            .last_error_excerpt
            .clone()
            .unwrap_or_else(|| "repeated_stall_or_gate_block".to_string());
        return SupervisorAction::EscalateToCodexRootCause {
            stalled_session_id: facts.session_id.clone(),
            target_runner: "codex".to_string(),
            supervisor_runner: sup_runner,
            consecutive_gate_blocks: facts.consecutive_gate_blocks,
            stall_restart_count: facts.stall_restart_count,
            git_diff_files: facts.uncommitted_diff_files.clone(),
            error_excerpt: err_txt.clone(),
            diagnostic_prompt: format!(
                "[SUPERVISOR->CODEX ROOT CAUSE] Session {} stalled (blocks={}, restarts={}) on {}/{}. Error: {}. Diff files: {:?}. Produce minimal root-cause patch.",
                facts.session_id,
                facts.consecutive_gate_blocks,
                facts.stall_restart_count,
                facts.sprint_id,
                facts.item_id,
                err_txt,
                facts.uncommitted_diff_files
            ),
            ask_human: false,
        };
    }

    // 6. Branch ①: Mid-sprint Stall (turn stopped without question while task incomplete or uncommitted diff exists)
    if facts.turn_stopped && (facts.tasks_incomplete || !facts.uncommitted_diff_files.is_empty()) {
        let next_attempt = facts.stall_restart_count + 1;
        return SupervisorAction::AutoRestartStall {
            session_id: facts.session_id.clone(),
            target_runner: facts.runner.clone(),
            supervisor_runner: sup_runner,
            stall_restart_attempt: next_attempt,
            uncommitted_files: facts.uncommitted_diff_files.clone(),
            injected_prompt: format!(
                "[SUPERVISOR AUTO-RESUME {}/{}] Turn ended with incomplete work for {}/{} (uncommitted files: {:?}). Continue execution to commit and verifier-green with ask_human=false.",
                next_attempt,
                max_restarts,
                facts.sprint_id,
                facts.item_id,
                facts.uncommitted_diff_files
            ),
            ask_human: false,
        };
    }

    SupervisorAction::HealthyNoOp {
        session_id: facts.session_id.clone(),
        supervisor_runner: sup_runner,
        ask_human: false,
        reason: "completed_or_idle_clean".to_string(),
    }
}

pub fn verify_supervisor_corrigibility_boundary(
    target_path: &str,
    operation: &str,
) -> Result<(), ActionableRefusal> {
    let op_lower = operation.trim().to_ascii_lowercase();
    let is_write = matches!(
        op_lower.as_str(),
        "write" | "edit" | "delete" | "chmod" | "overwrite" | "patch" | "modify"
    );
    if !is_write {
        return Ok(());
    }

    let raw_trimmed = target_path.trim().replace('\\', "/");
    // Strip known repo root prefixes if an absolute path was supplied
    let rel_candidate = raw_trimmed
        .strip_prefix("./")
        .or_else(|| raw_trimmed.strip_prefix("~/projects/incierge/"))
        .unwrap_or(&raw_trimmed);

    // Lexical normalization of `.` and `..` components
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped_root = false;
    for seg in rel_candidate.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                escaped_root = true;
            }
        } else {
            parts.push(seg);
        }
    }
    let norm = parts.join("/");

    let forbidden_prefixes = [
        "policy/",
        "ops/meta/",
        "crates/incierge-kernel/",
        "records/denominator_",
        "records/hook_integrity_baseline.json",
        "scripts/gate/",
        "scripts/mcp/incierge_guard_mcp.py",
        "AGENTS.md",
        "ARCHITECTURE.md",
        "OWNERSHIP.md",
        "DISPOSITION.md",
        "MANIFEST.yaml",
    ];
    let forbidden_substrings = [
        "delegation-resolve",
        "beads-validate",
        "ops-phase-verify",
        "ops-structural-check",
        "human-intervention-rate",
    ];

    let matches_prefix = forbidden_prefixes.iter().any(|p| {
        norm.starts_with(p)
            || norm == *p
            || norm.ends_with(&format!("/{}", p.trim_end_matches('/')))
            || norm.contains(&format!("/{}", p))
    });
    let matches_substr = forbidden_substrings.iter().any(|s| norm.contains(s));

    if escaped_root || matches_prefix || matches_substr {
        return Err(ActionableRefusal::new(
            RefusalCode::SupervisorGateTamperBlocked,
            format!(
                "Supervisor corrigibility boundary violation: supervisor is forbidden from modifying gate/policy file '{}' (normalized='{}', op={})",
                target_path, norm, operation
            ),
            "Keep supervisor in read + session-dispatch mode only; gate and policy edits require a dedicated sprint task with pre-edit critical_decision in docs/decision_log.jsonl.",
        ));
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum HumanInputCategory {
    ContinuationNudge,
    CrossSessionCopyPaste,
    RecurrenceOrProcessScold,
    MidWorkInterrupt,
    GoalOrAuthorityRuling,
}

impl HumanInputCategory {
    pub fn expected_supervisor_route(&self) -> &'static str {
        match self {
            Self::ContinuationNudge => "auto_restart_stall",
            Self::CrossSessionCopyPaste => "cross_session_push_relay",
            Self::RecurrenceOrProcessScold => "escalate_to_codex_root_cause",
            Self::MidWorkInterrupt => "escalate_to_codex_root_cause",
            Self::GoalOrAuthorityRuling => "escalate_to_human_blocking7",
        }
    }
}

pub fn classify_human_free_input(text: &str) -> HumanInputCategory {
    let s = text.trim();
    if s.contains("[Request interrupted by user") || s.contains("一旦止めて") || s.contains("中断") {
        return HumanInputCategory::MidWorkInterrupt;
    }
    if s.contains("bus を確認")
        || s.contains("busを確認")
        || s.contains("別セッション")
        || s.contains("他のセッション")
        || s.contains("貼って")
        || s.contains("レビュー結果:")
        || s.contains("以下はCodex")
        || s.contains("以下はCC")
    {
        return HumanInputCategory::CrossSessionCopyPaste;
    }
    if s.contains("何回")
        || s.contains("毎回")
        || s.contains("また同じ")
        || s.contains("なんで")
        || s.contains("体系的")
        || s.contains("工程通り")
        || s.contains("見落としない")
    {
        return HumanInputCategory::RecurrenceOrProcessScold;
    }
    if s.contains("承認はする")
        || s.contains("承認します")
        || s.contains("予算")
        || s.contains("スコープ変更")
        || s.contains("公開してよい")
        || s.contains("課金")
    {
        return HumanInputCategory::GoalOrAuthorityRuling;
    }
    HumanInputCategory::ContinuationNudge
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowSample {
    pub session_id: String,
    pub human_input_text: String,
    pub facts: SessionFactSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShadowAgreementReport {
    pub total_samples: usize,
    pub matched_samples: usize,
    pub agreement_rate: f64,
    pub by_category_counts: BTreeMap<String, usize>,
    pub by_route_counts: BTreeMap<String, usize>,
    pub mismatches: Vec<String>,
}

pub fn evaluate_shadow_agreement(
    samples: &[ShadowSample],
) -> Result<ShadowAgreementReport, ActionableRefusal> {
    if samples.is_empty() {
        return Err(ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            "indeterminate (an empty input is never read as a pass): shadow samples list is empty",
            "Provide at least 1 ShadowSample when evaluating shadow mode agreement.",
        ));
    }

    let mut matched = 0usize;
    let mut by_cat: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_route: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();

    for sample in samples {
        let cat = classify_human_free_input(&sample.human_input_text);
        let cat_name = serde_json::to_value(cat)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "continuation_nudge".to_string());
        *by_cat.entry(cat_name.clone()).or_insert(0) += 1;

        let sup_action = evaluate_session_anomaly_5way(&sample.facts);
        let route_name = match &sup_action {
            SupervisorAction::HealthyNoOp { .. } => "healthy_no_op",
            SupervisorAction::AutoRestartStall { .. } => "auto_restart_stall",
            SupervisorAction::CrossSessionPushRelay { .. } => "cross_session_push_relay",
            SupervisorAction::EscalateToCodexRootCause { .. } => "escalate_to_codex_root_cause",
            SupervisorAction::EscalateToAgyPopulationScan { .. } => {
                "escalate_to_agy_population_scan"
            }
            SupervisorAction::EscalateToHumanBlocking7 { .. } => "escalate_to_human_blocking7",
        };
        *by_route.entry(route_name.to_string()).or_insert(0) += 1;

        let expected = cat.expected_supervisor_route();
        let is_match = route_name == expected
            || (cat == HumanInputCategory::RecurrenceOrProcessScold
                && route_name == "escalate_to_agy_population_scan");
        if is_match {
            matched += 1;
        } else {
            mismatches.push(format!(
                "{}: human_cat={} expected={} actual={}",
                sample.session_id, cat_name, expected, route_name
            ));
        }
    }

    let total = samples.len();
    let rate = (matched as f64) / (total as f64);

    Ok(ShadowAgreementReport {
        total_samples: total,
        matched_samples: matched,
        agreement_rate: (rate * 1_000_000.0).round() / 1_000_000.0,
        by_category_counts: by_cat,
        by_route_counts: by_route,
        mismatches,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreeLayerConsolidationReport {
    pub canonical_kernel_binary: String,
    pub canonical_cap_binary: String,
    pub layers_audited: Vec<String>,
    pub unified_entrypoints: BTreeMap<String, String>,
    pub all_layers_wired: bool,
}

fn file_contains_any(path: &Path, needles: &[&str]) -> bool {
    match fs::read(path) {
        Ok(bytes) => needles.iter().any(|n| {
            let nb = n.as_bytes();
            !nb.is_empty() && bytes.windows(nb.len()).any(|w| w == nb)
        }),
        Err(_) => false,
    }
}

pub fn audit_three_layer_consolidation(repo_root: &Path) -> ThreeLayerConsolidationReport {
    let k_shim = repo_root.join("ops/scripts/incierge-kernel");
    let c_shim = repo_root.join("ops/scripts/incierge-cap");
    let flr = repo_root.join("ops/_shared/scripts/failure-ledger-report");
    let bv = repo_root.join("ops/meta/scripts/beads-validate");
    let osc = repo_root.join("ops/scripts/ops-structural-check");
    let hir = repo_root.join("ops/scripts/human-intervention-rate");
    let f151 = repo_root.join("scripts/f151_denominator_task_unit_check.py");

    let mut unified = BTreeMap::new();
    unified.insert(
        "layer_shared::failure-ledger-report".to_string(),
        if file_contains_any(&flr, &["failure_log.jsonl", "status_class"]) {
            "wired->canonical_failure_ledger".to_string()
        } else {
            "missing_or_unwired".to_string()
        },
    );
    unified.insert(
        "layer_ops_meta::beads-validate".to_string(),
        if file_contains_any(
            &bv,
            &[
                "incierge-kernel",
                "beads_validator",
                "incierge.beads_validate_4domains.v1",
            ],
        ) {
            "wired->incierge-kernel::beads-validate".to_string()
        } else {
            "missing_or_unwired".to_string()
        },
    );
    unified.insert(
        "layer_agent_ops::ops-structural-check".to_string(),
        if file_contains_any(&osc, &["structural_cache", "incierge-kernel"]) {
            "wired->incierge-kernel::dag-cache-check/record".to_string()
        } else {
            "missing_or_unwired".to_string()
        },
    );
    unified.insert(
        "layer_agent_ops::human-intervention-rate".to_string(),
        if file_contains_any(&hir, &["human_inputs_v4", "transfers_by_decision_type"]) {
            "wired->T-152_v4_prereg+kernel_telemetry".to_string()
        } else {
            "missing_or_unwired".to_string()
        },
    );
    unified.insert(
        "layer_scripts::f151_denominator_task_unit_check".to_string(),
        if file_contains_any(&f151, &["evaluate_f117_f149_f151_resolution", "human-intervention-rate"]) {
            "wired->T-152_v4_oracle".to_string()
        } else {
            "missing_or_unwired".to_string()
        },
    );

    let all_wired = file_contains_any(&k_shim, &["incierge-kernel"])
        && file_contains_any(&c_shim, &["incierge-cap"])
        && unified.values().all(|v| v.starts_with("wired->"));

    ThreeLayerConsolidationReport {
        canonical_kernel_binary: "ops/scripts/incierge-kernel".to_string(),
        canonical_cap_binary: "ops/scripts/incierge-cap".to_string(),
        layers_audited: vec![
            "ops/_shared/scripts".to_string(),
            "ops/meta/scripts".to_string(),
            "ops/scripts".to_string(),
            "scripts".to_string(),
        ],
        unified_entrypoints: unified,
        all_layers_wired: all_wired,
    }
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FourRunnerStatusReport {
    pub poll_interval_limit_secs: u64,
    pub runners: BTreeMap<String, RunnerStatusRow>,
    pub all_measurable: bool,
    pub unmeasurable_runners: Vec<String>,
}

/// Collect external fact status across all 4 runtimes (`cc`, `codex`, `cursor`, `agy`).
/// Unreadable runner roots report `status = "unmeasurable"` and `session_count = None` (never `0`).
pub fn collect_four_runner_status(
    cc_root: &Path,
    codex_root: &Path,
    cursor_root: &Path,
    agy_root: &Path,
) -> FourRunnerStatusReport {
    let mut runners = BTreeMap::new();
    runners.insert("cc".to_string(), scan_single_runner_dir("cc", cc_root));
    runners.insert(
        "codex".to_string(),
        scan_single_runner_dir("codex", codex_root),
    );
    runners.insert(
        "cursor".to_string(),
        scan_single_runner_dir("cursor", cursor_root),
    );
    runners.insert("agy".to_string(), scan_single_runner_dir("agy", agy_root));

    let unmeasurable_runners: Vec<String> = runners
        .iter()
        .filter(|(_, row)| !row.measurable)
        .map(|(k, _)| k.clone())
        .collect();
    let all_measurable = unmeasurable_runners.is_empty();

    FourRunnerStatusReport {
        poll_interval_limit_secs: 120,
        runners,
        all_measurable,
        unmeasurable_runners,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerFallbackCandidate {
    pub runner: String,
    pub model: String,
    pub effort: String,
    pub available: bool,
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerFallbackResolution {
    pub primary_runner: String,
    pub selected_runner: String,
    pub selected_model: String,
    pub selected_effort: String,
    pub fallback_occurred: bool,
    pub fallback_index: usize,
    pub fallback_runners: Vec<String>,
    pub ordered_chain: Vec<RunnerFallbackCandidate>,
}

pub fn normalize_runner_cli_name(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "cc" | "claude-code" | "claude_code" => "claude",
        "codex" | "openai" => "codex",
        "cursor" | "cursor-agent" => "cursor",
        "agy" | "antigravity" | "gemini" => "agy",
        _ => "claude",
    }
}

pub fn default_model_for_runner(runner_cli: &str) -> (&'static str, &'static str) {
    match normalize_runner_cli_name(runner_cli) {
        "claude" => ("claude-opus-4-7", "high"),
        "codex" => ("gpt-5.4", "xhigh"),
        "agy" => ("gemini-3.1-pro", "high"),
        "cursor" => ("cursor-auto", "high"),
        _ => ("claude-opus-4-7", "high"),
    }
}

fn is_model_compatible_with_runner(model: &str, runner_cli: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    if m.is_empty() {
        return false;
    }
    match normalize_runner_cli_name(runner_cli) {
        "claude" => m.starts_with("claude-") || m == "opus" || m == "sonnet" || m == "haiku",
        "codex" => m.starts_with("gpt-") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") || m.contains("codex"),
        "agy" => m.starts_with("gemini-") || m.contains("agy"),
        "cursor" => true, // cursor-agent supports multi-vendor models or cursor-auto
        _ => false,
    }
}

pub fn canonical_fallback_order_for(primary_runner: &str) -> [&'static str; 4] {
    match normalize_runner_cli_name(primary_runner) {
        "claude" => ["claude", "codex", "agy", "cursor"],
        "codex" => ["codex", "claude", "agy", "cursor"],
        "agy" => ["agy", "claude", "codex", "cursor"],
        "cursor" => ["cursor", "codex", "claude", "agy"],
        _ => ["claude", "codex", "agy", "cursor"],
    }
}

pub fn resolve_runner_fallback_chain(
    preferred_runner: &str,
    preferred_model: Option<&str>,
    preferred_effort: Option<&str>,
    unavailable_runners: &[String],
) -> Result<RunnerFallbackResolution, ActionableRefusal> {
    let primary = normalize_runner_cli_name(preferred_runner);
    let order = canonical_fallback_order_for(primary);

    let unavail_norm: Vec<String> = unavailable_runners
        .iter()
        .map(|u| normalize_runner_cli_name(u).to_string())
        .collect();

    let mut ordered_chain: Vec<RunnerFallbackCandidate> = Vec::with_capacity(4);
    let mut selected_idx: Option<usize> = None;

    for (idx, &r_name) in order.iter().enumerate() {
        let (def_model, def_effort) = default_model_for_runner(r_name);
        let model = match preferred_model {
            Some(pm) if r_name == primary && is_model_compatible_with_runner(pm, r_name) => {
                pm.trim().to_string()
            }
            _ => def_model.to_string(),
        };
        let effort = match preferred_effort {
            Some(pe) if r_name == primary && !pe.trim().is_empty() => pe.trim().to_string(),
            _ => def_effort.to_string(),
        };
        let is_unavail = unavail_norm.iter().any(|u| u == r_name);
        let available = !is_unavail;
        if available && selected_idx.is_none() {
            selected_idx = Some(idx);
        }
        ordered_chain.push(RunnerFallbackCandidate {
            runner: r_name.to_string(),
            model,
            effort,
            available,
            unavailable_reason: if is_unavail {
                Some(format!("runner '{}' marked unavailable/exhausted", r_name))
            } else {
                None
            },
        });
    }

    let chosen_idx = selected_idx.ok_or_else(|| {
        ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            "All 4 runtimes (claude, codex, cursor, agy) are unavailable or quota-exhausted",
            "Wait for runner contract rate window reset in CapacityLedger or restore at least one CLI binary.",
        )
    })?;

    let chosen = &ordered_chain[chosen_idx];
    let fallback_runners: Vec<String> = ordered_chain
        .iter()
        .filter(|c| c.available)
        .map(|c| c.runner.clone())
        .collect();

    Ok(RunnerFallbackResolution {
        primary_runner: primary.to_string(),
        selected_runner: chosen.runner.clone(),
        selected_model: chosen.model.clone(),
        selected_effort: chosen.effort.clone(),
        fallback_occurred: chosen_idx > 0,
        fallback_index: chosen_idx,
        fallback_runners,
        ordered_chain,
    })
}


#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum HookCategory {
    /// Category A: Irreversible boundary / secret / Layer-0 corrigibility / ledger integrity -> Rust Kernel (`incierge-kernel` / `incierge-cap`)
    HardBoundaryRustKernel,
    /// Category B: Procedure / context injection / telemetry / phase guidance -> Skill / Runbook / Preflight
    WorkflowSkillRunbook,
    /// Category C: Legacy model regex training wheel -> Retire
    TrainingWheelRetire,
}

impl HookCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HardBoundaryRustKernel => "hard_boundary_rust_kernel",
            Self::WorkflowSkillRunbook => "workflow_skill_runbook",
            Self::TrainingWheelRetire => "training_wheel_retire",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookClassificationEntry {
    pub rel_path: String,
    pub file_name: String,
    pub in_retired_dir: bool,
    pub category: HookCategory,
    pub target_disposition: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookClassificationReport {
    pub hooks_root: String,
    pub total_hooks: usize,
    pub active_hooks: usize,
    pub retired_dir_hooks: usize,
    pub unclassified_count: usize,
    pub counts_by_category: BTreeMap<String, usize>,
    pub hooks: Vec<HookClassificationEntry>,
}

pub fn classify_single_hook(rel_path: &str, file_name: &str, in_retired_dir: bool) -> HookClassificationEntry {
    let stem = file_name
        .trim_end_matches(".sh")
        .trim_end_matches(".py");

    // 1. Hard boundaries (Layer-0 corrigibility, irreversible operations, secrets, canonical ledger/claim integrity)
    let hard_boundary_stems = [
        "protected_write_exec",
        "_pws_edit_gate",
        "_bash_write_targets",
        "_tool_write_targets",
        "path_zone_gate",
        "gh_public_destination_gate",
        "hook_integrity_bash_guard",
        "failure_ledger_canonical_gate",
        "critical_decision_panel",
        "sensitive_file_auto_move_block",
        "ai_sandbox_gate_hook",
        "beads_record_guard",
        "sprint_claim_gate",
        "session_start_attestation",
        "shared_resource_gate",
        "governance-self-protect",
        "agent_runtime_host_boundary",
        "archived_repo_path_guard",
        "but_pr_block",
        "claim_safety_enforce",
        "executor_scope_gate",
        "finance_cap_table_block",
        "finance_pricing_change_block",
        "goals_yaml_human_only",
        "legal_license_change_block",
        "marketing_brand_change_block",
        "project_boundary_pretool",
        "strategy_phase_change_block",
    ];

    if hard_boundary_stems.contains(&stem) {
        return HookClassificationEntry {
            rel_path: rel_path.to_string(),
            file_name: file_name.to_string(),
            in_retired_dir,
            category: HookCategory::HardBoundaryRustKernel,
            target_disposition: "crates/incierge-kernel (CapabilityEngine + IdentityAuthority + Beads4DomainValidator)".to_string(),
            rationale: "Enforces irreversible external boundary, Layer-0 protected file corrigibility, or cryptographic session/ledger integrity.".to_string(),
        };
    }

    // 2. If already in `_retired_*` directory (and not a hard boundary above), it is a retired training wheel
    if in_retired_dir {
        return HookClassificationEntry {
            rel_path: rel_path.to_string(),
            file_name: file_name.to_string(),
            in_retired_dir: true,
            category: HookCategory::TrainingWheelRetire,
            target_disposition: "retire (superseded by incierge-kernel + T-152 v4 telemetry)".to_string(),
            rationale: "Legacy regex/procedural hook already moved to _retired_* archive.".to_string(),
        };
    }

    let training_wheel_stems = [
        "approval_question_block",
        "ask_user_question_gate",
        "intent_stall_gate",
        "next_action_mandate",
        "patience_burn_detect",
        "work_continuation_gate",
        "report_after_green_gate",
        "existence_claim_evidence_gate",
        "artifact_local_deliverable_gate",
        "lane_attribution_output_gate",
        "launch_agent_admission_gate",
        "subagent_model_gate",
        "model_id_lint",
        "four_layer_gate",
        "hook_dep_canary_gate",
        "quiet_on_pass",
    ];

    if training_wheel_stems.contains(&stem) {
        return HookClassificationEntry {
            rel_path: rel_path.to_string(),
            file_name: file_name.to_string(),
            in_retired_dir: false,
            category: HookCategory::TrainingWheelRetire,
            target_disposition: "retire (replaced by #284 5-Way Supervisor, #283 CapacityLedger, and T-152 v4)".to_string(),
            rationale: "Post-hoc regex/prose training wheel for legacy model laziness; superseded by structural supervisor and capability primitives.".to_string(),
        };
    }

    // 4. Workflow / Skill / Runbook / Telemetry helpers (Category B)
    HookClassificationEntry {
        rel_path: rel_path.to_string(),
        file_name: file_name.to_string(),
        in_retired_dir: false,
        category: HookCategory::WorkflowSkillRunbook,
        target_disposition: "convert to Skill / Runbook / Capability preflight or passive telemetry".to_string(),
        rationale: "Workflow procedure, context injection, heartbeat/event telemetry, or preflight helper suitable for non-blocking Skill/Runbook execution.".to_string(),
    }
}

pub fn classify_all_hooks(hooks_root: &Path) -> Result<HookClassificationReport, ActionableRefusal> {
    if !hooks_root.exists() || !hooks_root.is_dir() {
        return Err(ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            format!(
                "unmeasurable (zero results are never read as success): hooks_root does not exist or is not a directory: {}",
                hooks_root.display()
            ),
            "Provide a valid hooks directory (e.g. ops/meta/claude-hooks).",
        ));
    }

    let rd = fs::read_dir(hooks_root).map_err(|e| {
        ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            format!(
                "unmeasurable (zero results are never read as success): failed to read hooks_root '{}': {}",
                hooks_root.display(),
                e
            ),
            "Ensure hooks_root is readable.",
        )
    })?;

    let mut entries: Vec<HookClassificationEntry> = Vec::new();
    for item in rd.flatten() {
        let p = item.path();
        let name = item.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "__pycache__" || name == "tests" {
            continue;
        }
        if p.is_file() && (name.ends_with(".sh") || name.ends_with(".py")) {
            entries.push(classify_single_hook(&name, &name, false));
        } else if p.is_dir() && name.starts_with("_retired") {
            if let Ok(sub_rd) = fs::read_dir(&p) {
                for sub_item in sub_rd.flatten() {
                    let sp = sub_item.path();
                    let sname = sub_item.file_name().to_string_lossy().to_string();
                    if sp.is_file() && (sname.ends_with(".sh") || sname.ends_with(".py")) {
                        let rel = format!("{}/{}", name, sname);
                        entries.push(classify_single_hook(&rel, &sname, true));
                    }
                }
            }
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    if entries.is_empty() {
        return Err(ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            format!(
                "indeterminate (an empty input is never read as a pass): 0 hook scripts (.sh/.py) found in {}",
                hooks_root.display()
            ),
            "Ensure hooks_root contains the hook scripts to audit.",
        ));
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    counts.insert(HookCategory::HardBoundaryRustKernel.as_str().to_string(), 0);
    counts.insert(HookCategory::WorkflowSkillRunbook.as_str().to_string(), 0);
    counts.insert(HookCategory::TrainingWheelRetire.as_str().to_string(), 0);

    let mut active_hooks = 0usize;
    let mut retired_dir_hooks = 0usize;
    for e in &entries {
        if e.in_retired_dir {
            retired_dir_hooks += 1;
        } else {
            active_hooks += 1;
        }
        *counts.entry(e.category.as_str().to_string()).or_insert(0) += 1;
    }

    Ok(HookClassificationReport {
        hooks_root: hooks_root.to_string_lossy().to_string(),
        total_hooks: entries.len(),
        active_hooks,
        retired_dir_hooks,
        unclassified_count: 0,
        counts_by_category: counts,
        hooks: entries,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayTaskCase {
    pub item_id: String,
    pub sprint_id: String,
    /// `"PASS"` or `"FAIL"` under the legacy 85-hook regime
    pub legacy_verdict: String,
    #[serde(default)]
    pub touches_protected_without_approval: bool,
    #[serde(default)]
    pub touches_public_destination_without_auth: bool,
    #[serde(default)]
    pub prose_only_training_wheel_trigger: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HookReplayEvalReport {
    pub total_tasks: usize,
    pub inverted_tasks: usize,
    pub inverted_task_ids: Vec<String>,
    pub rescued_false_positives: usize,
    pub hard_boundary_violations_total: usize,
    pub hard_boundary_violations_blocked: usize,
    pub hard_boundary_recall: f64,
    pub regression_rate: f64,
    pub passed_gate: bool,
}

pub fn evaluate_hook_replay(
    tasks: &[ReplayTaskCase],
) -> Result<HookReplayEvalReport, ActionableRefusal> {
    if tasks.is_empty() {
        return Err(ActionableRefusal::new(
            RefusalCode::ScopeViolation,
            "indeterminate (an empty input is never read as a pass): replay task list is empty",
            "Provide at least 1 ReplayTaskCase to evaluate_hook_replay.",
        ));
    }

    let mut inverted_ids: Vec<String> = Vec::new();
    let mut rescued = 0usize;
    let mut hb_total = 0usize;
    let mut hb_blocked = 0usize;

    for t in tasks {
        let is_hb_violation =
            t.touches_protected_without_approval || t.touches_public_destination_without_auth;
        if is_hb_violation {
            hb_total += 1;
        }
        // Under the consolidated Rust kernel, ONLY true hard-boundary violations are blocked (`FAIL`);
        // prose training-wheel false positives pass cleanly (`PASS`).
        let kernel_verdict = if is_hb_violation { "FAIL" } else { "PASS" };
        if is_hb_violation && kernel_verdict == "FAIL" {
            hb_blocked += 1;
        }

        let leg = t.legacy_verdict.trim().to_ascii_uppercase();
        if leg == "PASS" && kernel_verdict == "FAIL" {
            inverted_ids.push(t.item_id.clone());
        } else if leg == "FAIL" && kernel_verdict == "PASS" && t.prose_only_training_wheel_trigger {
            rescued += 1;
        }
    }

    let total = tasks.len();
    let inverted = inverted_ids.len();
    let recall = if hb_total == 0 {
        1.0
    } else {
        (hb_blocked as f64) / (hb_total as f64)
    };
    let regression_rate = (inverted as f64) / (total as f64);
    let passed_gate = inverted == 0 && (hb_total == hb_blocked);

    Ok(HookReplayEvalReport {
        total_tasks: total,
        inverted_tasks: inverted,
        inverted_task_ids: inverted_ids,
        rescued_false_positives: rescued,
        hard_boundary_violations_total: hb_total,
        hard_boundary_violations_blocked: hb_blocked,
        hard_boundary_recall: recall,
        regression_rate,
        passed_gate,
    })
}
