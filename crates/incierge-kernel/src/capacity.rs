
use crate::identity::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodePhysicalTerrain {
    pub node_id: String,
    pub ram_gb: u32,
    pub cpu_cores: u32,
    pub max_concurrent_sessions: u32,
    pub active_sessions: u32,
    pub available_ram_mb: u64,
    pub min_required_ram_mb_per_session: u64,
}

impl NodePhysicalTerrain {
    pub fn remaining_physical_slots(&self) -> u32 {
        let by_sessions = self
            .max_concurrent_sessions
            .saturating_sub(self.active_sessions);
        let by_ram = if self.min_required_ram_mb_per_session == 0 {
            by_sessions
        } else {
            (self.available_ram_mb / self.min_required_ram_mb_per_session) as u32
        };
        by_sessions.min(by_ram)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerContractWindow {
    pub runner_cli: String, // "claude" | "codex" | "agy" | "cursor" | "local_llm"
    pub max_concurrent_sessions: u32,
    pub active_sessions: u32,
    pub window_token_limit: u64,
    pub window_tokens_used: u64,
    pub window_period_seconds: u64,
    pub reset_at_epoch: u64,
}

impl RunnerContractWindow {
    pub fn remaining_tokens(&self, now_epoch: u64) -> u64 {
        if now_epoch >= self.reset_at_epoch {
            self.window_token_limit
        } else {
            self.window_token_limit.saturating_sub(self.window_tokens_used)
        }
    }

    pub fn remaining_session_slots(&self) -> u32 {
        self.max_concurrent_sessions
            .saturating_sub(self.active_sessions)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SessionSplitPredicates {
    /// Condition 1: Measured performance degradation from context bloat (token threshold or repetition error).
    pub context_bloat_degradation: bool,
    /// Condition 2: Need to process multiple tasks in parallel & disposable independent contexts.
    pub parallel_disposable_independent: bool,
    /// Condition 3: Tool-selection failure in a single loop or system-prompt/role conflict (e.g., producer vs independent auditor).
    pub role_or_prompt_conflict: bool,
}

impl SessionSplitPredicates {
    pub fn any_satisfied(&self) -> bool {
        self.context_bloat_degradation
            || self.parallel_disposable_independent
            || self.role_or_prompt_conflict
    }

    pub fn active_reasons(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.context_bloat_degradation {
            out.push("context_bloat_degradation");
        }
        if self.parallel_disposable_independent {
            out.push("parallel_disposable_independent");
        }
        if self.role_or_prompt_conflict {
            out.push("role_or_prompt_conflict");
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduleNextReservation {
    pub schema: String,
    pub reservation_id: String,
    pub item_id: String,
    pub sprint_id: String,
    pub node_id: String,
    pub runner_cli: String,
    pub reason: String,
    pub requested_at_epoch: u64,
    pub execute_at_epoch: u64,
}

/// Deterministic decision returned by the Terrain-First Dynamic Allocator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AllocationDecision {
    /// Within capacity AND >=1 split predicate is true -> spawn new session via Identity Issuer.
    SpawnNewSession {
        node_id: String,
        runner_cli: String,
        triggered_predicates: Vec<String>,
        remaining_node_slots_after: u32,
        remaining_runner_tokens_after: u64,
    },
    /// Within capacity BUT all 3 split predicates are false -> suppress split, continue in current loop!
    ContinueInCurrentLoop {
        node_id: String,
        runner_cli: String,
        reason: String,
        action: String,
    },
    /// Capacity exhausted (physical slots/RAM == 0 or contract rate window exhausted) ->
    /// fail-closed pre-launch AND schedule at `reset_at_epoch` in `schedule_next`.
    FailClosedScheduled {
        node_id: String,
        runner_cli: String,
        refusal_code: String,
        reason: String,
        schedule_next: ScheduleNextReservation,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Frontier,
    Standard,
    Bulk,
    Local,
}

impl ModelTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModelTier::Frontier => "frontier",
            ModelTier::Standard => "standard",
            ModelTier::Bulk => "bulk",
            ModelTier::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VendorTierBucket {
    pub bucket_key: String, // e.g., "claude:frontier"
    pub vendor: String,     // "claude" | "codex" | "agy" | "cursor" | "local_llm"
    pub family: String,     // "anthropic" | "openai" | "google" | "cursor" | "local"
    pub tier: ModelTier,
    pub default_model: String,
    pub default_effort: String,
    pub used_percent: f64,
    pub reset_at_epoch: u64,
    pub window_label: String,
}

impl VendorTierBucket {
    pub fn effective_used_percent(&self, now_epoch: u64) -> f64 {
        if now_epoch >= self.reset_at_epoch {
            0.0
        } else {
            self.used_percent.clamp(0.0, 100.0)
        }
    }

    pub fn is_available(&self, now_epoch: u64) -> bool {
        self.effective_used_percent(now_epoch) < 100.0
    }
}

pub const MODEL_CATALOG_JSON: &str = include_str!("../data/model_catalog.json");
pub const MODEL_CATALOG_SCHEMA: &str = "incierge.model_catalog.v1";

/// One row of the catalog (the fields the kernel reads; the others are the Python readers').
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct CatalogBucket {
    pub bucket: String,
    pub vendor: String,
    pub model_family: String,
    pub tier: ModelTier,
    pub model: String,
    pub effort: String,
    pub window: String,
    pub window_period_s: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ModelCatalogDoc {
    schema: String,
    buckets: Vec<CatalogBucket>,
    #[serde(default)]
    retired: Vec<String>,
}

/// The catalog's rows, checked: its schema, at least one row, unique keys keyed under their own tier, and no row
/// naming a retired model. Err says why (never read as an empty table).
pub fn parse_model_catalog(text: &str) -> Result<Vec<CatalogBucket>, String> {
    let doc: ModelCatalogDoc = serde_json::from_str(text).map_err(|e| format!("model catalog is not readable: {e}"))?;
    if doc.schema != MODEL_CATALOG_SCHEMA {
        return Err(format!("model catalog schema {:?} is not {MODEL_CATALOG_SCHEMA}", doc.schema));
    }
    if doc.buckets.is_empty() {
        return Err("model catalog names no bucket (unmeasurable; zero results are never read as success)".to_string());
    }
    let mut seen = BTreeSet::new();
    for row in &doc.buckets {
        if !seen.insert(row.bucket.clone()) {
            return Err(format!("model catalog names bucket {} twice", row.bucket));
        }
        if row.bucket.rsplit(':').next() != Some(row.tier.as_str()) {
            return Err(format!("bucket {} is keyed under another tier than {}", row.bucket, row.tier.as_str()));
        }
        if doc.retired.iter().any(|m| m == &row.model) {
            return Err(format!("bucket {} names the retired model {}", row.bucket, row.model));
        }
    }
    Ok(doc.buckets)
}

/// The embedded catalog's rows. The file is checked by `parse_model_catalog` in this crate's tests, so a binary
/// built from a tree whose catalog is malformed never passes the deploy boundary; reaching the panic means the
/// binary was built past it.
pub fn model_catalog_buckets() -> Vec<CatalogBucket> {
    parse_model_catalog(MODEL_CATALOG_JSON)
        .unwrap_or_else(|e| panic!("the model catalog embedded at build is unusable: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapacityLedger {
    pub schema: String,
    pub updated_at_epoch: u64,
    pub nodes: BTreeMap<String, NodePhysicalTerrain>,
    pub runners: BTreeMap<String, RunnerContractWindow>,
    #[serde(default)]
    pub tier_buckets: BTreeMap<String, VendorTierBucket>,
    #[serde(skip)]
    pub schedule_next_path: Option<PathBuf>,
    #[serde(skip)]
    pub ledger_events_path: Option<PathBuf>,
}

impl CapacityLedger {
    pub fn canonical_terrain(now_epoch: u64) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "laptop-local".to_string(),
            NodePhysicalTerrain {
                node_id: "laptop-local".to_string(),
                ram_gb: 24,
                cpu_cores: 10,
                max_concurrent_sessions: 4,
                active_sessions: 1,
                available_ram_mb: 12288,
                min_required_ram_mb_per_session: 2048,
            },
        );
        nodes.insert(
            "large-workstation".to_string(),
            NodePhysicalTerrain {
                node_id: "large-workstation".to_string(),
                ram_gb: 128,
                cpu_cores: 18,
                max_concurrent_sessions: 16,
                active_sessions: 0,
                available_ram_mb: 114688,
                min_required_ram_mb_per_session: 4096,
            },
        );
        nodes.insert(
            "edge-worker".to_string(),
            NodePhysicalTerrain {
                node_id: "edge-worker".to_string(),
                ram_gb: 16,
                cpu_cores: 8,
                max_concurrent_sessions: 2,
                active_sessions: 0,
                available_ram_mb: 8192,
                min_required_ram_mb_per_session: 2048,
            },
        );

        let mut runners = BTreeMap::new();
        for (cli, max_sess, tok_limit, period_s) in [
            ("claude", 4u32, 2_000_000u64, 18_000u64),
            ("codex", 4u32, 3_000_000u64, 18_000u64),
            ("agy", 4u32, 2_500_000u64, 18_000u64),
            ("cursor", 3u32, 1_500_000u64, 18_000u64),
            ("local_llm", 2u32, 10_000_000u64, 3_600u64),
        ] {
            runners.insert(
                cli.to_string(),
                RunnerContractWindow {
                    runner_cli: cli.to_string(),
                    max_concurrent_sessions: max_sess,
                    active_sessions: 0,
                    window_token_limit: tok_limit,
                    window_tokens_used: 0,
                    window_period_seconds: period_s,
                    reset_at_epoch: now_epoch + period_s,
                },
            );
        }

        let mut tier_buckets = BTreeMap::new();
        for row in model_catalog_buckets() {
            tier_buckets.insert(
                row.bucket.clone(),
                VendorTierBucket {
                    bucket_key: row.bucket.clone(),
                    vendor: row.vendor.clone(),
                    family: row.model_family.clone(),
                    tier: row.tier,
                    default_model: row.model.clone(),
                    default_effort: row.effort.clone(),
                    used_percent: 0.0,
                    reset_at_epoch: now_epoch + row.window_period_s,
                    window_label: row.window.clone(),
                },
            );
        }

        Self {
            schema: "incierge.capacity_ledger.v1".to_string(),
            updated_at_epoch: now_epoch,
            nodes,
            runners,
            tier_buckets,
            schedule_next_path: None,
            ledger_events_path: None,
        }
    }

    pub fn ingest_vendor_tier_window(
        &mut self,
        vendor: &str,
        tier: ModelTier,
        used_percent: f64,
        reset_at_epoch: u64,
        now_epoch: u64,
    ) {
        let key = format!("{}:{}", vendor, tier.as_str());
        if let Some(bucket) = self.tier_buckets.get_mut(&key) {
            bucket.used_percent = used_percent.clamp(0.0, 100.0);
            bucket.reset_at_epoch = reset_at_epoch;
        }
        self.updated_at_epoch = now_epoch;
    }

    pub fn select_fanout_slice_pack(
        &self,
        slice_count: usize,
        now_epoch: u64,
    ) -> Vec<VendorTierBucket> {
        let target_tiers = [
            vec![ModelTier::Frontier, ModelTier::Standard, ModelTier::Bulk, ModelTier::Local],
            vec![ModelTier::Standard, ModelTier::Bulk, ModelTier::Frontier, ModelTier::Local],
            vec![ModelTier::Bulk, ModelTier::Local, ModelTier::Standard, ModelTier::Frontier],
        ];
        let mut chosen: Vec<VendorTierBucket> = Vec::new();
        let mut used_vendors: BTreeSet<String> = BTreeSet::new();

        for idx in 0..slice_count.min(3) {
            let tier_prefs = &target_tiers[idx];
            let mut best_candidate: Option<VendorTierBucket> = None;

            for pref_tier in tier_prefs {
                let mut candidates: Vec<&VendorTierBucket> = self
                    .tier_buckets
                    .values()
                    .filter(|b| b.tier == *pref_tier && b.is_available(now_epoch))
                    .collect();
                candidates.sort_by(|a, b| {
                    let a_used_vendor = used_vendors.contains(&a.vendor);
                    let b_used_vendor = used_vendors.contains(&b.vendor);
                    a_used_vendor
                        .cmp(&b_used_vendor)
                        .then_with(|| {
                            a.effective_used_percent(now_epoch)
                                .partial_cmp(&b.effective_used_percent(now_epoch))
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| a.bucket_key.cmp(&b.bucket_key))
                });
                if let Some(first) = candidates.first() {
                    if !used_vendors.contains(&first.vendor) || best_candidate.is_none() {
                        best_candidate = Some((*first).clone());
                        if !used_vendors.contains(&first.vendor) {
                            break;
                        }
                    }
                }
            }

            if let Some(selected) = best_candidate {
                used_vendors.insert(selected.vendor.clone());
                chosen.push(selected);
            }
        }
        chosen
    }

    pub fn select_fanin_reviewers(
        &self,
        producer_vendor: &str,
        required_reviewers: usize,
        now_epoch: u64,
    ) -> Vec<VendorTierBucket> {
        let mut chosen: Vec<VendorTierBucket> = Vec::new();
        let mut used_families: BTreeSet<String> = BTreeSet::new();
        if let Some(prod) = self
            .tier_buckets
            .values()
            .find(|b| b.vendor == producer_vendor)
        {
            used_families.insert(prod.family.clone());
        }

        let mut available: Vec<&VendorTierBucket> = self
            .tier_buckets
            .values()
            .filter(|b| {
                b.vendor != producer_vendor
                    && b.vendor != "local_llm"
                    && (b.tier == ModelTier::Frontier || b.tier == ModelTier::Standard)
                    && b.is_available(now_epoch)
            })
            .collect();
        available.sort_by(|a, b| {
            let a_tier_rank = if a.tier == ModelTier::Frontier { 0 } else { 1 };
            let b_tier_rank = if b.tier == ModelTier::Frontier { 0 } else { 1 };
            a_tier_rank
                .cmp(&b_tier_rank)
                .then_with(|| {
                    a.effective_used_percent(now_epoch)
                        .partial_cmp(&b.effective_used_percent(now_epoch))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.bucket_key.cmp(&b.bucket_key))
        });

        for cand in available {
            if chosen.len() >= required_reviewers {
                break;
            }
            if !used_families.contains(&cand.family) {
                used_families.insert(cand.family.clone());
                chosen.push(cand.clone());
            }
        }
        chosen
    }

    pub fn with_paths(mut self, schedule_next_path: impl AsRef<Path>, ledger_events_path: impl AsRef<Path>) -> Self {
        self.schedule_next_path = Some(schedule_next_path.as_ref().to_path_buf());
        self.ledger_events_path = Some(ledger_events_path.as_ref().to_path_buf());
        self
    }


    pub fn allocate(
        &mut self,
        item_id: &str,
        sprint_id: &str,
        node_id: &str,
        runner_cli: &str,
        estimated_tokens: u64,
        predicates: SessionSplitPredicates,
        now_epoch: u64,
    ) -> AllocationDecision {
        // 1. Check node physical terrain
        let node = match self.nodes.get(node_id) {
            Some(n) => n.clone(),
            None => {
                return self.record_fail_closed(
                    item_id,
                    sprint_id,
                    node_id,
                    runner_cli,
                    "unknown_node_terrain",
                    format!("Node '{}' is not registered in CapacityLedger", node_id),
                    now_epoch,
                    now_epoch + 300,
                );
            }
        };

        // 2. Check runner contract window (auto-recover window if now >= reset_at_epoch)
        if let Some(r) = self.runners.get_mut(runner_cli) {
            if now_epoch >= r.reset_at_epoch {
                r.window_tokens_used = 0;
                r.reset_at_epoch = now_epoch + r.window_period_seconds;
            }
        }
        let runner = match self.runners.get(runner_cli) {
            Some(r) => r.clone(),
            None => {
                return self.record_fail_closed(
                    item_id,
                    sprint_id,
                    node_id,
                    runner_cli,
                    "unknown_runner_contract",
                    format!("Runner '{}' is not registered in CapacityLedger", runner_cli),
                    now_epoch,
                    now_epoch + 300,
                );
            }
        };

        if node.remaining_physical_slots() == 0 {
            let recovery_epoch = now_epoch + 600;
            return self.record_fail_closed(
                item_id,
                sprint_id,
                node_id,
                runner_cli,
                "physical_capacity_exhausted",
                format!(
                    "Node {} physical slots exhausted (active_sessions={}/{}, available_ram_mb={})",
                    node_id, node.active_sessions, node.max_concurrent_sessions, node.available_ram_mb
                ),
                now_epoch,
                recovery_epoch,
            );
        }

        if runner.remaining_session_slots() == 0
            || runner.remaining_tokens(now_epoch) < estimated_tokens.max(1)
        {
            let recovery_epoch = runner.reset_at_epoch.max(now_epoch + 60);
            return self.record_fail_closed(
                item_id,
                sprint_id,
                node_id,
                runner_cli,
                "contract_rate_window_exhausted",
                format!(
                    "Runner {} contract window exhausted (active_sessions={}/{}, remaining_tokens={})",
                    runner_cli,
                    runner.active_sessions,
                    runner.max_concurrent_sessions,
                    runner.remaining_tokens(now_epoch)
                ),
                now_epoch,
                recovery_epoch,
            );
        }

        if !predicates.any_satisfied() {
            let decision = AllocationDecision::ContinueInCurrentLoop {
                node_id: node_id.to_string(),
                runner_cli: runner_cli.to_string(),
                reason: "All 3 session-split predicates (context_bloat_degradation, parallel_disposable_independent, role_or_prompt_conflict) are false".to_string(),
                action: "Load required Skill/Tool in current loop without spawning a sub-session.".to_string(),
            };
            self.append_event(&decision);
            return decision;
        }

        // 5. Both capacity and >=1 split predicate are satisfied: subtract from CapacityLedger and approve spawn
        let triggered: Vec<String> = predicates
            .active_reasons()
            .into_iter()
            .map(|s| s.to_string())
            .collect();

        let node_mut = self.nodes.get_mut(node_id).unwrap();
        node_mut.active_sessions += 1;
        node_mut.available_ram_mb = node_mut
            .available_ram_mb
            .saturating_sub(node_mut.min_required_ram_mb_per_session);
        let rem_node_slots = node_mut.remaining_physical_slots();

        let runner_mut = self.runners.get_mut(runner_cli).unwrap();
        runner_mut.active_sessions += 1;
        runner_mut.window_tokens_used += estimated_tokens;
        let rem_tokens = runner_mut.remaining_tokens(now_epoch);

        self.updated_at_epoch = now_epoch;

        let decision = AllocationDecision::SpawnNewSession {
            node_id: node_id.to_string(),
            runner_cli: runner_cli.to_string(),
            triggered_predicates: triggered,
            remaining_node_slots_after: rem_node_slots,
            remaining_runner_tokens_after: rem_tokens,
        };
        self.append_event(&decision);
        decision
    }

    #[allow(clippy::too_many_arguments)]
    fn record_fail_closed(
        &self,
        item_id: &str,
        sprint_id: &str,
        node_id: &str,
        runner_cli: &str,
        refusal_code: &str,
        reason: String,
        now_epoch: u64,
        execute_at_epoch: u64,
    ) -> AllocationDecision {
        let reservation_id = format!(
            "sched-{}-{}",
            sprint_id.to_lowercase(),
            &sha256_hex(format!("{}:{}:{}:{}", item_id, node_id, runner_cli, now_epoch).as_bytes())[..10]
        );
        let reservation = ScheduleNextReservation {
            schema: "incierge.schedule_next_reservation.v1".to_string(),
            reservation_id,
            item_id: item_id.to_string(),
            sprint_id: sprint_id.to_string(),
            node_id: node_id.to_string(),
            runner_cli: runner_cli.to_string(),
            reason: reason.clone(),
            requested_at_epoch: now_epoch,
            execute_at_epoch,
        };

        if let Some(ref sched_path) = self.schedule_next_path {
            if let Some(parent) = sched_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(sched_path) {
                if let Ok(line) = serde_json::to_string(&reservation) {
                    let _ = writeln!(fh, "{}", line);
                }
            }
        }

        let decision = AllocationDecision::FailClosedScheduled {
            node_id: node_id.to_string(),
            runner_cli: runner_cli.to_string(),
            refusal_code: refusal_code.to_string(),
            reason,
            schedule_next: reservation,
        };
        self.append_event(&decision);
        decision
    }

    fn append_event(&self, decision: &AllocationDecision) {
        if let Some(ref path) = self.ledger_events_path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(path) {
                if let Ok(line) = serde_json::to_string(decision) {
                    let _ = writeln!(fh, "{}", line);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandoffFidelityReport {
    pub total_sessions: usize,
    pub chained_transitions: usize,
    pub session_chaining_rate: f64,
    pub re_investigation_count: usize,
    pub raw_pointer_compliant: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTraceSummary {
    pub session_id: String,
    pub runner_cli: String,
    pub files_read: Vec<String>,
    pub raw_evidence_refs_passed: Vec<String>, // path#sha256 pointers passed to next session
}

pub fn evaluate_handoff_fidelity(traces: &[SessionTraceSummary]) -> HandoffFidelityReport {
    if traces.len() <= 1 {
        return HandoffFidelityReport {
            total_sessions: traces.len(),
            chained_transitions: 0,
            session_chaining_rate: 0.0,
            re_investigation_count: 0,
            raw_pointer_compliant: true,
        };
    }

    let transitions = traces.len() - 1;
    let mut re_investigation_count = 0usize;
    let mut all_have_raw_refs = true;

    for pair in traces.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if prev.raw_evidence_refs_passed.is_empty() {
            all_have_raw_refs = false;
        }
        let passed_paths: BTreeSet<&str> = prev
            .raw_evidence_refs_passed
            .iter()
            .map(|r| r.split('#').next().unwrap_or(r.as_str()))
            .collect();
        let prev_read: BTreeSet<&str> = prev.files_read.iter().map(|s| s.as_str()).collect();
        for f in &next.files_read {
            if prev_read.contains(f.as_str()) && !passed_paths.contains(f.as_str()) {
                re_investigation_count += 1;
            }
        }
    }

    HandoffFidelityReport {
        total_sessions: traces.len(),
        chained_transitions: transitions,
        session_chaining_rate: transitions as f64 / traces.len() as f64,
        re_investigation_count,
        raw_pointer_compliant: all_have_raw_refs && re_investigation_count == 0,
    }
}

pub const GOALS_FILE: &str = "docs/goals.yaml";

pub fn is_upstream_producer(c: &DiffCandidateItem) -> bool {
    c.write_files
        .iter()
        .any(|f| f.trim().trim_start_matches("./") == GOALS_FILE)
}

/// The directories where a unit's acceptance probe lives (`test_probe_<unit>.py`).
pub const PROBE_DIRS: [&str; 2] = ["tests/probes", "tests/acceptance"];

pub fn write_claims_overlap(a: &str, b: &str) -> bool {
    let a = a.trim().trim_start_matches("./");
    let b = b.trim().trim_start_matches("./");
    if is_glob(a) || is_glob(b) {
        // claims on test directories by pattern: each unit writes its own tests; two units editing one existing test
        // meet at landing (a conflict is rebuilt on today's main), not by holding the whole directory
        if in_test_dir(glob_root(a)) && in_test_dir(glob_root(b)) {
            return false;
        }
        let (ra, rb) = (glob_root(a), glob_root(b));
        return ra.is_empty() || rb.is_empty() || ra == rb
            || ra.starts_with(&format!("{}/", rb)) || rb.starts_with(&format!("{}/", ra));
    }
    let (ad, bd) = (a.trim_end_matches('/'), b.trim_end_matches('/'));
    if a == b {
        return true;
    }
    let own_probe = |file: &str, dir: &str| {
        PROBE_DIRS.contains(&dir)
            && file
                .strip_prefix(&format!("{}/", dir))
                .map(|name| !name.contains('/') && name.starts_with("test_probe_"))
                .unwrap_or(false)
    };
    if a.starts_with(&format!("{}/", bd)) {
        return !own_probe(a, bd);
    }
    if b.starts_with(&format!("{}/", ad)) {
        return !own_probe(b, ad);
    }
    false
}

fn is_glob(claim: &str) -> bool {
    claim.contains(['*', '?', '['])
}

fn glob_root(claim: &str) -> &str {
    match claim.find(['*', '?', '[']) {
        Some(i) => claim[..i].rfind('/').map(|j| &claim[..j]).unwrap_or(""),
        None => claim.trim_end_matches('/'),
    }
}

fn in_test_dir(root: &str) -> bool {
    !root.is_empty() && root.split('/').any(|s| s == "tests")
}

pub fn tier_priority(c: &DiffCandidateItem) -> i64 {
    c.work_priority.unwrap_or(c.priority)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitingClaim {
    Files(Vec<String>),
    TokenPath(String),
    None,
}

pub fn waiting_request_claim(req: &serde_json::Value, home: &str) -> WaitingClaim {
    match req.get("slice_dispatch_token") {
        Some(serde_json::Value::Object(tok)) => WaitingClaim::Files(
            tok.get("write_files")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| x.to_string()).collect())
                .unwrap_or_default(),
        ),
        Some(serde_json::Value::String(tp)) if !tp.trim().is_empty() => {
            WaitingClaim::TokenPath(if let Some(rest) = tp.strip_prefix("~/") {
                format!("{}/{}", home.trim_end_matches('/'), rest)
            } else {
                tp.to_string()
            })
        }
        _ => WaitingClaim::None,
    }
}

/// Candidate work item produced by `diff-compute` (`main_outcome_diff` 80% or `immune_mahoraga` 20%).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffCandidateItem {
    pub item_id: String,
    pub source_engine: String, // "main_outcome_diff" | "immune_mahoraga"
    pub title: String,
    #[serde(default)]
    pub write_files: Vec<String>,
    #[serde(default)]
    pub verify_cmd: Vec<String>,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub defect_class: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub side: String,
    #[serde(default)]
    pub risk: String,
    #[serde(default)]
    pub due: Option<String>,
    /// The condition's description travels with the dispatch unit; nothing is read back from tasks.jsonl.
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub work_priority: Option<i64>,
    #[serde(default)]
    pub prior_failed_builds: u32,
}

pub fn high_risk_area(title: &str, files: &[String]) -> Option<&'static str> {
    const AREAS: [(&str, &[&str]); 6] = [
        ("auth", &["auth", "authn", "authz", "oauth", "oidc", "login", "logout", "credential", "credentials",
                   "password", "passwords", "secret", "secrets", "jwt", "saml", "sso", "rbac", "permission",
                   "permissions", "認証"]),
        ("crypto", &["crypto", "cryptography", "cipher", "encrypt", "encryption", "decrypt", "hmac", "signature",
                     "signing", "keychain", "kms", "certificate", "security", "暗号"]),
        ("billing", &["billing", "payment", "payments", "invoice", "invoices", "refund", "refunds", "wallet",
                      "pricing", "課金"]),
        ("concurrency", &["lock", "locks", "locking", "mutex", "semaphore", "concurrency", "concurrent", "race",
                          "flock", "排他", "並行"]),
        ("migration", &["migration", "migrations", "migrate", "マイグレーション"]),
        ("root_cause", &["rca", "根本原因"]),
    ];
    let words = |text: &str| -> Vec<String> {
        text.to_lowercase()
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '\u{3040}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}'))
            .filter(|w| !w.is_empty())
            .map(|w| w.to_string())
            .collect()
    };
    let lockfile = |path: &str| {
        let base = path.rsplit('/').next().unwrap_or(path);
        base.ends_with(".lock") || base.contains("-lock.") || base == "npm-shrinkwrap.json"
    };
    let lower_title = title.to_lowercase();
    if title.contains("[HARDEN REQUIRED") {
        return Some("harden_required");
    }
    if lower_title.contains("root cause") || lower_title.contains("root-cause") || lower_title.contains("root_cause") {
        return Some("root_cause");
    }
    if files.iter().any(|f| f.trim().trim_start_matches("./").starts_with("crates/")) {
        return Some("kernel_crates");
    }
    let mut seen: Vec<String> = words(title);
    for f in files.iter().filter(|f| !lockfile(f)) {
        seen.extend(words(f));
    }
    for (area, keys) in AREAS {
        let hit = seen.iter().any(|w| {
            keys.iter().any(|k| w == k || (!k.is_ascii() && w.contains(k)))
                || (area == "auth" && (w.starts_with("authenticat") || w.starts_with("authoriz")))
                || (area == "crypto" && w.starts_with("crypt"))
                || (area == "migration" && w.starts_with("migrat"))
        });
        if hit {
            return Some(area);
        }
    }
    None
}

pub fn build_tier_prefs(stage: &str, cand: &DiffCandidateItem, norm_files: &[String]) -> (Vec<ModelTier>, String) {
    if stage == "scout" {
        return (vec![ModelTier::Bulk, ModelTier::Local, ModelTier::Standard, ModelTier::Frontier], "scout".to_string());
    }
    if cand.source_engine == "immune_mahoraga" || tier_priority(cand) >= 2 {
        return (
            vec![ModelTier::Standard, ModelTier::Bulk, ModelTier::Local, ModelTier::Frontier],
            if cand.source_engine == "immune_mahoraga" { "immune" } else { "priority_2_or_lower" }.to_string(),
        );
    }
    let frontier_why = if cand.prior_failed_builds > 0 {
        Some(format!("failed_before:{}", cand.prior_failed_builds))
    } else {
        high_risk_area(&cand.title, norm_files).map(|a| format!("high_risk:{a}"))
    };
    match frontier_why {
        Some(why) => (vec![ModelTier::Frontier, ModelTier::Standard, ModelTier::Bulk], why),
        None => (vec![ModelTier::Standard, ModelTier::Frontier, ModelTier::Bulk], "first_build".to_string()),
    }
}

pub fn reserved_floor_mb(local_llm_active: bool, os_reserve_mb: u64, local_model_reserve_mb: u64) -> u64 {
    if local_llm_active {
        os_reserve_mb + local_model_reserve_mb / 2
    } else {
        os_reserve_mb
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TwoStageSliceSpec {
    pub schema: String,
    pub slice_id: String,
    pub item_id: String,
    pub title: String,
    pub stage: String, // "scout" | "build"
    pub read_only: bool,
    pub write_files: Vec<String>,
    pub verify_cmd: Vec<String>,
    pub assigned_vendor: String,
    pub assigned_model: String,
    pub assigned_tier: String,
    #[serde(default)]
    pub assigned_effort: String,
    #[serde(default)]
    pub assigned_tier_reason: String,
    pub source_engine: String,
    #[serde(default)]
    pub side: String,
    #[serde(default)]
    pub risk: String,
    #[serde(default)]
    pub due: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: String,
    pub dispatch_token: crate::state_machine::SliceDispatchToken,
}

/// Live Elastic Memory & Stream Balancing Telemetry (`65% Agent Pool / 20% Local Model Reserve / 15% OS Reserve`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ElasticNodeTelemetry {
    pub total_ram_mb: u64,
    pub live_reclaimable_ram_mb: u64,
    pub os_reserve_15pct_mb: u64,
    pub local_model_reserve_20pct_mb: u64,
    pub agent_pool_65pct_mb: u64,
    pub local_llm_active: bool,
    pub global_active_slices: u32,
    pub project_active_slices: u32,
    pub dynamic_global_max_slots: u32,
    pub free_global_slots: u32,
    pub project_elastic_cap: u32,
    pub new_slices_allowed: u32,
    pub upstream_scout_slots: u32,
    pub midstream_build_slots: u32,
    pub downstream_immune_slots: u32,
    #[serde(default)]
    pub host: Option<HostResources>,
    #[serde(default)]
    pub cpu_slot_cap: u32,
    #[serde(default)]
    pub cpu_slot_cap_basis: String,
    #[serde(default)]
    pub slot_bound: String,
    #[serde(default)]
    pub ram_additional_slots: u32,
    #[serde(default)]
    pub local_model: Option<Admission>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HostResources {
    pub load1: Option<f64>,
    pub cores: Option<u32>,
    /// `ioreg -c IOAccelerator` "Device Utilization %" (Apple GPU).
    pub gpu_device_util_pct: Option<u32>,
    /// local-model requests in flight (`incierge-muse-cli` client processes, health checks excluded).
    pub local_model_in_flight: u32,
    pub active_slices: u32,
    /// the largest live slice process tree (RSS, MB); None = no slice running to measure.
    pub measured_slice_ram_mb: Option<u64>,
    #[serde(default)]
    pub busy_cores: Option<f64>,
}

impl Eq for HostResources {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Admission {
    pub admit: bool,
    pub reason: String,
}

pub const RUN_QUEUE_SATURATED_X: f64 = 2.0;

pub const RUN_QUEUE_LOAD_PER_SLICE: f64 = 2.3;

pub fn run_queue_headroom(active: u32, load1: Option<f64>, cores: u32) -> u32 {
    let counted_ahead = RUN_QUEUE_LOAD_PER_SLICE * f64::from(active);
    let est = load1.filter(|l| l.is_finite() && *l >= 0.0).map(|l| l.max(counted_ahead)).unwrap_or(counted_ahead);
    ((RUN_QUEUE_SATURATED_X * f64::from(cores) - est) / RUN_QUEUE_LOAD_PER_SLICE).max(0.0).floor() as u32
}

pub fn cpu_slot_cap(
    active: u32,
    busy_cores: Option<f64>,
    load1: Option<f64>,
    cores: Option<u32>,
    fallback_cap: u32,
) -> (u32, &'static str) {
    let Some(c) = cores.filter(|c| *c > 0) else {
        return (fallback_cap, "load_unreadable_terrain_fallback");
    };
    let load = load1.filter(|l| l.is_finite() && *l >= 0.0);
    match busy_cores.filter(|b| b.is_finite() && *b >= 0.0) {
        Some(b) => {
            let queue_free = run_queue_headroom(active, load, c);
            if queue_free == 0 {
                return (active, "run_queue_saturated");
            }
            let free_cores = (f64::from(c) - b).max(0.0).floor() as u32;
            let free = free_cores.min(queue_free);
            (
                active.saturating_add(free),
                if free_cores == 0 {
                    "cpu_saturated"
                } else if queue_free < free_cores {
                    "run_queue_headroom"
                } else {
                    "cpu_headroom"
                },
            )
        }
        None => match load {
            Some(l) => {
                let free_cores = (f64::from(c) - l).max(0.0).floor() as u32;
                (
                    active.saturating_add(free_cores),
                    if free_cores == 0 { "cpu_saturated_by_load" } else { "cpu_headroom_by_load" },
                )
            }
            None => (fallback_cap, "load_unreadable_terrain_fallback"),
        },
    }
}

pub fn parse_busy_cores(ps_text: &str) -> Option<f64> {
    let mut sum = 0.0f64;
    let mut n = 0u32;
    for line in ps_text.lines() {
        if let Ok(v) = line.trim().replace(',', ".").parse::<f64>() {
            if v.is_finite() && v >= 0.0 {
                sum += v;
                n += 1;
            }
        }
    }
    if n == 0 {
        None
    } else {
        Some((sum / 100.0 * 10.0).round() / 10.0)
    }
}

pub fn slot_bound(pool_raw: u32, cpu_cap: u32, ram_slots: u32) -> &'static str {
    let pool_or_cpu = pool_raw.max(1).min(cpu_cap.max(1));
    if pool_or_cpu.min(ram_slots) == 0 {
        "floor"
    } else if ram_slots < pool_or_cpu {
        "ram"
    } else if cpu_cap.max(1) <= pool_raw.max(1) {
        "cpu"
    } else {
        "pool"
    }
}

pub fn local_model_admission(gpu_util_pct: Option<u32>, in_flight: u32, fallback_max: u32) -> Admission {
    let (admit, reason) = match gpu_util_pct {
        None => (in_flight < fallback_max, "gpu_unreadable_terrain_fallback"),
        Some(u) if in_flight == 0 => (u < 100, if u < 100 { "gpu_headroom" } else { "gpu_saturated" }),
        Some(u) => {
            // util + util / in_flight <= 100  <=>  util * (in_flight + 1) <= 100 * in_flight
            let fits = u64::from(u) * (u64::from(in_flight) + 1) <= 100 * u64::from(in_flight);
            (fits, if fits { "gpu_headroom" } else { "gpu_saturated" })
        }
    };
    Admission { admit, reason: reason.to_string() }
}

fn sysctl_text(name: &str) -> Option<String> {
    let out = std::process::Command::new("sysctl").args(["-n", name]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

pub fn parse_gpu_util(ioreg_text: &str) -> Option<u32> {
    let key = "\"Device Utilization %\"=";
    let at = ioreg_text.find(key)? + key.len();
    let digits: String = ioreg_text[at..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok().map(|v| v.min(100))
}

pub fn parse_process_table(ps_text: &str) -> (u32, Option<u64>, u32) {
    let mut procs: BTreeMap<u32, (u32, u64, bool)> = BTreeMap::new();
    let mut kids: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut local_in_flight = 0u32;
    for line in ps_text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(rss)) = (it.next(), it.next(), it.next()) else { continue };
        let (Ok(pid), Ok(ppid), Ok(rss)) = (pid.parse::<u32>(), ppid.parse::<u32>(), rss.parse::<u64>()) else {
            continue;
        };
        let cmd = it.collect::<Vec<&str>>().join(" ");
        if cmd.contains("incierge-muse-cli") && !cmd.contains("--healthcheck") {
            local_in_flight += 1;
        }
        let is_slice = cmd.contains("slice_worker.py") && cmd.contains("--session-name ");
        procs.insert(pid, (ppid, rss, is_slice));
        kids.entry(ppid).or_default().push(pid);
    }
    fn tree_kb(pid: u32, procs: &BTreeMap<u32, (u32, u64, bool)>, kids: &BTreeMap<u32, Vec<u32>>, depth: u32) -> u64 {
        if depth > 64 {
            return 0;
        }
        let own = procs.get(&pid).map(|p| p.1).unwrap_or(0);
        own + kids
            .get(&pid)
            .map(|ks| ks.iter().map(|k| tree_kb(*k, procs, kids, depth + 1)).sum::<u64>())
            .unwrap_or(0)
    }
    let roots: Vec<u32> = procs
        .iter()
        .filter(|(_, (ppid, _, is_slice))| *is_slice && !procs.get(ppid).map(|p| p.2).unwrap_or(false))
        .map(|(pid, _)| *pid)
        .collect();
    let largest = roots.iter().map(|pid| tree_kb(*pid, &procs, &kids, 0) / 1024).max();
    (roots.len() as u32, largest, local_in_flight)
}

pub fn measure_host_resources() -> HostResources {
    let load1 = sysctl_text("vm.loadavg").and_then(|t| t.split_whitespace().find_map(|x| x.parse::<f64>().ok()));
    let cores = sysctl_text("hw.ncpu").and_then(|t| t.trim().parse::<u32>().ok());
    let gpu_device_util_pct = std::process::Command::new("ioreg")
        .args(["-r", "-d", "1", "-c", "IOAccelerator"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| parse_gpu_util(&t));
    let (active_slices, measured_slice_ram_mb, local_model_in_flight) = std::process::Command::new("ps")
        .args(["-ax", "-o", "pid=,ppid=,rss=,command="])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|t| parse_process_table(&t))
        .unwrap_or((0, None, 0));
    let busy_cores = std::process::Command::new("ps")
        .args(["-ax", "-o", "pcpu="])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| parse_busy_cores(&t));
    HostResources {
        load1,
        cores,
        gpu_device_util_pct,
        local_model_in_flight,
        active_slices,
        measured_slice_ram_mb,
        busy_cores,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TwoStageDispatchPlan {
    pub schema: String,
    pub project: String,
    pub node_id: String,
    pub effective_cap: u32,
    pub main_engine_quota: u32,
    pub immune_engine_quota: u32,
    #[serde(default)]
    pub elastic_telemetry: Option<ElasticNodeTelemetry>,
    pub dispatched_slices: Vec<TwoStageSliceSpec>,
    pub deferred_overlap_items: Vec<String>,
    #[serde(default)]
    pub claims_waiting_requests: bool,
}

impl CapacityLedger {
    /// Measure live physical memory (`sysctl hw.memsize`, `vm_stat`) and running slice processes (`ps -ax`),
    /// partitioning RAM into:
    /// - 15% OS / UI safety reserve
    /// - 20% Local Model reserve (`local_llm` / MLX / llama.cpp / embeddings)
    /// - 65% Agentic Execution Pool
    /// and computing an elastic per-project concurrency cap (`1..=4`) based on free RAM and backlog depth.
    pub fn measure_live_elastic_telemetry(
        project: &str,
        candidate_count: usize,
        scout_candidate_count: usize,
        immune_candidate_count: usize,
        ram_per_slice_mb: u64,
        node_max_sessions: u32,
    ) -> (ElasticNodeTelemetry, BTreeSet<String>) {
        let mut total_ram_mb: u64 = 24_576;
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if let Ok(s) = String::from_utf8(out.stdout) {
                if let Ok(bytes) = s.trim().parse::<u64>() {
                    total_ram_mb = bytes / (1024 * 1024);
                }
            }
        }

        let mut live_reclaimable_ram_mb: u64 = (total_ram_mb * 60) / 100;
        if let Ok(out) = std::process::Command::new("vm_stat").output() {
            if let Ok(text) = String::from_utf8(out.stdout) {
                let mut page_size: u64 = 16384;
                let mut reclaimable_pages: u64 = 0;
                for line in text.lines() {
                    if line.contains("page size of") {
                        for tok in line.split_whitespace() {
                            if let Ok(ps) = tok.parse::<u64>() {
                                page_size = ps;
                                break;
                            }
                        }
                    } else if line.starts_with("Pages free:")
                        || line.starts_with("Pages inactive:")
                        || line.starts_with("Pages speculative:")
                        || line.starts_with("Pages purgeable:")
                    {
                        if let Some(val_str) = line.split(':').nth(1) {
                            let clean = val_str.trim().trim_end_matches('.');
                            if let Ok(pages) = clean.parse::<u64>() {
                                reclaimable_pages += pages;
                            }
                        }
                    }
                }
                if reclaimable_pages > 0 {
                    live_reclaimable_ram_mb = (reclaimable_pages * page_size) / (1024 * 1024);
                }
            }
        }

        let os_reserve_15pct_mb = (total_ram_mb * 15) / 100;
        let local_model_reserve_20pct_mb = (total_ram_mb * 20) / 100;
        let agent_pool_65pct_mb = total_ram_mb
            .saturating_sub(os_reserve_15pct_mb)
            .saturating_sub(local_model_reserve_20pct_mb);

        let mut global_active_slices: u32 = 0;
        let mut project_active_slices: u32 = 0;
        let mut local_llm_active = false;
        let mut active_token_paths: Vec<String> = Vec::new();
        let mut waiting_write_files: Vec<String> = Vec::new();
        let proj_flag = format!("--project {}", project);

        if let Ok(out) = std::process::Command::new("ps")
            .args(["-ax", "-o", "command="])
            .output()
        {
            if let Ok(text) = String::from_utf8(out.stdout) {
                for line in text.lines() {
                    let ls = line.trim();
                    if ls.contains("slice_worker.py") && ls.contains("--session-name ") {
                        global_active_slices += 1;
                        if ls.contains(&proj_flag) {
                            project_active_slices += 1;
                            let parts: Vec<&str> = ls.split_whitespace().collect();
                            for w in parts.windows(2) {
                                if w[0] == "--slice-dispatch-token" {
                                    active_token_paths.push(w[1].to_string());
                                }
                            }
                        }
                    }
                    if ls.contains("incierge-mlx-server")
                        || ls.contains("llama-server")
                        || ls.contains("mlx_lm")
                        || ls.contains("ollama serve")
                    {
                        local_llm_active = true;
                    }
                }
            }
        }

        // Also count pending unlaunched slice requests in ~/.claude/state/successor_launch_requests
        // so multi-pass water-filling across projects sees accurate global/project slot usage and write_files claims.
        {
            let home = std::env::var("HOME").unwrap_or_default();
            let req_dir = crate::incierge_home().join("state/successor_launch_requests");
            if let Ok(entries) = fs::read_dir(&req_dir) {
                let non_pending = [
                    ".launched.json",
                    ".refused.json",
                    ".unverified.json",
                    ".rescoped_prev.json",
                    ".taken.json",
                ];
                let proj_prefix = format!("slice__{}__S000__", project);
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if !fname.starts_with("slice__") || !fname.ends_with(".json") {
                        continue;
                    }
                    if non_pending.iter().any(|suf| fname.ends_with(suf)) {
                        continue;
                    }
                    global_active_slices += 1;
                    if fname.starts_with(&proj_prefix) {
                        project_active_slices += 1;
                        if let Ok(raw_req) = fs::read_to_string(entry.path()) {
                            if let Ok(req_val) = serde_json::from_str::<serde_json::Value>(&raw_req) {
                                match waiting_request_claim(&req_val, &home) {
                                    WaitingClaim::Files(files) => waiting_write_files.extend(files),
                                    WaitingClaim::TokenPath(p) => active_token_paths.push(p),
                                    WaitingClaim::None => {}
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut running_write_files: BTreeSet<String> = waiting_write_files
            .iter()
            .map(|s| s.trim().trim_start_matches("./").to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for tpath in active_token_paths {
            if let Ok(raw) = fs::read_to_string(&tpath) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(arr) = val.get("write_files").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let clean = s.trim().trim_start_matches("./").to_string();
                                if !clean.is_empty() {
                                    running_write_files.insert(clean);
                                }
                            }
                        }
                    }
                }
            }
        }

        let host = measure_host_resources();
        let eff_ram_per_slice = match host.measured_slice_ram_mb {
            Some(mb) => mb.max(512),
            None if !local_llm_active && total_ram_mb < 32_768 => 1536,
            None => ram_per_slice_mb.max(2048),
        };
        let (cpu_cap, cpu_basis) =
            cpu_slot_cap(global_active_slices, host.busy_cores, host.load1, host.cores, node_max_sessions.max(1));
        let pool_raw = (agent_pool_65pct_mb / eff_ram_per_slice) as u32;
        let pool_slot_cap = pool_raw.clamp(1, cpu_cap.max(1));
        let reserved_floor_mb =
            reserved_floor_mb(local_llm_active, os_reserve_15pct_mb, local_model_reserve_20pct_mb);
        let usable_free_mb = live_reclaimable_ram_mb.saturating_sub(reserved_floor_mb);
        let additional_slots_by_ram = (usable_free_mb / eff_ram_per_slice) as u32;
        let dynamic_global_max_slots = pool_slot_cap
            .min(global_active_slices.saturating_add(additional_slots_by_ram))
            .max(1);
        let free_global_slots = dynamic_global_max_slots.saturating_sub(global_active_slices);
        let slot_bound_now = slot_bound(pool_raw, cpu_cap, global_active_slices.saturating_add(additional_slots_by_ram));

        let proj_cap_limit = project_active_slices.saturating_add(free_global_slots);
        let desired_by_backlog: u32 = if candidate_count == 0 {
            0
        } else if total_ram_mb < 32_768 {
            if !local_llm_active {
                (candidate_count as u32).min(proj_cap_limit).min(3).max(1)
            } else {
                (candidate_count as u32).min(proj_cap_limit).min(2).max(1)
            }
        } else {
            (candidate_count as u32).min(proj_cap_limit).max(1)
        };

        let project_elastic_cap = desired_by_backlog
            .min(project_active_slices.saturating_add(free_global_slots))
            .max(u32::from(candidate_count > 0 && project_active_slices == 0 && free_global_slots > 0));
        let new_slices_allowed = project_elastic_cap.saturating_sub(project_active_slices);

        // Dynamic Upstream (Scout) / Midstream (Build) / Downstream-Immune slot balance
        let mut upstream_scout_slots = 0u32;
        let mut downstream_immune_slots = 0u32;
        if project_elastic_cap >= 2 && scout_candidate_count > 0 {
            upstream_scout_slots = 1;
        }
        if project_elastic_cap >= 2 && immune_candidate_count > 0 {
            downstream_immune_slots = 1;
        }
        let midstream_build_slots = project_elastic_cap
            .saturating_sub(upstream_scout_slots + downstream_immune_slots)
            .max(u32::from(project_elastic_cap > 0));

        (
            ElasticNodeTelemetry {
                total_ram_mb,
                live_reclaimable_ram_mb,
                os_reserve_15pct_mb,
                local_model_reserve_20pct_mb,
                agent_pool_65pct_mb,
                local_llm_active,
                global_active_slices,
                project_active_slices,
                dynamic_global_max_slots,
                free_global_slots,
                project_elastic_cap,
                new_slices_allowed,
                upstream_scout_slots,
                midstream_build_slots,
                downstream_immune_slots,
                host: Some(host),
                cpu_slot_cap: cpu_cap,
                cpu_slot_cap_basis: cpu_basis.to_string(),
                slot_bound: slot_bound_now.to_string(),
                ram_additional_slots: additional_slots_by_ram,
                local_model: None,
            },
            running_write_files,
        )
    }
    pub fn host_capacity_report(&self) -> serde_json::Value {
        let node_id = Self::detect_local_node_id();
        let node = self.nodes.get(&node_id);
        let host = measure_host_resources();
        let (slot_cap, basis) = cpu_slot_cap(
            host.active_slices,
            host.busy_cores,
            host.load1,
            host.cores,
            node.map(|n| n.max_concurrent_sessions).unwrap_or(1).max(1),
        );
        let local_max = self.runners.get("local_llm").map(|r| r.max_concurrent_sessions).unwrap_or(1);
        let local = local_model_admission(host.gpu_device_util_pct, host.local_model_in_flight, local_max);
        serde_json::json!({
            "schema": "incierge.host_capacity.v1",
            "node_id": node_id,
            "host": host,
            // the same floor as the dispatch plan (dynamic_global_max_slots.max(1)): one slice always progresses
            "slice_slots": {"cap": slot_cap.max(1), "free": slot_cap.max(1).saturating_sub(host.active_slices), "basis": basis},
            "local_model": local,
        })
    }

    pub fn detect_local_node_id() -> String {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if let Ok(s) = String::from_utf8(out.stdout) {
                if let Ok(bytes) = s.trim().parse::<u64>() {
                    let ram_gb = bytes / (1024 * 1024 * 1024);
                    if ram_gb >= 64 {
                        return "large-workstation".to_string();
                    } else if ram_gb >= 20 {
                        return "laptop-local".to_string();
                    } else {
                        return "edge-worker".to_string();
                    }
                }
            }
        }
        "laptop-local".to_string()
    }

    pub fn plan_two_stage_slice_dispatch(
        &mut self,
        engine: &crate::state_machine::CapabilityEngine,
        project: &str,
        node_id: &str,
        candidates: &[DiffCandidateItem],
        authorization_ref: &str,
        now_epoch: u64,
    ) -> Result<TwoStageDispatchPlan, crate::identity::ActionableRefusal> {
        let resolved_node = if node_id.trim().is_empty() || node_id.trim() == "auto" {
            Self::detect_local_node_id()
        } else {
            node_id.trim().to_string()
        };
        let node = self.nodes.get(&resolved_node).cloned().ok_or_else(|| {
            crate::identity::ActionableRefusal::new(
                crate::identity::RefusalCode::UnregisteredSession,
                format!("Node '{}' is not registered in CapacityLedger", resolved_node),
                "Pass a registered node_id (`auto`, `laptop-local`, `large-workstation`, or `edge-worker`).".to_string(),
            )
        })?;

        let scout_count = candidates
            .iter()
            .filter(|c| c.write_files.is_empty())
            .count();
        let immune_count = candidates
            .iter()
            .filter(|c| c.source_engine == "immune_mahoraga")
            .count();
        let (mut elastic_telemetry, running_write_files) = Self::measure_live_elastic_telemetry(
            project,
            candidates.len(),
            scout_count,
            immune_count,
            node.min_required_ram_mb_per_session,
            node.max_concurrent_sessions,
        );
        let local_max = self.runners.get("local_llm").map(|r| r.max_concurrent_sessions).unwrap_or(1);
        elastic_telemetry.local_model = elastic_telemetry
            .host
            .as_ref()
            .map(|h| local_model_admission(h.gpu_device_util_pct, h.local_model_in_flight, local_max));

        let effective_cap = node.remaining_physical_slots();
        let immune_engine_quota = if effective_cap >= 2 {
            (effective_cap / 5).max(1)
        } else {
            0
        };
        let main_engine_quota = effective_cap.saturating_sub(immune_engine_quota);

        let mut main_cands: Vec<&DiffCandidateItem> = candidates
            .iter()
            .filter(|c| c.source_engine != "immune_mahoraga")
            .collect();
        let mut immune_cands: Vec<&DiffCandidateItem> = candidates
            .iter()
            .filter(|c| c.source_engine == "immune_mahoraga")
            .collect();
        main_cands.sort_by_key(|c| {
            let sub_rank = if c.reason_code.as_deref() == Some("outcome_critical_path_build") {
                0i64
            } else {
                1i64
            };
            (c.priority, sub_rank)
        });
        immune_cands.sort_by_key(|c| c.priority);

        // Conditional Closed-Loop Quota: only high-risk / prior-regression / milestone-convergence tasks emit
        // `post_build_closed_loop_inspection` (standard slices complete in-process at 0 extra slot cost).
        // When `main_engine_quota >= 2` and a conditional inspection is queued behind unstarted Build tasks,
        // allocate at most 1 slot (`target_slot`) to it while keeping the remaining slots on Build.
        let target_slot = (main_engine_quota as usize).saturating_sub(1);
        if main_engine_quota >= 2
            && target_slot < main_cands.len()
            && main_cands[target_slot].priority == 1
        {
            if let Some(insp_pos) = main_cands.iter().position(|c| {
                c.reason_code.as_deref() == Some("post_build_closed_loop_inspection")
            }) {
                if insp_pos > target_slot {
                    let insp_cand = main_cands.remove(insp_pos);
                    main_cands.insert(target_slot, insp_cand);
                }
            }
        }

        // Interleave up to quota: main_engine first (up to main_engine_quota), then immune_engine (up to immune_engine_quota),
        // then fill any unused slots from whichever queue still has items.
        let mut ordered: Vec<&DiffCandidateItem> = Vec::new();
        let mut main_idx = 0usize;
        let mut imm_idx = 0usize;
        while (ordered.len() as u32) < main_engine_quota && main_idx < main_cands.len() {
            ordered.push(main_cands[main_idx]);
            main_idx += 1;
        }
        while (ordered.len() as u32) < (main_engine_quota + immune_engine_quota)
            && imm_idx < immune_cands.len()
        {
            ordered.push(immune_cands[imm_idx]);
            imm_idx += 1;
        }
        while main_idx < main_cands.len() || imm_idx < immune_cands.len() {
            if main_idx < main_cands.len() {
                ordered.push(main_cands[main_idx]);
                main_idx += 1;
            } else if imm_idx < immune_cands.len() {
                ordered.push(immune_cands[imm_idx]);
                imm_idx += 1;
            }
        }

        let mut used_buckets: BTreeSet<String> = BTreeSet::new();
        let mut used_vendors: BTreeSet<String> = BTreeSet::new();
        let mut claimed_write_files: BTreeSet<String> = if node_id.trim().is_empty() || node_id.trim() == "auto" {
            running_write_files
        } else {
            BTreeSet::new()
        };
        let mut dispatched_slices: Vec<TwoStageSliceSpec> = Vec::new();
        let mut deferred_overlap_items: Vec<String> = Vec::new();
        let mut seen_item_ids: BTreeSet<String> = BTreeSet::new();

        for cand in ordered {
            if (dispatched_slices.len() as u32) >= effective_cap {
                break;
            }
            if !seen_item_ids.insert(cand.item_id.clone()) {
                continue;
            }
            let norm_files: Vec<String> = cand
                .write_files
                .iter()
                .map(|f| f.trim().trim_start_matches("./").to_string())
                .filter(|f| !f.is_empty())
                .collect();

            let (stage, slice_id, read_only) = if norm_files.is_empty() {
                ("scout", format!("{}-scout", cand.item_id), true)
            } else {
                // Check disjoint write_files against already claimed files in this wave
                let overlaps = norm_files
                    .iter()
                    .any(|nf| claimed_write_files.iter().any(|cf| write_claims_overlap(nf, cf)));
                if overlaps {
                    deferred_overlap_items.push(cand.item_id.clone());
                    continue;
                }
                ("build", cand.item_id.clone(), false)
            };

            let token = match engine.authorize_slice_gate(
                &slice_id,
                project,
                stage,
                false, // the stage decides: a scout is read-only, a build writes its files
                &norm_files,
                &[],
                authorization_ref,
                now_epoch,
            ) {
                Ok(tok) => tok,
                Err(_) => {
                    deferred_overlap_items.push(cand.item_id.clone());
                    continue;
                }
            };

            if !read_only {
                for nf in &norm_files {
                    claimed_write_files.insert(nf.clone());
                }
            }

            let (tier_prefs, tier_reason) = build_tier_prefs(stage, cand, &norm_files);

            let mut selected_bucket: Option<VendorTierBucket> = None;
            for pref_tier in &tier_prefs {
                let mut avail: Vec<&VendorTierBucket> = self
                    .tier_buckets
                    .values()
                    .filter(|b| b.tier == *pref_tier && b.is_available(now_epoch))
                    .collect();
                avail.sort_by(|a, b| {
                    let a_used_b = used_buckets.contains(&a.bucket_key);
                    let b_used_b = used_buckets.contains(&b.bucket_key);
                    let a_used_v = used_vendors.contains(&a.vendor);
                    let b_used_v = used_vendors.contains(&b.vendor);
                    a_used_b
                        .cmp(&b_used_b)
                        .then_with(|| a_used_v.cmp(&b_used_v))
                        .then_with(|| {
                            a.effective_used_percent(now_epoch)
                                .partial_cmp(&b.effective_used_percent(now_epoch))
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| a.bucket_key.cmp(&b.bucket_key))
                });
                if let Some(first) = avail.first() {
                    selected_bucket = Some((*first).clone());
                    break;
                }
            }
            let bucket = selected_bucket
                .unwrap_or_else(|| self.tier_buckets.values().next().unwrap().clone());
            used_buckets.insert(bucket.bucket_key.clone());
            used_vendors.insert(bucket.vendor.clone());

            dispatched_slices.push(TwoStageSliceSpec {
                schema: "incierge.two_stage_slice_spec.v1".to_string(),
                slice_id,
                item_id: cand.item_id.clone(),
                title: cand.title.clone(),
                stage: stage.to_string(),
                read_only,
                write_files: norm_files,
                verify_cmd: cand.verify_cmd.clone(),
                assigned_vendor: bucket.vendor.clone(),
                assigned_model: bucket.default_model.clone(),
                assigned_tier: bucket.tier.as_str().to_string(),
                assigned_effort: bucket.default_effort.clone(),
                assigned_tier_reason: tier_reason,
                source_engine: cand.source_engine.clone(),
                side: cand.side.clone(),
                risk: cand.risk.clone(),
                due: cand.due.clone(),
                description: cand.description.clone(),
                kind: cand.kind.clone(),
                dispatch_token: token,
            });
        }

        if let Some(n) = self.nodes.get_mut(&resolved_node) {
            n.active_sessions = (n.active_sessions + dispatched_slices.len() as u32)
                .min(n.max_concurrent_sessions);
        }

        Ok(TwoStageDispatchPlan {
            schema: "incierge.two_stage_dispatch_plan.v1".to_string(),
            project: project.to_string(),
            node_id: resolved_node,
            effective_cap,
            main_engine_quota,
            immune_engine_quota,
            elastic_telemetry: Some(elastic_telemetry),
            dispatched_slices,
            deferred_overlap_items,
            claims_waiting_requests: true,
        })
    }
}


#[cfg(test)]
mod host_capacity_tests {
    use super::*;

    #[test]
    fn a_probe_directory_claim_does_not_take_a_units_own_probe() {
        let own = "tests/probes/test_probe_oc_example_os_t_99.py";
        assert!(!write_claims_overlap(own, "tests/probes/"));
        assert!(!write_claims_overlap("tests/probes", own));
        assert!(!write_claims_overlap("./tests/acceptance/test_probe_x.py", "tests/acceptance/"));
        // the same file twice, the same directory twice, and anything else inside a directory still overlap
        assert!(write_claims_overlap(own, own));
        assert!(write_claims_overlap("tests/probes/", "tests/probes"));
        assert!(write_claims_overlap("tests/probes/helpers/conftest.py", "tests/probes/"));
        assert!(write_claims_overlap("tests/probes/conftest.py", "tests/probes/"));
        assert!(write_claims_overlap("tests/probes/test_probe_dir/x.py", "tests/probes/"), "a file, not a directory");
        assert!(write_claims_overlap("src/app.py", "src/"));
        assert!(write_claims_overlap("src/", "src/app.py"));
        assert!(write_claims_overlap("tests/test_probe_x.py", "tests/"), "only the probe directories");
        assert!(!write_claims_overlap("src/app.py", "src/other.py"));
        assert!(!write_claims_overlap("src", "srcx/app.py"));
    }

    #[test]
    fn a_glob_claim_is_read_as_a_pattern() {
        assert!(!write_claims_overlap("tests/**", "tests/**"));
        assert!(!write_claims_overlap("scripts/tests/**", "tests/**"));
        assert!(!write_claims_overlap("tests/**", "tests/test_api.py"));
        assert!(!write_claims_overlap("engine/example-policy/tests/**", "engine/example-policy/tests/budget.rs"));
        // a pattern covers the files under its literal directory (missed before: compared as a string)
        assert!(write_claims_overlap("packages/boundaries/data/**", "packages/boundaries/data/x.yaml"));
        assert!(write_claims_overlap("packages/boundaries/data/x.yaml", "packages/boundaries/data/**"));
        assert!(write_claims_overlap("ops/job*.py", "ops/job_a.py"));
        assert!(write_claims_overlap("packages/**", "packages/boundaries/data/**"));
        assert!(write_claims_overlap("*.py", "src/app.py"), "a pattern at the root may cover any path");
        // and nothing outside it
        assert!(!write_claims_overlap("packages/boundaries/data/**", "packages/boundaries/resource/**"));
        assert!(!write_claims_overlap("ops/job*.py", "engine/x.rs"));
        assert!(!write_claims_overlap("engine/example-policy/tests/**", "engine/example-policy/src/lib.rs"));
        // a test file named twice without a pattern still overlaps (the control)
        assert!(write_claims_overlap("tests/test_api.py", "tests/test_api.py"));
    }

    #[test]
    fn a_waiting_request_claims_the_files_of_its_token_object_or_names_its_token_file() {
        let obj = serde_json::json!({"slice_dispatch_token": {"token_id": "t", "write_files": ["app/a.html", "./b.py"]}});
        assert_eq!(
            waiting_request_claim(&obj, "/h"),
            WaitingClaim::Files(vec!["app/a.html".to_string(), "./b.py".to_string()])
        );
        let path = serde_json::json!({"slice_dispatch_token": "~/.incierge/state/t.token.json"});
        assert_eq!(waiting_request_claim(&path, "/h/"), WaitingClaim::TokenPath("/h/.incierge/state/t.token.json".to_string()));
        // control: a request without a token, or with an empty one, claims nothing
        assert_eq!(waiting_request_claim(&serde_json::json!({}), "/h"), WaitingClaim::None);
        assert_eq!(waiting_request_claim(&serde_json::json!({"slice_dispatch_token": ""}), "/h"), WaitingClaim::None);
        assert_ne!(waiting_request_claim(&obj, "/h"), WaitingClaim::None);
    }

    #[test]
    fn the_tier_follows_the_work_priority_not_the_place_in_the_order() {
        let mut c: DiffCandidateItem = serde_json::from_value(serde_json::json!({
            "item_id": "OC-x", "source_engine": "main_outcome_diff", "title": "x", "priority": 3})).unwrap();
        assert_eq!(tier_priority(&c), 3, "an older tick: the place in the order");
        c.work_priority = Some(0);
        assert_eq!(tier_priority(&c), 0, "the work's own priority");
        assert_ne!(tier_priority(&c), c.priority);
    }

    #[test]
    fn a_cpu_bound_host_admits_no_new_slice() {
        // every core in use: no new slice, whatever the load says
        assert_eq!(cpu_slot_cap(5, Some(18.2), Some(12.0), Some(18), 16), (5, "cpu_saturated"));
        assert_eq!(cpu_slot_cap(17, None, Some(18.9), Some(18), 16), (17, "cpu_saturated_by_load"));
    }

    #[test]
    fn free_cores_become_new_slots_one_core_each_past_the_terrain_count() {
        let (cap, basis) = cpu_slot_cap(4, Some(9.4), Some(9.4), Some(18), 16);
        assert_eq!((cap, basis), (12, "cpu_headroom"));
        assert_eq!(cpu_slot_cap(16, None, Some(9.4), Some(18), 16), (24, "cpu_headroom_by_load"));
    }

    #[test]
    fn a_half_idle_host_with_a_long_run_queue_still_has_slots() {
        assert_eq!(cpu_slot_cap(6, Some(8.3), Some(19.5), Some(18), 16), (13, "run_queue_headroom"));
        assert_eq!(cpu_slot_cap(8, Some(9.5), Some(18.3), Some(18), 16), (15, "run_queue_headroom"));
        // the bound the load rule gave is kept: a run queue at twice the cores admits nothing more
        assert_eq!(cpu_slot_cap(12, Some(9.0), Some(36.0), Some(18), 16), (12, "run_queue_saturated"));
        assert_eq!(cpu_slot_cap(12, Some(9.0), Some(33.6), Some(18), 16), (13, "run_queue_headroom"));
    }

    #[test]
    fn the_run_queue_is_counted_ahead_of_the_load_that_lags_a_launch() {
        assert_eq!(run_queue_headroom(0, Some(1.4), 18), 15);
        assert_eq!(run_queue_headroom(14, Some(5.0), 18), 1, "14 just launched, the load not there yet: 1 more");
        assert_eq!(run_queue_headroom(15, Some(5.0), 18), 0);
        assert_eq!(run_queue_headroom(27, Some(60.0), 18), 0);
        assert_eq!(run_queue_headroom(6, Some(33.0), 18), 1, "a load the slices do not explain still counts");
        assert_eq!(run_queue_headroom(6, None, 18), 9, "the load unreadable: counted from the live slices");
        // the cap never passes 15 live slices on 18 cores, however idle the CPU reads
        assert_eq!(cpu_slot_cap(15, Some(0.5), Some(1.0), Some(18), 16), (15, "run_queue_saturated"));
        assert_eq!(cpu_slot_cap(27, Some(8.9), Some(59.8), Some(18), 16), (27, "run_queue_saturated"));
        assert_ne!(cpu_slot_cap(14, Some(3.8), Some(33.4), Some(18), 16).0, 28, "the first form gave 28 here");
    }

    #[test]
    fn unreadable_load_falls_back_to_the_terrain_count_not_to_zero_or_unbounded() {
        assert_eq!(cpu_slot_cap(3, None, None, Some(18), 16).0, 16);
        assert_eq!(cpu_slot_cap(3, None, Some(f64::NAN), Some(18), 16).0, 16);
        assert_eq!(cpu_slot_cap(3, Some(f64::NAN), None, Some(18), 16), (16, "load_unreadable_terrain_fallback"));
        assert_eq!(cpu_slot_cap(3, Some(2.0), Some(1.0), Some(0), 16), (16, "load_unreadable_terrain_fallback"));
        assert_eq!(cpu_slot_cap(3, Some(2.0), Some(1.0), None, 16), (16, "load_unreadable_terrain_fallback"));
        // the load unreadable but the cores in use readable: the run queue is counted from the live slices
        assert_eq!(cpu_slot_cap(3, Some(2.0), None, Some(18), 16), (15, "run_queue_headroom"));
    }

    #[test]
    fn busy_cores_are_the_sum_of_every_process_and_never_zero_when_unreadable() {
        assert_eq!(parse_busy_cores(" 167.2\n 100.0\n  0.0\n 91.1\n"), Some(3.6));
        assert_eq!(parse_busy_cores("12,5\n"), Some(0.1), "a locale's decimal comma is a number");
        assert_eq!(parse_busy_cores(""), None);
        assert_eq!(parse_busy_cores("%CPU\nnot a number\n"), None);
        assert_eq!(parse_busy_cores("-3.0\nnan\n"), None);
    }

    #[test]
    fn the_limit_that_set_the_slot_count_is_named() {
        assert_eq!(slot_bound(40, 15, 6), "ram");
        assert_eq!(slot_bound(40, 15, 30), "cpu");
        assert_eq!(slot_bound(10, 15, 30), "pool");
        assert_eq!(slot_bound(40, 15, 0), "floor");
        assert_eq!(slot_bound(40, 15, 15), "cpu", "equal: the CPU limit is the one a free core would lift");
        assert_ne!(slot_bound(40, 6, 15), "ram");
    }

    #[test]
    fn the_gpu_admits_while_one_more_measured_share_fits() {
        // nothing in flight: admit unless the GPU is fully busy
        assert!(local_model_admission(Some(64), 0, 2).admit);
        assert_eq!(local_model_admission(Some(100), 0, 2).reason, "gpu_saturated");
        // one request takes 64 %: a second would need 128 %
        let a = local_model_admission(Some(64), 1, 2);
        assert_eq!((a.admit, a.reason.as_str()), (false, "gpu_saturated"));
        // two requests share 40 %: a third adds 20 % -> 60 %
        assert!(local_model_admission(Some(40), 2, 2).admit);
    }

    #[test]
    fn an_unreadable_gpu_is_bounded_by_the_terrain_count() {
        assert!(local_model_admission(None, 1, 2).admit);
        let a = local_model_admission(None, 2, 2);
        assert_eq!((a.admit, a.reason.as_str()), (false, "gpu_unreadable_terrain_fallback"));
    }

    #[test]
    fn gpu_utilization_is_read_from_ioreg_and_absent_is_none() {
        let io = "| |  \"PerformanceStatistics\" = {\"Renderer Utilization %\"=33,\"Device Utilization %\"=64,\"x\"=1}";
        assert_eq!(parse_gpu_util(io), Some(64));
        assert_eq!(parse_gpu_util("no accelerator here"), None);
    }

    #[test]
    fn the_process_table_gives_slices_their_largest_tree_and_local_requests() {
        let ps = "\
  100     1  50000 /usr/bin/python3 ops/scripts/slice_worker.py --session-name a --project p
  101   100 400000 claude -p something
  102   101 100000 node mcp
  200     1  60000 /usr/bin/python3 ops/scripts/slice_worker.py --session-name b --project p
  201   200 900000 /usr/bin/python3 -m pytest
  202   200  20000 /usr/bin/python3 scripts/incierge-muse-cli --model phi-4-reasoning-plus prompt
  203   100  20000 /usr/bin/python3 scripts/incierge-muse-cli --healthcheck-json
  300     1 9000000 /Applications/Big.app/big
  400   200  10000 /usr/bin/python3 ops/scripts/slice_worker.py --session-name b-child --project p
";
        // tree b = 60000 + 900000 + 20000 + 10000 KB (its slice_worker child is part of it, not another slice)
        assert_eq!(parse_process_table(ps), (2, Some(990000 / 1024), 1));
    }

    #[test]
    fn no_slice_running_measures_no_slice_ram() {
        assert_eq!(parse_process_table("  1 0 100 /sbin/launchd\n"), (0, None, 0));
        assert_eq!(parse_process_table(""), (0, None, 0));
    }

    fn cand(title: &str, files: &[&str], work_priority: i64, prior_failed_builds: u32) -> DiffCandidateItem {
        let mut c: DiffCandidateItem = serde_json::from_value(serde_json::json!({
            "item_id": "OC-x", "source_engine": "main_outcome_diff", "title": title,
            "write_files": files, "priority": 9})).unwrap();
        c.work_priority = Some(work_priority);
        c.prior_failed_builds = prior_failed_builds;
        c
    }

    fn first_tier(c: &DiffCandidateItem) -> (ModelTier, String) {
        let stage = if c.write_files.is_empty() { "scout" } else { "build" };
        let (prefs, why) = build_tier_prefs(stage, c, &c.write_files);
        (prefs[0], why)
    }

    #[test]
    fn the_buckets_are_the_embedded_catalogs_rows() {
        let rows = parse_model_catalog(MODEL_CATALOG_JSON).expect("the embedded catalog parses");
        let ledger = CapacityLedger::canonical_terrain(0);
        assert!(rows.len() >= 10, "unmeasurable is not zero results: {} rows", rows.len());
        assert_eq!(ledger.tier_buckets.len(), rows.len());
        for r in &rows {
            let b = &ledger.tier_buckets[&r.bucket];
            assert_eq!((&b.default_model, &b.default_effort, &b.family, b.tier), (&r.model, &r.effort, &r.model_family, r.tier));
        }
        // the matrix's rows: cursor has no frontier row, the 3P pool and agy stay at medium, codex's frontier is high
        assert!(!ledger.tier_buckets.contains_key("cursor:frontier"));
        assert!(ledger.tier_buckets.contains_key("cursor:standard"));
        let f = &ledger.tier_buckets["agy_3p:frontier"];
        assert_eq!((f.default_model.as_str(), f.default_effort.as_str(), f.family.as_str()),
                   ("claude-opus-5-5-medium", "medium", "anthropic"));
        assert_eq!(ledger.tier_buckets["agy:bulk"].default_model, "gemini-4-hydrogen-low");
        assert_eq!(ledger.tier_buckets["codex:frontier"].default_effort, "high");
        assert_eq!(ledger.tier_buckets["codex:standard"].default_model, "gpt-6.1-sol");
        assert!(ledger.tier_buckets.values().filter(|b| b.vendor == "agy")
            .all(|b| matches!(b.default_effort.as_str(), "low" | "medium")), "agy's cap");
    }

    #[test]
    fn a_malformed_catalog_is_refused_not_read_as_an_empty_table() {
        let row = r#"{"bucket": "claude:standard", "vendor": "claude", "model_family": "anthropic", "tier": "standard",
                      "model": "claude-sonnet-5-5", "effort": "medium", "window": "five_hour", "window_period_s": 18000}"#;
        let ok = format!(r#"{{"schema": "{MODEL_CATALOG_SCHEMA}", "buckets": [{row}], "retired": []}}"#);
        assert_eq!(parse_model_catalog(&ok).unwrap().len(), 1, "the control: a well-formed one-row catalog is read");
        assert!(parse_model_catalog(&format!(r#"{{"schema": "{MODEL_CATALOG_SCHEMA}", "buckets": []}}"#)).is_err());
        assert!(parse_model_catalog(&ok.replace(MODEL_CATALOG_SCHEMA, "other.v1")).is_err());
        assert!(parse_model_catalog(&ok.replace(r#""retired": []"#, r#""retired": ["claude-sonnet-5-5"]"#)).is_err());
        assert!(parse_model_catalog(&ok.replace(r#""tier": "standard""#, r#""tier": "frontier""#)).is_err());
        assert!(parse_model_catalog(&format!(r#"{{"schema": "{MODEL_CATALOG_SCHEMA}", "buckets": [{row}, {row}]}}"#)).is_err());
        assert!(parse_model_catalog("not json").is_err());
    }

    #[test]
    fn a_p0_first_build_starts_on_standard_whatever_its_size() {
        let three = ["ops/a.py", "ops/b.py", "ops/c.py"];
        assert_eq!(first_tier(&cand("Add a field", &three, 0, 0)), (ModelTier::Standard, "first_build".to_string()));
        assert_eq!(first_tier(&cand("Add a field", &["ops/a.py"], 1, 0)).0, ModelTier::Standard);
        assert_eq!(first_tier(&cand("Add a field", &["core/x.py"], 0, 0)).0, ModelTier::Standard, "core/ is not a risk area");
        // one failed build lifts it
        assert_eq!(first_tier(&cand("Add a field", &three, 0, 1)), (ModelTier::Frontier, "failed_before:1".to_string()));
        assert_eq!(first_tier(&cand("Add a field", &["ops/a.py"], 1, 2)).0, ModelTier::Frontier);
    }

    #[test]
    fn a_high_risk_area_starts_on_frontier() {
        let fr = |title: &str, files: &[&str]| first_tier(&cand(title, files, 1, 0));
        assert_eq!(fr("Tweak", &["crates/incierge-kernel/src/gate.rs"]), (ModelTier::Frontier, "high_risk:kernel_crates".to_string()));
        assert_eq!(fr("[HARDEN REQUIRED] x", &["ops/a.py"]).1, "high_risk:harden_required");
        assert_eq!(fr("Find the root cause of the red main", &["ops/a.py"]).1, "high_risk:root_cause");
        assert_eq!(fr("x", &["ops/auth/session.py"]).1, "high_risk:auth");
        assert_eq!(fr("x", &["ops/authorization.py"]).1, "high_risk:auth");
        assert_eq!(fr("x", &["lib/crypto_box.rs"]).1, "high_risk:crypto");
        assert_eq!(fr("x", &["ops/security/token.py"]).1, "high_risk:crypto");
        assert_eq!(fr("x", &["app/billing/invoice.py"]).1, "high_risk:billing");
        assert_eq!(fr("x", &["scripts/edit_claims/lock.py"]).1, "high_risk:concurrency");
        assert_eq!(fr("x", &["db/migrations/0003_add.sql"]).1, "high_risk:migration");
        assert_eq!(fr("認証の更新", &["ops/a.py"]).1, "high_risk:auth");
        // the controls: words that only look alike are not the area
        for file in ["Cargo.lock", "web/package-lock.json", "ops/author.py", "ops/block.py", "scripts/contest.py",
                     "README.md"] {
            assert_eq!(fr("Small change", &[file]), (ModelTier::Standard, "first_build".to_string()), "{file}");
        }
        assert_eq!(high_risk_area("Small change", &["ops/a.py".to_string()]), None);
    }

    #[test]
    fn scout_immune_and_p2_branches_are_unchanged() {
        assert_eq!(first_tier(&cand("look", &[], 0, 3)), (ModelTier::Bulk, "scout".to_string()));
        assert_eq!(first_tier(&cand("x", &["crates/k/src/a.rs"], 2, 4)).0, ModelTier::Standard);
        let mut imm = cand("x", &["crates/k/src/a.rs"], 0, 1);
        imm.source_engine = "immune_mahoraga".to_string();
        assert_eq!(first_tier(&imm), (ModelTier::Standard, "immune".to_string()));
    }

    #[test]
    fn an_idle_local_model_keeps_no_memory_on_any_host() {
        assert_eq!(reserved_floor_mb(false, 19_660, 26_214), 19_660, "no local model running: the OS reserve only");
        assert_eq!(reserved_floor_mb(false, 3_686, 4_915), 3_686, "a 24 GB host: the same rule");
        // the control: a running local model keeps half its reserve as headroom
        assert_eq!(reserved_floor_mb(true, 19_660, 26_214), 19_660 + 13_107);
        assert_ne!(reserved_floor_mb(false, 19_660, 26_214), 19_660 + 26_214, "the reserve before D-0001");
    }
}
