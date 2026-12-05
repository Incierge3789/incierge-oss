
use crate::identity::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const VALID_REQUIREMENT_ORIGINS: &[&str] = &[
    "user_direct",
    "owner_direct",
    "panel_decision",
    "failure_remediation",
    "roadmap_scheduled",
    "claude_self_initiated",
    "external_dependency",
];

/// Projects whose sprint-phase pattern tag must be `critique-loop`: the comma-separated names in
/// `INCIERGE_CRITIQUE_PROJECTS` (none by default).
pub fn critique_loop_projects() -> Vec<String> {
    std::env::var("INCIERGE_CRITIQUE_PROJECTS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub const REQUIRED_PHASES: &[&str] = &["Build", "Review", "Test", "Ship", "Verify", "Reflect"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DomainCheckResult {
    pub domain: String,
    pub passed: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub subchecks_consolidated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BeadsValidationStats {
    pub tasks: usize,
    pub decisions: usize,
    pub failures: usize,
    pub done_tasks: usize,
    pub missing_sprint_id: usize,
    pub missing_pattern_tag: usize,
    pub missing_recurrence: usize,
    pub missing_release_version_error: usize,
    pub missing_git_tag_error: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FourDomainBeadsReport {
    pub schema: String,
    pub project: String,
    pub sprint_id: String,
    pub passed: bool,
    pub domains: BTreeMap<String, DomainCheckResult>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub stats: BeadsValidationStats,
}

fn entry_id(v: &Value) -> String {
    v.get("id")
        .or_else(|| v.get("item_id"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn read_latest_jsonl(path: &Path) -> Vec<Value> {
    let mut files_to_read: Vec<PathBuf> = Vec::new();
    if path.is_file() {
        files_to_read.push(path.to_path_buf());
    } else if let Some(parent) = path.parent() {
        let seg_kind = match path.file_name().and_then(|s| s.to_str()) {
            Some("decision_log.jsonl") => Some("decision"),
            Some("failure_log.jsonl") => Some("failure"),
            _ => None,
        };
        if let Some(kind) = seg_kind {
            let seg_dir = parent.join("ledger_segments").join(kind);
            if let Ok(entries) = fs::read_dir(seg_dir) {
                let mut seg_paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("jsonl"))
                    .collect();
                seg_paths.sort();
                files_to_read.extend(seg_paths);
            }
        }
    }

    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    for file_path in files_to_read {
        let file = match fs::File::open(&file_path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let eid = entry_id(&val);
                if !eid.is_empty() {
                    if !map.contains_key(&eid) {
                        order.push(eid.clone());
                    }
                    map.insert(eid, val);
                }
            }
        }
    }
    order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        .collect()
}

pub fn read_latest_jsonl_strict(path: &Path) -> Result<Vec<Value>, String> {
    let mut files_to_read: Vec<PathBuf> = Vec::new();
    if path.is_file() {
        files_to_read.push(path.to_path_buf());
    } else if let Some(parent) = path.parent() {
        let seg_kind = match path.file_name().and_then(|s| s.to_str()) {
            Some("decision_log.jsonl") => Some("decision"),
            Some("failure_log.jsonl") => Some("failure"),
            _ => None,
        };
        if let Some(kind) = seg_kind {
            let seg_dir = parent.join("ledger_segments").join(kind);
            if let Ok(entries) = fs::read_dir(seg_dir) {
                let mut seg_paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("jsonl"))
                    .collect();
                seg_paths.sort();
                files_to_read.extend(seg_paths);
            }
        }
    }
    if files_to_read.is_empty() {
        return Err(format!("unreadable or missing jsonl: {}", path.display()));
    }

    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    for file_path in files_to_read {
        let file = fs::File::open(&file_path)
            .map_err(|e| format!("{}: {}", file_path.display(), e))?;
        let reader = BufReader::new(file);
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res
                .map_err(|e| format!("{}:{}: {}", file_path.display(), line_idx + 1, e))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = serde_json::from_str::<Value>(trimmed).map_err(|e| {
                format!(
                    "{}:{}: invalid JSON ({})",
                    file_path.display(),
                    line_idx + 1,
                    e
                )
            })?;
            if !val.is_object() {
                return Err(format!(
                    "{}:{}: non-object JSON row",
                    file_path.display(),
                    line_idx + 1
                ));
            }
            let eid = entry_id(&val);
            if eid.is_empty() {
                return Err(format!(
                    "{}:{}: missing task id / item_id",
                    file_path.display(),
                    line_idx + 1
                ));
            }
            if !map.contains_key(&eid) {
                order.push(eid.clone());
            }
            map.insert(eid, val);
        }
    }
    Ok(order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        .collect())
}

fn strip_code_fences(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_fence = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            out.push('\n');
            continue;
        }
        if in_fence {
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn extract_meta_block(text_no_fence: &str) -> Option<String> {
    let mut in_meta = false;
    let mut buf = String::new();
    for line in text_no_fence.lines() {
        if !in_meta {
            if line.trim() == "## メタ" {
                in_meta = true;
            }
        } else if line.starts_with("## ") {
            break;
        } else {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    if in_meta {
        Some(buf)
    } else {
        None
    }
}

fn extract_meta_field(meta_block: &str, key: &str) -> Option<String> {
    let prefix = format!("- {}:", key);
    for line in meta_block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let val = rest.split('#').next().unwrap_or(rest).trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn extract_phase_body(text_no_fence: &str, phase_name: &str) -> Option<String> {
    let lines: Vec<&str> = text_no_fence.lines().collect();
    let mut best_idx: Option<(usize, &str)> = None;
    let phase_lower = phase_name.to_lowercase();

    for (i, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let level = if trimmed.starts_with("### ") {
            "###"
        } else if trimmed.starts_with("## ") {
            "##"
        } else {
            continue;
        };
        let rest = trimmed.trim_start_matches('#').trim();
        // Match optional `<N>. ` prefix followed by phase_name
        let after_num = if let Some(dot_pos) = rest.find(". ") {
            if rest[..dot_pos].chars().all(|c| c.is_ascii_digit()) {
                &rest[dot_pos + 2..]
            } else {
                rest
            }
        } else {
            rest
        };
        let after_lower = after_num.to_lowercase();
        if after_lower == phase_lower
            || after_lower.starts_with(&format!("{} ", phase_lower))
            || after_lower.starts_with(&format!("{}:", phase_lower))
        {
            match best_idx {
                Some((_, "##")) if level == "###" => {}
                _ => best_idx = Some((i, level)),
            }
        }
    }

    let (start_line, level) = best_idx?;
    let mut body = String::new();
    for &line in &lines[start_line + 1..] {
        if level == "##" {
            if line.starts_with("## ") {
                break;
            }
        } else if line.starts_with("## ") || line.starts_with("### ") {
            break;
        }
        body.push_str(line);
        body.push('\n');
    }
    Some(body)
}

fn strip_markdown_light(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for line in body.lines() {
        let cleaned = line
            .trim()
            .trim_start_matches(['-', '*', '|', '>', '#'])
            .replace('|', " ")
            .replace('`', " ");
        out.push_str(&cleaned);
        out.push(' ');
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[allow(clippy::too_many_arguments)]
pub fn validate_beads_four_domains(
    project: &str,
    sprint_id: &str,
    tasks: &[Value],
    decisions: &[Value],
    failures: &[Value],
    sprint_md_path: Option<&Path>,
    data_only: bool,
    enforce_cutoff_active: bool,
    requirement_origin_cutoff_active: bool,
) -> FourDomainBeadsReport {
    let mut stats = BeadsValidationStats::default();

    let mut d1_schema = DomainCheckResult {
        domain: "schema".to_string(),
        passed: true,
        errors: Vec::new(),
        warnings: Vec::new(),
        subchecks_consolidated: 8,
    };
    let mut d2_ref = DomainCheckResult {
        domain: "referential_integrity".to_string(),
        passed: true,
        errors: Vec::new(),
        warnings: Vec::new(),
        subchecks_consolidated: 6,
    };
    let mut d3_lifecycle = DomainCheckResult {
        domain: "lifecycle_state".to_string(),
        passed: true,
        errors: Vec::new(),
        warnings: Vec::new(),
        subchecks_consolidated: 10,
    };
    let mut d4_antitaut = DomainCheckResult {
        domain: "anti_tautology".to_string(),
        passed: true,
        errors: Vec::new(),
        warnings: Vec::new(),
        subchecks_consolidated: 4,
    };

    let sprint_tasks: Vec<&Value> = tasks
        .iter()
        .filter(|t| t.get("sprint_id").and_then(|v| v.as_str()) == Some(sprint_id))
        .collect();
    let sprint_decisions: Vec<&Value> = decisions
        .iter()
        .filter(|d| d.get("sprint_id").and_then(|v| v.as_str()) == Some(sprint_id))
        .collect();
    let sprint_failures: Vec<&Value> = failures
        .iter()
        .filter(|f| f.get("sprint_id").and_then(|v| v.as_str()) == Some(sprint_id))
        .collect();

    stats.tasks = sprint_tasks.len();
    stats.decisions = sprint_decisions.len();
    stats.failures = sprint_failures.len();

    // --- DOMAIN 4: Anti-Tautology (0-record guard & fail-closed file presence) ---
    let total_records = stats.tasks + stats.decisions + stats.failures;
    if total_records == 0 {
        d4_antitaut.errors.push(format!(
            "[anti-tautology] {} has zero records (project={}; an empty set is never read as success, fail-closed)",
            sprint_id, project
        ));
    }

    // --- DOMAIN 1: Schema (field presence, types, enums) ---
    for t in &sprint_tasks {
        let tid = entry_id(t);
        let sid = t.get("sprint_id").and_then(|v| v.as_str()).unwrap_or("");
        if sid.is_empty() || sid == "S000" {
            d1_schema
                .errors
                .push(format!("[task {}] sprint_id is not set (value: {:?})", tid, sid));
            stats.missing_sprint_id += 1;
        }
        let ptag = t.get("pattern_tag").and_then(|v| v.as_str()).unwrap_or("");
        let ttype = t.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if ptag.is_empty() && ttype != "goal" {
            d1_schema
                .errors
                .push(format!("[task {}] pattern_tag is not set", tid));
            stats.missing_pattern_tag += 1;
        }
    }

    for d in &sprint_decisions {
        let did = entry_id(d);
        let sid = d.get("sprint_id").and_then(|v| v.as_str()).unwrap_or("");
        if sid.is_empty() || sid == "S000" {
            d1_schema
                .errors
                .push(format!("[decision {}] sprint_id is not set (value: {:?})", did, sid));
            stats.missing_sprint_id += 1;
        }
        let ptag = d.get("pattern_tag").and_then(|v| v.as_str()).unwrap_or("");
        if ptag.is_empty() {
            d1_schema
                .errors
                .push(format!("[decision {}] pattern_tag is not set", did));
            stats.missing_pattern_tag += 1;
        }
    }

    for f in &sprint_failures {
        let fid = entry_id(f);
        let sid = f.get("sprint_id").and_then(|v| v.as_str()).unwrap_or("");
        if sid.is_empty() || sid == "S000" {
            d1_schema
                .errors
                .push(format!("[failure {}] sprint_id is not set (value: {:?})", fid, sid));
            stats.missing_sprint_id += 1;
        }
        let ptag = f.get("pattern_tag").and_then(|v| v.as_str()).unwrap_or("");
        if ptag.is_empty() {
            d1_schema
                .errors
                .push(format!("[failure {}] pattern_tag is not set", fid));
            stats.missing_pattern_tag += 1;
        }
        match f.get("recurrence") {
            None => {
                d1_schema
                    .errors
                    .push(format!("[failure {}] recurrence field is not set", fid));
                stats.missing_recurrence += 1;
            }
            Some(v) if !v.is_boolean() => {
                d1_schema.errors.push(format!(
                    "[failure {}] recurrence value is invalid (value: {}; only true/false allowed)",
                    fid, v
                ));
                stats.missing_recurrence += 1;
            }
            _ => {}
        }
    }

    // --- DOMAIN 3: Lifecycle State (Done task release_version / git_tag) ---
    let done_tasks: Vec<&&Value> = sprint_tasks
        .iter()
        .filter(|t| t.get("status").and_then(|v| v.as_str()) == Some("Done"))
        .collect();
    stats.done_tasks = done_tasks.len();

    let mut unverified_rel = 0usize;
    let mut unverified_tag = 0usize;
    for t in &done_tasks {
        let tid = entry_id(t);
        match t.get("release_version").and_then(|v| v.as_str()).unwrap_or("") {
            "" => {
                d3_lifecycle.errors.push(format!(
                    "[task {}] release_version is not set (required for Done tasks)",
                    tid
                ));
                stats.missing_release_version_error += 1;
            }
            "UNVERIFIED" => unverified_rel += 1,
            _ => {}
        }
        match t.get("git_tag").and_then(|v| v.as_str()).unwrap_or("") {
            "" => {
                d3_lifecycle
                    .errors
                    .push(format!("[task {}] git_tag is not set (required for Done tasks)", tid));
                stats.missing_git_tag_error += 1;
            }
            "UNVERIFIED" => unverified_tag += 1,
            _ => {}
        }
    }
    if unverified_rel > 0 {
        d3_lifecycle.warnings.push(format!(
            "tasks: {}/{} entries have release_version=UNVERIFIED (Known-Unknown)",
            unverified_rel,
            done_tasks.len()
        ));
    }
    if unverified_tag > 0 {
        d3_lifecycle.warnings.push(format!(
            "tasks: {}/{} entries have git_tag=UNVERIFIED (Known-Unknown)",
            unverified_tag,
            done_tasks.len()
        ));
    }

    // Markdown-based checks if not data_only
    if !data_only {
        match sprint_md_path {
            None => {
                if requirement_origin_cutoff_active {
                    d4_antitaut.errors.push(format!(
                        "[requirement-origin] sprint_md missing: project={} sprint={} (fail-closed default-deny)",
                        project, sprint_id
                    ));
                } else if enforce_cutoff_active && stats.done_tasks > 0 {
                    d3_lifecycle.warnings.push(format!(
                        "[harness] sprint_md missing: project={} sprint={}",
                        project, sprint_id
                    ));
                }
            }
            Some(md_path) => {
                let raw_text = fs::read_to_string(md_path).unwrap_or_default();
                let text_no_fence = strip_code_fences(&raw_text);

                // Requirement Origin check (Domain 1 Schema + Domain 2 Referential Integrity)
                if requirement_origin_cutoff_active {
                    match extract_meta_block(&text_no_fence) {
                        None => {
                            d1_schema.errors.push(format!(
                                "[requirement-origin] OR-001 violation: `## メタ` block missing: {}",
                                md_path.display()
                            ));
                        }
                        Some(meta_block) => {
                            match extract_meta_field(&meta_block, "requirement_origin") {
                                None => {
                                    d1_schema.errors.push(format!(
                                        "[requirement-origin] OR-001 violation: frontmatter requires `- requirement_origin: <value>`: {}",
                                        md_path.display()
                                    ));
                                }
                                Some(origin_val) => {
                                    if !VALID_REQUIREMENT_ORIGINS.contains(&origin_val.as_str()) {
                                        d1_schema.errors.push(format!(
                                            "[requirement-origin] OR-002 violation: value '{}' is outside the enum: {}",
                                            origin_val,
                                            md_path.display()
                                        ));
                                    } else {
                                        let ev = extract_meta_field(&meta_block, "origin_evidence")
                                            .unwrap_or_default();
                                        if ev.is_empty() {
                                            d1_schema.errors.push(format!(
                                                "[requirement-origin] OR-003 violation: `- origin_evidence: <text>` is required (value={}): {}",
                                                origin_val,
                                                md_path.display()
                                            ));
                                        } else if origin_val == "claude_self_initiated" {
                                            // Extract D-NNN tokens
                                            let mut referenced_d: Vec<String> = Vec::new();
                                            for tok in ev.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
                                                if let Some(num) = tok.strip_prefix("D-") {
                                                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                                                        referenced_d.push(tok.to_string());
                                                    }
                                                }
                                            }
                                            if referenced_d.is_empty() {
                                                d2_ref.errors.push(format!(
                                                    "[requirement-origin] OR-004 violation: value=claude_self_initiated requires a panel decision_id (D-NNN) in origin_evidence: {}",
                                                    md_path.display()
                                                ));
                                            } else {
                                                let mut verified = BTreeSet::new();
                                                for d in decisions {
                                                    let did = entry_id(d);
                                                    if referenced_d.contains(&did)
                                                        && d.get("pattern_tag").and_then(|v| v.as_str()) == Some("critical_decision")
                                                    {
                                                        let ctx = d.get("context").and_then(|v| v.as_str()).unwrap_or("");
                                                        let title = d.get("title").and_then(|v| v.as_str()).unwrap_or("");
                                                        if ctx.contains("phase=complete") {
                                                            let same_sprint = d.get("project").and_then(|v| v.as_str()) == Some(project)
                                                                && d.get("sprint_id").and_then(|v| v.as_str()) == Some(sprint_id);
                                                            if same_sprint || ctx.contains(sprint_id) || title.contains(sprint_id) {
                                                                verified.insert(did);
                                                            }
                                                        }
                                                    }
                                                }
                                                let unverified: Vec<String> = referenced_d
                                                    .into_iter()
                                                    .filter(|id| !verified.contains(id))
                                                    .collect();
                                                if !unverified.is_empty() {
                                                    d2_ref.errors.push(format!(
                                                        "[requirement-origin] OR-004b violation: the D-NNN of claude_self_initiated cannot be verified as present and linked in decision_log: unverified={:?}, file={}",
                                                        unverified,
                                                        md_path.display()
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Harness & Phase Completeness checks when stats.done_tasks > 0 and enforce_cutoff_active
                if let Some(meta_block) = extract_meta_block(&text_no_fence) {
                    if let Some(status_val) = extract_meta_field(&meta_block, "status") {
                        if status_val.eq_ignore_ascii_case("Done") {
                            let has_todo_dag = text_no_fence
                                .lines()
                                .any(|l| l.trim().starts_with('|') && l.to_lowercase().contains("| todo |"));
                            let has_unfinished_ledger_task = sprint_tasks
                                .iter()
                                .any(|t| t.get("status").and_then(|v| v.as_str()) != Some("Done"));
                            if has_todo_dag || has_unfinished_ledger_task {
                                d3_lifecycle.errors.push(format!(
                                    "[lifecycle-state] F-1062 violation: sprint status=Done but unfinished tasks exist (todo_dag={}, unfinished_ledger={}): {}",
                                    has_todo_dag,
                                    has_unfinished_ledger_task,
                                    md_path.display()
                                ));
                            }
                        }
                    }
                }
                if stats.done_tasks > 0 && enforce_cutoff_active {
                    let mut harness_val: Option<String> = None;
                    for line in raw_text.lines() {
                        if let Some(pos) = line.to_lowercase().find("harness=") {
                            let after = &line[pos + "harness=".len()..];
                            let tok: String = after
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                                .collect();
                            if !tok.is_empty() {
                                harness_val = Some(tok);
                                break;
                            }
                        }
                    }

                    match harness_val {
                        None => {
                            d1_schema.errors.push(format!(
                                "[harness] no `harness=...` line in sprint_md: {}",
                                md_path.display()
                            ));
                        }
                        Some(h) => {
                            let norm = h.to_lowercase();
                            let valid = norm.starts_with("parallel-")
                                || norm == "parallel-n"
                                || norm == "critique-loop"
                                || norm == "single-thread"
                                || norm == "single-thread-or-harness-suggest";
                            if !valid {
                                d1_schema.errors.push(format!(
                                    "[harness] invalid value `{}` (allowed: parallel-N / critique-loop / single-thread)",
                                    h
                                ));
                            } else {
                                if critique_loop_projects().iter().any(|p| p == project) && norm != "critique-loop" {
                                    d3_lifecycle.errors.push(format!(
                                        "[harness] project={} requires critique-loop. Current value: {}",
                                        project, h
                                    ));
                                }
                                if norm == "critique-loop" {
                                    let iter_count = sprint_decisions
                                        .iter()
                                        .filter(|d| {
                                            d.get("pattern_tag").and_then(|v| v.as_str())
                                                == Some("cross_review_iter")
                                        })
                                        .count();
                                    if iter_count < 3 {
                                        d3_lifecycle.errors.push(format!(
                                            "[harness] critique-loop declared but only {}/3 /cross-review records found",
                                            iter_count
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    // Phase body completeness (Build..Reflect >= 200 chars)
                    for &phase in REQUIRED_PHASES {
                        match extract_phase_body(&text_no_fence, phase) {
                            None => {
                                d3_lifecycle.errors.push(format!(
                                    "[phase-body] {} section missing from sprint_md: {}",
                                    phase,
                                    md_path.display()
                                ));
                            }
                            Some(body) => {
                                let stripped = strip_markdown_light(&body);
                                if stripped.chars().count() < 200 {
                                    d3_lifecycle.errors.push(format!(
                                        "[phase-body] {} body too short ({}<200 characters): {}",
                                        phase,
                                        stripped.chars().count(),
                                        md_path.display()
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    d1_schema.passed = d1_schema.errors.is_empty();
    d2_ref.passed = d2_ref.errors.is_empty();
    d3_lifecycle.passed = d3_lifecycle.errors.is_empty();
    d4_antitaut.passed = d4_antitaut.errors.is_empty();

    let mut all_errors = Vec::new();
    let mut all_warnings = Vec::new();
    let mut domains = BTreeMap::new();

    for dom in [d1_schema, d2_ref, d3_lifecycle, d4_antitaut] {
        all_errors.extend(dom.errors.clone());
        all_warnings.extend(dom.warnings.clone());
        domains.insert(dom.domain.clone(), dom);
    }

    let passed = all_errors.is_empty();
    FourDomainBeadsReport {
        schema: "incierge.beads_validate_4domains.v1".to_string(),
        project: project.to_string(),
        sprint_id: sprint_id.to_string(),
        passed,
        domains,
        errors: all_errors,
        warnings: all_warnings,
        stats,
    }
}

/// Content-Hash DAG Incremental Cache for `ops-structural-check` (`<10s` execution).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedComponentVerdict {
    pub component: String,
    pub dag_sha256: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub cached_at_epoch: u64,
    pub dep_files_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IncrementalDagCacheStore {
    pub schema: String,
    pub entries: BTreeMap<String, CachedComponentVerdict>,
}

pub struct IncrementalDagCache {
    pub cache_file: PathBuf,
}

impl IncrementalDagCache {
    pub fn new(cache_file: impl AsRef<Path>) -> Self {
        Self {
            cache_file: cache_file.as_ref().to_path_buf(),
        }
    }

    fn now_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs()
    }

    /// Compute the content-hash DAG digest for a structural-check component:
    /// Hashes the target script/binary + any local Python/shell files referenced in the script + arguments.
    pub fn compute_dag_hash(
        component: &str,
        args: &[String],
        repo_root: &Path,
    ) -> (String, usize) {
        let args_json = serde_json::to_string(args).unwrap_or_else(|_| "[]".to_string());
        let mut material = format!("component={}|args={}\n", component, args_json);
        let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
        let mut queue: Vec<PathBuf> = Vec::new();

        for arg in args {
            let p = PathBuf::from(arg);
            if p.is_file() {
                queue.push(fs::canonicalize(&p).unwrap_or(p));
            } else {
                let rel = repo_root.join(arg);
                if rel.is_file() {
                    queue.push(fs::canonicalize(&rel).unwrap_or(rel));
                }
            }
        }

        let scripts_dir = repo_root.join("scripts");
        while let Some(path) = queue.pop() {
            if visited.len() >= 64 || !visited.insert(path.clone()) {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                // Scan text for local Python module imports (`from X import` / `import X`) in `scripts/`
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        let mod_name = if let Some(rest) = trimmed.strip_prefix("from ") {
                            rest.split_whitespace().next()
                        } else if let Some(rest) = trimmed.strip_prefix("import ") {
                            rest.split([' ', ',']).next()
                        } else {
                            None
                        };
                        if let Some(m) = mod_name {
                            let clean = m.trim_matches('.');
                            if !clean.is_empty() {
                                let candidate = scripts_dir.join(format!("{}.py", clean.replace('.', "/")));
                                if candidate.is_file() {
                                    let resolved = fs::canonicalize(&candidate).unwrap_or(candidate);
                                    if !visited.contains(&resolved) {
                                        queue.push(resolved);
                                    }
                                }
                                if let Some(parent) = path.parent() {
                                    let sibling = parent.join(format!("{}.py", clean.replace('.', "/")));
                                    if sibling.is_file() {
                                        let resolved = fs::canonicalize(&sibling).unwrap_or(sibling);
                                        if !visited.contains(&resolved) {
                                            queue.push(resolved);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        for path in &visited {
            if let Ok(bytes) = fs::read(path) {
                let file_hash = sha256_hex(&bytes);
                material.push_str(&format!("file={}:{}\n", path.display(), file_hash));
            }
        }

        (sha256_hex(material.as_bytes()), visited.len())
    }

    pub fn load_store(&self) -> IncrementalDagCacheStore {
        if let Ok(text) = fs::read_to_string(&self.cache_file) {
            if let Ok(store) = serde_json::from_str::<IncrementalDagCacheStore>(&text) {
                return store;
            }
        }
        IncrementalDagCacheStore {
            schema: "incierge.incremental_dag_cache.v1".to_string(),
            entries: BTreeMap::new(),
        }
    }

    pub fn save_store(&self, store: &IncrementalDagCacheStore) {
        if let Some(parent) = self.cache_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(store) {
            let _ = fs::write(&self.cache_file, json);
        }
    }

    pub fn lookup(
        &self,
        component: &str,
        args: &[String],
        repo_root: &Path,
        max_age_secs: u64,
    ) -> Option<CachedComponentVerdict> {
        let (dag_hash, _) = Self::compute_dag_hash(component, args, repo_root);
        let store = self.load_store();
        let entry = store.entries.get(component)?;
        let now = Self::now_epoch();
        if entry.exit_code == 0
            && entry.dag_sha256 == dag_hash
            && now.saturating_sub(entry.cached_at_epoch) <= max_age_secs
        {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn record(
        &self,
        component: &str,
        args: &[String],
        repo_root: &Path,
        exit_code: i32,
        stdout: &str,
        stderr: &str,
    ) -> CachedComponentVerdict {
        let (dag_sha256, dep_files_count) = Self::compute_dag_hash(component, args, repo_root);
        let verdict = CachedComponentVerdict {
            component: component.to_string(),
            dag_sha256,
            exit_code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            cached_at_epoch: Self::now_epoch(),
            dep_files_count,
        };
        if exit_code == 0 {
            let mut store = self.load_store();
            store.entries.insert(component.to_string(), verdict.clone());
            self.save_store(&store);
        }
        verdict
    }
}
