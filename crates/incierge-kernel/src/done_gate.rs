
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

pub const VERIFIED_BY: &str = "incierge-kernel/done-verify.v2";
pub const NEGATIVE_VERDICTS: &[&str] = &["BLOCK", "FAIL", "WARN", "INSUFFICIENT_EVIDENCE"];

fn git(repo: &Path, args: &[&str]) -> Option<std::process::Output> {
    #[cfg(test)]
    GIT_SPAWNS.with(|c| c.set(c.get() + 1));
    Command::new("git").arg("-C").arg(repo).args(args).output().ok()
}

#[cfg(test)]
thread_local! {
    /// tests count the git / gh processes a call spawned (the expensive part of a dispatch's Done reconcile)
    static GIT_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static GH_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// a fake `gh` executable for the tests of `gh_json`
    static TEST_GH_BIN: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}


/// Bound on the persisted ancestry facts (each is ~110 bytes of JSON).
const FACTS_MAX: usize = 60_000;
const FACTS_FILE: &str = "incierge_ancestry_facts.json";
const FACTS_VERSION: u64 = 1;

#[derive(Default)]
struct FactStore {
    /// facts read from the file or measured in this process
    facts: std::collections::BTreeMap<String, bool>,
    /// the keys this process asked for (kept when the store is pruned)
    touched: std::collections::BTreeSet<String>,
    /// measured here, not yet written
    fresh: std::collections::BTreeMap<String, bool>,
    /// the file has been read (or found unusable) for this repository
    loaded: bool,
}

fn fact_stores() -> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, FactStore>> {
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, FactStore>>> =
        std::sync::OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn full_object_id(x: &str) -> bool {
    (x.len() == 40 || x.len() == 64) && x.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The facts file of `repo` — None when the repository has no plain `.git` directory or is shallow (no fact is kept).
fn facts_path(repo: &Path) -> Option<std::path::PathBuf> {
    let dir = repo.join(".git");
    if !dir.is_dir() || dir.join("shallow").exists() {
        return None;
    }
    use sha2::Digest;
    let canon = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    let digest = sha2::Sha256::digest(canon.to_string_lossy().as_bytes());
    let name: String = digest.iter().take(8).map(|b| format!("{:02x}", b)).collect();
    let base = match std::env::var_os("INCIERGE_ANCESTRY_FACTS_DIR") {
        Some(d) => std::path::PathBuf::from(d),
        None if cfg!(test) => std::env::temp_dir().join("incierge_test_ancestry_facts"),
        None => crate::incierge_home().join("state/ancestry_facts"),
    };
    Some(base.join(format!("{}.{}", name, FACTS_FILE)))
}

fn read_facts_file(path: &Path) -> Result<std::collections::BTreeMap<String, bool>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("read: {}", e)),
    };
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("not json: {}", e))?;
    if v.get("v").and_then(|x| x.as_u64()) != Some(FACTS_VERSION) {
        return Err("version mismatch".into());
    }
    let m = v.get("facts").and_then(|x| x.as_object()).ok_or_else(|| "no facts object".to_string())?;
    let mut out = std::collections::BTreeMap::new();
    for (k, b) in m {
        // a malformed entry makes the whole file untrusted (never half-read)
        let b = b.as_bool().ok_or_else(|| format!("entry {} is not a bool", k))?;
        out.insert(k.clone(), b);
    }
    Ok(out)
}

/// `kind` names the question ("c" = commit_contains(tree, sha), "d" = deploy_contains(head, sha)); `a` and `b` are its
/// two arguments. Returns the answer from the store, else computes it with `compute` and keeps a definite answer.
/// Anything not cacheable (see the block comment above) is computed every time.
fn memo_fact(repo: &Path, kind: &str, a: &str, b: &str, compute: impl FnOnce() -> Option<bool>) -> Option<bool> {
    let (a, b) = (a.trim(), b.trim());
    let path = match facts_path(repo) {
        Some(p) if full_object_id(a) && full_object_id(b) => p,
        _ => return compute(),
    };
    let key = format!("{}|{}|{}", kind, a, b);
    {
        let mut all = fact_stores().lock().unwrap_or_else(|p| p.into_inner());
        let st = all.entry(repo.to_path_buf()).or_default();
        if !st.loaded {
            st.loaded = true;
            match read_facts_file(&path) {
                Ok(f) => st.facts = f,
                Err(why) => eprintln!("[done_gate] ancestry facts {} unusable ({}) — computed fresh", path.display(), why),
            }
        }
        st.touched.insert(key.clone());
        if let Some(hit) = st.facts.get(&key) {
            return Some(*hit);
        }
    }
    let got = compute();
    if let Some(v) = got {
        let mut all = fact_stores().lock().unwrap_or_else(|p| p.into_inner());
        let st = all.entry(repo.to_path_buf()).or_default();
        st.facts.insert(key.clone(), v);
        st.fresh.insert(key, v);
    }
    got
}

/// Write the facts measured since the last flush (merged with what another process wrote meanwhile), bounded by
/// `FACTS_MAX`. Nothing measured → no write. A failed write is only reported: the facts are recomputed next time.
fn flush_facts(repo: &Path) {
    let path = match facts_path(repo) {
        Some(p) => p,
        None => return,
    };
    let mut all = fact_stores().lock().unwrap_or_else(|p| p.into_inner());
    let st = match all.get_mut(repo) {
        Some(st) if !st.fresh.is_empty() => st,
        _ => return,
    };
    let mut merged = match read_facts_file(&path) {
        Ok(f) => f,
        Err(_) => Default::default(), // an unusable file is replaced by what this process knows
    };
    for (k, v) in &st.facts {
        merged.insert(k.clone(), *v);
    }
    if merged.len() > FACTS_MAX {
        merged.retain(|k, _| st.touched.contains(k));
        eprintln!("[done_gate] ancestry facts over {} — kept the {} asked for this run", FACTS_MAX, merged.len());
    }
    let body = json!({"v": FACTS_VERSION, "facts": merged}).to_string();
    let tmp = path.with_extension(format!("json.tmp{}", std::process::id()));
    let made = path.parent().map(std::fs::create_dir_all).unwrap_or(Ok(()));
    match made.and_then(|_| std::fs::write(&tmp, body)).and_then(|_| std::fs::rename(&tmp, &path)) {
        Ok(_) => st.fresh.clear(),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            eprintln!("[done_gate] ancestry facts not written ({}): {}", path.display(), e);
        }
    }
}

thread_local! {
    /// answers of `gh api <path>` for the reconcile in progress on this thread (None = no reconcile: nothing is kept)
    static GH_MEMO: std::cell::RefCell<Option<std::collections::HashMap<String, Option<Value>>>> =
        const { std::cell::RefCell::new(None) };
}

/// Scope of one reconcile's GitHub answers; dropping it forgets them.
struct GhMemoScope;
impl GhMemoScope {
    fn open() -> GhMemoScope {
        GH_MEMO.with(|m| *m.borrow_mut() = Some(std::collections::HashMap::new()));
        GhMemoScope
    }
}
impl Drop for GhMemoScope {
    fn drop(&mut self) {
        GH_MEMO.with(|m| *m.borrow_mut() = None);
    }
}

pub fn names_token(text: &str, token: &str) -> bool {
    let token = token.trim();
    if token.is_empty() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(token) {
        let i = start + pos;
        let before_ok = text[..i]
            .chars()
            .last()
            .map(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '#' || c == '_'))
            .unwrap_or(true);
        let after_ok = text[i + token.len()..]
            .chars()
            .next()
            .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        start = i + token.len();
    }
    false
}

pub fn reference_tokens(item_id: &str, external_issue: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let tid = item_id.trim();
    if !tid.is_empty() {
        out.push(tid.to_string());
        if let Some(rest) = tid.strip_prefix("T-GH-") {
            let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !n.is_empty() {
                out.push(format!("#{}", n));
            }
        }
    }
    let ext = external_issue.trim();
    if !ext.is_empty() {
        let digits: String = ext
            .rsplit(|c: char| !c.is_ascii_digit())
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        if !digits.is_empty() && (ext.contains('#') || ext.contains("/issues/") || ext.chars().all(|c| c.is_ascii_digit())) {
            out.push(format!("#{}", digits));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn linked_issue_numbers(item_id: &str, external_issue: &str, title: &str) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let mut push = |n: &str| {
        if let Ok(v) = n.parse::<u64>() {
            if v > 0 && !out.contains(&v) {
                out.push(v);
            }
        }
    };
    let digits_after = |s: &str| -> String { s.chars().take_while(|c| c.is_ascii_digit()).collect() };
    if let Some(rest) = item_id.trim().strip_prefix("T-GH-") {
        push(&digits_after(rest));
    }
    let ext = external_issue.trim();
    if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_digit()) {
        push(ext);
    } else {
        for (i, _) in ext.match_indices('#') {
            push(&digits_after(&ext[i + 1..]));
        }
        for (i, m) in ext.match_indices("/issues/") {
            push(&digits_after(&ext[i + m.len()..]));
        }
    }
    let mut t = title.trim_start();
    while t.starts_with('[') {
        match t.find(']') {
            Some(j) if j > 1 => t = t[j + 1..].trim_start(),
            _ => break,
        }
    }
    let lower = t.to_ascii_lowercase();
    let gh_ws = lower.starts_with("gh") && lower[2..].starts_with(|c: char| c.is_whitespace());
    let after = if gh_ws && lower[2..].trim_start().starts_with('#') {
        Some(t[2..].trim_start()[1..].to_string())
    } else if t.starts_with('#') {
        Some(t[1..].to_string())
    } else {
        None
    };
    if let Some(a) = after {
        let n = digits_after(&a);
        let next = a[n.len()..].chars().next();
        if !n.is_empty() && !next.map(|c| c.is_alphanumeric() || c == '_').unwrap_or(false) {
            push(&n);
        }
    }
    out
}

fn origin_slug(repo: &Path) -> Option<String> {
    let out = git(repo, &["remote", "get-url", "origin"])?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let tail = url.split("github.com").nth(1)?.trim_start_matches([':', '/']);
    let slug = tail.trim_end_matches(".git").trim_end_matches('/');
    if slug.split('/').count() == 2 {
        Some(slug.to_string())
    } else {
        None
    }
}

fn gh_json(path: &str) -> Result<Option<Value>, String> {
    if let Some(hit) = GH_MEMO.with(|m| m.borrow().as_ref().and_then(|h| h.get(path).cloned())) {
        return Ok(hit);
    }
    let got = gh_json_fresh(path);
    if let Ok(v) = &got {
        GH_MEMO.with(|m| {
            if let Some(h) = m.borrow_mut().as_mut() {
                h.insert(path.to_string(), v.clone());
            }
        });
    }
    got
}

fn gh_json_fresh(path: &str) -> Result<Option<Value>, String> {
    #[cfg(test)]
    GH_SPAWNS.with(|c| c.set(c.get() + 1));
    #[cfg(test)]
    let bin = TEST_GH_BIN.with(|b| b.borrow().clone()).unwrap_or_else(|| std::path::PathBuf::from("gh"));
    #[cfg(not(test))]
    let bin = std::path::PathBuf::from("gh");
    let out = Command::new(bin)
        .args(["api", path])
        .output()
        .map_err(|_| "ci_unmeasurable:gh_unavailable".to_string())?;
    let body = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        let all = format!("{}{}", body, String::from_utf8_lossy(&out.stderr));
        if all.contains("\"status\":\"404\"") || all.contains("HTTP 404") {
            return Ok(None);
        }
        return Err("ci_unmeasurable:gh_failed".into());
    }
    serde_json::from_str(&body).map(Some).map_err(|_| "ci_unmeasurable:bad_json".to_string())
}

fn required_contexts(slug: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(v) = gh_json(&format!("repos/{}/branches/main/protection/required_status_checks", slug))? {
        for c in v.get("contexts").and_then(|x| x.as_array()).into_iter().flatten() {
            if let Some(s) = c.as_str() {
                out.push(s.to_string());
            }
        }
    }
    if let Some(v) = gh_json(&format!("repos/{}/rules/branches/main", slug))? {
        for rule in v.as_array().into_iter().flatten() {
            if rule.get("type").and_then(|t| t.as_str()) != Some("required_status_checks") {
                continue;
            }
            let checks = rule.pointer("/parameters/required_status_checks").and_then(|x| x.as_array());
            for c in checks.into_iter().flatten() {
                if let Some(s) = c.get("context").and_then(|x| x.as_str()) {
                    out.push(s.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn context_states(slug: &str, sha: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut latest: std::collections::BTreeMap<String, (String, String)> = std::collections::BTreeMap::new();
    let mut put = |name: &str, at: &str, state: &str| {
        let e = latest.entry(name.to_string()).or_insert((String::new(), String::new()));
        if at >= e.0.as_str() {
            *e = (at.to_string(), state.to_string());
        }
    };
    if let Some(v) = gh_json(&format!("repos/{}/commits/{}/check-runs?per_page=100", slug, sha))? {
        for r in v.get("check_runs").and_then(|x| x.as_array()).into_iter().flatten() {
            let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let at = r
                .get("completed_at")
                .and_then(|x| x.as_str())
                .or_else(|| r.get("started_at").and_then(|x| x.as_str()))
                .unwrap_or("");
            let st = if r.get("status").and_then(|x| x.as_str()) != Some("completed") {
                "pending"
            } else if matches!(
                r.get("conclusion").and_then(|x| x.as_str()).unwrap_or(""),
                "success" | "skipped" | "neutral"
            ) {
                "success"
            } else {
                "failure"
            };
            put(name, at, st);
        }
    }
    if let Some(v) = gh_json(&format!("repos/{}/commits/{}/status", slug, sha))? {
        for r in v.get("statuses").and_then(|x| x.as_array()).into_iter().flatten() {
            let name = r.get("context").and_then(|x| x.as_str()).unwrap_or("");
            let at = r.get("updated_at").and_then(|x| x.as_str()).unwrap_or("");
            let st = match r.get("state").and_then(|x| x.as_str()).unwrap_or("") {
                "success" => "success",
                "pending" => "pending",
                _ => "failure",
            };
            put(name, at, st);
        }
    }
    Ok(latest.into_iter().map(|(k, (_, st))| (k, st)).collect())
}

fn merged_pr_head(slug: &str, sha: &str) -> Result<Option<String>, String> {
    let v = gh_json(&format!("repos/{}/commits/{}/pulls", slug, sha))?;
    for pr in v.as_ref().and_then(|x| x.as_array()).into_iter().flatten() {
        if pr.get("merged_at").map(|m| !m.is_null()).unwrap_or(false) {
            if let Some(h) = pr.pointer("/head/sha").and_then(|x| x.as_str()) {
                return Ok(Some(h.to_string()));
            }
        }
    }
    Ok(None)
}

pub fn judge_required(
    required: &[String],
    commit: &std::collections::BTreeMap<String, String>,
    pr_head: &std::collections::BTreeMap<String, String>,
) -> Result<Option<bool>, String> {
    if required.is_empty() {
        return Ok(None);
    }
    let mut pending: Vec<String> = Vec::new();
    for ctx in required {
        match commit.get(ctx).or_else(|| pr_head.get(ctx)).map(|s| s.as_str()) {
            Some("success") => {}
            Some("failure") => return Ok(Some(false)),
            _ => pending.push(ctx.clone()),
        }
    }
    if !pending.is_empty() {
        return Err(format!("ci_pending:{}", pending.join(",")));
    }
    Ok(Some(true))
}

fn ci_state(repo: &Path, sha: &str) -> Result<Option<bool>, String> {
    use std::collections::BTreeMap;
    #[cfg(test)]
    if let Ok(fix) = std::env::var("INCIERGE_DONE_CI_FIXTURE_JSON") {
        let v: Value = serde_json::from_str(&fix).map_err(|_| "ci_unmeasurable:bad_fixture".to_string())?;
        let req: Vec<String> = v
            .get("required")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect();
        let to_map = |k: &str| -> BTreeMap<String, String> {
            v.get(k)
                .and_then(|x| x.as_object())
                .map(|o| o.iter().filter_map(|(a, b)| b.as_str().map(|s| (a.clone(), s.to_string()))).collect())
                .unwrap_or_default()
        };
        if let Some(m) = v.get("by_sha").and_then(|x| x.get(sha)).and_then(|x| x.as_object()) {
            let m: BTreeMap<String, String> = m.iter().filter_map(|(a, b)| b.as_str().map(|s| (a.clone(), s.to_string()))).collect();
            return judge_required(&req, &m, &BTreeMap::new());
        }
        return judge_required(&req, &to_map("commit"), &to_map("pr_head"));
    }
    let slug = match origin_slug(repo) {
        Some(s) => s,
        None => return Ok(None),
    };
    let req = required_contexts(&slug)?;
    if req.is_empty() {
        return Ok(None);
    }
    let commit = context_states(&slug, sha)?;
    let pr_head = if req.iter().any(|c| !commit.contains_key(c)) {
        match merged_pr_head(&slug, sha)? {
            Some(h) => context_states(&slug, &h)?,
            None => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
    };
    judge_required(&req, &commit, &pr_head)
}

#[derive(Debug, Default, Clone)]
pub struct Acceptance {
    pub audited_by: String,
    pub builder_runner: String,
    pub evidence_sha256: String,
}

impl Acceptance {
    pub fn from_row(t: &Value) -> Self {
        let g = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        Acceptance {
            audited_by: g("audited_by"),
            builder_runner: g("audit_builder_runner"),
            evidence_sha256: g("audit_evidence_sha256"),
        }
    }

    fn refusal(&self, audit_verdict: &str) -> Option<String> {
        let v = audit_verdict.trim().to_ascii_uppercase();
        if v != "PASS" {
            return Some(format!("no_independent_acceptance:verdict={}", if v.is_empty() { "none" } else { &v }));
        }
        let judge = match self.audited_by.trim().strip_prefix("cross_vendor:") {
            Some(j) if !j.trim().is_empty() => j.trim().to_ascii_lowercase(),
            _ => return Some(format!("no_independent_acceptance:audited_by={}", self.audited_by.trim())),
        };
        let builder = self.builder_runner.trim().to_ascii_lowercase();
        if builder.is_empty() {
            return Some("no_independent_acceptance:builder_unknown".into());
        }
        if judge == builder {
            return Some("no_independent_acceptance:judge_is_builder".into());
        }
        let e = self.evidence_sha256.trim();
        if e.len() != 64 || !e.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("no_independent_acceptance:no_evidence".into());
        }
        None
    }
}

#[derive(Debug, Default, Clone)]
pub struct Close {
    /// "fix" | "feature"; anything else (a legacy row, "") is feature
    pub kind: String,
    pub condition_id: String,
    /// the observation ledger (`observations.jsonl` next to `tasks.jsonl`); None → the feature clause is
    /// unmeasurable (never read as "no observation")
    pub observations: Option<std::path::PathBuf>,
    pub plans: Option<std::path::PathBuf>,
    /// the row is not Done: once the lane keeps plans, an open row needs one (a Done row closed before the plan
    /// layer is not demoted for lacking one)
    pub open: bool,
    pub project: String,
    pub use_sites: Option<std::path::PathBuf>,
    pub main_ci: bool,
}

pub fn lane_of_ledger_path(p: &Path) -> String {
    let parent = match p.parent() {
        Some(d) => d,
        None => return String::new(),
    };
    match parent.file_name().and_then(|n| n.to_str()) {
        Some("data") | Some("docs") => {
            parent.parent().and_then(|g| g.file_name()).and_then(|n| n.to_str()).unwrap_or("").to_string()
        }
        _ => String::new(),
    }
}

#[cfg(test)]
thread_local! {
    /// tests set the registry `from_row` and the CLI default read (a production build reads the env / home path)
    pub(crate) static TEST_USE_SITES: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(not(test))]
pub fn default_use_sites_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("INCIERGE_USE_SITES") {
        if !p.trim().is_empty() {
            return Some(std::path::PathBuf::from(p));
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    Some(std::path::PathBuf::from(home).join("projects/incierge/ops/_shared/data/use_sites.json"))
}

#[cfg(test)]
pub fn default_use_sites_path() -> Option<std::path::PathBuf> {
    TEST_USE_SITES.with(|c| c.borrow().clone())
}

#[derive(Debug, Clone, Default)]
pub struct UseSite {
    pub id: String,
    pub paths: Vec<String>,
    pub workflows: Vec<String>,
    pub privileged: bool,
    pub except: Vec<String>,
    pub no_url: bool,
}

fn site_has_no_url(s: &Value) -> bool {
    s.get("url").and_then(|x| x.as_str()).map(|u| u.trim().is_empty()).unwrap_or(true)
}

fn site_except(s: &Value) -> Vec<String> {
    s.get("except")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.as_str())
                .map(|e| e.trim().to_string())
                .filter(|e| e.contains('#') && entry_well_formed(e))
                .collect()
        })
        .unwrap_or_default()
}

fn site_route(s: &Value) -> (Vec<String>, bool) {
    let dep = s.get("deploy").filter(|d| d.is_object());
    let privileged = dep.and_then(|d| d.get("route")).and_then(|x| x.as_str()) == Some("privileged_apply");
    let mut wfs = Vec::new();
    if let Some(d) = dep {
        if !privileged {
            if let Some(w) = d.get("workflow").and_then(|x| x.as_str()).map(str::trim).filter(|w| !w.is_empty()) {
                wfs.push(w.to_string());
            }
        }
    }
    let chk = s.get("check");
    if chk.and_then(|c| c.get("method")).and_then(|x| x.as_str()) == Some("verify_run") {
        if let Some(w) = chk.and_then(|c| c.get("workflow")).and_then(|x| x.as_str()).map(str::trim).filter(|w| !w.is_empty()) {
            wfs.push(w.to_string());
        }
    }
    (wfs, privileged)
}

fn entry_well_formed(e: &str) -> bool {
    match e.split_once('#') {
        None => !e.trim().is_empty(),
        Some((f, a)) => !f.trim().is_empty() && !f.ends_with('/') && !a.trim().is_empty() && !a.contains('#'),
    }
}

const DOMAIN_TOKEN: &str = "{org_domain}";

pub fn org_domain() -> Option<String> {
    if let Ok(v) = std::env::var("INCIERGE_ORG_DOMAIN") {
        if !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    let text = std::fs::read_to_string(crate::incierge_home().join("config/org_identifiers.yaml")).ok()?;
    let mut inside = false;
    for ln in text.lines() {
        if ln.chars().next().map(|c| !c.is_whitespace()).unwrap_or(false) {
            inside = ln.split(':').next().map(|k| k.trim() == "org").unwrap_or(false);
            continue;
        }
        if inside {
            if let Some(rest) = ln.trim_start().strip_prefix("domain:") {
                let v = rest.split('#').next().unwrap_or("").trim().trim_matches(|c| c == '"' || c == '\'');
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub fn use_sites_of(registry: &Path, lane: &str) -> Result<Vec<UseSite>, String> {
    let raw = std::fs::read_to_string(registry).map_err(|e| format!("use_sites_registry_unreadable:{}", e))?;
    let doc: Value = serde_json::from_str(&raw).map_err(|_| "use_sites_registry_unreadable:not_json".to_string())?;
    if doc.get("schema").and_then(|x| x.as_str()) != Some("incierge.use_sites.v1") {
        return Err("use_sites_registry_unreadable:schema".into());
    }
    let sites = doc.get("sites").and_then(|x| x.as_array()).ok_or_else(|| "use_sites_registry_unreadable:no_sites".to_string())?;
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for s in sites {
        let id = s.get("id").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let mut site_lane = s.get("lane").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if site_lane.contains(DOMAIN_TOKEN) {
            let dom = org_domain().ok_or_else(|| format!("use_sites_registry_unreadable:site {} {} unresolved", id, DOMAIN_TOKEN))?;
            site_lane = site_lane.replace(DOMAIN_TOKEN, &dom);
        }
        let paths: Option<Vec<String>> = s.get("paths").and_then(|x| x.as_array()).map(|a| {
            a.iter().filter_map(|p| p.as_str()).map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
        });
        let n_given = s.get("paths").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
        let paths = match paths {
            Some(p) if !p.is_empty() && p.len() == n_given && p.iter().all(|e| entry_well_formed(e)) => p,
            _ => return Err(format!("use_sites_registry_unreadable:site {} paths", id)),
        };
        if id.is_empty() || site_lane.is_empty() {
            return Err("use_sites_registry_unreadable:site without id or lane".into());
        }
        if !ids.insert(id.clone()) {
            return Err(format!("use_sites_registry_unreadable:site id {} twice", id));
        }
        if site_lane == lane {
            let (workflows, privileged) = site_route(s);
            out.push(UseSite { id, paths, workflows, privileged, except: site_except(s), no_url: site_has_no_url(s) });
        }
    }
    Ok(out)
}

pub fn not_used_of(registry: &Path, lane: &str) -> Result<Vec<String>, String> {
    let raw = std::fs::read_to_string(registry).map_err(|e| format!("use_sites_registry_unreadable:{}", e))?;
    let doc: Value = serde_json::from_str(&raw).map_err(|_| "use_sites_registry_unreadable:not_json".to_string())?;
    let nu = match doc.get("not_used") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Object(m)) => m,
        Some(_) => return Err("use_sites_registry_unreadable:not_used".into()),
    };
    let mut out = Vec::new();
    for (key, rows) in nu {
        let rows = rows.as_array().ok_or_else(|| format!("use_sites_registry_unreadable:not_used {}", key))?;
        for r in rows {
            let p = r.get("path").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            let why = r.get("why").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            if !entry_well_formed(&p) || why.is_empty() {
                return Err(format!("use_sites_registry_unreadable:not_used {} entry", key));
            }
            let key_lane = if key.contains(DOMAIN_TOKEN) {
                let dom = org_domain().ok_or_else(|| format!("use_sites_registry_unreadable:not_used {} unresolved", DOMAIN_TOKEN))?;
                key.replace(DOMAIN_TOKEN, &dom)
            } else {
                key.clone()
            };
            if key_lane == lane || key == "*" {
                out.push(p);
            }
        }
    }
    Ok(out)
}

fn merge_declarations(base: Value, frag: Value) -> Value {
    match (base, frag) {
        (Value::Null, f) => f,
        (Value::Object(mut b), Value::Object(f)) => {
            for (k, v) in f {
                let merged = match b.remove(&k) {
                    Some(old) => merge_declarations(old, v),
                    None => v,
                };
                b.insert(k, merged);
            }
            Value::Object(b)
        }
        (Value::Array(mut b), Value::Array(f)) => {
            let key = |x: &Value| -> String {
                let g = |n: &str| x.get(n).filter(|v| !v.is_null() && v.as_str() != Some("") && **v != json!(false) && **v != json!(0))
                    .map(|v| v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()));
                g("id").or_else(|| g("name")).unwrap_or_default()
            };
            for item in f {
                let k = key(&item);
                match b.iter().position(|x| !k.is_empty() && key(x) == k) {
                    Some(at) => b[at] = item,
                    None => b.push(item),
                }
            }
            Value::Array(b)
        }
        (b, _) => b,
    }
}

fn merged_declaration(repo: &Path, rev: &str) -> Result<Option<serde_json::Map<String, Value>>, String> {
    match git(repo, &["rev-parse", "--verify", "-q", &format!("{}^{{commit}}", rev)]) {
        Some(o) if o.status.success() => {}
        Some(_) => return Ok(None),
        None => return Err("use_site_declaration_unreadable:git".into()),
    }
    let mut doc = Value::Object(serde_json::Map::new());
    match git(repo, &["cat-file", "-e", &format!("{}:use_site.json", rev)]) {
        Some(o) if o.status.success() => {
            let o = git(repo, &["show", &format!("{}:use_site.json", rev)]).filter(|o| o.status.success())
                .ok_or_else(|| "use_site_declaration_unreadable:show".to_string())?;
            let root: Value = serde_json::from_slice(&o.stdout).map_err(|_| "use_site_declaration_unreadable:not_json".to_string())?;
            if !root.is_object() {
                return Err("use_site_declaration_unreadable:not_an_object".into());
            }
            doc = root;
        }
        Some(_) => {}
        None => return Err("use_site_declaration_unreadable:git".into()),
    }
    let ls = git(repo, &["ls-tree", "--name-only", rev, "use_site.d/"]).filter(|o| o.status.success())
        .ok_or_else(|| "use_site_declaration_unreadable:fragments_unlisted".to_string())?;
    let mut names: Vec<String> = String::from_utf8_lossy(&ls.stdout).lines().map(|n| n.trim().to_string())
        .filter(|n| n.ends_with(".json")).collect();
    names.sort();
    for name in names {
        let o = git(repo, &["show", &format!("{}:{}", rev, name)]).filter(|o| o.status.success())
            .ok_or_else(|| "use_site_declaration_unreadable:fragment_unreadable".to_string())?;
        match serde_json::from_slice::<Value>(&o.stdout) {
            Ok(f) if f.is_object() => doc = merge_declarations(doc, f),
            _ => eprintln!("[done_gate] use_site fragment {} is not a JSON mapping — left out", name),
        }
    }
    match doc {
        Value::Object(m) => Ok(Some(m)),
        _ => Err("use_site_declaration_unreadable:not_an_object".into()),
    }
}

pub fn declared_not_used(repo: &Path, sha: &str) -> Result<Vec<String>, String> {
    let parent = format!("{}^1", sha.trim());
    let obj = match merged_declaration(repo, &parent)? {
        Some(m) => m,
        None => return Ok(Vec::new()),
    };
    Ok(obj
        .get("_not_used")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter(|r| !r.get("why").and_then(|x| x.as_str()).unwrap_or("").trim().is_empty())
                .filter_map(|r| r.get("path").and_then(|x| x.as_str()).map(|p| p.trim().to_string()))
                .filter(|p| entry_well_formed(p))
                .collect()
        })
        .unwrap_or_default())
}

pub fn declared_sites(repo: &Path, registry: &Path) -> Result<Vec<UseSite>, String> {
    let raw = std::fs::read_to_string(registry).map_err(|e| format!("use_sites_registry_unreadable:{}", e))?;
    let doc: Value = serde_json::from_str(&raw).map_err(|_| "use_sites_registry_unreadable:not_json".to_string())?;
    let known: std::collections::BTreeSet<String> = doc
        .get("sites")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|s| s.get("id").and_then(|x| x.as_str()).map(|x| x.trim().to_string())).collect())
        .unwrap_or_default();
    match git(repo, &["rev-parse", "--verify", "-q", "origin/main"]) {
        Some(o) if o.status.success() => {}
        _ => return Err("use_site_declaration_unreadable:no_origin_main".into()),
    }
    let obj = merged_declaration(repo, "origin/main")?.unwrap_or_default();
    let mut out = Vec::new();
    for (id, d) in &obj {
        let id = id.trim().to_string();
        if id.is_empty() || id.starts_with('_') || known.contains(&id) {
            continue;
        }
        let paths: Vec<String> = d
            .get("paths")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|p| p.as_str()).map(|p| p.trim().to_string()).filter(|p| entry_well_formed(p)).collect())
            .unwrap_or_default();
        if !paths.is_empty() {
            let (workflows, privileged) = site_route(d);
            out.push(UseSite { id, paths, workflows, privileged, except: site_except(d), no_url: site_has_no_url(d) });
        }
    }
    Ok(out)
}

fn split_unit(p: &str) -> (&str, &str) {
    let mut p = p.trim();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    match p.split_once('#') {
        Some((f, a)) => (f, a.trim()),
        None => (p, ""),
    }
}

pub fn entry_covers(entry: &str, unit: &str) -> bool {
    let (ep, ea) = split_unit(entry);
    let (up, ua) = split_unit(unit);
    if ep.is_empty() {
        return false;
    }
    if ea.is_empty() {
        return up == ep.trim_end_matches('/') || (ep.ends_with('/') && up.starts_with(ep));
    }
    up == ep && (ua.is_empty() || ua == ea)
}

pub fn site_touches(site: &UseSite, path: &str) -> bool {
    let (up, ua) = split_unit(path);
    if !ua.is_empty() && site.except.iter().any(|e| split_unit(e) == (up, ua)) {
        return false;
    }
    if crate::native_loop::is_test_path(up) {
        return site.paths.iter().any(|e| split_unit(e).0 == up);
    }
    if site.paths.iter().any(|e| entry_covers(e, path)) {
        return true;
    }
    let (up, _) = split_unit(path);
    up.strip_prefix(".github/workflows/").map(|w| site.workflows.iter().any(|x| x == w)).unwrap_or(false)
}

fn commit_changed_paths(repo: &Path, sha: &str) -> Option<Vec<String>> {
    let parent = format!("{}^1", sha);
    let o = git(repo, &["diff", "--no-renames", "--name-only", &parent, sha])
        .filter(|o| o.status.success())
        .or_else(|| git(repo, &["show", "--no-renames", "--name-only", "--format=", sha]).filter(|o| o.status.success()))?;
    Some(String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
}

pub fn phase_arms(text: &str) -> Vec<(Vec<String>, usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    // the dispatch is the column-0 case with the most arms (an input check before it is not) — use_sites.py the same
    let mut best: Vec<(Vec<String>, usize, usize)> = Vec::new();
    for start in (0..lines.len()).filter(|i| is_dispatch_line(lines[*i])) {
        let got = arms_from(&lines, start);
        if got.len() > best.len() {
            best = got;
        }
    }
    best
}

fn arms_from(lines: &[&str], start: usize) -> Vec<(Vec<String>, usize, usize)> {
    let mut out = Vec::new();
    let mut indent: Option<String> = None;
    let mut cur: Option<(Vec<String>, usize)> = None;
    for (j, l) in lines.iter().enumerate().skip(start + 1) {
        if l.starts_with("esac") && l[4..].chars().next().map(|c| !(c.is_alphanumeric() || c == '_')).unwrap_or(true) {
            if let Some((names, first)) = cur.take() {
                out.push((names, first, j));
            }
            return out;
        }
        if let Some((ind, names)) = arm_label(l) {
            if indent.as_deref().map(|i| i == ind).unwrap_or(true) {
                if let Some((n, first)) = cur.take() {
                    out.push((n, first, j));
                }
                indent = Some(ind.to_string());
                cur = Some((names, j + 1));
            }
        }
    }
    Vec::new()
}

/// `case <word> in` at column 0, optionally followed by a comment (use_sites.py DISPATCH: `^case\s.+\sin\s*(#.*)?$`).
fn is_dispatch_line(l: &str) -> bool {
    let rest = match l.strip_prefix("case") {
        Some(r) if r.starts_with(|c: char| c.is_whitespace()) => r,
        _ => return false,
    };
    // rest = <ws> <one or more chars> <ws> "in" <ws>* ("#" …)?
    let b = rest.as_bytes();
    (3..b.len()).any(|i| {
        b[i - 1].is_ascii_whitespace()
            && b[i..].starts_with(b"in")
            && rest.get(i + 2..).map(|a| {
                let a = a.trim_start();
                a.is_empty() || a.starts_with('#')
            }) == Some(true)
    })
}

/// An arm label line: leading whitespace, an optional "(", names (`*` or [A-Za-z0-9][A-Za-z0-9_.-]*) joined by "|",
/// then ")". → (the indentation, the names).
fn arm_label(l: &str) -> Option<(&str, Vec<String>)> {
    let ind_len = l.len() - l.trim_start().len();
    if ind_len == 0 {
        return None;
    }
    let (ind, rest) = l.split_at(ind_len);
    let rest = rest.strip_prefix('(').unwrap_or(rest);
    let close = rest.find(')')?;
    let label = &rest[..close];
    if label != label.trim() {
        return None;
    }
    let mut names = Vec::new();
    for part in label.split('|') {
        let n = part.trim();
        let ok = n == "*"
            || (n.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'));
        if !ok {
            return None;
        }
        names.push(n.to_string());
    }
    if names.is_empty() {
        None
    } else {
        Some((ind, names))
    }
}

fn arm_at(arms: &[(Vec<String>, usize, usize)], line: usize) -> Option<&Vec<String>> {
    arms.iter().find(|(_, a, b)| *a <= line && line <= *b).map(|(n, _, _)| n)
}

fn commit_changed_units(repo: &Path, sha: &str, paths: &[String], armed: &std::collections::BTreeSet<String>) -> Option<Vec<String>> {
    let parent = format!("{}^1", sha);
    let mut out = Vec::new();
    for p in paths {
        if !armed.contains(p.as_str()) {
            out.push(p.clone());
            continue;
        }
        let d = git(repo, &["diff", "--no-renames", "-U0", &parent, sha, "--", p]).filter(|o| o.status.success())?;
        let show = |rev: &str| {
            git(repo, &["show", &format!("{}:{}", rev, p)])
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default()
        };
        let (old_t, new_t) = (show(&parent), show(sha));
        let (oa, na) = (file_parts(p, &old_t), file_parts(p, &new_t));
        let (own_o, own_n) = if p.ends_with(".env") { (None, None) } else { (Some(line_owners(&old_t)), Some(line_owners(&new_t))) };
        let (inert_o, inert_n) = (inert_lines(p, &old_t), inert_lines(p, &new_t));
        let is_env = p.ends_with(".env");
        let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let (mut shared, mut hunks) = (false, 0usize);
        for l in String::from_utf8_lossy(&d.stdout).lines() {
            let h = match l.strip_prefix("@@ -").and_then(|r| r.split_once(" @@")).map(|(x, _)| x) {
                Some(h) => h,
                None => continue,
            };
            let (old, new) = match h.split_once(" +") {
                Some(x) => x,
                None => continue,
            };
            let span = |s: &str| -> Option<(usize, usize)> {
                let mut it = s.splitn(2, ',');
                let a = it.next()?.parse().ok()?;
                let n = match it.next() {
                    Some(x) => x.parse().ok()?,
                    None => 1,
                };
                Some((a, n))
            };
            hunks += 1;
            for (arms, quiet, owners, sp) in [(&oa, &inert_o, &own_o, span(old)), (&na, &inert_n, &own_n, span(new))] {
                let (first, n) = match sp {
                    Some(x) => x,
                    None => {
                        shared = true;
                        continue;
                    }
                };
                for line in first..first + n {
                    if quiet.contains(&line) {
                        continue;
                    }
                    let got = match owners {
                        Some(o) => o.get(&line).cloned().unwrap_or(None),
                        None => arm_at(arms, line).cloned(),
                    };
                    match got {
                        Some(ns) => names.extend(ns.into_iter()),
                        None => shared = true,
                    }
                }
            }
        }
        if (hunks == 0 && !is_env) || shared || (oa.is_empty() && na.is_empty()) {
            out.push(p.clone());
        }
        out.extend(names.into_iter().map(|n| format!("{}#{}", p, n)));
    }
    Some(out)
}

fn line_owners(text: &str) -> std::collections::HashMap<usize, Option<Vec<String>>> {
    let lines: Vec<&str> = text.lines().collect();
    let arms = phase_arms(text);
    let fn_name = |l: &str| -> Option<String> {
        let name: String = l.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.is_empty() || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) {
            return None;
        }
        let rest = l[name.len()..].trim_start();
        let rest = rest.strip_prefix("()")?.trim_start();
        if rest.starts_with('{') { Some(name) } else { None }
    };
    let mut funcs: Vec<(String, usize, usize)> = Vec::new();
    let mut cur: Option<(String, usize)> = None;
    for (idx, l) in lines.iter().enumerate() {
        let i = idx + 1;
        if arm_at(&arms, i).is_some() {
            continue;
        }
        if cur.is_none() {
            if let Some(n) = fn_name(l) {
                cur = Some((n, i));
            }
        } else if l.starts_with('}') {
            let (n, a) = cur.take().unwrap();
            funcs.push((n, a, i));
        }
    }
    let in_fn: std::collections::HashMap<usize, String> =
        funcs.iter().flat_map(|(n, a, b)| (*a..=*b).map(move |i| (i, n.clone()))).collect();
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let calls = |ls: &[&str]| -> std::collections::BTreeSet<String> {
        let blob: Vec<&str> = ls.iter().copied().filter(|l| !l.trim_start().starts_with('#')).collect();
        let blob = blob.join("\n");
        funcs
            .iter()
            .filter(|(n, _, _)| {
                blob.match_indices(n.as_str()).any(|(at, _)| {
                    let before = blob[..at].chars().next_back().map(|c| !is_word(c)).unwrap_or(true);
                    let after = blob[at + n.len()..].chars().next().map(|c| !is_word(c)).unwrap_or(true);
                    before && after
                })
            })
            .map(|(n, _, _)| n.clone())
            .collect()
    };
    let closure = |seed: std::collections::BTreeSet<String>| -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        let mut todo: Vec<String> = seed.into_iter().collect();
        while let Some(f) = todo.pop() {
            if !out.insert(f.clone()) {
                continue;
            }
            if let Some((_, a, b)) = funcs.iter().find(|(n, _, _)| *n == f) {
                let body: Vec<&str> = lines[*a..b.saturating_sub(1).max(*a)].to_vec();
                todo.extend(calls(&body).into_iter().filter(|g| !out.contains(g)));
            }
        }
        out
    };
    let top_lines: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(idx, _)| arm_at(&arms, idx + 1).is_none() && !in_fn.contains_key(&(idx + 1)))
        .map(|(_, l)| *l)
        .collect();
    let top = closure(calls(&top_lines));
    let reach: Vec<(Vec<String>, std::collections::BTreeSet<String>)> = arms
        .iter()
        .map(|(names, a, b)| (names.clone(), closure(calls(&lines[a - 1..*b]))))
        .collect();
    let mut out = std::collections::HashMap::new();
    for i in 1..=lines.len() {
        let owner = if let Some(ns) = arm_at(&arms, i) {
            Some(ns.clone())
        } else {
            match in_fn.get(&i) {
                None => None,
                Some(f) if top.contains(f) => None,
                Some(f) => {
                    let mut got: Vec<String> = reach.iter().filter(|(_, r)| r.contains(f)).flat_map(|(n, _)| n.clone()).collect();
                    got.sort();
                    got.dedup();
                    if got.is_empty() { None } else { Some(got) }
                }
            }
        };
        out.insert(i, owner);
    }
    out
}

fn inert_lines(path: &str, text: &str) -> std::collections::HashSet<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let mut data: std::collections::HashSet<usize> = std::collections::HashSet::new();
    if !path.ends_with(".env") {
        let mut i = 0;
        while i < lines.len() {
            let l = lines[i];
            let delim = if l.trim_start().starts_with('#') || l.contains("<<<") {
                None
            } else {
                l.find("<<").and_then(|at| {
                    let rest = l[at + 2..].strip_prefix('-').unwrap_or(&l[at + 2..]).trim_start();
                    let rest = rest.trim_start_matches(|c| c == '\'' || c == '"');
                    let word: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if word.is_empty() || word.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) { None } else { Some(word) }
                })
            };
            if let Some(d) = delim {
                let mut j = i + 1;
                while j < lines.len() && lines[j].trim() != d {
                    data.insert(j + 1);
                    j += 1;
                }
                i = j + 1;
                continue;
            }
            i += 1;
        }
    }
    lines
        .iter()
        .enumerate()
        .filter(|(idx, l)| !data.contains(&(idx + 1)) && (l.trim().is_empty() || l.trim_start().starts_with('#')))
        .map(|(idx, _)| idx + 1)
        .collect()
}

pub fn file_parts(path: &str, text: &str) -> Vec<(Vec<String>, usize, usize)> {
    if !path.ends_with(".env") {
        return phase_arms(text);
    }
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let s = l.strip_prefix("export ").map(|r| r.trim_start()).unwrap_or(l);
            let name: String = s.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let ok = !name.is_empty()
                && name.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
                && s[name.len()..].starts_with('=');
            if ok {
                Some((vec![name], i + 1, i + 1))
            } else {
                None
            }
        })
        .collect()
}

impl Close {
    pub fn is_fix(&self) -> bool {
        self.kind.trim().eq_ignore_ascii_case("fix")
    }

    pub fn kind_word(&self) -> &'static str {
        if self.is_fix() {
            "fix"
        } else {
            "feature"
        }
    }

    /// A fix: the landing clauses alone decide (tests of those clauses, and `fix` rows).
    pub fn fix() -> Self {
        Close { kind: "fix".into(), ..Default::default() }
    }

    /// From a task row: the worker records the slice's kind as `condition_kind` (a legacy row has none →
    /// feature) and the condition as `condition_id` / `item_id` (else the row id). The observation ledger is
    /// the lane's, next to its task ledger.
    pub fn from_row(t: &Value, tasks_path: &Path) -> Self {
        let g = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let kind = g("condition_kind"); // the worker's field; a task row's own `kind` means something else
        if kind.is_empty() && g("condition_id").is_empty() {
            return Close {
                observations: tasks_path.parent().map(|d| d.join("observations.jsonl")),
                project: lane_of_ledger_path(tasks_path),
                use_sites: default_use_sites_path(),
                ..Close::fix()
            };
        }
        let condition_id = [g("condition_id"), g("item_id"), g("id"), g("item_id")]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        Close {
            kind,
            condition_id,
            observations: tasks_path.parent().map(|d| d.join("observations.jsonl")),
            plans: tasks_path.parent().map(|d| d.join("evaluation_plans.jsonl")),
            open: g("status") != "Done",
            project: lane_of_ledger_path(tasks_path),
            use_sites: default_use_sites_path(),
            main_ci: !g("ci_status").is_empty()
                || !g("ci_workflow").is_empty()
                || ["-S-ci-status-", "-S-ci-main-"].iter().any(|m| g("condition_id").contains(m) || g("id").contains(m)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evaluation {
    /// the lane keeps no plan ledger (no declaration, or not a condition row)
    NotDeclared,
    /// the lane keeps plans but none names this condition at this commit
    Missing,
    NotBinding { plan_id: String },
    /// every required scenario passed on the commit (or on a later commit that contains it), or is `excluded` (red on
    /// the base too and selected only by widening — the lane's red, routed to its own repair), and the plan has no gap
    Met { plan_id: String, scenarios: usize, excluded: usize },
    Failed { plan_id: String, failed: Vec<String> },
    Pending { plan_id: String, waiting: std::collections::BTreeMap<String, usize>, gaps: usize },
}

impl Evaluation {
    /// "not_run=2,environment=1,gaps=1" — the non-zero causes, in a fixed order
    pub fn pending_summary(waiting: &std::collections::BTreeMap<String, usize>, gaps: usize) -> String {
        let mut parts: Vec<String> = ["not_run", "base_control", "environment", "spec", "criteria", "interference",
                                      "preexisting", "plan_review"]
            .iter()
            .filter_map(|k| waiting.get(*k).filter(|n| **n > 0).map(|n| format!("{}={}", k, n)))
            .collect();
        if gaps > 0 {
            parts.push(format!("gaps={}", gaps));
        }
        parts.join(",")
    }
}

fn parse_jsonl_rows(path: &Path, what: &str) -> Result<Vec<Value>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}_unreadable:{}", what, e))?;
    let mut out = Vec::new();
    for (n, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        out.push(serde_json::from_str(t).map_err(|_| format!("{}_unreadable:line {}", what, n + 1))?);
    }
    Ok(out)
}

type RowsRead = Result<std::sync::Arc<Vec<Value>>, String>;
type RowsCache =
    std::collections::HashMap<(std::path::PathBuf, String), (u64, Option<std::time::SystemTime>, usize, RowsRead)>;

fn rows_cache() -> &'static std::sync::Mutex<RowsCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<RowsCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(RowsCache::new()))
}

fn jsonl_rows(path: &Path, what: &str) -> RowsRead {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}_unreadable:{}", what, e))?;
    let (len, mtime) = (meta.len(), meta.modified().ok());
    let key = (path.to_path_buf(), what.to_string());
    let mut cache = rows_cache().lock().unwrap_or_else(|p| p.into_inner());
    if let Some((l, m, _, read)) = cache.get(&key) {
        if *l == len && *m == mtime {
            return read.clone();
        }
    }
    let parses = cache.get(&key).map(|e| e.2).unwrap_or(0) + 1;
    let read: RowsRead = parse_jsonl_rows(path, what).map(std::sync::Arc::new);
    cache.insert(key, (len, mtime, parses, read.clone()));
    read
}

#[cfg(test)]
fn jsonl_parses(path: &Path, what: &str) -> usize {
    rows_cache().lock().unwrap_or_else(|p| p.into_inner()).get(&(path.to_path_buf(), what.to_string())).map(|e| e.2).unwrap_or(0)
}

fn rows_by_scenario(obs: &[Value]) -> std::collections::HashMap<(String, String), Vec<&Value>> {
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut by: std::collections::HashMap<(String, String), Vec<&Value>> = std::collections::HashMap::new();
    for r in obs.iter() {
        by.entry((s(r, "scenario_id"), s(r, "scenario_version"))).or_default().push(r);
    }
    by
}

fn same_commit(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    a.len() >= 7 && b.len() >= 7 && (a.starts_with(b) || b.starts_with(a))
}

pub fn evaluation_state(
    plans: Option<&Path>,
    observations: Option<&Path>,
    condition_id: &str,
    commit: &str,
    repo: Option<&Path>,
) -> Result<Evaluation, String> {
    let plans = match plans {
        Some(p) if p.is_file() => p,
        _ => return Ok(Evaluation::NotDeclared),
    };
    let cid = condition_id.trim();
    if cid.is_empty() {
        return Err("evaluation_condition_id_missing".into());
    }
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let plan = match jsonl_rows(plans, "evaluation_plans")?
        .iter()
        .filter(|p| s(p, "condition_id") == cid && same_commit(&s(p, "commit"), commit))
        .last()
        .cloned()
    {
        None => return Ok(Evaluation::Missing),
        Some(p) => p,
    };
    let plan_id = s(&plan, "id");
    if plan.get("binding").and_then(|x| x.as_bool()) != Some(true) {
        return Ok(Evaluation::NotBinding { plan_id });
    }
    let on = s(&plan, "commit");
    let base = s(&plan, "base");
    let obs = match observations {
        Some(p) if p.is_file() => jsonl_rows(p, "observations")?,
        Some(_) => std::sync::Arc::new(Vec::new()),
        None => return Err("evaluation_observations_not_given".into()),
    };
    let verdict = |r: &Value| -> &'static str {
        if s(r, "state") == "unmeasurable" {
            return "unmeasurable";
        }
        match r.get("as_expected").and_then(|x| x.as_bool()) {
            Some(true) => "pass",
            Some(false) => "fail",
            None => "unmeasurable",
        }
    };
    // the last review verdict per (scenario, commit) decides (a later reject withdraws an approval)
    let mut reviews: std::collections::BTreeMap<(String, String), String> = std::collections::BTreeMap::new();
    for r in obs.iter().filter(|r| s(r, "kind") == "criteria_review") {
        reviews.insert((s(r, "scenario_id"), s(r, "commit")), s(r, "verdict"));
    }
    let approved = |sid: &str, c: &str| reviews.get(&(sid.to_string(), c.to_string())).map(|v| v == "approve").unwrap_or(false);
    let mut holds: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
    let mut downstream_pass = |rows: &[&Value]| -> bool {
        let mut last: Option<&Value> = None;
        for r in rows {
            let c = s(r, "observed_commit");
            if c.is_empty() || same_commit(&c, &on) {
                continue;
            }
            let hit = *holds
                .entry(c.clone())
                .or_insert_with(|| repo.and_then(|rp| commit_contains(rp, &c, &on)) == Some(true));
            if hit {
                last = Some(r);
            }
        }
        last.map(|r| verdict(r) == "pass").unwrap_or(false)
    };
    let required = plan.get("required").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut failed = Vec::new();
    let mut excluded = 0usize;
    let mut waiting: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let by_scenario = rows_by_scenario(&obs);
    let none: Vec<&Value> = Vec::new();
    for q in &required {
        let (sid, ver) = (s(q, "scenario_id"), s(q, "version"));
        let rows: &Vec<&Value> = by_scenario.get(&(sid.clone(), ver.clone())).unwrap_or(&none);
        let here: Vec<&Value> = rows.iter().copied().filter(|r| same_commit(&s(r, "observed_commit"), &on)).collect();
        let seen: std::collections::BTreeSet<&str> = here.iter().map(|r| verdict(r)).collect();
        let cause: &str = if seen.contains("pass") && seen.contains("fail") {
            "interference"
        } else if here.is_empty() {
            if downstream_pass(rows) { "pass" } else { "not_run" }
        } else {
            match verdict(here[here.len() - 1]) {
                "unmeasurable" => {
                    let gap = here[here.len() - 1]
                        .get("spec_gap")
                        .and_then(|x| x.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if !gap {
                        "environment"
                    } else if downstream_pass(rows) {
                        "pass"
                    } else {
                        "spec"
                    }
                }
                "pass" => {
                    let changed = q.get("criteria_changed").and_then(|x| x.as_bool()) == Some(true);
                    if changed && !approved(&sid, &on) { "criteria" } else { "pass" }
                }
                _ => {
                    let b: Vec<&Value> =
                        rows.iter().copied().filter(|r| same_commit(&s(r, "observed_commit"), &base)).collect();
                    match b.last().map(|r| verdict(r)) {
                        Some("fail") => {
                            let widened_only = q
                                .get("selected_by")
                                .and_then(|x| x.as_array())
                                .map(|a| !a.is_empty() && a.iter().all(|k| matches!(k.as_str(), Some("shared") | Some("unknown"))))
                                .unwrap_or(false);
                            if widened_only { "excluded" } else { "preexisting" }
                        }
                        Some("pass") => {
                            if downstream_pass(rows) { "pass" } else { "item" }
                        }
                        _ => "base_control",
                    }
                }
            }
        };
        match cause {
            "pass" => {}
            "excluded" => excluded += 1,
            "item" => failed.push(sid.clone()),
            other => *waiting.entry(other.to_string()).or_insert(0) += 1,
        }
    }
    let review = obs
        .iter()
        .filter(|r| s(r, "kind") == "plan_review" && !plan_id.is_empty() && s(r, "plan_id") == plan_id)
        .last()
        .map(|r| s(r, "verdict"));
    if review.as_deref() != Some("adequate") {
        *waiting.entry("plan_review".to_string()).or_insert(0) += 1;
    }
    let gaps = plan.get("gaps").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
    if !failed.is_empty() {
        return Ok(Evaluation::Failed { plan_id, failed });
    }
    if !waiting.is_empty() || gaps > 0 {
        return Ok(Evaluation::Pending { plan_id, waiting, gaps });
    }
    Ok(Evaluation::Met { plan_id, scenarios: required.len(), excluded })
}

pub fn plan_requires_operation(plans: Option<&Path>, condition_id: &str, commit: &str) -> Result<bool, String> {
    let plans = match plans {
        Some(p) if p.is_file() => p,
        _ => return Ok(false),
    };
    let cid = condition_id.trim();
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let rows = jsonl_rows(plans, "evaluation_plans")?;
    let plan =
        rows.iter().filter(|p| !cid.is_empty() && s(p, "condition_id") == cid && same_commit(&s(p, "commit"), commit)).last();
    Ok(plan
        .map(|p| {
            p.get("binding").and_then(|x| x.as_bool()) == Some(true)
                && p.get("operation_check").and_then(|o| o.get("required")).and_then(|x| x.as_bool()).unwrap_or(true)
        })
        .unwrap_or(false))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dogfood {
    Missing,
    AsExpected { observation_id: String, operator: String, audited: bool },
    NotAsExpected { observation_id: String },
    Unmeasured { observation_id: String },
    Incomplete { observation_id: String, field: String },
    /// the latest audit row for that observation says `agrees: false`
    AuditDisagreed { observation_id: String, audit_id: String },
    /// an audit row exists for that observation but carries no verdict (`agrees` is not a bool)
    AuditUnresolved { observation_id: String, audit_id: String },
    Stale { observation_id: String, observed_landing: String },
}

pub struct ObservationIndex {
    rows: Vec<(usize, String, Value)>,
}

fn parse_observation_index(path: &Path) -> Result<ObservationIndex, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("observations_unreadable:{}", e))?;
    let mut order: Vec<String> = Vec::new();
    let mut rows: std::collections::BTreeMap<String, (usize, Option<Value>)> = std::collections::BTreeMap::new();
    for (n, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let v: Value = serde_json::from_str(t).map_err(|_| format!("observations_unreadable:line {}", n + 1))?;
        let id = match v.get("id").and_then(|x| x.as_str()) {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return Err(format!("observations_unreadable:line {} without id", n + 1)),
        };
        if !rows.contains_key(&id) {
            order.push(id.clone());
        }
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let kept = matches!(kind.as_str(), "dogfood" | "audit" | "deployment" | "use_site_check" | "operability_review");
        rows.insert(id, (n, if kept { Some(v) } else { None }));
    }
    let mut out = Vec::new();
    for id in order {
        if let Some((n, Some(v))) = rows.remove(&id) {
            out.push((n, id, v));
        }
    }
    Ok(ObservationIndex { rows: out })
}

type ObservationRead = Result<std::sync::Arc<ObservationIndex>, String>;
type ObservationCache = std::collections::HashMap<std::path::PathBuf, (u64, Option<std::time::SystemTime>, usize, ObservationRead)>;

fn observation_cache() -> &'static std::sync::Mutex<ObservationCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<ObservationCache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(ObservationCache::new()))
}

fn observation_index(path: &Path) -> ObservationRead {
    let meta = std::fs::metadata(path).map_err(|e| format!("observations_unreadable:{}", e))?;
    let (len, mtime) = (meta.len(), meta.modified().ok());
    let mut cache = observation_cache().lock().unwrap_or_else(|p| p.into_inner());
    if let Some((l, m, _, read)) = cache.get(path) {
        if *l == len && *m == mtime {
            return read.clone();
        }
    }
    let parses = cache.get(path).map(|e| e.2).unwrap_or(0) + 1;
    let read: ObservationRead = parse_observation_index(path).map(std::sync::Arc::new);
    cache.insert(path.to_path_buf(), (len, mtime, parses, read.clone()));
    read
}

#[cfg(test)]
fn observation_parses(path: &Path) -> usize {
    observation_cache().lock().unwrap_or_else(|p| p.into_inner()).get(path).map(|e| e.2).unwrap_or(0)
}

pub fn dogfood_state(
    path: Option<&Path>,
    condition_id: &str,
    landed: Option<&str>,
    repo: Option<&Path>,
) -> Result<Dogfood, String> {
    observed_state(path, "dogfood", None, condition_id, landed, repo)
}

pub fn use_site_check_state(
    path: Option<&Path>,
    site: &str,
    condition_id: &str,
    landed: Option<&str>,
    repo: Option<&Path>,
) -> Result<Dogfood, String> {
    observed_state(path, "use_site_check", Some(site), condition_id, landed, repo)
}

fn dogfood_audit_enabled() -> bool {
    #[cfg(test)]
    {
        if let Some(v) = AUDIT_TEST_OVERRIDE.with(|c| c.get()) {
            return v;
        }
    }
    std::env::var("INCIERGE_DOGFOOD_AUDIT").map(|v| v.trim() == "1").unwrap_or(false)
}

#[cfg(test)]
thread_local! {
    static AUDIT_TEST_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct AuditOn;
#[cfg(test)]
impl Drop for AuditOn {
    fn drop(&mut self) {
        AUDIT_TEST_OVERRIDE.with(|c| c.set(None));
    }
}
#[cfg(test)]
pub(crate) fn audit_on() -> AuditOn {
    AUDIT_TEST_OVERRIDE.with(|c| c.set(Some(true)));
    AuditOn
}

pub fn use_site_reopen(path: Option<&Path>, condition_id: &str) -> Result<Option<(String, String)>, String> {
    let path = path.ok_or_else(|| "observations_ledger_not_given".to_string())?;
    let cid = condition_id.trim();
    if cid.is_empty() || !path.is_file() {
        return Ok(None);
    }
    let index = observation_index(path)?;
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let latest = index
        .rows
        .iter()
        .filter(|(_, _, v)| s(v, "kind") == "use_site_check" && s(v, "condition_id") == cid)
        .max_by_key(|(n, _, _)| *n);
    let (_, oid, check) = match latest {
        Some(x) => x,
        None => return Ok(None),
    };
    if check.get("as_expected").and_then(|x| x.as_bool()) != Some(false) {
        return Ok(None);
    }
    let overruled = dogfood_audit_enabled()
        && index
        .rows
        .iter()
        .filter(|(_, _, v)| s(v, "kind") == "audit" && s(v, "observation_id") == *oid)
        .max_by_key(|(n, _, _)| *n)
        .map(|(_, _, a)| a.get("agrees").and_then(|x| x.as_bool()) == Some(false))
        .unwrap_or(false);
    if overruled {
        return Ok(None);
    }
    Ok(Some((s(check, "site"), oid.clone())))
}

pub const INTERNAL_EXIT: &str = "not applicable to external UI operation (satisfied by internal verification)";
pub const INTERNAL_AWAITING_DOGFOOD: &str = "dogfood_internal_only_awaiting";
/// the same for a use site (`use_site_internal_only_awaiting:<site>`, the site after the first ":" as every use-site word)
pub const INTERNAL_AWAITING_USE_SITE: &str = "use_site_internal_only_awaiting";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalBinding {
    /// the `operability_review` row that settled it
    pub review_id: String,
    pub answer_id: String,
    pub scenario_sha256: String,
    /// the landing the review judged (the commit being closed)
    pub landed_commit: String,
    pub use_site_only: bool,
}

fn is_no_probe_check(v: &Value) -> bool {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    s("kind") == "use_site_check"
        && s("state") == "unmeasurable"
        && v.get("as_expected").and_then(|x| x.as_bool()).is_none()
        && s("unmeasured_reason") == "not_observed"
        && v.get("no_instrument").and_then(|n| n.get("cause")).and_then(|c| c.as_str()).map(str::trim) == Some("no_probe")
}

fn use_site_row_is_no_probe(path: Option<&Path>, oid: &str, scen: &str) -> bool {
    let index = match path.map(observation_index) {
        Some(Ok(i)) => i,
        _ => return false,
    };
    index.rows.iter().any(|(_, id, v)| {
        id == oid && is_no_probe_check(v) && v.get("scenario_sha256").and_then(|x| x.as_str()).map(str::trim) == Some(scen)
    })
}

pub fn internal_binding(path: Option<&Path>, condition_id: &str, landed: &str) -> Result<Option<InternalBinding>, String> {
    let path = match path {
        Some(p) => p,
        None => return Ok(None),
    };
    let (cid, landed) = (condition_id.trim(), landed.trim());
    if cid.is_empty() || landed.is_empty() || !path.is_file() {
        return Ok(None);
    }
    let index = observation_index(path)?;
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let answer = index
        .rows
        .iter()
        .filter(|(_, _, v)| s(v, "kind") == "dogfood" && s(v, "condition_id") == cid)
        .max_by_key(|(n, _, _)| *n);
    if answer.map(|(_, _, a)| a.get("not_operable").and_then(|x| x.as_bool()) != Some(true)).unwrap_or(true) {
        let passed = answer.map(|(_, _, a)| a.get("as_expected").and_then(|x| x.as_bool()) == Some(true)).unwrap_or(true);
        return Ok(if passed { use_site_internal_binding(&index, cid, landed) } else { None });
    }
    let (_, answer_id, a) = match answer {
        Some(x) => x,
        None => return Ok(None),
    };
    let not_operable = a.get("as_expected").and_then(|x| x.as_bool()).is_none() && s(a, "state") == "unmeasurable";
    let scen = s(a, "scenario_sha256");
    if !not_operable || scen.is_empty() {
        return Ok(None);
    }
    let review = index
        .rows
        .iter()
        .filter(|(_, _, v)| {
            s(v, "kind") == "operability_review"
                && s(v, "condition_id") == cid
                && s(v, "state") == "ok"
                && s(v, "scenario_sha256") == scen
                && same_commit(&s(v, "landed_commit"), landed)
        })
        .max_by_key(|(n, _, _)| *n);
    Ok(match review {
        Some((_, rid, r)) if s(r, "operability_disposition") == "internal_only" => Some(InternalBinding {
            review_id: rid.clone(),
            answer_id: answer_id.clone(),
            scenario_sha256: scen,
            landed_commit: s(r, "landed_commit"),
            use_site_only: false,
        }),
        _ => None,
    })
}

fn use_site_internal_binding(index: &ObservationIndex, cid: &str, landed: &str) -> Option<InternalBinding> {
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut latest_by_site: std::collections::BTreeMap<String, (usize, &String, &Value)> = std::collections::BTreeMap::new();
    for (n, id, v) in &index.rows {
        if s(v, "kind") == "use_site_check" && s(v, "condition_id") == cid {
            let site = s(v, "site");
            if latest_by_site.get(&site).map(|(m, _, _)| n > m).unwrap_or(true) {
                latest_by_site.insert(site, (*n, id, v));
            }
        }
    }
    if latest_by_site.values().any(|(_, _, v)| v.get("as_expected").and_then(|x| x.as_bool()) == Some(false)) {
        return None;
    }
    let (_, check_id, check) = latest_by_site.values().max_by_key(|(n, _, _)| *n).copied()?;
    let scen = s(check, "scenario_sha256");
    if !is_no_probe_check(check) || scen.is_empty() {
        return None;
    }
    let review = index
        .rows
        .iter()
        .filter(|(_, _, v)| {
            s(v, "kind") == "operability_review"
                && s(v, "condition_id") == cid
                && s(v, "state") == "ok"
                && s(v, "scenario_sha256") == scen
                && same_commit(&s(v, "landed_commit"), landed)
        })
        .max_by_key(|(n, _, _)| *n);
    match review {
        Some((_, rid, r)) if s(r, "operability_disposition") == "internal_only" => Some(InternalBinding {
            review_id: rid.clone(),
            answer_id: check_id.clone(),
            scenario_sha256: scen,
            landed_commit: s(r, "landed_commit"),
            use_site_only: true,
        }),
        _ => None,
    }
}

fn observed_state(
    path: Option<&Path>,
    kind: &str,
    site: Option<&str>,
    condition_id: &str,
    landed: Option<&str>,
    repo: Option<&Path>,
) -> Result<Dogfood, String> {
    let path = path.ok_or_else(|| "observations_ledger_not_given".to_string())?;
    let cid = condition_id.trim();
    if cid.is_empty() {
        return Err("dogfood_condition_id_missing".into());
    }
    if !path.is_file() {
        return Ok(Dogfood::Missing);
    }
    let index = observation_index(path)?;
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut latest: Option<(usize, String, Value)> = None;
    for (n, id, v) in &index.rows {
        if s(v, "kind") == kind && s(v, "condition_id") == cid && site.map(|w| s(v, "site") == w).unwrap_or(true) {
            if latest.as_ref().map(|(m, _, _)| n > m).unwrap_or(true) {
                latest = Some((*n, id.clone(), v.clone()));
            }
        }
    }
    let (_, oid, obs) = match latest {
        None => return Ok(Dogfood::Missing),
        Some(x) => x,
    };
    if let Some(c) = landed.map(str::trim).filter(|c| !c.is_empty()) {
        if let Some(stale) = dogfood_provenance(repo, &oid, c, &s(&obs, "landed_commit"), &s(&obs, "observed_commit"))? {
            return Ok(stale);
        }
    }
    if obs.get("as_expected").and_then(|x| x.as_bool()).is_none() && s(&obs, "state") == "unmeasurable" {
        return Ok(Dogfood::Unmeasured { observation_id: oid });
    }
    if obs.get("as_expected").and_then(|x| x.as_bool()) != Some(true) {
        return Ok(Dogfood::NotAsExpected { observation_id: oid });
    }
    for field in ["operator", "scenario_sha256"] {
        if s(&obs, field).is_empty() {
            return Ok(Dogfood::Incomplete { observation_id: oid, field: field.into() });
        }
    }
    if obs.get("evidence").and_then(|x| x.as_array()).map(|a| a.is_empty()).unwrap_or(true) {
        return Ok(Dogfood::Incomplete { observation_id: oid, field: "evidence".into() });
    }
    let mut audit: Option<(usize, String, Value)> = None;
    for (n, id, v) in &index.rows {
        if s(v, "kind") == "audit" && s(v, "observation_id") == oid {
            if audit.as_ref().map(|(m, _, _)| n > m).unwrap_or(true) {
                audit = Some((*n, id.clone(), v.clone()));
            }
        }
    }
    let operator = s(&obs, "operator");
    if !dogfood_audit_enabled() {
        return Ok(Dogfood::AsExpected { observation_id: oid, operator, audited: false });
    }
    match audit {
        None => Ok(Dogfood::AsExpected { observation_id: oid, operator, audited: false }),
        Some((_, aid, a)) => match a.get("agrees").and_then(|x| x.as_bool()) {
            Some(true) => Ok(Dogfood::AsExpected { observation_id: oid, operator, audited: true }),
            Some(false) => Ok(Dogfood::AuditDisagreed { observation_id: oid, audit_id: aid }),
            None => Ok(Dogfood::AuditUnresolved { observation_id: oid, audit_id: aid }),
        },
    }
}

fn deploy_contains(repo: &Path, head: &str, sha: &str) -> Option<bool> {
    memo_fact(repo, "d", head, sha, || {
        match git(repo, &["merge-base", "--is-ancestor", sha, head]).map(|o| o.status.code()) {
            Some(Some(0)) => return Some(true),
            Some(Some(1)) => {}
            _ => return None,
        }
        match git(repo, &["merge-base", "--is-ancestor", head, sha]).map(|o| o.status.code()) {
            Some(Some(0)) => Some(false),
            Some(Some(1)) => patch_in(repo, head, sha),
            _ => None,
        }
    })
}

fn deployment_carrying(obs: Option<&Path>, site: &str, sha: &str, repo: &Path) -> Result<Option<String>, String> {
    let path = obs.ok_or_else(|| "observations_ledger_not_given".to_string())?;
    if !path.is_file() {
        return Ok(None);
    }
    let index = observation_index(path)?;
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut unreadable = 0usize;
    for (_, id, v) in index.rows.iter().rev() {
        if s(v, "kind") != "deployment" || s(v, "site") != site || s(v, "conclusion") != "success" {
            continue;
        }
        let head = s(v, "head_sha");
        if head.is_empty() {
            unreadable += 1;
            continue;
        }
        match deploy_contains(repo, &head, sha) {
            Some(true) => {
                let run = s(v, "run_id");
                return Ok(Some(if run.is_empty() { id.clone() } else { run }));
            }
            Some(false) => {}
            None => unreadable += 1,
        }
    }
    if unreadable > 0 {
        return Err(format!("deploy_ancestry_unmeasurable:{}_rows", unreadable));
    }
    Ok(None)
}

#[cfg(test)]
fn use_site_clause(
    repo: &Path,
    close: &Close,
    cid: &str,
    sha: &str,
    refused: &mut Vec<String>,
    unmeasurable: &mut Vec<String>,
) -> Value {
    use_site_clause_with(repo, close, cid, sha, refused, unmeasurable, None, &mut Vec::new())
}

#[allow(clippy::too_many_arguments)]
fn use_site_clause_with(
    repo: &Path,
    close: &Close,
    cid: &str,
    sha: &str,
    refused: &mut Vec<String>,
    unmeasurable: &mut Vec<String>,
    internal: Option<&InternalBinding>,
    deferred: &mut Vec<String>,
) -> Value {
    let registry = match close.use_sites.as_deref() {
        None => return json!({"state": "not_given"}),
        Some(p) => p,
    };
    let lane = close.project.trim();
    let mut sites = match use_sites_of(registry, lane) {
        Ok(s) => s,
        Err(why) => {
            unmeasurable.push("use_sites_registry_unreadable".into());
            return json!({"state": "unmeasurable", "why": why});
        }
    };
    if lane.is_empty() {
        unmeasurable.push("use_site_lane_unknown".into());
        return json!({"state": "unmeasurable", "why": "the landing's lane is not known (no --project, no lane ledger path)"});
    }
    match declared_sites(repo, registry) {
        Ok(d) => sites.extend(d),
        Err(why) => {
            unmeasurable.push("use_site_declaration_unreadable".into());
            return json!({"state": "unmeasurable", "why": why, "project": lane});
        }
    }
    let sha = sha.trim();
    let exists = !sha.is_empty()
        && git(repo, &["cat-file", "-e", &format!("{}^{{commit}}", sha)]).map(|o| o.status.success()).unwrap_or(false);
    if !exists {
        // the landing clauses refuse a missing commit; there is nothing to look for on a site
        return json!({"state": "no_commit", "project": lane});
    }
    let mut unused = match not_used_of(registry, lane) {
        Ok(u) => u,
        Err(why) => {
            unmeasurable.push("use_sites_registry_unreadable".into());
            return json!({"state": "unmeasurable", "why": why, "project": lane});
        }
    };
    match declared_not_used(repo, sha) {
        Ok(d) => unused.extend(d),
        Err(why) => {
            unmeasurable.push("use_site_declaration_unreadable".into());
            return json!({"state": "unmeasurable", "why": why, "project": lane});
        }
    }
    let paths = match commit_changed_paths(repo, sha) {
        Some(p) => p,
        None => {
            unmeasurable.push("use_site_paths_unreadable".into());
            return json!({"state": "unmeasurable", "project": lane, "why": "the commit's changed paths could not be read"});
        }
    };
    let armed: std::collections::BTreeSet<String> = sites
        .iter()
        .flat_map(|s| s.paths.iter().chain(s.except.iter()))
        .chain(unused.iter())
        .filter_map(|e| e.split_once('#').map(|(f, _)| f.trim().to_string()))
        .collect();
    let units = match commit_changed_units(repo, sha, &paths, &armed) {
        Some(u) => u,
        None => {
            unmeasurable.push("use_site_paths_unreadable".into());
            return json!({"state": "unmeasurable", "project": lane, "why": "the commit's changed arms could not be read"});
        }
    };
    let unmapped: Vec<String> = units
        .iter()
        .filter(|u| {
            !sites.iter().any(|st| site_touches(st, u))
                && !crate::native_loop::is_non_runtime_path(split_unit(u).0)
                && !unused.iter().any(|e| entry_covers(e, u))
        })
        .cloned()
        .collect();
    for u in &unmapped {
        refused.push(format!("use_site_unmapped:{}", u));
    }
    let touched: Vec<&UseSite> = sites.iter().filter(|st| units.iter().any(|u| site_touches(st, u))).collect();
    if touched.is_empty() {
        if !unmapped.is_empty() {
            return json!({"state": "refused", "project": lane, "sites": [], "unmapped": unmapped});
        }
        return json!({"state": if sites.is_empty() { "no_site" } else { "not_touched" }, "project": lane});
    }
    let obs = close.observations.as_deref();
    let (mut any_refused, mut any_unmeasurable) = (false, false);
    let mut entries: Vec<Value> = Vec::new();
    for site in touched {
        let sid = site.id.as_str();
        let run = match deployment_carrying(obs, sid, sha, repo) {
            Ok(Some(run)) => run,
            Ok(None) if site.privileged => {
                refused.push(format!("use_site_awaiting_privileged_apply:{}", sid));
                any_refused = true;
                entries.push(json!({"site": sid, "state": "awaiting_privileged_apply", "deployment_run": "", "check_observation": ""}));
                continue;
            }
            Ok(None) => {
                refused.push(format!("use_site_not_deployed:{}", sid));
                any_refused = true;
                entries.push(json!({"site": sid, "state": "not_deployed", "deployment_run": "", "check_observation": ""}));
                continue;
            }
            Err(why) => {
                unmeasurable.push(format!("use_site_deploy_unmeasurable:{}", sid));
                any_unmeasurable = true;
                entries.push(json!({"site": sid, "state": "deploy_unmeasurable", "why": why, "deployment_run": "", "check_observation": ""}));
                continue;
            }
        };
        if site.no_url {
            // a site with no public url has no page for an operator: the deploy that carries the landing is the use
            // (tests / the acceptance probe green on main are the landing clauses, read beside this one)
            entries.push(json!({"site": sid, "state": "deployed_no_url", "deployment_run": run, "check_observation": ""}));
            continue;
        }
        let (mut missing_field, mut check_why) = (String::new(), String::new());
        let reading = use_site_check_state(obs, sid, cid, Some(sha), Some(repo));
        if let Some(b) = internal {
            let no_verdict = match &reading {
                Ok(Dogfood::Missing) if !b.use_site_only => Some(("check_missing", String::new())),
                Ok(Dogfood::Unmeasured { observation_id })
                    if !b.use_site_only || use_site_row_is_no_probe(obs, observation_id, &b.scenario_sha256) =>
                {
                    Some(("check_unmeasured", observation_id.clone()))
                }
                _ => None,
            };
            if let Some((check_state, oid)) = no_verdict {
                deferred.push(sid.to_string());
                entries.push(json!({"site": sid, "state": "internal_verified", "deployment_run": run, "check_observation": oid,
                                    "check_state": check_state, "internal_review": b.review_id}));
                continue;
            }
        }
        let (state, refusal, unm, oid): (&str, Option<String>, Option<String>, String) =
            match reading {
                Ok(Dogfood::AsExpected { observation_id, .. }) => ("ok", None, None, observation_id),
                Ok(Dogfood::Missing) => ("check_missing", Some(format!("use_site_check_missing:{}", sid)), None, String::new()),
                Ok(Dogfood::NotAsExpected { observation_id }) => {
                    ("not_working", Some(format!("use_site_not_working:{}", sid)), None, observation_id)
                }
                Ok(Dogfood::Unmeasured { observation_id }) => {
                    ("check_unmeasured", Some(format!("use_site_check_unmeasured:{}", sid)), None, observation_id)
                }
                Ok(Dogfood::Incomplete { observation_id, field }) => {
                    // the refusal stays `<word>:<site>` (scripts/use_sites.py reads the site after the first ":");
                    // the missing field is in the site's entry
                    missing_field = field;
                    ("check_incomplete", Some(format!("use_site_check_incomplete:{}", sid)), None, observation_id)
                }
                Ok(Dogfood::AuditDisagreed { observation_id, .. }) => {
                    ("audit_disagreed", Some(format!("use_site_audit_disagreed:{}", sid)), None, observation_id)
                }
                Ok(Dogfood::AuditUnresolved { observation_id, .. }) => {
                    ("audit_unresolved", None, Some(format!("use_site_audit_unresolved:{}", sid)), observation_id)
                }
                Ok(Dogfood::Stale { observation_id, .. }) => {
                    ("check_stale", Some(format!("use_site_check_stale:{}", sid)), None, observation_id)
                }
                Err(why) => {
                    check_why = why;
                    ("check_unmeasurable", None, Some(format!("use_site_check_unmeasurable:{}", sid)), String::new())
                }
            };
        if let Some(r) = refusal {
            refused.push(r);
            any_refused = true;
        }
        if let Some(u) = unm {
            unmeasurable.push(u);
            any_unmeasurable = true;
        }
        let mut entry = json!({"site": sid, "state": state, "deployment_run": run, "check_observation": oid});
        if !missing_field.is_empty() {
            entry["field"] = json!(missing_field);
        }
        if !check_why.is_empty() {
            entry["why"] = json!(check_why);
        }
        entries.push(entry);
    }
    let state = if any_unmeasurable {
        "unmeasurable"
    } else if any_refused || !unmapped.is_empty() {
        "refused"
    } else {
        "ok"
    };
    let mut out = json!({"state": state, "project": lane, "sites": entries});
    if !unmapped.is_empty() {
        out["unmapped"] = json!(unmapped);
    }
    out
}

fn patch_on_origin_main(repo: &Path, sha: &str) -> Option<bool> {
    patch_in(repo, "origin/main", sha)
}

fn dogfood_provenance(
    repo: Option<&Path>,
    oid: &str,
    c: &str,
    landed_field: &str,
    observed_commit: &str,
) -> Result<Option<Dogfood>, String> {
    let stale = |seen: &str| Some(Dogfood::Stale { observation_id: oid.to_string(), observed_landing: seen.to_string() });
    if !observed_commit.is_empty() {
        let repo = repo.ok_or_else(|| format!("dogfood_provenance_unmeasurable:{}:no_repo", oid))?;
        return match commit_contains(repo, observed_commit, c) {
            Some(true) => Ok(None),
            Some(false) => Ok(stale(observed_commit)),
            None => Err(format!("dogfood_provenance_unmeasurable:{}", oid)),
        };
    }
    if !landed_field.is_empty() {
        return Ok(if landed_field.starts_with(c) || c.starts_with(landed_field) { None } else { stale(landed_field) });
    }
    Ok(stale(""))
}

fn commit_contains(repo: &Path, tree: &str, sha: &str) -> Option<bool> {
    memo_fact(repo, "c", tree, sha, || match git(repo, &["merge-base", "--is-ancestor", sha, tree]).map(|o| o.status.code()) {
        Some(Some(0)) => Some(true),
        Some(Some(1)) => patch_in(repo, tree, sha),
        _ => None,
    })
}

/// Whether the patch of `sha` (against its first parent) is already in `upstream`'s history (`git cherry`).
fn patch_in(repo: &Path, upstream: &str, sha: &str) -> Option<bool> {
    let parent = git(repo, &["rev-parse", "--verify", "-q", &format!("{}^1", sha)]).filter(|o| o.status.success())?;
    let parent = String::from_utf8_lossy(&parent.stdout).trim().to_string();
    let o = git(repo, &["cherry", upstream, sha, &parent]).filter(|o| o.status.success())?;
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    let line = out.lines().find(|l| l.split_whitespace().nth(1).map(|x| sha.starts_with(x) || x.starts_with(sha)) == Some(true))?;
    Some(line.starts_with('-'))
}

/// The commit on origin/main that carries a landing whose own id is not in main's history: the newest commit there
/// that names the task and is not a revert of it (`commit_naming_task`). "" when none is found or main cannot be
/// read — the receipt then says the landing is there by its patch, and names no commit rather than a wrong one.
fn main_commit_naming(repo: &Path, item_id: &str, external_issue: &str) -> String {
    match origin_main_log(repo).map(|log| commit_naming_task(&log, item_id, external_issue)) {
        Some(CommitSearch::Found(c)) => c,
        _ => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_done(
    repo: &Path,
    item_id: &str,
    external_issue: &str,
    commit_sha: &str,
    slice_verdict: &str,
    audit_verdict: &str,
    local_verify_passed: bool,
    acceptance: &Acceptance,
    close: &Close,
) -> Value {
    let mut refused: Vec<String> = Vec::new();
    let mut unmeasurable: Vec<String> = Vec::new();
    let op_by_plan = if close.is_fix() {
        let cid = if close.condition_id.trim().is_empty() { item_id } else { close.condition_id.as_str() };
        match plan_requires_operation(close.plans.as_deref(), cid, commit_sha) {
            Ok(b) => b,
            Err(why) => {
                unmeasurable.push(why);
                false
            }
        }
    } else {
        false
    };
    let icid = if close.condition_id.trim().is_empty() { item_id } else { close.condition_id.as_str() };
    let internal = internal_binding(close.observations.as_deref(), icid, commit_sha).unwrap_or(None);
    let mut internal_dogfood: Option<String> = None;
    let mut internal_sites: Vec<String> = Vec::new();
    let mut dogfood: Value = if close.is_fix() && !op_by_plan {
        json!({"state": "not_required"})
    } else {
        let cid = if close.condition_id.trim().is_empty() { item_id } else { close.condition_id.as_str() };
        match dogfood_state(close.observations.as_deref(), cid, Some(commit_sha), Some(repo)) {
            Ok(Dogfood::AsExpected { observation_id, operator, audited }) => {
                json!({"state": "as_expected", "observation_id": observation_id, "operator": operator, "audited": audited})
            }
            Ok(Dogfood::Missing) => {
                refused.push("dogfood_observation_missing".into());
                json!({"state": "missing", "condition_id": cid})
            }
            Ok(Dogfood::NotAsExpected { observation_id }) => {
                refused.push("dogfood_not_as_expected".into());
                json!({"state": "not_as_expected", "observation_id": observation_id})
            }
            Ok(Dogfood::Unmeasured { observation_id })
                if internal.as_ref().map(|b| b.answer_id == observation_id).unwrap_or(false) =>
            {
                internal_dogfood = Some(observation_id.clone());
                json!({"state": "internal_pending", "observation_id": observation_id})
            }
            Ok(Dogfood::Unmeasured { observation_id }) => {
                refused.push("dogfood_observation_unmeasured".into());
                json!({"state": "unmeasured", "observation_id": observation_id})
            }
            Ok(Dogfood::Incomplete { observation_id, field }) => {
                refused.push(format!("dogfood_observation_incomplete:{}", field));
                json!({"state": "incomplete", "observation_id": observation_id, "field": field})
            }
            Ok(Dogfood::AuditDisagreed { observation_id, audit_id }) => {
                refused.push("dogfood_audit_disagreed".into());
                json!({"state": "audit_disagreed", "observation_id": observation_id, "audit_id": audit_id})
            }
            Ok(Dogfood::AuditUnresolved { observation_id, audit_id }) => {
                unmeasurable.push("dogfood_audit_unresolved".into());
                json!({"state": "audit_unresolved", "observation_id": observation_id, "audit_id": audit_id})
            }
            Ok(Dogfood::Stale { observation_id, observed_landing }) => {
                refused.push("dogfood_observation_stale".into());
                json!({"state": "stale", "observation_id": observation_id, "observed_landing": observed_landing})
            }
            Err(why) => {
                unmeasurable.push(why.clone());
                json!({"state": "unmeasurable", "why": why})
            }
        }
    };
    if op_by_plan {
        if let Some(o) = dogfood.as_object_mut() {
            o.insert("required_by".into(), json!("binding_plan"));
        }
    }
    let ecid = if close.condition_id.trim().is_empty() { item_id } else { close.condition_id.as_str() };
    let evaluation: Value = match evaluation_state(close.plans.as_deref(), close.observations.as_deref(), ecid, commit_sha, Some(repo)) {
        Ok(Evaluation::NotDeclared) => json!({"state": "not_declared"}),
        Ok(Evaluation::Missing) => {
            if close.open {
                unmeasurable.push("evaluation_plan_missing".into());
            }
            json!({"state": "missing", "condition_id": ecid, "required": close.open})
        }
        Ok(Evaluation::NotBinding { plan_id }) => json!({"state": "not_binding", "plan_id": plan_id}),
        Ok(Evaluation::Met { plan_id, scenarios, excluded }) => {
            json!({"state": "met", "plan_id": plan_id, "scenarios": scenarios, "excluded_preexisting": excluded})
        }
        Ok(Evaluation::Failed { plan_id, failed }) => {
            refused.push(format!("evaluation_scenario_failed:{}", failed.join("|")));
            json!({"state": "failed", "plan_id": plan_id, "failed": failed})
        }
        Ok(Evaluation::Pending { plan_id, waiting, gaps }) => {
            unmeasurable.push(format!("evaluation_plan_pending:{}", Evaluation::pending_summary(&waiting, gaps)));
            json!({"state": "pending", "plan_id": plan_id, "waiting": waiting, "gaps": gaps})
        }
        Err(why) => {
            unmeasurable.push(why.clone());
            json!({"state": "unmeasurable", "why": why})
        }
    };
    let ucid = if close.condition_id.trim().is_empty() { item_id } else { close.condition_id.as_str() };
    let mut use_site =
        use_site_clause_with(repo, close, ucid, commit_sha, &mut refused, &mut unmeasurable, internal.as_ref(), &mut internal_sites);
    for (k, v) in [("slice_verdict", slice_verdict), ("audit_verdict", audit_verdict)] {
        let u = v.trim().to_ascii_uppercase();
        if NEGATIVE_VERDICTS.contains(&u.as_str()) {
            refused.push(format!("{}={}", k, u));
        }
    }
    if let Some(r) = acceptance.refusal(audit_verdict) {
        refused.push(r);
    }
    let sha = commit_sha.trim();
    let mut ci = "not_checked".to_string();
    let mut on_main = json!({"how": "", "commit": ""});
    if sha.is_empty() {
        refused.push("no_commit_sha".into());
    } else {
        match git(repo, &["cat-file", "-e", &format!("{}^{{commit}}", sha)]) {
            None => unmeasurable.push("git_unavailable".into()),
            Some(o) if !o.status.success() => refused.push("commit_not_found".into()),
            Some(_) => {
                let tree = git(repo, &["rev-parse", &format!("{}^{{tree}}", sha)]).filter(|o| o.status.success());
                let parent_tree = git(repo, &["rev-parse", &format!("{}^1^{{tree}}", sha)]).filter(|o| o.status.success());
                if let (Some(a), Some(b)) = (tree, parent_tree) {
                    if a.stdout == b.stdout {
                        refused.push("empty_commit".into());
                    }
                }
                match git(repo, &["rev-parse", "--verify", "-q", "origin/main"]) {
                    Some(o) if o.status.success() => {
                        match git(repo, &["merge-base", "--is-ancestor", sha, "origin/main"]).map(|o| o.status.code()) {
                            Some(Some(0)) => on_main = json!({"how": "ancestor", "commit": sha}),
                            Some(Some(1)) => match patch_on_origin_main(repo, sha) {
                                Some(true) => {
                                    on_main = json!({"how": "same_patch", "commit": main_commit_naming(repo, item_id, external_issue)})
                                }
                                Some(false) => refused.push("not_on_origin_main".into()),
                                None => unmeasurable.push("ancestry_unmeasurable".into()),
                            },
                            _ => unmeasurable.push("ancestry_unmeasurable".into()),
                        }
                    }
                    _ => unmeasurable.push("no_origin_main".into()),
                }
                let msg = git(repo, &["log", "-1", "--format=%B", sha])
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
                match msg {
                    None => unmeasurable.push("commit_message_unreadable".into()),
                    Some(m) => {
                        let toks = reference_tokens(item_id, external_issue);
                        if toks.is_empty() {
                            refused.push("no_task_reference_tokens".into());
                        } else if !toks.iter().any(|t| names_token(&m, t)) {
                            refused.push(format!("commit_does_not_name_task:{}", toks.join("|")));
                        }
                    }
                }
                let ci_res = if refused.is_empty() && unmeasurable.is_empty() {
                    ci_state(repo, sha)
                } else {
                    Err("ci_skipped:already_refused".to_string())
                };
                match ci_res {
                    Err(e) if e == "ci_skipped:already_refused" => ci = "skipped".into(),
                    Ok(Some(true)) => ci = "green".into(),
                    Ok(Some(false)) => {
                        let head_green: Option<String> = if close.main_ci && on_main.get("how").and_then(|h| h.as_str()) == Some("ancestor") {
                            git(repo, &["rev-parse", "origin/main"])
                                .filter(|o| o.status.success())
                                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                                .filter(|head| matches!(ci_state(repo, head), Ok(Some(true))))
                        } else {
                            None
                        };
                        match head_green {
                            Some(head) => ci = format!("green_on_main_head:{}", &head[..head.len().min(12)]),
                            None => {
                                ci = "red".into();
                                refused.push("ci_not_green".into());
                            }
                        }
                    }
                    Ok(None) => {
                        ci = "not_configured".into();
                        if !local_verify_passed {
                            refused.push("no_ci_and_no_local_verify".into());
                        }
                    }
                    Err(e) => {
                        ci = e.clone();
                        unmeasurable.push(e);
                    }
                }
            }
        }
    }
    let mut internal_exit = Value::Null;
    if let Some(b) = internal.as_ref().filter(|_| internal_dogfood.is_some() || !internal_sites.is_empty()) {
        let mut awaiting: Vec<&str> = Vec::new();
        if !(ci == "green" || ci.starts_with("green_on_main_head:")) {
            awaiting.push("ci");
        }
        if acceptance.refusal(audit_verdict).is_some()
            || refused.iter().any(|r| r.starts_with("slice_verdict=") || r.starts_with("audit_verdict="))
        {
            awaiting.push("acceptance");
        }
        let es = evaluation.get("state").and_then(|x| x.as_str()).unwrap_or("");
        let ev_ok = matches!(es, "met" | "not_declared" | "not_binding")
            || (es == "missing" && evaluation.get("required").and_then(|x| x.as_bool()) == Some(false));
        if !ev_ok {
            awaiting.push("evaluation");
        }
        let exit = format!("internal_verified:{}", b.review_id);
        internal_exit = json!({"exit": INTERNAL_EXIT, "ruling": "D-0001", "review_id": b.review_id,
                               "answer_id": b.answer_id, "scenario_sha256": b.scenario_sha256,
                               "landed_commit": b.landed_commit, "awaiting": awaiting,
                               "passed": awaiting.is_empty(), "sites": internal_sites});
        if awaiting.is_empty() {
            if let Some(oid) = internal_dogfood.as_ref() {
                dogfood = json!({"state": "internal_verified", "exit": exit, "observation_id": oid, "review_id": b.review_id,
                                 "ruling": "D-0001", "ci": ci, "evaluation": es});
            }
        } else {
            if let Some(oid) = internal_dogfood.as_ref() {
                refused.push(format!("{}:{}", INTERNAL_AWAITING_DOGFOOD, awaiting.join("|")));
                dogfood = json!({"state": "unmeasured", "observation_id": oid,
                                 "internal_exit": {"review_id": b.review_id, "awaiting": awaiting}});
            }
            for sid in &internal_sites {
                refused.push(format!("{}:{}", INTERNAL_AWAITING_USE_SITE, sid));
            }
            if let Some(entries) = use_site.get_mut("sites").and_then(|x| x.as_array_mut()) {
                for e in entries.iter_mut() {
                    if e.get("state").and_then(|x| x.as_str()) == Some("internal_verified") {
                        let was = e.get("check_state").and_then(|x| x.as_str()).unwrap_or("check_missing").to_string();
                        e["state"] = json!(was);
                        e["internal_exit"] = json!(format!("awaiting:{}", awaiting.join("|")));
                    }
                }
            }
            if !internal_sites.is_empty() && use_site.get("state").and_then(|x| x.as_str()) == Some("ok") {
                use_site["state"] = json!("refused");
            }
        }
    }
    if let Some(o) = dogfood.as_object_mut().filter(|_| op_by_plan && !internal_exit.is_null()) {
        o.insert("required_by".into(), json!("binding_plan"));
    }
    let ok = refused.is_empty() && unmeasurable.is_empty();
    let mut receipt = json!({
        "ok": ok,
        "verified_by": VERIFIED_BY,
        "item_id": item_id,
        "commit_sha": sha,
        "on_main": on_main,
        "ci": ci,
        "acceptance": {
            "audited_by": acceptance.audited_by,
            "builder_runner": acceptance.builder_runner,
            "evidence_sha256": acceptance.evidence_sha256,
        },
        "kind": close.kind_word(),
        "dogfood": dogfood,
        "evaluation": evaluation,
        "use_site": use_site,
        "refused": refused,
        "unmeasurable": unmeasurable,
        "checked_at_epoch": crate::identity::IdentityAuthority::now_epoch(),
    });
    if !internal_exit.is_null() {
        receipt["internal_exit"] = internal_exit;
    }
    sign_receipt(receipt)
}

fn s<'a>(t: &'a Value, k: &str) -> &'a str {
    t.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn verdict_word(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Object(o)) => o.get("verdict").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        _ => String::new(),
    }
}

pub const REOPEN_LINKAGE_VERSION: u64 = 2;

fn reopen_linked_issues(repo: &Path, t: &Value, why: &str) -> (Vec<String>, Vec<String>) {
    let slug = match origin_slug(repo) {
        Some(s) => s,
        None => return (Vec::new(), Vec::new()),
    };
    let item_id = s(t, "id");
    let (mut out, mut errs) = (Vec::new(), Vec::new());
    for num in linked_issue_numbers(item_id, s(t, "external_issue"), s(t, "title")) {
        let n = num.to_string();
        let state = Command::new("gh")
            .args(["issue", "view", &n, "-R", &slug, "--json", "state", "--jq", ".state"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match state.as_deref() {
            Some("CLOSED") => {}
            Some(_) => continue,
            None => {
                errs.push(format!("#{}:view_failed", n));
                continue;
            }
        }
        let body = format!(
            "Reopened by incierge-kernel done-reconcile: `{}` was marked Done without a verified landing ({}). \
             It is closed again only when incierge-kernel done-verify admits Done (landed on origin/main, names the task, required checks green).",
            item_id, why
        );
        match Command::new("gh").args(["issue", "reopen", &n, "-R", &slug, "--comment", &body]).output() {
            Ok(o) if o.status.success() => out.push(format!("#{}", n)),
            _ => errs.push(format!("#{}:reopen_failed", n)),
        }
    }
    (out, errs)
}

fn reopen_patch(patch: &mut std::collections::BTreeMap<String, Value>, res: (Vec<String>, Vec<String>)) {
    let (reopened, errs) = res;
    patch.insert("github_reopen_checked".to_string(), json!(errs.is_empty()));
    patch.insert("github_reopen_linkage".to_string(), json!(REOPEN_LINKAGE_VERSION));
    patch.insert("github_reopened".to_string(), json!(reopened));
    if !errs.is_empty() {
        patch.insert("github_reopen_errors".to_string(), json!(errs));
    }
}

fn refusal_summary(r: &Value) -> String {
    let mut v: Vec<String> = Vec::new();
    for k in ["refused", "unmeasurable"] {
        for x in r.get(k).and_then(|a| a.as_array()).into_iter().flatten() {
            if let Some(s) = x.as_str() {
                v.push(s.split(':').next().unwrap_or(s).to_string());
            }
        }
    }
    v.join(", ")
}

pub const STRUCTURAL_REFUSAL_PREFIX: &str = "no_independent_acceptance:";

/// true = the receipt refuses for structural reasons only (non-empty `refused`, every entry structural, nothing
/// unmeasurable). An empty `refused` is not structural (there is nothing to route).
pub fn structural_only(receipt: &Value) -> bool {
    let refused: Vec<&str> = receipt
        .get("refused")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let nothing_unmeasurable = receipt
        .get("unmeasurable")
        .and_then(|a| a.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    let ci_skipped = receipt.get("ci").and_then(|x| x.as_str()) == Some("skipped");
    let awaits_acceptance_only = receipt
        .pointer("/internal_exit/awaiting")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter().any(|x| x == "acceptance") && a.iter().all(|x| x == "acceptance" || (ci_skipped && x == "ci"))
        })
        .unwrap_or(false);
    !refused.is_empty()
        && nothing_unmeasurable
        && refused.iter().any(|r| r.starts_with(STRUCTURAL_REFUSAL_PREFIX))
        && refused.iter().all(|r| {
            r.starts_with(STRUCTURAL_REFUSAL_PREFIX)
                || (awaits_acceptance_only
                    && (r.starts_with(INTERNAL_AWAITING_DOGFOOD) || r.starts_with(INTERNAL_AWAITING_USE_SITE)))
        })
}

fn origin_main_log(repo: &Path) -> Option<Vec<(String, String)>> {
    let o = git(repo, &["log", "origin/main", "--format=%H%x1f%B%x1e"]).filter(|o| o.status.success())?;
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    Some(
        text.split('\u{1e}')
            .filter_map(|rec| {
                let (sha, msg) = rec.trim_start_matches('\n').split_once('\u{1f}')?;
                let sha = sha.trim();
                if sha.len() < 7 {
                    return None;
                }
                Some((sha.to_string(), msg.to_string()))
            })
            .collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitSearch {
    /// the newest commit on origin/main that names the task (word-bounded, `names_token`)
    Found(String),
    /// no commit on origin/main names the task
    NotFound,
    /// the newest commit naming the task is a `Revert …` of it: the landing was taken back
    Reverted(String),
}

/// The task's commit on origin/main, found by the task token in the message (`git log --grep` semantics with
/// word boundaries). Newest first, so a landing that was later reverted is read as `Reverted`, not as a landing.
pub fn commit_naming_task(log: &[(String, String)], item_id: &str, external_issue: &str) -> CommitSearch {
    let toks = reference_tokens(item_id, external_issue);
    if toks.is_empty() {
        return CommitSearch::NotFound;
    }
    for (sha, msg) in log {
        if toks.iter().any(|t| names_token(msg, t)) {
            let subject = msg.lines().next().unwrap_or("").trim_start();
            if subject.starts_with("Revert ") || subject.starts_with("Revert\"") {
                return CommitSearch::Reverted(sha.clone());
            }
            return CommitSearch::Found(sha.clone());
        }
    }
    CommitSearch::NotFound
}

pub fn backlog_backtest(repo: Option<&Path>, tasks_path: &Path) -> Value {
    if std::fs::read_to_string(tasks_path).is_err() {
        return json!({"ok": false, "unmeasurable": "tasks_file_unreadable", "path": tasks_path.to_string_lossy()});
    }
    let rows = crate::gate::read_latest_jsonl(tasks_path);
    let log = repo.map(origin_main_log);
    let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut items: Vec<Value> = Vec::new();
    let mut held_n = 0usize;
    for t in &rows {
        let id = s(t, "id");
        let status = s(t, "status").to_ascii_lowercase();
        let stage = s(t, "lifecycle_stage");
        if id.is_empty() || status != "todo" || !(stage == "awaiting_done_receipt" || stage == "awaiting_origin_main_push") {
            continue;
        }
        held_n += 1;
        let sha = held_sha(t);
        let (route, reason): (String, String) = if sha.is_empty() {
            match &log {
                None => ("needs_commit_search".into(), "no --repo-root: origin/main not searched".into()),
                Some(None) => ("commit_search_unmeasurable".into(), "origin/main unreadable".into()),
                Some(Some(l)) => match commit_naming_task(l, id, s(t, "external_issue")) {
                    CommitSearch::Found(c) => ("attach_commit".into(), c),
                    CommitSearch::NotFound => ("no_commit_on_main".into(), String::new()),
                    CommitSearch::Reverted(c) => ("landing_reverted".into(), c),
                },
            }
        } else {
            let stored = t
                .get("done_refused")
                .filter(|r| r.get("commit_sha").and_then(|v| v.as_str()) == Some(sha.as_str()))
                .cloned();
            let (receipt, source) = match stored {
                Some(r) => (r, "stored_receipt"),
                None => {
                    let mut refused: Vec<String> = Vec::new();
                    for (k, v) in [("slice_verdict", verdict_word(t.get("slice_verdict"))), ("audit_verdict", s(t, "audit_verdict").to_string())] {
                        let u = v.trim().to_ascii_uppercase();
                        if NEGATIVE_VERDICTS.contains(&u.as_str()) {
                            refused.push(format!("{}={}", k, u));
                        }
                    }
                    if let Some(r) = Acceptance::from_row(t).refusal(s(t, "audit_verdict")) {
                        refused.push(r);
                    }
                    (json!({"refused": refused, "unmeasurable": []}), "row_fields")
                }
            };
            let refused_n = receipt.get("refused").and_then(|a| a.as_array()).map(|a| a.len()).unwrap_or(0);
            let unmeasurable_n = receipt.get("unmeasurable").and_then(|a| a.as_array()).map(|a| a.len()).unwrap_or(0);
            let route = if structural_only(&receipt) {
                "route_to_intake"
            } else if unmeasurable_n > 0 {
                "held_unmeasurable"
            } else if refused_n > 0 {
                "held_measured"
            } else {
                "needs_verify"
            };
            (route.into(), format!("{}: {}", source, refusal_summary(&receipt)))
        };
        *counts.entry(route.clone()).or_insert(0) += 1;
        items.push(json!({"id": id, "route": route, "reason": reason, "audited_by": s(t, "audited_by"), "commit": sha}));
    }
    json!({"ok": true, "rows": rows.len(), "backlog": held_n, "counts": counts, "items": items})
}

fn held_sha(t: &Value) -> String {
    [
        s(t, "landed_commit_sha"),
        t.pointer("/git_push/landing/landed_commit_sha").and_then(|v| v.as_str()).unwrap_or(""),
        s(t, "pending_commit_sha"),
        s(t, "commit_sha"),
    ]
    .into_iter()
    .find(|x| !x.trim().is_empty())
    .unwrap_or("")
    .to_string()
}

#[cfg(test)]
thread_local! {
    static TEST_RECONCILE_STATE_DIR: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn reconcile_seen_path(tasks_path: &Path) -> std::path::PathBuf {
    #[cfg(test)]
    let test_dir = TEST_RECONCILE_STATE_DIR.with(|c| c.borrow().clone());
    #[cfg(not(test))]
    let test_dir: Option<std::path::PathBuf> = None;

    let dir = test_dir.unwrap_or_else(|| {
        std::env::var("INCIERGE_DONE_RECONCILE_STATE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                crate::incierge_home().join("state/done_reconcile_seen")
            })
    });
    let key: String = tasks_path
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
        .collect();
    dir.join(format!("{}.json", key))
}

#[derive(Debug)]
pub struct ReconcileLock(std::fs::File);

impl Drop for ReconcileLock {
    fn drop(&mut self) {
        crate::sys::unlock(&self.0);
    }
}

pub fn try_reconcile_lock(tasks_path: &Path) -> Option<ReconcileLock> {
    let p = reconcile_seen_path(tasks_path).with_extension("lock");
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let f = std::fs::OpenOptions::new().create(true).write(true).open(&p).ok()?;
    if crate::sys::try_lock_exclusive(&f) {
        Some(ReconcileLock(f))
    } else {
        None
    }
}

pub fn reconcile(repo_root: &Path, tasks_path: &Path, since: &str, apply: bool, limit: usize) -> Value {
    reconcile_for(repo_root, tasks_path, since, apply, limit, None)
}

pub fn reconcile_for(
    repo_root: &Path,
    tasks_path: &Path,
    since: &str,
    apply: bool,
    limit: usize,
    project: Option<&str>,
) -> Value {
    let _gh_memo = GhMemoScope::open();
    let rows = crate::gate::read_latest_jsonl(tasks_path);
    let engine = crate::state_machine::CapabilityEngine::new(repo_root);
    let now = crate::identity::IdentityAuthority::now_epoch();
    let (mut demoted, mut promoted, mut receipted, mut still_held) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
    let mut checked = 0usize;
    let mut write_errors: Vec<String> = Vec::new();
    let seen_path = reconcile_seen_path(tasks_path);
    let mut seen: std::collections::BTreeMap<String, u64> = std::fs::read_to_string(&seen_path)
        .ok()
        .and_then(|x| serde_json::from_str(&x).ok())
        .unwrap_or_default();
    let (mut routed_intake, mut attached, mut demoted_no_commit) = (Vec::new(), Vec::new(), Vec::new());
    let mut returned_to_build: Vec<String> = Vec::new();
    let mut search_unmeasurable = 0usize;
    let mut origin_log: Option<Option<Vec<(String, String)>>> = None; // read once, only when a held row needs it
    let mut candidates: Vec<(u64, &Value, String, bool, bool, bool)> = Vec::new();
    for t in &rows {
        let id = s(t, "id");
        if id.is_empty() {
            continue;
        }
        let status = s(t, "status").to_ascii_lowercase();
        let stage = s(t, "lifecycle_stage");
        let when = if !s(t, "completed_at").is_empty() { s(t, "completed_at") } else { s(t, "updated_at") };
        let has_receipt = has_valid_receipt(t);
        let is_done = status == "done";
        let left_behind = status == "todo" && stage == "done";
        let held = status == "todo" && (stage == "awaiting_done_receipt" || stage == "awaiting_origin_main_push" || left_behind);
        if is_done && (has_receipt || when < since) {
            continue;
        }
        if !is_done && !held {
            continue;
        }
        let mut sha = held_sha(t);
        let needs_reopen = held
            && t.get("reverified_from_done_epoch").is_some()
            && (t.get("github_reopen_checked").and_then(|v| v.as_bool()) != Some(true)
                || t.get("github_reopen_linkage").and_then(|v| v.as_u64()) != Some(REOPEN_LINKAGE_VERSION));
        let mut attached_now = false;
        if held && sha.is_empty() {
            let log = origin_log.get_or_insert_with(|| origin_main_log(repo_root));
            let found = log.as_deref().map(|l| commit_naming_task(l, id, s(t, "external_issue")));
            let mut patch = std::collections::BTreeMap::new();
            if needs_reopen && apply {
                let why = t.get("done_refused").map(refusal_summary).unwrap_or_default();
                reopen_patch(&mut patch, reopen_linked_issues(repo_root, t, &why));
            }
            let demote_reason = match found {
                None => {
                    search_unmeasurable += 1;
                    None
                }
                Some(CommitSearch::Found(c)) => {
                    sha = c;
                    attached_now = true;
                    None
                }
                Some(CommitSearch::NotFound) => Some("no_commit_on_main"),
                Some(CommitSearch::Reverted(_)) => Some("landing_reverted"),
            };
            if let Some(reason) = demote_reason {
                patch.insert("lifecycle_stage".to_string(), json!("build"));
                patch.insert("done_backlog_reason".to_string(), json!(reason));
                patch.insert("done_backlog_routed_epoch".to_string(), json!(now));
                demoted_no_commit.push(id.to_string());
                if apply {
                    if let Err(e) = engine.atomic_task_upsert(tasks_path, id, None, None, Some("Todo"), None, None, None, patch) {
                        write_errors.push(format!("{}:{}", id, e));
                    }
                }
                continue;
            }
            if !attached_now {
                if apply && !patch.is_empty() {
                    if let Err(e) = engine.atomic_task_upsert(tasks_path, id, None, None, None, None, None, None, patch) {
                        write_errors.push(format!("{}:{}", id, e));
                    }
                }
                continue;
            }
        }
        candidates.push((seen.get(id).copied().unwrap_or(0), t, sha, is_done, needs_reopen, attached_now));
    }
    candidates.sort_by_key(|c| c.0);
    for (_, t, sha, is_done, needs_reopen, attached_now) in candidates.into_iter().take(limit) {
        let id = s(t, "id");
        let left_behind = s(t, "status").eq_ignore_ascii_case("todo") && s(t, "lifecycle_stage") == "done";
        seen.insert(id.to_string(), now);
        checked += 1;
        let mut close = Close::from_row(t, tasks_path);
        if let Some(p) = project.map(str::trim).filter(|p| !p.is_empty()) {
            close.project = p.to_string();
        }
        let r = verify_done(
            repo_root,
            id,
            s(t, "external_issue"),
            &sha,
            &verdict_word(t.get("slice_verdict")),
            s(t, "audit_verdict"),
            t.get("local_verify_passed").and_then(|v| v.as_bool()) == Some(true),
            &Acceptance::from_row(t),
            &close,
        );
        let ok = r.get("ok").and_then(|v| v.as_bool()) == Some(true);
        let mut patch = std::collections::BTreeMap::new();
        if attached_now {
            patch.insert("landed_commit_sha".to_string(), json!(sha));
            patch.insert("done_backlog_commit_attached_epoch".to_string(), json!(now));
            attached.push(id.to_string());
        }
        let new_status: Option<&str>;
        if !is_done && !ok && structural_only(&r) {
            patch.insert("done_refused".to_string(), r.clone());
            patch.insert("lifecycle_stage".to_string(), json!("intake"));
            patch.insert("intake_class_proposed".to_string(), json!("ALREADY_SATISFIED"));
            patch.insert("intake_class".to_string(), json!(""));
            patch.insert("done_backlog_reason".to_string(), json!("no_cross_vendor_acceptance"));
            patch.insert("done_backlog_routed_epoch".to_string(), json!(now));
            if needs_reopen && apply {
                reopen_patch(&mut patch, reopen_linked_issues(repo_root, t, &refusal_summary(&r)));
            }
            new_status = Some("Todo");
            routed_intake.push(id.to_string());
        } else if is_done && ok {
            patch.insert("done_receipt".to_string(), r.clone());
            new_status = None;
            receipted.push(id.to_string());
        } else if is_done {
            patch.insert("done_refused".to_string(), r.clone());
            patch.insert("lifecycle_stage".to_string(), json!("awaiting_done_receipt"));
            patch.insert("reverified_from_done_epoch".to_string(), json!(now));
            if apply {
                reopen_patch(&mut patch, reopen_linked_issues(repo_root, t, &refusal_summary(&r)));
            }
            new_status = Some("Todo");
            demoted.push(id.to_string());
        } else if ok {
            patch.insert("commit_sha".to_string(), json!(sha));
            patch.insert("done_receipt".to_string(), r.clone());
            patch.insert("lifecycle_stage".to_string(), json!("done"));
            patch.insert("completed_at_epoch".to_string(), json!(now));
            new_status = Some("Done");
            promoted.push(id.to_string());
        } else {
            still_held += 1;
            let prev = t.get("done_refused");
            let same = prev.and_then(|p| p.get("refused")) == r.get("refused")
                && prev.and_then(|p| p.get("unmeasurable")) == r.get("unmeasurable")
                && prev.and_then(|p| p.get("commit_sha")) == r.get("commit_sha");
            if same && !needs_reopen && !attached_now && !left_behind {
                continue;
            }
            if needs_reopen && apply {
                reopen_patch(&mut patch, reopen_linked_issues(repo_root, t, &refusal_summary(&r)));
            }
            patch.insert("done_refused".to_string(), r.clone());
            if left_behind {
                // not provable as it stands: the row leaves the "done" lifecycle, so the dispatcher takes it again
                patch.insert("lifecycle_stage".to_string(), json!("build"));
                patch.insert("done_backlog_reason".to_string(), json!("left_behind_after_done"));
                patch.insert("done_backlog_routed_epoch".to_string(), json!(now));
                returned_to_build.push(id.to_string());
            }
            new_status = None;
        }
        if apply {
            if let Err(e) = engine.atomic_task_upsert(tasks_path, id, None, None, new_status, None, None, None, patch) {
                write_errors.push(format!("{}:{}", id, e));
            }
        }
    }
    flush_facts(repo_root);
    if apply && checked > 0 {
        if let Some(d) = seen_path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Err(e) = std::fs::write(&seen_path, serde_json::to_string(&seen).unwrap_or_default()) {
            write_errors.push(format!("reconcile_seen:{}", e));
        }
    }
    json!({
        "ok": write_errors.is_empty(),
        "apply": apply,
        "since": since,
        "checked": checked,
        "demoted_to_held": demoted,
        "promoted_to_done": promoted,
        "receipt_attached": receipted,
        "still_held": still_held,
        "routed_to_intake": routed_intake,
        "commit_attached": attached,
        "demoted_no_commit": demoted_no_commit,
        "returned_to_build": returned_to_build,
        "commit_search_unmeasurable": search_unmeasurable,
        "write_errors": write_errors,
    })
}

fn has_valid_receipt(t: &Value) -> bool {
    t.get("done_receipt")
        .map(|r| {
            r.get("ok").and_then(|v| v.as_bool()) == Some(true)
                && r.get("verified_by").and_then(|v| v.as_str()) == Some(VERIFIED_BY)
                && receipt_signature_valid(r)
        })
        .unwrap_or(false)
}

pub const CONTEST_CAP: u64 = 3;

fn intake_reviewed_already_satisfied(t: &Value) -> bool {
    s(t, "status").eq_ignore_ascii_case("deferred")
        && s(t, "intake_class") == "ALREADY_SATISFIED"
        && s(t, "hold_reason") == "intake_already_satisfied"
        && s(t, "intake_reviewed_by").starts_with("cross_vendor:")
        && s(t, "intake_reviewed_by").len() > "cross_vendor:".len()
}

fn coverage_by_issue(tasks_path: &Path) -> std::collections::BTreeMap<u64, String> {
    let mut last: std::collections::BTreeMap<u64, (String, String)> = std::collections::BTreeMap::new();
    let path = match tasks_path.parent() {
        Some(d) => d.join("observations.jsonl"),
        None => return std::collections::BTreeMap::new(),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return std::collections::BTreeMap::new(),
    };
    for line in text.lines() {
        if !line.contains("\"issue_coverage\"") {
            continue;
        }
        let r: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let who = s(&r, "reviewer");
        if s(&r, "kind") != "issue_coverage"
            || s(&r, "state") != "ok"
            || !who.starts_with("cross_vendor:")
            || who.len() <= "cross_vendor:".len()
        {
            continue;
        }
        let verdict = s(&r, "verdict");
        if !matches!(verdict, "met" | "not_code" | "partial" | "not_met" | "undeterminable") {
            continue;
        }
        let n = match r.get("issue").and_then(|v| v.as_u64()) {
            Some(n) if n > 0 => n,
            _ => continue,
        };
        let at = s(&r, "at").to_string();
        let newer = last.get(&n).map(|(prev, _)| at.as_str() >= prev.as_str()).unwrap_or(true);
        if newer {
            last.insert(n, (at, verdict.to_string()));
        }
    }
    last.into_iter().map(|(n, (_, v))| (n, v)).collect()
}

fn use_site_issues(tasks_path: &Path) -> std::collections::BTreeSet<u64> {
    let mut out = std::collections::BTreeSet::new();
    let dir = match tasks_path.parent() {
        Some(d) => d.to_path_buf(),
        None => return out,
    };
    let mut origin: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string(dir.join("conditions.jsonl")) {
        for line in text.lines() {
            if let Ok(r) = serde_json::from_str::<Value>(line) {
                let id = s(&r, "id").to_string();
                if let Some(n) = r.get("origin_issue").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|x| x.parse().ok()))) {
                    origin.insert(id, n);
                }
            }
        }
    }
    let text = match std::fs::read_to_string(dir.join("observations.jsonl")) {
        Ok(t) => t,
        Err(_) => return out,
    };
    // latest check per (condition, site), in ledger order; the audits that disagree, by observation id
    let mut last: std::collections::BTreeMap<(String, String), (String, bool)> = std::collections::BTreeMap::new();
    let mut disagreed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for line in text.lines() {
        if !line.contains("\"use_site_check\"") && !line.contains("\"audit\"") {
            continue;
        }
        let r: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        match s(&r, "kind") {
            "use_site_check" => {
                let ok = r.get("as_expected").and_then(|v| v.as_bool()) == Some(true);
                last.insert((s(&r, "condition_id").to_string(), s(&r, "site").to_string()), (s(&r, "id").to_string(), ok));
            }
            "audit" if dogfood_audit_enabled() && r.get("agrees").and_then(|v| v.as_bool()) == Some(false) => {
                disagreed.insert(s(&r, "observation_id").to_string());
            }
            _ => {}
        }
    }
    for ((cid, _site), (oid, ok)) in last {
        if !ok || disagreed.contains(&oid) {
            continue;
        }
        let n = origin.get(&cid).copied().or_else(|| {
            ["-T-", "-S-coverage-"].iter().find_map(|m| cid.rsplit_once(m).and_then(|(_, tail)| tail.parse::<u64>().ok()))
        });
        if let Some(n) = n.filter(|n| *n > 0) {
            out.insert(n);
        }
    }
    out
}

fn split_issues(tasks_path: &Path) -> std::collections::BTreeSet<u64> {
    let mut out = std::collections::BTreeSet::new();
    let path = match tasks_path.parent() {
        Some(d) => d.join("observations.jsonl"),
        None => return out,
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return out,
    };
    for line in text.lines() {
        if !line.contains("\"issue_split\"") {
            continue;
        }
        let r: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if s(&r, "kind") != "issue_split" || s(&r, "state") != "ok" {
            continue;
        }
        if let Some(n) = r.get("issue").and_then(|v| v.as_u64()).filter(|n| *n > 0) {
            out.insert(n);
        }
    }
    out
}

fn is_ci_red_mirror(it: &Value) -> bool {
    let login = it.pointer("/author/login").and_then(|v| v.as_str()).unwrap_or("");
    let bot = login.eq_ignore_ascii_case("github-actions") || login.eq_ignore_ascii_case("app/github-actions");
    let title = it.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let rest = match title.trim_start().strip_prefix("CI") {
        Some(r) => r.trim_start(),
        None => return false,
    };
    let rest = match rest.strip_prefix('赤') {
        Some(r) => r.trim_start(),
        None => return false,
    };
    let titled = rest.starts_with(':') || rest.starts_with('：');
    let marked = it.get("body").and_then(|v| v.as_str()).map(|b| b.contains("<!-- ci-count:")).unwrap_or(false);
    bot && titled && marked
}

pub fn issue_reconcile(repo_root: &Path, tasks_path: &Path, since: &str, apply: bool, min_interval_s: u64) -> Value {
    let now = crate::identity::IdentityAuthority::now_epoch();
    let state_path = reconcile_seen_path(tasks_path).with_extension("issues.json");
    let mut st: Value = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|x| serde_json::from_str(&x).ok())
        .unwrap_or_else(|| json!({}));
    let last = st.get("last_run_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
    if min_interval_s > 0 && now.saturating_sub(last) < min_interval_s {
        return json!({"ok": true, "skipped": "min_interval", "last_run_epoch": last});
    }
    #[allow(unused_mut)]
    let mut slug = origin_slug(repo_root);
    #[allow(unused_mut)]
    let mut fixture: Option<Value> = None;
    #[cfg(test)]
    if let Ok(fix) = std::env::var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON") {
        let v: Value = serde_json::from_str(&fix).unwrap_or(Value::Null);
        slug = v.get("slug").and_then(|x| x.as_str()).map(|x| x.to_string());
        fixture = v.get("closed").cloned();
    }
    let slug = match slug {
        Some(x) => x,
        None => return json!({"ok": true, "skipped": "not_github_origin"}),
    };
    let day = since.get(..10).unwrap_or(since);
    let closed: Vec<Value> = match fixture {
        Some(Value::Array(a)) => a,
        _ => {
            let out = Command::new("gh")
                .args([
                    "issue", "list", "-R", &slug, "--state", "closed", "--search", &format!("closed:>={}", day),
                    "--json", "number,stateReason,labels,author,title,body", "--limit", "500",
                ])
                .output();
            match out {
                Ok(o) if o.status.success() => match serde_json::from_slice::<Value>(&o.stdout) {
                    Ok(Value::Array(a)) => a,
                    _ => return json!({"ok": false, "unmeasurable": "gh_issue_list_bad_json"}),
                },
                _ => return json!({"ok": false, "unmeasurable": "gh_issue_list_failed"}),
            }
        }
    };
    let rows = crate::gate::read_latest_jsonl(tasks_path);
    let mut by_issue: std::collections::BTreeMap<u64, Vec<&Value>> = std::collections::BTreeMap::new();
    for t in &rows {
        for n in linked_issue_numbers(s(t, "id"), s(t, "external_issue"), s(t, "title")) {
            by_issue.entry(n).or_default().push(t);
        }
    }
    let coverage = coverage_by_issue(tasks_path);
    let split = split_issues(tasks_path);
    let site_seen = use_site_issues(tasks_path);
    let mut site_proven = 0usize;
    let mut ci_mirror = 0usize;
    let (mut reopened, mut would, mut contested, mut errors) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut proven, mut unlinked, mut not_planned, mut intake_satisfied) = (0usize, 0usize, 0usize, 0usize);
    let (mut coverage_met, mut coverage_unmet, mut coverage_split) = (0usize, Vec::new(), 0usize);
    for it in &closed {
        let n = match it.get("number").and_then(|v| v.as_u64()) {
            Some(n) => n,
            None => continue,
        };
        if it.get("stateReason").and_then(|v| v.as_str()).map(|r| r.eq_ignore_ascii_case("NOT_PLANNED")) == Some(true) {
            not_planned += 1;
            continue;
        }
        let mirrored = it
            .get("labels")
            .and_then(|l| l.as_array())
            .map(|arr| {
                arr.iter().any(|l| {
                    let name = l.get("name").and_then(|x| x.as_str()).or_else(|| l.as_str()).unwrap_or("");
                    name == "condition" || name == "goal-loop"
                })
            })
            .unwrap_or(false);
        if mirrored {
            not_planned += 1;
            continue;
        }
        if is_ci_red_mirror(it) {
            ci_mirror += 1;
            continue;
        }
        let empty: Vec<&Value> = Vec::new();
        let linked = by_issue.get(&n).unwrap_or(&empty);
        let reviewed_unmet = match coverage.get(&n).map(|v| v.as_str()) {
            Some("met") | Some("not_code") => {
                coverage_met += 1;
                continue;
            }
            Some("partial") | Some("not_met") => true,
            _ => false,
        };
        if site_seen.contains(&n) {
            site_proven += 1;
            continue;
        }
        if reviewed_unmet && split.contains(&n) {
            coverage_split += 1;
            continue;
        }
        if reviewed_unmet {
            coverage_unmet.push(format!("#{}", n));
        } else if linked.iter().any(|t| s(t, "status").eq_ignore_ascii_case("done") && has_valid_receipt(t)) {
            proven += 1;
            continue;
        } else if linked.iter().any(|t| intake_reviewed_already_satisfied(t)) {
            intake_satisfied += 1;
            continue;
        }
        if linked.is_empty() {
            unlinked += 1;
        }
        let key = format!("#{}", n);
        let count = st.pointer(&format!("/reopens/{}", n)).and_then(|v| v.as_u64()).unwrap_or(0);
        if count >= CONTEST_CAP {
            contested.push(key);
            continue;
        }
        let which: Vec<String> = linked.iter().map(|t| format!("{} ({})", s(t, "id"), s(t, "status"))).collect();
        if !apply {
            would.push(key);
            continue;
        }
        let linked_note = if which.is_empty() { "none in the task ledger".to_string() } else { which.join(", ") };
        let body = if reviewed_unmet {
            format!(
                "Reopened by incierge-kernel issue-reconcile: closed as completed, but the last independent review of what this \
                 issue asks for found requested items that are not on origin/main (linked tasks: {}). The remaining items are listed in \
                 the review's comment; the issue is closed again when a review finds every item on main. If it should not be done, close \
                 it as not planned.",
                linked_note
            )
        } else {
            format!(
            "Reopened by incierge-kernel issue-reconcile: closed as completed, but no linked task has a kernel Done receipt \
             (linked tasks: {}). If this issue should not be done, close it as not planned. Otherwise it is closed again only when \
             incierge-kernel admits Done: landed on origin/main, names the task or issue, required checks green, and an independent \
             cross-vendor review passed every acceptance criterion.",
                linked_note
            )
        };
        match Command::new("gh").args(["issue", "reopen", &n.to_string(), "-R", &slug, "--comment", &body]).output() {
            Ok(o) if o.status.success() => {
                reopened.push(key);
                if !st.get("reopens").map(|v| v.is_object()).unwrap_or(false) {
                    st["reopens"] = json!({});
                }
                st["reopens"][n.to_string()] = json!(count + 1);
            }
            _ => errors.push(format!("{}:reopen_failed", key)),
        }
    }
    if apply {
        st["last_run_epoch"] = json!(now);
        if let Some(d) = state_path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Err(e) = std::fs::write(&state_path, st.to_string()) {
            errors.push(format!("state_write:{}", e));
        }
    }
    json!({
        "ok": errors.is_empty(),
        "apply": apply,
        "since": day,
        "closed_seen": closed.len(),
        "proven": proven,
        "coverage_met": coverage_met,
        "coverage_unmet": coverage_unmet,
        "coverage_split": coverage_split,
        "use_site_proven": site_proven,
        "intake_satisfied": intake_satisfied,
        "not_planned": not_planned,
        "ci_mirror": ci_mirror,
        "unlinked_closed": unlinked,
        "reopened": reopened,
        "would_reopen": would,
        "contested": contested,
        "errors": errors,
    })
}

fn receipt_key_path() -> std::path::PathBuf {
    #[cfg(test)]
    if let Ok(p) = std::env::var("INCIERGE_TEST_RECEIPT_KEY_FILE") {
        return std::path::PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_default();
    std::path::PathBuf::from(home).join(".config").join("incierge-kernel").join("receipt.key")
}

fn receipt_key() -> Option<Vec<u8>> {
    let p = receipt_key_path();
    if let Ok(k) = std::fs::read(&p) {
        if k.len() >= 32 {
            return Some(k);
        }
    }
    let mut k = vec![0u8; 32];
    use std::io::Read;
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut k).ok()?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).ok()?;
    }
    std::fs::write(&p, &k).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::read(&p).ok()
}

fn receipt_material(r: &Value) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        r.get("verified_by").and_then(|v| v.as_str()).unwrap_or(""),
        r.get("item_id").and_then(|v| v.as_str()).unwrap_or(""),
        r.get("commit_sha").and_then(|v| v.as_str()).unwrap_or(""),
        r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        r.get("ci").and_then(|v| v.as_str()).unwrap_or(""),
        r.get("checked_at_epoch").and_then(|v| v.as_u64()).unwrap_or(0),
    )
}

fn receipt_mac(r: &Value) -> Option<String> {
    use hmac::{Hmac, Mac};
    let key = receipt_key()?;
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).ok()?;
    mac.update(receipt_material(r).as_bytes());
    Some(mac.finalize().into_bytes().iter().map(|b| format!("{:02x}", b)).collect())
}

pub fn sign_receipt(mut r: Value) -> Value {
    if let Some(sig) = receipt_mac(&r) {
        if let Some(o) = r.as_object_mut() {
            o.insert("sig".to_string(), json!(sig));
        }
    }
    r
}

pub fn receipt_signature_valid(r: &Value) -> bool {
    match (r.get("sig").and_then(|v| v.as_str()), receipt_mac(r)) {
        (Some(s), Some(m)) => s.len() == m.len() && s.bytes().zip(m.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
        _ => false,
    }
}

pub fn receipt_admits_done(receipt: Option<&Value>, commit_sha: &str) -> Result<(), String> {
    let r = receipt.ok_or_else(|| "done_requires_kernel_receipt".to_string())?;
    if r.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err("done_receipt_not_ok".into());
    }
    if r.get("verified_by").and_then(|v| v.as_str()) != Some(VERIFIED_BY) {
        return Err("done_receipt_wrong_issuer".into());
    }
    let rs = r.get("commit_sha").and_then(|v| v.as_str()).unwrap_or("");
    if rs.is_empty() || rs != commit_sha.trim() {
        return Err("done_receipt_commit_mismatch".into());
    }
    if !receipt_signature_valid(r) {
        return Err("done_receipt_signature_invalid".into());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    fn sh(repo: &Path, args: &[&str]) {
        let o = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "user.name=t", "-c", "user.email=t@x", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?} {}", args, String::from_utf8_lossy(&o.stderr));
    }

    fn commit_change(repo: &Path, msg: &str) {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        fs::write(repo.join(format!("f{}.txt", n)), msg).unwrap();
        sh(repo, &["add", "-A"]);
        sh(repo, &["commit", "-q", "-m", msg]);
    }

    fn head(repo: &Path) -> String {
        let o = Command::new("git").arg("-C").arg(repo).args(["rev-parse", "HEAD"]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    #[test]
    fn names_token_is_word_bounded() {
        assert!(names_token("fix: lockout (#14)", "#14"));
        assert!(!names_token("fix: unrelated work for #142", "#14"));
        assert!(names_token("T-GH-760: probe", "T-GH-760"));
        assert!(!names_token("T-GH-7601 work", "T-GH-760"));
        assert!(!names_token("XT-14 thing", "T-14"));
        assert!(!names_token("T-140 thing", "T-14"));
        assert!(names_token("T-14-probe landed", "T-14"));
        assert!(!names_token("", "#1"));
    }

    #[test]
    fn reference_tokens_cover_task_and_issue() {
        assert_eq!(reference_tokens("T-GH-760", ""), vec!["#760".to_string(), "T-GH-760".to_string()]);
        assert_eq!(reference_tokens("T-044", "#3"), vec!["#3".to_string(), "T-044".to_string()]);
        assert_eq!(
            reference_tokens("T-1", "https://github.com/o/r/issues/55"),
            vec!["#55".to_string(), "T-1".to_string()]
        );
    }

    fn acc_ok() -> Acceptance {
        Acceptance {
            audited_by: "cross_vendor:codex".into(),
            builder_runner: "claude".into(),
            evidence_sha256: "a".repeat(64),
        }
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ReconcileStateDirGuard;
    impl Drop for ReconcileStateDirGuard {
        fn drop(&mut self) {
            TEST_RECONCILE_STATE_DIR.with(|c| *c.borrow_mut() = None);
        }
    }
    fn set_test_reconcile_state_dir(p: std::path::PathBuf) -> ReconcileStateDirGuard {
        TEST_RECONCILE_STATE_DIR.with(|c| *c.borrow_mut() = Some(p));
        ReconcileStateDirGuard
    }

    #[test]
    fn reconcile_lock_admits_one_at_a_time() {
        let base = std::env::temp_dir().join(format!(
            "reconcile_lock_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let tasks = base.join("tasks.jsonl");
        let first = try_reconcile_lock(&tasks);
        assert!(first.is_some());
        assert!(try_reconcile_lock(&tasks).is_none());
        assert!(try_reconcile_lock(&base.join("other.jsonl")).is_some());
        drop(first);
        assert!(try_reconcile_lock(&tasks).is_some());
        drop(_state_guard);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn linked_issue_numbers_single_rule() {
        assert_eq!(linked_issue_numbers("T-125", "", "#380: [P3] A2A"), vec![380]);
        assert_eq!(linked_issue_numbers("T-1", "", "[P1][plane-ops] #733 fix"), vec![733]);
        assert_eq!(linked_issue_numbers("T-1", "", "gh #12 x"), vec![12]);
        assert_eq!(linked_issue_numbers("T-1", "", "GH  #12 x"), vec![12]);
        assert_eq!(linked_issue_numbers("T-1", "", "gh#12 x"), Vec::<u64>::new());
        assert_eq!(linked_issue_numbers("T-1", "", "#12a x"), Vec::<u64>::new());
        assert_eq!(linked_issue_numbers("T-1", "", "fix #12"), Vec::<u64>::new());
        assert_eq!(linked_issue_numbers("T-1", "", "[] #12"), Vec::<u64>::new());
        assert_eq!(linked_issue_numbers("T-GH-760", "", ""), vec![760]);
        assert_eq!(linked_issue_numbers("T-1", "#3, #4", "#3: x"), vec![3, 4]);
        assert_eq!(linked_issue_numbers("T-1", "https://github.com/o/r/issues/55", ""), vec![55]);
        assert_eq!(linked_issue_numbers("T-1", "77", ""), vec![77]);
        assert_eq!(linked_issue_numbers("T-1", "#0", ""), Vec::<u64>::new());
    }

    #[test]
    fn issue_reconcile_keeps_an_issue_closed_on_a_standing_use_site_check() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("issue_reconcile_use_site_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let _audit_on = audit_on();
        let tasks = base.join("tasks.jsonl");
        fs::write(&tasks, "").unwrap();
        fs::write(base.join("conditions.jsonl"), format!("{}\n", json!({"id": "OC-x-S-b-flow", "origin_issue": 44}))).unwrap();
        let chk = |id: &str, cid: &str, ok: bool| json!({"id": id, "kind": "use_site_check", "condition_id": cid, "site": "web",
                                                          "as_expected": ok});
        let rows = vec![
            chk("OB-1", "OC-x-T-41", true),                                   // stands → #41 kept closed
            chk("OB-2", "OC-x-T-42", true),
            chk("OB-3", "OC-x-T-42", false),                                  // the latest says broken → reopened
            chk("OB-4", "OC-x-T-43", true),
            json!({"id": "OB-5", "kind": "audit", "observation_id": "OB-4", "agrees": false}),   // disagreed → reopened
            chk("OB-6", "OC-x-S-b-flow", true),                               // origin_issue 44 → kept closed
        ];
        fs::write(base.join("observations.jsonl"), rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        let closed: Vec<Value> = (41..=45).map(|n| json!({"number": n, "stateReason": "COMPLETED"})).collect();
        std::env::set_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON", json!({"slug": "o/r", "closed": closed}).to_string());
        let r = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["use_site_proven"], json!(2), "{}", r);
        assert_eq!(r["would_reopen"], json!(["#42", "#43", "#45"]), "{}", r);
    }

    #[test]
    fn issue_reconcile_keeps_a_bot_ci_red_mirror_closed() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("issue_reconcile_ci_mirror_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let tasks = base.join("tasks.jsonl");
        fs::write(&tasks, "").unwrap();
        let body = "x\n<!-- ci-count:1 -->\n";
        let mk = |n: u64, login: &str, title: &str, body: &str| {
            json!({"number": n, "stateReason": "COMPLETED", "labels": [], "author": {"login": login, "is_bot": true},
                   "title": title, "body": body})
        };
        let closed = vec![
            mk(51, "app/github-actions", "CI 赤: check (main) [原因 abc]", body),
            mk(52, "github-actions", "CI 赤：team-share-rotate (main)", body),
            mk(53, "some-human", "CI 赤: check (main) [原因 abc]", body),
            mk(54, "app/github-actions", "CI 赤: check (main) [原因 abc]", "no marker"),
        ];
        std::env::set_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON", json!({"slug": "o/r", "closed": closed}).to_string());
        let r = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["ci_mirror"], json!(2), "{}", r);
        assert_eq!(r["would_reopen"], json!(["#53", "#54"]), "{}", r);
    }

    #[test]
    fn issue_reconcile_leaves_a_reviewed_already_satisfied_close_closed() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("issue_reconcile_satisfied_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let tasks = base.join("tasks.jsonl");
        let park = |id: &str, n: u64, class: &str, hold: &str, by: &str, status: &str| {
            json!({"id": id, "title": format!("[ACCEPTANCE PROBE] #{}: x", n), "status": status, "intake_class": class,
                   "hold_reason": hold, "intake_reviewed_by": by})
        };
        let rows = vec![
            park("OC-x-T-20", 20, "ALREADY_SATISFIED", "intake_already_satisfied", "cross_vendor:agy", "Deferred"),
            // each of these lacks one part of the proof, and is reopened as before
            park("OC-x-T-21", 21, "ALREADY_SATISFIED", "intake_already_satisfied", "", "Deferred"),
            park("OC-x-T-22", 22, "ALREADY_SATISFIED", "intake_already_satisfied", "cross_vendor:", "Deferred"),
            park("OC-x-T-23", 23, "ALREADY_SATISFIED", "intake_already_satisfied", "same_vendor:claude", "Deferred"),
            park("OC-x-T-24", 24, "ALREADY_SATISFIED", "intake_probe_not_written", "cross_vendor:agy", "Deferred"),
            park("OC-x-T-25", 25, "", "intake_already_satisfied", "cross_vendor:agy", "Deferred"),
            park("OC-x-T-26", 26, "UNCLEAR", "intake_unclear", "cross_vendor:agy", "Deferred"),
            park("OC-x-T-27", 27, "ALREADY_SATISFIED", "intake_already_satisfied", "cross_vendor:agy", "Todo"),
            // the task's last row decides: triaged again after the park, the close has no proof any more
            park("OC-x-T-28", 28, "ALREADY_SATISFIED", "intake_already_satisfied", "cross_vendor:agy", "Deferred"),
            json!({"id": "OC-x-T-28", "status": "Todo", "hold_reason": "", "intake_class": "", "intake_reviewed_by": ""}),
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        let closed: Vec<Value> = (20..=28).map(|n| json!({"number": n, "stateReason": "COMPLETED"})).collect();
        std::env::set_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON", json!({"slug": "o/r", "closed": closed}).to_string());
        let r = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["intake_satisfied"], json!(1), "{}", r);
        assert_eq!(r["proven"], json!(0), "{}", r);
        assert_eq!(r["would_reopen"], json!(["#21", "#22", "#23", "#24", "#25", "#26", "#27", "#28"]), "{}", r);
    }

    #[test]
    fn issue_reconcile_reads_the_issues_last_coverage_review() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("issue_reconcile_coverage_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let tasks = base.join("tasks.jsonl");
        let receipt = |id: &str| sign_receipt(json!({"ok": true, "verified_by": VERIFIED_BY, "item_id": id, "commit_sha": "abc"}));
        let done = |id: &str, n: u64| json!({"id": id, "title": "x", "external_issue": format!("#{}", n), "status": "Done", "done_receipt": receipt(id)});
        let rows = vec![done("T-31", 31), done("T-32", 32), done("T-33", 33), done("T-36", 36), done("T-37", 37), done("T-38", 38)];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        let cov = |n: u64, verdict: &str, at: &str, by: &str, state: &str| {
            json!({"id": format!("OB-{}-{}", n, at), "kind": "issue_coverage", "issue": n, "verdict": verdict, "at": at,
                   "reviewer": by, "state": state})
        };
        let obs = vec![
            cov(30, "met", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),       // no linked task at all: the review proves it
            cov(31, "partial", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),   // a receipt does not outweigh it
            cov(32, "not_met", "2026-11-11T01:00:00Z", "cross_vendor:agy", "ok"),
            cov(33, "undeterminable", "2026-11-11T01:00:00Z", "cross_vendor:agy", "ok"), // decides nothing: the receipt stands
            cov(34, "not_code", "2026-11-11T01:00:00Z", "cross_vendor:agy", "ok"),
            // the last review decides, by `at` — whatever the order of the lines
            cov(35, "met", "2026-11-11T03:00:00Z", "cross_vendor:codex", "ok"),
            cov(35, "partial", "2026-11-11T02:00:00Z", "cross_vendor:codex", "ok"),
            cov(36, "met", "2026-11-11T02:00:00Z", "cross_vendor:codex", "ok"),
            cov(36, "partial", "2026-11-11T03:00:00Z", "cross_vendor:codex", "ok"),
            // not a review that counts: the same vendor, no reviewer, no verdict state, an unknown verdict
            cov(37, "partial", "2026-11-11T01:00:00Z", "same_vendor:claude", "ok"),
            cov(38, "partial", "2026-11-11T01:00:00Z", "cross_vendor:", "ok"),
            cov(39, "met", "2026-11-11T01:00:00Z", "cross_vendor:codex", "unmeasurable"),
            cov(40, "fine", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),
            json!({"id": "OB-x", "kind": "plan_review", "issue": 41, "verdict": "met", "at": "2026-11-11T01:00:00Z",
                   "reviewer": "cross_vendor:codex", "state": "ok", "about": "issue_coverage"}),
            // a later row that holds no verdict this rule knows does not hide the review before it
            cov(42, "met", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),
            cov(42, "fine", "2026-11-11T02:00:00Z", "cross_vendor:codex", "ok"),
            cov(43, "partial", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),
            json!({"id": "OB-split-43", "kind": "issue_split", "issue": 43, "state": "ok", "at": "2026-11-11T01:05:00Z"}),
            // not a split that counts: another kind, a row without a verdict state
            cov(44, "partial", "2026-11-11T01:00:00Z", "cross_vendor:codex", "ok"),
            json!({"id": "OB-x44", "kind": "coverage_gap", "issue": 44, "state": "ok", "about": "issue_split"}),
            json!({"id": "OB-y44", "kind": "issue_split", "issue": 44, "state": "pending"}),
        ];
        fs::write(base.join("observations.jsonl"), obs.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\nnot json\n") + "\n").unwrap();
        let closed: Vec<Value> = (30..=44).map(|n| json!({"number": n, "stateReason": "COMPLETED"})).collect();
        std::env::set_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON", json!({"slug": "o/r", "closed": closed}).to_string());
        let r = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        // the control: without the ledger the same closes are read by the older proofs alone
        fs::remove_file(base.join("observations.jsonl")).unwrap();
        let bare = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["coverage_met"], json!(4), "#30 #34 #35 #42: {}", r);
        assert_eq!(r["coverage_unmet"], json!(["#31", "#32", "#36", "#44"]), "{}", r);
        assert_eq!(r["coverage_split"], json!(1), "#43: {}", r);
        assert_eq!(r["proven"], json!(3), "#33 #37 #38 keep their receipt: {}", r);
        assert_eq!(r["would_reopen"], json!(["#31", "#32", "#36", "#39", "#40", "#41", "#44"]), "{}", r);
        assert_eq!(bare["coverage_met"], json!(0), "{}", bare);
        assert_eq!(bare["coverage_split"], json!(0), "{}", bare);
        assert_eq!(bare["proven"], json!(6), "{}", bare);
        assert_eq!(bare["would_reopen"], json!(["#30", "#34", "#35", "#39", "#40", "#41", "#42", "#43", "#44"]), "{}", bare);
    }

    #[test]
    fn issue_reconcile_keeps_a_state_driven_close_whatever_the_task_ledger_lacks() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("issue_reconcile_state_close_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let tasks = base.join("tasks.jsonl");
        // #60: no task row at all; #61: a legacy T-GH row Todo (never receipted); #62: its condition awaits a receipt
        let rows = vec![
            json!({"id": "T-GH-61", "title": "#61 legacy", "status": "Todo", "lifecycle_stage": "awaiting_done_receipt"}),
            json!({"id": "OC-p-T-62", "title": "#62: x", "external_issue": "#62", "status": "Todo",
                   "lifecycle_stage": "awaiting_done_receipt"}),
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        let cov = |n: u64, verdict: &str, at: &str, by: &str| {
            json!({"id": format!("OB-{}-{}", n, at), "kind": "issue_coverage", "issue": n, "verdict": verdict, "at": at,
                   "reviewer": by, "state": "ok", "issue_digest": "d", "for_commit": "abc1234"})
        };
        let met = vec![cov(60, "met", "2026-11-25T01:00:00Z", "cross_vendor:codex"),
                       cov(61, "not_code", "2026-11-25T01:00:00Z", "cross_vendor:agy"),
                       cov(62, "met", "2026-11-25T01:00:00Z", "cross_vendor:claude")];
        let write_obs = |obs: &Vec<Value>| {
            fs::write(base.join("observations.jsonl"), obs.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n")
                .unwrap()
        };
        let closed: Vec<Value> = (60..=62).map(|n| json!({"number": n, "stateReason": "COMPLETED"})).collect();
        std::env::set_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON", json!({"slug": "o/r", "closed": closed}).to_string());
        write_obs(&met);
        let kept = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        // negative control 1: the same closes reviewed by no other vendor — nothing proves them
        write_obs(&vec![cov(60, "met", "2026-11-25T01:00:00Z", "same_vendor:codex"),
                        cov(61, "not_code", "2026-11-25T01:00:00Z", "cross_vendor:"),
                        cov(62, "met", "2026-11-25T01:00:00Z", "reviewer")]);
        let unreviewed = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        // negative control 2: a later review of the present ask (a person added to it) found items missing
        let mut later = met.clone();
        later.push(cov(60, "partial", "2026-11-25T02:00:00Z", "cross_vendor:codex"));
        later.push(cov(62, "not_met", "2026-11-25T02:00:00Z", "cross_vendor:agy"));
        write_obs(&later);
        let reasked = issue_reconcile(&base, &tasks, "2026-11-08T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(kept["ok"], json!(true), "{}", kept);
        assert_eq!(kept["coverage_met"], json!(3), "#60 #61 #62 stand on their review: {}", kept);
        assert_eq!(kept["would_reopen"], json!([]), "no close is reopened for the task ledger: {}", kept);
        assert_eq!(kept["unlinked_closed"], json!(0), "a review-proven close is not counted unlinked: {}", kept);
        assert_eq!(unreviewed["coverage_met"], json!(0), "{}", unreviewed);
        assert_eq!(unreviewed["would_reopen"], json!(["#60", "#61", "#62"]), "{}", unreviewed);
        assert_eq!(reasked["coverage_met"], json!(1), "#61 keeps its review: {}", reasked);
        assert_eq!(reasked["coverage_unmet"], json!(["#60", "#62"]), "{}", reasked);
        assert_eq!(reasked["would_reopen"], json!(["#60", "#62"]), "{}", reasked);
    }

    #[test]
    fn issue_reconcile_reopens_closed_issue_without_proven_task() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("issue_reconcile_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let good = sign_receipt(json!({"ok": true, "verified_by": VERIFIED_BY, "item_id": "T-2", "commit_sha": "abc"}));
        let v1 = sign_receipt(json!({"ok": true, "verified_by": "incierge-kernel/done-verify.v1", "item_id": "T-5", "commit_sha": "abc"}));
        let tasks = base.join("tasks.jsonl");
        let rows = vec![
            json!({"id": "T-1", "title": "#10: held after demotion", "status": "Todo"}),
            json!({"id": "T-2", "title": "x", "external_issue": "#11", "status": "Done", "done_receipt": good}),
            json!({"id": "T-3", "title": "#14 deferred", "status": "Deferred"}),
            json!({"id": "T-4", "title": "#15 done unsigned", "status": "Done", "done_receipt": {"ok": true}}),
            json!({"id": "T-5", "title": "#17 done v1", "status": "Done", "done_receipt": v1}),
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        std::env::set_var(
            "INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON",
            r#"{"slug":"o/r","closed":[{"number":10,"stateReason":"COMPLETED"},{"number":11,"stateReason":"COMPLETED"},
                {"number":12,"stateReason":"COMPLETED"},{"number":13,"stateReason":"NOT_PLANNED"},
                {"number":14,"stateReason":"COMPLETED"},{"number":15,"stateReason":"COMPLETED"},
                {"number":17,"stateReason":"COMPLETED"}]}"#,
        );
        let r = issue_reconcile(&base, &tasks, "2026-11-02T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["would_reopen"], json!(["#10", "#12", "#14", "#15", "#17"]), "{}", r);
        assert_eq!(r["proven"], json!(1), "{}", r);
        assert_eq!(r["unlinked_closed"], json!(1), "{}", r);
        assert_eq!(r["not_planned"], json!(1), "{}", r);
        let st = reconcile_seen_path(&tasks).with_extension("issues.json");
        fs::create_dir_all(st.parent().unwrap()).unwrap();
        fs::write(
            &st,
            json!({"last_run_epoch": crate::identity::IdentityAuthority::now_epoch(), "reopens": {"10": CONTEST_CAP}}).to_string(),
        )
        .unwrap();
        assert_eq!(issue_reconcile(&base, &tasks, "2026-11-02T00:00:00Z", false, 600)["skipped"], json!("min_interval"));
        std::env::set_var(
            "INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON",
            r#"{"slug":"o/r","closed":[{"number":10,"stateReason":"COMPLETED"}]}"#,
        );
        let r2 = issue_reconcile(&base, &tasks, "2026-11-02T00:00:00Z", false, 0);
        std::env::remove_var("INCIERGE_ISSUE_RECONCILE_FIXTURE_JSON");
        assert_eq!(r2["contested"], json!(["#10"]), "{}", r2);
        assert_eq!(r2["would_reopen"], json!([]), "{}", r2);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reconcile_demotes_unproven_done_and_promotes_landed_held() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_reconcile_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "T-A lands");
        let a = head(&repo);
        commit_change(&repo, "T-D lands via PR");
        let d = head(&repo);
        commit_change(&repo, "T-F lands without an independent review");
        let f = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        commit_change(&repo, "T-B never pushed");
        let b = head(&repo);
        commit_change(&repo, "T-E never pushed");
        let e = head(&repo);
        let tasks = base.join("tasks.jsonl");
        let rows = vec![
            json!({"id":"T-A","sprint_id":"S0","title":"a","status":"Done","completed_at":"2026-11-04T00:00:00Z","commit_sha":a,"local_verify_passed":true,
                   "condition_kind":"fix",
                   "audit_verdict":"PASS","audited_by":"cross_vendor:codex","audit_builder_runner":"claude","audit_evidence_sha256":"a".repeat(64)}),
            json!({"id":"T-B","sprint_id":"S0","title":"b","status":"Done","completed_at":"2026-11-04T00:00:00Z","commit_sha":b,"local_verify_passed":true}),
            json!({"id":"T-C","sprint_id":"S0","title":"c","status":"Done","completed_at":"2026-10-01T00:00:00Z","commit_sha":""}),
            json!({"id":"T-D","sprint_id":"S0","title":"d","status":"Todo","lifecycle_stage":"awaiting_origin_main_push","local_verify_passed":true,
                   "condition_kind":"fix",
                   "commit_sha":"0000000000000000000000000000000000000000","git_push":{"landing":{"landed_commit_sha":d}},
                   "audit_verdict":"PASS","audited_by":"cross_vendor:agy","audit_builder_runner":"codex","audit_evidence_sha256":"b".repeat(64)}),
            json!({"id":"T-E","sprint_id":"S0","title":"e","status":"Todo","lifecycle_stage":"awaiting_done_receipt","commit_sha":e,"local_verify_passed":true}),
            json!({"id":"T-F","sprint_id":"S0","title":"f","status":"Done","completed_at":"2026-11-04T00:00:00Z","commit_sha":f,"local_verify_passed":true,
                   "audit_verdict":"PASS","audited_by":"static_anti_tautology_gate"}),
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);

        let dry = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", false, 50);
        assert_eq!(dry["demoted_to_held"], json!(["T-B", "T-F"]), "{}", dry);
        let before = fs::read_to_string(&tasks).unwrap();
        assert_eq!(before.lines().count(), 6);

        let r = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["receipt_attached"], json!(["T-A"]), "{}", r);
        assert_eq!(r["demoted_to_held"], json!(["T-B", "T-F"]), "{}", r);
        assert_eq!(r["promoted_to_done"], json!(["T-D"]), "{}", r);
        let latest = crate::gate::read_latest_jsonl(&tasks);
        let get = |id: &str| latest.iter().find(|t| t["id"] == json!(id)).cloned().unwrap();
        assert_eq!(get("T-B")["status"], json!("Todo"));
        assert_eq!(get("T-B")["lifecycle_stage"], json!("awaiting_done_receipt"));
        assert_eq!(get("T-C")["status"], json!("Done"));
        assert_eq!(get("T-D")["status"], json!("Done"));
        assert_eq!(get("T-D")["commit_sha"], json!(d));
        assert_eq!(get("T-E")["status"], json!("Todo"));
        let n1 = fs::read_to_string(&tasks).unwrap().lines().count();
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let r2 = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        assert_eq!(r2["routed_to_intake"], json!(["T-F"]), "{}", r2);
        assert_eq!(fs::read_to_string(&tasks).unwrap().lines().count(), n1 + 1);
        let r3 = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(r3["routed_to_intake"], json!([]), "{}", r3);
        assert_eq!(fs::read_to_string(&tasks).unwrap().lines().count(), n1 + 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reconcile_measures_again_a_todo_row_left_with_the_done_lifecycle() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_reconcile_left_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "T-G lands");
        let g = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        commit_change(&repo, "T-H never pushed");
        let h = head(&repo);
        let tasks = base.join("tasks.jsonl");
        let left = |id: &str, sha: &str| {
            json!({"id": id, "sprint_id": "S0", "title": id, "status": "Todo", "lifecycle_stage": "done", "commit_sha": sha,
                   "local_verify_passed": true, "condition_kind": "fix", "hold_reason": "slice_blocked_after_rescope",
                   "audit_verdict": "PASS", "audited_by": "cross_vendor:codex", "audit_builder_runner": "claude",
                   "audit_evidence_sha256": "a".repeat(64),
                   "done_receipt": sign_receipt(json!({"ok": true, "verified_by": VERIFIED_BY, "item_id": id, "commit_sha": sha}))})
        };
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let mut j = left("T-J", &h);
        let seen_before = verify_done(&repo, "T-J", "", &h, "", "PASS", true, &Acceptance::from_row(&j), &Close::from_row(&j, &tasks));
        assert!(seen_before["refused"].as_array().unwrap().iter().any(|x| x == "not_on_origin_main"), "{}", seen_before);
        j["done_refused"] = seen_before;
        let rows = vec![
            left("T-G", &g),                                                  // on main: Done again
            left("T-H", &h),                                                  // never reached main: back to build
            json!({"id": "T-I", "sprint_id": "S0", "title": "i", "status": "Todo", "lifecycle_stage": "build", "commit_sha": g}), // an ordinary Todo
            j,
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        let dry = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", false, 50);
        assert_eq!(dry["promoted_to_done"], json!(["T-G"]), "{}", dry);
        assert_eq!(dry["returned_to_build"], json!(["T-H", "T-J"]), "{}", dry);
        assert_eq!(fs::read_to_string(&tasks).unwrap().lines().count(), 4, "a dry run writes nothing");
        let r = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["checked"], json!(3), "the ordinary Todo row is not a candidate: {}", r);
        assert_eq!(r["promoted_to_done"], json!(["T-G"]), "{}", r);
        assert_eq!(r["returned_to_build"], json!(["T-H", "T-J"]), "{}", r);
        let latest = crate::gate::read_latest_jsonl(&tasks);
        let get = |id: &str| latest.iter().find(|t| t["id"] == json!(id)).cloned().unwrap();
        assert_eq!(get("T-G")["status"], json!("Done"));
        assert_eq!(get("T-G")["lifecycle_stage"], json!("done"));
        assert!(has_valid_receipt(&get("T-G")), "{}", get("T-G"));
        assert_eq!(get("T-H")["status"], json!("Todo"));
        assert_eq!(get("T-H")["lifecycle_stage"], json!("build"));
        assert_eq!(get("T-H")["done_backlog_reason"], json!("left_behind_after_done"));
        assert!(get("T-H")["done_refused"]["refused"].as_array().unwrap().iter().any(|x| x == "not_on_origin_main"), "{}", get("T-H"));
        assert_eq!(get("T-I")["lifecycle_stage"], json!("build"));
        assert_eq!(get("T-J")["lifecycle_stage"], json!("build"), "{}", get("T-J"));
        // the second run finds nothing left behind and writes nothing
        let n1 = fs::read_to_string(&tasks).unwrap().lines().count();
        let r2 = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(r2["promoted_to_done"], json!([]), "{}", r2);
        assert_eq!(r2["returned_to_build"], json!([]), "{}", r2);
        assert_eq!(fs::read_to_string(&tasks).unwrap().lines().count(), n1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_done_counts_a_rebase_merged_landing_by_patch_id() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_gate_rebase_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["checkout", "-q", "-b", "land/t-9"]);
        commit_change(&repo, "feat: T-9 lands (#21)");
        let landed = head(&repo);
        commit_change(&repo, "T-9 a different change that never reaches main");
        let other = head(&repo);
        sh(&repo, &["checkout", "-q", "main"]);
        commit_change(&repo, "unrelated work for #142 lands first");
        sh(&repo, &["cherry-pick", &landed]);
        let rebased = head(&repo);
        assert_ne!(rebased, landed);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().map(|a| a.iter().any(|x| x == want)).unwrap_or(false);
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert!(!has(&r, "refused", "not_on_origin_main"), "{}", r);
        assert!(!has(&r, "unmeasurable", "ancestry_unmeasurable"), "{}", r);
        // the receipt cites the branch commit the judge saw, and says which commit on main carries it
        assert_eq!(r["commit_sha"], json!(landed), "{}", r);
        assert_eq!(r["on_main"], json!({"how": "same_patch", "commit": rebased}), "{}", r);
        assert!(receipt_signature_valid(&r), "the added field leaves the signature valid: {}", r);
        // the commit on main itself: an ancestor, named as such
        let r = verify_done(&repo, "T-9", "#21", &rebased, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert_eq!(r["on_main"], json!({"how": "ancestor", "commit": rebased}), "{}", r);
        let r = verify_done(&repo, "T-9", "#21", &other, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert!(has(&r, "refused", "not_on_origin_main"), "{}", r);
        assert_eq!(r["on_main"], json!({"how": "", "commit": ""}), "not on main: nothing is named — {}", r);
        // the same patch is on main but no commit there names the task: the patch is the proof, no commit is guessed
        let r = verify_done(&repo, "T-77", "", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert_eq!(r["on_main"], json!({"how": "same_patch", "commit": ""}), "{}", r);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_done_requires_landing_attribution_ci_and_verdict() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_gate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        let o = Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap();
        assert!(o.status.success());
        let o = Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap();
        assert!(o.status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "feat: T-9 lands (#21)");
        let landed = head(&repo);
        commit_change(&repo, "unrelated work for #142");
        let unrelated = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        commit_change(&repo, "T-9 follow-up never pushed");
        let unpushed = head(&repo);

        let green = r#"{"required":["acceptance","windows"],"commit":{"acceptance":"success","health":"failure"},"pr_head":{"windows":"success"}}"#;
        let red = r#"{"required":["acceptance","windows"],"commit":{"acceptance":"failure"},"pr_head":{"windows":"success"}}"#;
        let pending = r#"{"required":["acceptance","windows"],"commit":{"acceptance":"success"},"pr_head":{"windows":"pending"}}"#;
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", green);

        let ok = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert_eq!(ok["ok"], json!(true), "{}", ok);
        let refuse = |a: Acceptance, av: &str, want: &str| {
            let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", av, false, &a, &Close::fix());
            assert!(r["refused"].as_array().unwrap().iter().any(|x| x.as_str().unwrap_or("").starts_with(want)), "{} {}", want, r);
        };
        refuse(acc_ok(), "", "no_independent_acceptance:verdict=none");
        refuse(Acceptance { audited_by: "static_anti_tautology_gate".into(), ..acc_ok() }, "PASS", "no_independent_acceptance:audited_by");
        refuse(Acceptance { audited_by: "cross_vendor_local:phi-4".into(), ..acc_ok() }, "PASS", "no_independent_acceptance:audited_by");
        refuse(Acceptance { audited_by: "cross_vendor:codex".into(), builder_runner: "Codex".into(), ..acc_ok() }, "PASS", "no_independent_acceptance:judge_is_builder");
        refuse(Acceptance { builder_runner: "".into(), ..acc_ok() }, "PASS", "no_independent_acceptance:builder_unknown");
        refuse(Acceptance { evidence_sha256: "".into(), ..acc_ok() }, "PASS", "no_independent_acceptance:no_evidence");
        assert!(receipt_admits_done(Some(&ok), &landed).is_ok());
        let mut copied = ok.clone();
        copied["item_id"] = json!("T-OTHER");
        assert_eq!(receipt_admits_done(Some(&copied), &landed), Err("done_receipt_signature_invalid".to_string()));
        assert!(receipt_admits_done(Some(&ok), &unrelated).is_err());

        let r = verify_done(&repo, "T-GH-14", "#14", &unrelated, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert_eq!(r["ok"], json!(false));
        let r = verify_done(&repo, "T-9", "", &unpushed, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert!(r["refused"].as_array().unwrap().iter().any(|x| x == "not_on_origin_main"), "{}", r);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "T-9 empty landing"]);
        let empty = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let r = verify_done(&repo, "T-9", "", &empty, "PASS", "PASS", true, &acc_ok(), &Close::fix());
        assert!(r["refused"].as_array().unwrap().iter().any(|x| x == "empty_commit"), "{}", r);
        let r = verify_done(&repo, "T-9", "#21", &landed, "BLOCK", "PASS", false, &acc_ok(), &Close::fix());
        assert_eq!(r["ok"], json!(false));
        let r = verify_done(&repo, "T-9", "#21", "0123456789abcdef0123456789abcdef01234567", "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert!(r["refused"].as_array().unwrap().iter().any(|x| x == "commit_not_found"), "{}", r);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", red);
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix())["ok"], json!(false));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", pending);
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix());
        assert!(r["unmeasurable"].as_array().unwrap().iter().any(|x| x == "ci_pending:windows"), "{}", r);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":["acceptance"],"commit":{},"pr_head":{}}"#);
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix())["ok"], json!(false));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix())["ok"], json!(false));
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &Close::fix())["ok"], json!(true));
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &Close::fix())["ok"], json!(false));
        assert_eq!(verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &Close::fix())["ok"], json!(true));

        let led = base.join("observations.jsonl");
        let feature = |p: Option<&Path>| Close { kind: "feature".into(), condition_id: "OC-X".into(), observations: p.map(Path::to_path_buf), ..Default::default() };
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().map(|a| a.iter().any(|x| x == want)).unwrap_or(false);
        // a row without a kind is a feature; without a ledger the clause is unmeasurable, never "no observation"
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &Close::default());
        assert_eq!((r["ok"].as_bool(), r["kind"].as_str()), (Some(false), Some("feature")), "{}", r);
        assert!(has(&r, "unmeasurable", "observations_ledger_not_given"), "{}", r);
        // a ledger with 0 rows is a measured absence: refused
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "refused", "dogfood_observation_missing"), "{}", r);
        let dog = |id: &str, ok: bool, landing: &str| {
            json!({"id": id, "kind": "dogfood", "condition_id": "OC-X", "as_expected": ok, "operator": "muse:phi-4",
                   "scenario_sha256": "ab", "evidence": ["probe.log"], "landed_commit": landing}).to_string()
        };
        // positive: the operator saw it work on this landing
        fs::write(&led, format!("{}\n", dog("OB-1", true, &landed))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["dogfood"], json!({"state": "as_expected", "observation_id": "OB-1", "operator": "muse:phi-4", "audited": false}));
        assert!(receipt_admits_done(Some(&r), &landed).is_ok());
        let aud = |id: &str, agrees: Value| json!({"id": id, "kind": "audit", "observation_id": "OB-1", "agrees": agrees}).to_string();
        for agrees in [json!(false), Value::Null] {
            fs::write(&led, format!("{}\n{}\n", dog("OB-1", true, &landed), aud("OB-off", agrees))).unwrap();
            let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
            assert_eq!((r["ok"].as_bool(), r["dogfood"]["state"].as_str()), (Some(true), Some("as_expected")), "{}", r);
            assert!(!has(&r, "refused", "dogfood_audit_disagreed") && !has(&r, "unmeasurable", "dogfood_audit_unresolved"), "{}", r);
        }
        // enabled (INCIERGE_DOGFOOD_AUDIT=1): a sampled audit that disagrees reopens it; a later audit that agrees closes it
        let _audit_on = audit_on();
        fs::write(&led, format!("{}\n{}\n", dog("OB-1", true, &landed), aud("OB-a1", json!(false)))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "refused", "dogfood_audit_disagreed"), "{}", r);
        fs::write(&led, format!("{}\n{}\n{}\n", dog("OB-1", true, &landed), aud("OB-a1", json!(false)), aud("OB-a2", json!(true)))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert_eq!((r["ok"].as_bool(), r["dogfood"]["audited"].as_bool()), (Some(true), Some(true)), "{}", r);
        // an audit without a verdict is unmeasurable, not agreement
        fs::write(&led, format!("{}\n{}\n", dog("OB-1", true, &landed), aud("OB-a3", Value::Null))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "unmeasurable", "dogfood_audit_unresolved"), "{}", r);
        fs::write(&led, format!("{}\n{}\n", dog("OB-1", true, &landed), dog("OB-2", false, &landed))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "refused", "dogfood_not_as_expected"), "{}", r);
        // a verdict on another landing of the condition is stale (true or false): observe again
        fs::write(&led, format!("{}\n", dog("OB-3", true, &unrelated))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "refused", "dogfood_observation_stale"), "{}", r);
        fs::write(&led, format!("{}\n", json!({"id": "OB-4", "kind": "dogfood", "condition_id": "OC-X", "as_expected": true,
                                               "operator": "muse", "scenario_sha256": "ab", "evidence": [],
                                               "landed_commit": landed}))).unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "refused", "dogfood_observation_incomplete:evidence"), "{}", r);
        // a malformed ledger is unmeasurable (never read as 0 rows); a fix never reads the ledger at all
        fs::write(&led, "{not json\n").unwrap();
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &feature(Some(&led)));
        assert!(has(&r, "unmeasurable", "observations_unreadable:line 1"), "{}", r);
        let r = verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), &Close::fix());
        assert_eq!((r["ok"].as_bool(), r["kind"].as_str()), (Some(true), Some("fix")), "{}", r);
        assert_eq!(r["dogfood"], json!({"state": "not_required"}));
        // Close::from_row: the worker's receipt row names the kind and the condition; the ledger is the lane's
        let row = json!({"id": "OC-X", "condition_kind": "feature", "condition_id": "OC-X"});
        let c = Close::from_row(&row, &base.join("data").join("tasks.jsonl"));
        assert_eq!((c.kind.as_str(), c.condition_id.as_str()), ("feature", "OC-X"));
        assert_eq!(c.observations, Some(base.join("data").join("observations.jsonl")));
        // a task row that is not a condition (no condition_id, no condition_kind) closes by the landing clauses;
        // a condition row without a kind is a feature (the stricter clause); an explicit fix is a fix
        assert!(Close::from_row(&json!({"id": "T-1"}), &led).is_fix());
        assert!(!Close::from_row(&json!({"id": "OC-Y", "condition_id": "OC-Y"}), &led).is_fix());
        assert!(Close::from_row(&json!({"id": "T-1", "condition_kind": "fix"}), &led).is_fix());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d5523_the_results_of_a_scenario_are_gathered_once_and_each_ledger_is_parsed_once() {
        let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let obs: Vec<Value> = vec![
            json!({"id": "1", "kind": "evaluation", "scenario_id": "SC-1", "scenario_version": "v1", "n": 1}),
            json!({"id": "2", "kind": "evaluation", "scenario_id": "SC-2", "scenario_version": "v1", "n": 2}),
            json!({"id": "3", "kind": "evaluation", "scenario_id": " SC-1 ", "scenario_version": "v1 ", "n": 3}),
            json!({"id": "4", "kind": "evaluation", "scenario_id": "SC-1", "scenario_version": "v2", "n": 4}),
            json!({"id": "5", "kind": "dogfood", "condition_id": "OC-1", "n": 5}),
            json!({"id": "6", "kind": "evaluation", "scenario_id": "SC-1", "n": 6}),
            json!({"id": "7", "kind": "evaluation", "scenario_id": "SC-1", "scenario_version": "v1", "n": 7}),
            json!({"id": "8", "kind": "plan_review", "scenario_version": "v1", "n": 8}),
            json!({"id": "9", "kind": "evaluation", "scenario_id": 12, "scenario_version": "v1", "n": 9}),
        ];
        let by = rows_by_scenario(&obs);
        for (sid, ver) in [("SC-1", "v1"), ("SC-2", "v1"), ("SC-1", "v2"), ("SC-1", ""), ("", "v1"), ("", ""), ("SC-9", "v1"),
                           ("SC-2", "v2")] {
            let want: Vec<&Value> = obs.iter().filter(|r| s(r, "scenario_id") == sid && s(r, "scenario_version") == ver).collect();
            let got: Vec<&Value> = by.get(&(sid.to_string(), ver.to_string())).cloned().unwrap_or_default();
            assert_eq!(got.len(), want.len(), "({:?}, {:?})", sid, ver);
            assert!(got.iter().zip(want.iter()).all(|(a, b)| std::ptr::eq(*a, *b)), "the same rows in file order ({:?}, {:?})", sid, ver);
        }
        assert_eq!(by[&("SC-1".to_string(), "v1".to_string())].iter().map(|r| r["n"].as_i64().unwrap()).collect::<Vec<_>>(), vec![1, 3, 7]);
        assert_eq!(by.values().map(|v| v.len()).sum::<usize>(), obs.len(), "every row is under exactly one key");

        // each ledger is parsed once for one state of the file, whoever asks
        let d = std::env::temp_dir().join(format!("done_gate_rows_once_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let (plans, led) = (d.join("evaluation_plans.jsonl"), d.join("observations.jsonl"));
        let plan = |cid: &str| {
            json!({"id": format!("EP-{}", cid), "condition_id": cid, "commit": "abc1234def", "base": "0000000aaa", "binding": true,
                   "required": [{"scenario_id": "SC-1", "version": "v1"}, {"scenario_id": "SC-2", "version": "v1"}]}).to_string()
        };
        let res = |sid: &str, ok: bool| {
            json!({"id": format!("OB-{}-{}", sid, ok), "kind": "evaluation", "scenario_id": sid, "scenario_version": "v1",
                   "observed_commit": "abc1234def", "as_expected": ok, "state": "ok"}).to_string()
        };
        let review = |pid: &str| json!({"id": format!("PR-{}", pid), "kind": "plan_review", "plan_id": pid, "verdict": "adequate"}).to_string();
        fs::write(&plans, format!("{}\n{}\n", plan("OC-1"), plan("OC-2"))).unwrap();
        fs::write(&led, format!("{}\n{}\n{}\n{}\n", res("SC-1", true), res("SC-2", true), review("EP-OC-1"), review("EP-OC-2"))).unwrap();
        let met = |cid: &str| Evaluation::Met { plan_id: format!("EP-{}", cid), scenarios: 2, excluded: 0 };
        assert_eq!(evaluation_state(Some(&plans), Some(&led), "OC-1", "abc1234def", None), Ok(met("OC-1")));
        assert_eq!(evaluation_state(Some(&plans), Some(&led), "OC-2", "abc1234", None), Ok(met("OC-2")));
        assert_eq!(evaluation_state(Some(&plans), Some(&led), "OC-3", "abc1234def", None), Ok(Evaluation::Missing));
        assert_eq!(plan_requires_operation(Some(&plans), "OC-1", "abc1234def"), Ok(true));
        assert_eq!(jsonl_parses(&plans, "evaluation_plans"), 1, "four questions, the plans parsed once");
        assert_eq!(jsonl_parses(&led, "observations"), 1, "two binding plans read, the observations parsed once");
        // a result appended by another process is read: SC-2 now fails on the commit as well as passes = interference
        let mut text = fs::read_to_string(&led).unwrap();
        let before = fs::metadata(&led).unwrap().modified().unwrap();
        text.push_str(&format!("{}\n", res("SC-2", false)));
        fs::write(&led, &text).unwrap();
        fs::File::options().write(true).open(&led).unwrap().set_modified(before).unwrap();   // a coarse clock: the length decides
        let mut waiting = std::collections::BTreeMap::new();
        waiting.insert("interference".to_string(), 1usize);
        assert_eq!(evaluation_state(Some(&plans), Some(&led), "OC-1", "abc1234def", None),
                   Ok(Evaluation::Pending { plan_id: "EP-OC-1".into(), waiting, gaps: 0 }));
        assert_eq!(jsonl_parses(&led, "observations"), 2);
        assert_eq!(jsonl_parses(&plans, "evaluation_plans"), 1, "the plans did not change");
        // the same length with another content and a later time is another state
        let flipped = text.replace("OB-SC-2-false", "OB-SC-2-FALSE");
        assert_eq!(flipped.len(), text.len());
        fs::write(&led, &flipped).unwrap();
        fs::File::options().write(true).open(&led).unwrap().set_modified(before + std::time::Duration::from_secs(5)).unwrap();
        assert!(evaluation_state(Some(&plans), Some(&led), "OC-1", "abc1234def", None).is_ok());
        assert_eq!(jsonl_parses(&led, "observations"), 3);
        fs::write(&plans, format!("{}\nnot json\n", plan("OC-1"))).unwrap();
        let n = jsonl_parses(&plans, "evaluation_plans");
        for _ in 0..3 {
            assert_eq!(evaluation_state(Some(&plans), Some(&led), "OC-1", "abc1234def", None), Err("evaluation_plans_unreadable:line 2".to_string()));
            assert_eq!(plan_requires_operation(Some(&plans), "OC-1", "abc1234def"), Err("evaluation_plans_unreadable:line 2".to_string()));
        }
        assert_eq!(jsonl_parses(&plans, "evaluation_plans"), n + 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d5519_the_ledger_is_parsed_once_per_state_of_the_file() {
        let d = std::env::temp_dir().join(format!("done_gate_obs_index_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let led = d.join("observations.jsonl");
        let obs = |id: &str, cid: &str, ok: bool| {
            json!({"id": id, "kind": "dogfood", "condition_id": cid, "as_expected": ok, "operator": "muse:phi-4",
                   "scenario_sha256": "ab", "evidence": ["e/1.log"], "landed_commit": "abc123"}).to_string()
        };
        let other = json!({"id": "OB-x", "kind": "evaluation", "condition_id": "OC-1"}).to_string();
        fs::write(&led, format!("{}\n{}\n{}\n", obs("OB-a", "OC-1", true), other, obs("OB-b", "OC-2", false))).unwrap();
        assert_eq!(observation_parses(&led), 0);
        let a = Dogfood::AsExpected { observation_id: "OB-a".into(), operator: "muse:phi-4".into(), audited: false };
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(a.clone()));
        assert_eq!(dogfood_state(Some(&led), "OC-2", None, None), Ok(Dogfood::NotAsExpected { observation_id: "OB-b".into() }));
        assert_eq!(dogfood_state(Some(&led), "OC-3", None, None), Ok(Dogfood::Missing));
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(a.clone()));
        assert_eq!(observation_parses(&led), 1, "four conditions, one parse");
        // a row appended (another process writes the ledger) is read: the file's state changed
        let mut text = fs::read_to_string(&led).unwrap();
        let first_mtime = fs::metadata(&led).unwrap().modified().unwrap();
        text.push_str(&format!("{}\n", obs("OB-c", "OC-3", true)));
        fs::write(&led, &text).unwrap();
        // … even when its modification time reads the same (a coarse clock): the length is part of the state
        fs::File::options().write(true).open(&led).unwrap().set_modified(first_mtime).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-3", None, None),
                   Ok(Dogfood::AsExpected { observation_id: "OB-c".into(), operator: "muse:phi-4".into(), audited: false }));
        assert_eq!(observation_parses(&led), 2);
        // the same length with another content and a later modification time is another state
        let flipped = text.replace("\"as_expected\":true,\"condition_id\":\"OC-3\"", "\"as_expected\":null,\"condition_id\":\"OC-3\"");
        assert_eq!(flipped.len(), text.len());
        assert_ne!(flipped, text);
        let before = fs::metadata(&led).unwrap().modified().unwrap();
        fs::write(&led, &flipped).unwrap();
        fs::File::options().write(true).open(&led).unwrap()
            .set_modified(before + std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-3", None, None), Ok(Dogfood::NotAsExpected { observation_id: "OB-c".into() }));
        assert_eq!(observation_parses(&led), 3);
        // a row of another kind written later under an operator row's id replaces it (nothing to read for the id)
        fs::write(&led, format!("{}\n{}\n", obs("OB-a", "OC-1", true),
                                json!({"id": "OB-a", "kind": "evaluation", "condition_id": "OC-1"}))).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::Missing));
        fs::write(&led, format!("{}\nnot json at all\n", obs("OB-a", "OC-1", true))).unwrap();
        let n = observation_parses(&led);
        for _ in 0..3 {
            assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Err("observations_unreadable:line 2".to_string()));
        }
        assert_eq!(observation_parses(&led), n + 1);
        // an audit row is still found for its observation
        let audit = json!({"id": "AU-1", "kind": "audit", "observation_id": "OB-a", "agrees": false}).to_string();
        fs::write(&led, format!("{}\n{}\n", obs("OB-a", "OC-1", true), audit)).unwrap();
        // the audit is off by default: its row is not read as a disagreement
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None),
                   Ok(Dogfood::AsExpected { observation_id: "OB-a".into(), operator: "muse:phi-4".into(), audited: false }));
        let _audit_on = audit_on();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None),
                   Ok(Dogfood::AuditDisagreed { observation_id: "OB-a".into(), audit_id: "AU-1".into() }));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d4620_dogfood_state_reads_the_ledger_and_never_reads_unreadable_as_missing() {
        let d = std::env::temp_dir().join(format!("done_gate_dogfood_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let led = d.join("observations.jsonl");
        assert_eq!(dogfood_state(None, "OC-1", None, None), Err("observations_ledger_not_given".to_string()));
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::Missing)); // no file: 0 rows
        assert!(dogfood_state(Some(&led), " ", None, None).is_err());
        let obs = |id: &str, cid: &str, ok: bool| {
            json!({"id": id, "kind": "dogfood", "condition_id": cid, "as_expected": ok, "operator": "muse:phi-4",
                   "scenario_sha256": "ab", "evidence": ["e/1.log"], "landed_commit": "abc123"}).to_string()
        };
        fs::write(&led, format!("{}\n", obs("OB-a", "OC-2", true))).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::Missing));
        fs::write(&led, format!("{}\n{}\n", obs("OB-a", "OC-2", true), obs("OB-b", "OC-1", true))).unwrap();
        let ok = Dogfood::AsExpected { observation_id: "OB-b".into(), operator: "muse:phi-4".into(), audited: false };
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(ok.clone()));
        assert_eq!(dogfood_state(Some(&led), "OC-1", Some("abc123def"), None), Ok(ok)); // prefix-matched landing
        assert_eq!(dogfood_state(Some(&led), "OC-1", Some("fff999"), None),
                   Ok(Dogfood::Stale { observation_id: "OB-b".into(), observed_landing: "abc123".into() }));
        // the latest row for the same id replaces the earlier one in place (the Python ledger's rule)
        let flipped = obs("OB-b", "OC-1", false);
        fs::write(&led, format!("{}\n{}\n{}\n", obs("OB-a", "OC-2", true), obs("OB-b", "OC-1", true), flipped)).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::NotAsExpected { observation_id: "OB-b".into() }));
        let unmeasured = json!({"id": "OB-c", "kind": "dogfood", "condition_id": "OC-1", "as_expected": null,
                                "state": "unmeasurable", "operator": "muse:muse-glimmer-30b", "evidence": []}).to_string();
        fs::write(&led, format!("{}\n{}\n", obs("OB-b", "OC-1", true), unmeasured)).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::Unmeasured { observation_id: "OB-c".into() }));
        // control: a null verdict without the unmeasurable state stays a negative reading (never read as as_expected)
        let null_only = json!({"id": "OB-d", "kind": "dogfood", "condition_id": "OC-1", "as_expected": null}).to_string();
        fs::write(&led, format!("{}\n", null_only)).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Ok(Dogfood::NotAsExpected { observation_id: "OB-d".into() }));
        // a line that is not JSON, or a row without an id, is unmeasurable
        fs::write(&led, format!("{}\n# comment\n\n{{\"kind\": \"dogfood\"}}\n", obs("OB-b", "OC-1", true))).unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Err("observations_unreadable:line 4 without id".to_string()));
        fs::write(&led, "nope\n").unwrap();
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), Err("observations_unreadable:line 1".to_string()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn d4942_dogfood_verdict_is_evidence_only_for_the_version_it_ran() {
        let base = std::env::temp_dir().join(format!("done_gate_provenance_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "OC-1 lands");
        let landing = head(&repo);
        commit_change(&repo, "a later change");
        let later = head(&repo);
        sh(&repo, &["checkout", "-q", "-b", "side", &format!("{}^", landing)]);
        sh(&repo, &["cherry-pick", "-x", &landing]);
        let rewritten = head(&repo);
        sh(&repo, &["checkout", "-q", "main"]);
        assert_ne!(rewritten, landing);
        let led = base.join("observations.jsonl");
        let row = |extra: Value| {
            let mut v = json!({"id": "OB-1", "kind": "dogfood", "condition_id": "OC-1", "as_expected": true,
                               "operator": "muse:m", "scenario_sha256": "ab", "evidence": ["e/1.log"]});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            fs::write(&led, format!("{}\n", v)).unwrap();
        };
        let ok = Ok(Dogfood::AsExpected { observation_id: "OB-1".into(), operator: "muse:m".into(), audited: false });
        let state = |c: &str, r: Option<&Path>| dogfood_state(Some(&led), "OC-1", Some(c), r);
        // positive: the operator ran a tree that holds the landing
        row(json!({"observed_commit": later}));
        assert_eq!(state(&landing, Some(&repo)), ok);
        row(json!({"observed_commit": landing}));
        assert_eq!(state(&landing, Some(&repo)), ok);
        // positive: the tree holds the same patch under a rewritten sha
        row(json!({"observed_commit": rewritten}));
        assert_eq!(state(&landing, Some(&repo)), ok);
        row(json!({}));
        assert_eq!(state(&landing, Some(&repo)), Ok(Dogfood::Stale { observation_id: "OB-1".into(), observed_landing: "".into() }));
        row(json!({"landed_commit": "", "observed_commit": ""}));
        assert_eq!(state(&landing, Some(&repo)), Ok(Dogfood::Stale { observation_id: "OB-1".into(), observed_landing: "".into() }));
        // negative: the operator ran a tree from before the landing being closed
        row(json!({"observed_commit": landing}));
        assert_eq!(state(&later, Some(&repo)), Ok(Dogfood::Stale { observation_id: "OB-1".into(), observed_landing: landing.clone() }));
        // negative: a tree the repo does not know is unmeasurable, never a pass
        row(json!({"observed_commit": "0123456789abcdef0123456789abcdef01234567"}));
        assert_eq!(state(&landing, Some(&repo)), Err("dogfood_provenance_unmeasurable:OB-1".to_string()));
        // negative: a row naming its tree with no repo to read it is unmeasurable
        row(json!({"observed_commit": later}));
        assert_eq!(state(&landing, None), Err("dogfood_provenance_unmeasurable:OB-1:no_repo".to_string()));
        // the diff (no landing) keeps its reading: provenance is the Done gate's clause
        row(json!({}));
        assert_eq!(dogfood_state(Some(&led), "OC-1", None, None), ok);
        // the stale reading reaches the receipt as a refusal, not a pass
        let close = Close { kind: "feature".into(), condition_id: "OC-1".into(), observations: Some(led.clone()), ..Default::default() };
        let r = verify_done(&repo, "OC-1", "", &landing, "PASS", "PASS", true, &Acceptance::default(), &close);
        assert!(r["refused"].as_array().unwrap().iter().any(|x| x == "dogfood_observation_stale"), "{}", r);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn structural_only_separates_unmeasured_acceptance_from_measured_refusals() {
        assert!(structural_only(&json!({"refused": ["no_independent_acceptance:audited_by=phi-4-reasoning-plus"], "unmeasurable": []})));
        assert!(structural_only(&json!({"refused": ["no_independent_acceptance:verdict=none"]})));
        // measured: CI red / BLOCK / not landed / no commit — and anything unmeasurable
        assert!(!structural_only(&json!({"refused": ["no_independent_acceptance:audited_by=", "ci_not_green"], "unmeasurable": []})));
        assert!(!structural_only(&json!({"refused": ["audit_verdict=BLOCK", "no_independent_acceptance:verdict=BLOCK"], "unmeasurable": []})));
        assert!(!structural_only(&json!({"refused": ["no_commit_sha"], "unmeasurable": []})));
        assert!(!structural_only(&json!({"refused": ["no_independent_acceptance:no_evidence"], "unmeasurable": ["no_origin_main"]})));
        // nothing refused = nothing to route (not structural)
        assert!(!structural_only(&json!({"refused": [], "unmeasurable": []})));
        assert!(!structural_only(&json!({})));
    }

    #[test]
    fn commit_naming_task_reads_newest_first_and_a_revert_is_not_a_landing() {
        let log = vec![
            ("c3".repeat(20), "Revert \"fix(T-R): lands\"\n\nThis reverts commit …".to_string()),
            ("c2".repeat(20), "fix(T-R): lands".to_string()),
            ("c1".repeat(20), "feat: T-N lands (#5)".to_string()),
            ("c0".repeat(20), "chore: T-N0 is a different task".to_string()),
        ];
        assert_eq!(commit_naming_task(&log, "T-N", ""), CommitSearch::Found("c1".repeat(20)));
        assert_eq!(commit_naming_task(&log, "T-GH-5", ""), CommitSearch::Found("c1".repeat(20))); // #5
        assert_eq!(commit_naming_task(&log, "T-R", ""), CommitSearch::Reverted("c3".repeat(20)));
        assert_eq!(commit_naming_task(&log, "T-Z", ""), CommitSearch::NotFound);
        assert_eq!(commit_naming_task(&log, "", ""), CommitSearch::NotFound);
    }

    #[test]
    fn backlog_structural_refusals_are_routed_and_measured_ones_stay() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_backlog_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _state_guard = set_test_reconcile_state_dir(base.join("state"));
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "fix(T-P): lands, phi-audited");
        let p = head(&repo);
        commit_change(&repo, "feat: T-N lands without a sha on its row");
        let n = head(&repo);
        commit_change(&repo, "fix(T-R): lands");
        sh(&repo, &["revert", "--no-edit", "HEAD"]);
        commit_change(&repo, "fix(T-C): lands, cross-vendor audited, CI red");
        let c = head(&repo);
        commit_change(&repo, "fix(T-X): lands, cross-vendor audited");
        let x = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let tasks = base.join("tasks.jsonl");
        let held = |id: &str, sha: &str, extra: Value| {
            let mut row = json!({"id": id, "sprint_id": "S0", "title": id, "status": "Todo",
                                 "lifecycle_stage": "awaiting_done_receipt", "local_verify_passed": true,
                                 "landed_commit_sha": sha, "commit_sha": sha, "audit_verdict": "PASS"});
            for (k, v) in extra.as_object().unwrap() {
                row[k] = v.clone();
            }
            row
        };
        let xv = |j: &str| json!({"audited_by": format!("cross_vendor:{}", j), "audit_builder_runner": "claude",
                                  "audit_evidence_sha256": "a".repeat(64)});
        let rows = vec![
            held("T-P", &p, json!({"audited_by": "phi-4-reasoning-plus"})),
            held("T-N", "", json!({"audited_by": "static_anti_tautology_gate"})),
            held("T-Z", "", json!({"audited_by": ""})),
            held("T-R", "", json!({"audited_by": ""})),
            held("T-C", &c, xv("codex")),
            held("T-X", &x, xv("agy")),
            // control: not held, never touched
            json!({"id": "T-Q", "sprint_id": "S0", "title": "q", "status": "Todo", "lifecycle_stage": "build", "audited_by": "phi-4-reasoning-plus"}),
        ];
        fs::write(&tasks, rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("\n") + "\n").unwrap();

        // backtest reads the ledger alone (no gh), and an unreadable ledger is not an empty backlog
        let bt = backlog_backtest(Some(&repo), &tasks);
        assert_eq!(bt["ok"], json!(true), "{}", bt);
        assert_eq!(bt["backlog"], json!(6));
        assert_eq!(bt["counts"]["route_to_intake"], json!(1), "{}", bt);     // T-P (row fields: phi)
        assert_eq!(bt["counts"]["attach_commit"], json!(1));                 // T-N
        assert_eq!(bt["counts"]["no_commit_on_main"], json!(1));             // T-Z
        assert_eq!(bt["counts"]["landing_reverted"], json!(1));              // T-R
        assert_eq!(bt["counts"]["needs_verify"], json!(2));                  // T-C / T-X: nothing structural, CI not read here
        let none = backlog_backtest(Some(&repo), &base.join("missing.jsonl"));
        assert_eq!((none["ok"].clone(), none["unmeasurable"].clone()), (json!(false), json!("tasks_file_unreadable")));
        assert_eq!(backlog_backtest(None, &tasks)["counts"]["needs_commit_search"], json!(3));

        // CI red for every sha the fixture sees: T-C and T-X are measured refusals and stay held
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":["ci"],"commit":{"ci":"failure"}}"#);
        let dry = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", false, 50);
        assert_eq!(dry["routed_to_intake"], json!(["T-P", "T-N"]), "{}", dry);
        assert_eq!(dry["commit_attached"], json!(["T-N"]), "{}", dry);
        assert_eq!(dry["demoted_no_commit"], json!(["T-Z", "T-R"]), "{}", dry);
        assert_eq!(dry["promoted_to_done"], json!([]));
        assert_eq!(fs::read_to_string(&tasks).unwrap().lines().count(), 7, "dry-run writes nothing");

        let r = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["routed_to_intake"], json!(["T-P", "T-N"]), "{}", r);
        assert_eq!(r["still_held"], json!(2), "{}", r);
        let latest = crate::gate::read_latest_jsonl(&tasks);
        let get = |id: &str| latest.iter().find(|t| t["id"] == json!(id)).cloned().unwrap();
        // positive: the phi-audited row is back in the loop through the intake path, its landing kept
        let tp = get("T-P");
        assert_eq!((tp["status"].clone(), tp["lifecycle_stage"].clone()), (json!("Todo"), json!("intake")));
        assert_eq!(tp["intake_class_proposed"], json!("ALREADY_SATISFIED"));
        assert_eq!(tp["landed_commit_sha"], json!(p));
        assert_eq!(tp["done_backlog_reason"], json!("no_cross_vendor_acceptance"));
        // positive: the no-commit row got its origin/main commit attached, then was routed for its audit
        let tn = get("T-N");
        assert_eq!(tn["landed_commit_sha"], json!(n));
        assert_eq!(tn["lifecycle_stage"], json!("intake"));
        // no commit on origin/main / only a revert: out of the backlog with the reason
        assert_eq!((get("T-Z")["lifecycle_stage"].clone(), get("T-Z")["done_backlog_reason"].clone()), (json!("build"), json!("no_commit_on_main")));
        assert_eq!(get("T-R")["done_backlog_reason"], json!("landing_reverted"));
        // negative: measured refusals stay held, untouched by the routing
        let tc = get("T-C");
        assert_eq!(tc["lifecycle_stage"], json!("awaiting_done_receipt"));
        assert_eq!(tc["done_refused"]["refused"], json!(["ci_not_green"]));
        assert!(tc.get("intake_class_proposed").is_none());
        assert_eq!(get("T-X")["lifecycle_stage"], json!("awaiting_done_receipt"));
        assert_eq!(get("T-Q")["lifecycle_stage"], json!("build"));
        // the cross-vendor rows are promoted once their measured reason clears — never routed to intake
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let r2 = reconcile(&repo, &tasks, "2026-11-03T00:00:00Z", true, 50);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        assert_eq!(r2["promoted_to_done"], json!(["T-C", "T-X"]), "{}", r2);
        assert_eq!(r2["routed_to_intake"], json!([]));
        let latest = crate::gate::read_latest_jsonl(&tasks);
        assert_eq!(latest.iter().find(|t| t["id"] == json!("T-X")).unwrap()["status"], json!("Done"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d5009_a_binding_plan_must_be_met_on_the_commit_being_closed() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_gate_d5009_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        let data = base.join("data");
        fs::create_dir_all(&data).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        sh(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        commit_change(&repo, "fix: T-9 lands (#21)");
        let landed = head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":["acceptance"],"commit":{"acceptance":"success"}}"#);
        let (plans, obs) = (data.join("evaluation_plans.jsonl"), data.join("observations.jsonl"));
        let close = |open: bool| Close {
            kind: "fix".into(),
            condition_id: "OC-9".into(),
            observations: Some(obs.clone()),
            plans: Some(plans.clone()),
            open,
            ..Default::default()
        };
        let run = |open: bool| verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", false, &acc_ok(), &close(open));
        let parent = {
            let o = Command::new("git").arg("-C").arg(&repo).args(["rev-parse", &format!("{}^1", landed)]).output().unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        commit_change(&repo, "later work on top of the landing");
        let later = head(&repo);
        let plan_with = |binding: bool, gaps: usize, commit: &str, sc2: Value| {
            json!({"id": format!("EP-{}{}", binding, gaps), "condition_id": "OC-9", "commit": commit, "base": parent,
                   "binding": binding, "operation_check": {"required": false},
                   "required": [{"scenario_id": "SC-1", "version": "v1"}, sc2],
                   "gaps": (0..gaps).map(|i| json!({"kind": "permission", "why": format!("gap {}", i)})).collect::<Vec<_>>()})
            .to_string()
        };
        let plan = |binding: bool, gaps: usize, commit: &str| {
            plan_with(binding, gaps, commit, json!({"scenario_id": "SC-2", "version": "v1"}))
        };
        let res = |sid: &str, ver: &str, commit: &str, verdict: Value, state: &str| {
            json!({"id": format!("OBS-{}-{}-{}-{}-{}", sid, ver, &commit[..6], verdict, state), "kind": "evaluation",
                   "scenario_id": sid, "scenario_version": ver, "observed_commit": commit, "as_expected": verdict,
                   "state": state})
            .to_string()
        };
        let write = |p: &Path, lines: &[String]| fs::write(p, lines.iter().map(|l| format!("{}\n", l)).collect::<String>()).unwrap();
        let reviewed_plan = |v: &str| json!({"id": format!("PR-{}", v), "kind": "plan_review", "plan_id": "EP-true0",
                                             "verdict": v}).to_string();
        let wobs = |lines: &[String]| {
            let mut all = lines.to_vec();
            all.push(reviewed_plan("adequate"));
            write(&obs, &all)
        };
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().unwrap().iter().any(|x| x.as_str().unwrap_or("").starts_with(want));

        // a task row: the plans ledger is the lane's, next to its tasks; only a Done row is not open
        let tasks = data.join("tasks.jsonl");
        let todo = Close::from_row(&json!({"id": "OC-9", "condition_id": "OC-9", "condition_kind": "fix", "status": "Todo"}), &tasks);
        assert!(todo.open && todo.plans == Some(plans.clone()) && todo.observations == Some(obs.clone()));
        assert!(!Close::from_row(&json!({"id": "OC-9", "condition_id": "OC-9", "status": "Done"}), &tasks).open);
        // the lane keeps no plans: the clause does not apply
        let r = run(true);
        assert_eq!((r["ok"].clone(), r["evaluation"]["state"].clone()), (json!(true), json!("not_declared")), "{}", r);
        // it keeps plans but none for this landing: an open row waits; a Done row is not demoted for lacking one
        write(&plans, &[json!({"id": "EP-x", "condition_id": "OC-other", "commit": landed, "binding": true}).to_string()]);
        let r = run(true);
        assert!(r["ok"] == json!(false) && has(&r, "unmeasurable", "evaluation_plan_missing"), "{}", r);
        assert_eq!(run(false)["ok"], json!(true));
        // a plan the rules do not bind: shown, not required
        write(&plans, &[plan(false, 0, &landed)]);
        let r = run(true);
        assert_eq!((r["ok"].clone(), r["evaluation"]["state"].clone()), (json!(true), json!("not_binding")), "{}", r);
        // binding, nothing run yet: waits (unmeasurable), not a refusal
        write(&plans, &[plan(true, 0, &landed)]);
        let r = run(true);
        assert!(has(&r, "unmeasurable", "evaluation_plan_pending:not_run=2") && r["refused"] == json!([]), "{}", r);
        // another commit's pass and an older version's pass are not this landing's
        let other = "0123456789abcdef0123456789abcdef01234567";
        let mut rows = vec![res("SC-1", "v1", &landed, json!(true), "ok"), res("SC-2", "v1", other, json!(true), "ok"),
                            res("SC-2", "v0", &landed, json!(true), "ok")];
        wobs(&rows);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:not_run=1"));
        // the required version passing on the landing: met (a 12-char plan commit names the same landing)
        rows.push(res("SC-2", "v1", &landed, json!(true), "ok"));
        wobs(&rows);
        let r = run(true);
        assert_eq!((r["ok"].clone(), r["evaluation"]["state"].clone(), r["evaluation"]["scenarios"].clone()),
                   (json!(true), json!("met"), json!(2)), "{}", r);
        write(&obs, &rows);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:plan_review=1"));
        let mut inad = rows.clone();
        inad.push(reviewed_plan("adequate"));
        inad.push(reviewed_plan("inadequate"));
        write(&obs, &inad);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:plan_review=1"), "the last review decides");
        let mut other_review = rows.clone();
        other_review.push(json!({"id": "PR-x", "kind": "plan_review", "plan_id": "EP-other", "verdict": "adequate"}).to_string());
        write(&obs, &other_review);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:plan_review=1"), "another plan's review");
        wobs(&rows);
        let op_plan = json!({"id": "EP-true0", "condition_id": "OC-9", "commit": landed, "base": parent, "binding": true,
                             "operation_check": {"required": true},
                             "required": [{"scenario_id": "SC-1", "version": "v1"}, {"scenario_id": "SC-2", "version": "v1"}],
                             "gaps": []}).to_string();
        write(&plans, &[op_plan.clone()]);
        let r = run(true);
        assert!(r["ok"] == json!(false) && has(&r, "refused", "dogfood_observation_missing"), "{}", r);
        assert_eq!(r["dogfood"]["required_by"], json!("binding_plan"));
        let mut seen = rows.clone();
        seen.push(json!({"id": "OB-dog", "kind": "dogfood", "condition_id": "OC-9", "as_expected": true, "state": "ok",
                         "operator": "muse|m", "scenario_sha256": "s", "evidence": ["e"], "landed_commit": landed}).to_string());
        wobs(&seen);
        assert_eq!(run(true)["ok"], json!(true), "observed: the fix closes");
        let nb = op_plan.replace("\"binding\":true", "\"binding\":false");
        write(&plans, &[nb]);
        wobs(&rows);
        assert_eq!(run(true)["dogfood"]["state"], json!("not_required"), "a plan that does not bind adds nothing");
        write(&plans, &[plan(true, 0, &landed)]);
        write(&plans, &[plan(true, 0, &landed[..12])]);
        assert_eq!(run(true)["evaluation"]["state"], json!("met"));
        write(&plans, &[plan(true, 0, &landed)]);
        let sc1 = vec![res("SC-1", "v1", &landed, json!(true), "ok")];
        let mut failing = sc1.clone();
        failing.push(res("SC-2", "v1", &landed, json!(false), "ok"));
        wobs(&failing);
        let r = run(true);
        assert!(has(&r, "unmeasurable", "evaluation_plan_pending:base_control=1") && r["refused"] == json!([]), "{}", r);
        let with = |extra: &[String]| failing.iter().cloned().chain(extra.iter().cloned()).collect::<Vec<_>>();
        // passes on the base: the change's regression — a measured refusal
        wobs(&with(&[res("SC-2", "v1", &parent, json!(true), "ok")]));
        let r = run(true);
        assert!(r["ok"] == json!(false) && has(&r, "refused", "evaluation_scenario_failed:SC-2"), "{}", r);
        // ... unless a later commit that contains the landing passes it (fixed downstream); an unrelated commit does not
        wobs(&with(&[res("SC-2", "v1", &parent, json!(true), "ok"), res("SC-2", "v1", &later, json!(true), "ok")]));
        assert_eq!(run(true)["evaluation"]["state"], json!("met"));
        wobs(&with(&[res("SC-2", "v1", &parent, json!(true), "ok"), res("SC-2", "v1", other, json!(true), "ok")]));
        assert!(has(&run(true), "refused", "evaluation_scenario_failed:SC-2"));
        // red on the base too: the lane's red — waits when selected for what the change touches, excluded when the
        // scenario was selected only by widening
        wobs(&with(&[res("SC-2", "v1", &parent, json!(false), "ok")]));
        let r = run(true);
        assert!(has(&r, "unmeasurable", "evaluation_plan_pending:preexisting=1") && r["refused"] == json!([]), "{}", r);
        write(&plans, &[plan_with(true, 0, &landed, json!({"scenario_id": "SC-2", "version": "v1", "selected_by": ["unknown"]}))]);
        let r = run(true);
        assert_eq!((r["ok"].clone(), r["evaluation"]["excluded_preexisting"].clone()), (json!(true), json!(1)), "{}", r);
        write(&plans, &[plan_with(true, 0, &landed, json!({"scenario_id": "SC-2", "version": "v1", "selected_by": ["unknown", "capability"]}))]);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:preexisting=1"), "also selected for a capability");
        write(&plans, &[plan(true, 0, &landed)]);
        // a pass and a fail of one version on one commit: interference, never the change's
        wobs(&with(&[res("SC-2", "v1", &landed, json!(true), "ok"), res("SC-2", "v1", &parent, json!(true), "ok")]));
        let r = run(true);
        assert!(has(&r, "unmeasurable", "evaluation_plan_pending:interference=1") && r["refused"] == json!([]), "{}", r);
        // the last result unmeasurable: environment; a pass marked unmeasurable is not a pass
        let mut env = sc1.clone();
        env.push(res("SC-2", "v1", &landed, Value::Null, "unmeasurable"));
        wobs(&env);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:environment=1"));
        let mut env2 = sc1.clone();
        env2.push(res("SC-2", "v1", &landed, json!(true), "unmeasurable"));
        wobs(&env2);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:environment=1"), "a pass marked unmeasurable is not a pass");
        let gap_row = |gap: Value| {
            let mut v: Value = serde_json::from_str(&res("SC-2", "v1", &landed, Value::Null, "unmeasurable")).unwrap();
            v["spec_gap"] = gap;
            v.to_string()
        };
        let mut sg = sc1.clone();
        sg.push(gap_row(json!(["security"])));
        wobs(&sg);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:spec=1"));
        sg.push(res("SC-2", "v1", &later, json!(true), "ok"));
        wobs(&sg);
        assert!(!has(&run(true), "unmeasurable", "evaluation_plan_pending:spec"), "a downstream pass counts");
        let mut sg0 = sc1.clone();
        sg0.push(gap_row(json!([])));
        wobs(&sg0);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:environment=1"), "no gap named: environment");
        // its own check changed in the commit: a pass waits for an approving independent review (the last verdict)
        let mut passing = sc1.clone();
        passing.push(res("SC-2", "v1", &landed, json!(true), "ok"));
        wobs(&passing);
        write(&plans, &[plan_with(true, 0, &landed, json!({"scenario_id": "SC-2", "version": "v1", "criteria_changed": true}))]);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:criteria=1"));
        let review = |v: &str, n: u8| json!({"id": format!("REV-{}", n), "kind": "criteria_review", "scenario_id": "SC-2",
                                              "commit": landed, "verdict": v}).to_string();
        let mut reviewed = passing.clone();
        reviewed.push(review("approve", 1));
        wobs(&reviewed);
        assert_eq!(run(true)["ok"], json!(true));
        reviewed.push(review("reject", 2));
        wobs(&reviewed);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:criteria=1"), "a later reject withdraws it");
        let mut passing_reviewed = passing.clone();
        passing_reviewed.push(json!({"id": "PR-g", "kind": "plan_review", "plan_id": "EP-true1", "verdict": "adequate"}).to_string());
        wobs(&passing_reviewed);
        // a gap (a required kind of evaluation no scenario carries) keeps it from Done even with every pass (and an
        // adequate review: the judge does not waive a gap the rules find)
        write(&plans, &[plan(true, 0, &landed), plan(true, 1, &landed)]);
        assert!(has(&run(true), "unmeasurable", "evaluation_plan_pending:gaps=1"));
        // the last plan for (condition, commit) is current
        write(&plans, &[plan(true, 1, &landed), plan(true, 0, &landed)]);
        assert_eq!(run(true)["ok"], json!(true));
        // an unreadable plan ledger is unmeasurable, never "no plan"
        write(&plans, &[plan(true, 0, &landed), "{not json".to_string()]);
        let r = run(false);
        assert!(r["ok"] == json!(false) && has(&r, "unmeasurable", "evaluation_plans_unreadable"), "{}", r);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&base);
    }


    fn commit_path(repo: &Path, rel: &str, msg: &str) -> String {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, format!("{} {}", msg, n)).unwrap();
        sh(repo, &["add", "-A"]);
        sh(repo, &["commit", "-q", "-m", msg]);
        head(repo)
    }

    struct UseSiteFixture {
        base: std::path::PathBuf,
        repo: std::path::PathBuf,
        before: String,
        landed: String,
        later: String,
        docs: String,
        reg: std::path::PathBuf,
        led: std::path::PathBuf,
    }

    fn use_site_fixture(tag: &str) -> UseSiteFixture {
        let base = std::env::temp_dir().join(format!("done_use_site_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        let before = commit_path(&repo, "ops/uploader/app.js", "init");
        let landed = commit_path(&repo, "ops/uploader/app.js", "feat: T-9 lands (#21)");
        let later = commit_path(&repo, "ops/uploader/b.js", "later work");
        let docs = commit_path(&repo, "docs/notes.md", "docs: T-10 notes (#22)");
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let reg = base.join("use_sites.json");
        let doc = json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "sales", "lane": "lane-x", "repo": "o/x", "kind": "web", "url": "https://sales.example", "paths": ["ops/uploader/"]},
            {"id": "www", "lane": "lane-y", "repo": "o/y", "kind": "web", "url": "https://www.example", "paths": ["index.html"]}
        ]});
        fs::write(&reg, doc.to_string()).unwrap();
        let led = base.join("observations.jsonl");
        UseSiteFixture { base, repo, before, landed, later, docs, reg, led }
    }

    fn deploy_row(id: &str, head: &str, conclusion: &str) -> String {
        json!({"id": id, "kind": "deployment", "site": "sales", "run_id": format!("run-{}", id), "head_sha": head,
               "conclusion": conclusion})
        .to_string()
    }

    fn check_row(id: &str, cid: &str, observed: &str, as_expected: Value) -> String {
        let state = if as_expected.is_null() { "unmeasurable" } else { "ok" };
        json!({"id": id, "kind": "use_site_check", "site": "sales", "condition_id": cid, "as_expected": as_expected,
               "state": state, "operator": "muse|m", "scenario_sha256": "ab", "evidence": ["steps.json"],
               "observed_commit": observed})
        .to_string()
    }

    const PHASE_SCRIPT: &str = "#!/bin/bash\nshared() {\n  echo one\n}\nPHASE=\"$1\"\ncase \"$PHASE\" in\n  build)\n    gcloud builds submit .\n    ;;\n  service)\n    gcloud run deploy plane\n    ;;\n  bearer-rotation) # the job\n    gcloud run jobs create rot\n    ;;\n  *)\n    echo usage\n    ;;\nesac\n";

    fn write_commit(repo: &Path, files: &[(&str, &str)], msg: &str) -> String {
        for (rel, text) in files {
            let p = repo.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, text).unwrap();
        }
        sh(repo, &["add", "-A"]);
        sh(repo, &["commit", "-q", "-m", msg]);
        head(repo)
    }

    #[test]
    fn i383_phase_arms_are_read_from_the_dispatch_at_column_zero() {
        let arms = phase_arms(PHASE_SCRIPT);
        let names: Vec<(Vec<String>, usize, usize)> = arms.clone();
        assert_eq!(names.iter().map(|(n, _, _)| n.join("|")).collect::<Vec<_>>(), vec!["build", "service", "bearer-rotation", "*"]);
        assert_eq!((names[0].1, names[0].2), (7, 9), "{:?}", names);
        assert_eq!((names[2].1, names[2].2), (13, 15), "{:?}", names);
        // a nested case inside a function is not the dispatch; a dispatch that never ends has no arms
        assert!(phase_arms("f() {\n  case \"$x\" in\n    a) echo;;\n  esac\n}\n").is_empty());
        assert!(phase_arms("case \"$1\" in\n  a)\n    echo\n").is_empty());
        let checked = "case \"$D\" in\n  /*) ;;\n  *) exit 2 ;;\nesac\ncase \"$1\" in\n  a)\n    x\n    ;;\n  b)\n    y\n    ;;\nesac\n";
        assert_eq!(phase_arms(checked).iter().map(|(n, _, _)| n.join("|")).collect::<Vec<_>>(), vec!["a", "b"]);
        assert!(is_dispatch_line("case \"$PHASE\" in  # the phases"));
        assert!(!is_dispatch_line("case in"));
        assert!(!is_dispatch_line("  case \"$x\" in"));
    }

    #[test]
    fn i383_a_landing_is_held_until_every_path_it_changed_is_accounted_for() {
        let base = std::env::temp_dir().join(format!("done_i383_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let origin = base.join("origin.git");
        let repo = base.join("repo");
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        write_commit(&repo, &[("engine/main.rs", "fn main() {}\n"), ("ops/plane_deploy.sh", PHASE_SCRIPT),
                              ("ops/vm/rotate-bearer.sh", "mint\n"), ("ops/ci_tool.py", "x = 1\n"),
                              ("docs/x.md", "doc\n"), (".github/workflows/plane-deploy.yml", "run: bash ops/plane_deploy.sh build\n")],
                     "init");
        let s1 = PHASE_SCRIPT.replace("gcloud run jobs create rot", "gcloud run jobs create rot --x");
        let s2 = s1.replace("gcloud builds submit .", "gcloud builds submit . --y");
        let s3 = s2.replace("echo one", "echo two");
        let job = write_commit(&repo, &[("ops/plane_deploy.sh", &s1), ("ops/vm/rotate-bearer.sh", "mint and verify\n")],
                               "feat: bearer rotation (#523)");
        let build = write_commit(&repo, &[("ops/plane_deploy.sh", &s2)], "build arm");
        let shared = write_commit(&repo, &[("ops/plane_deploy.sh", &s3)], "shared part");
        let unmapped = write_commit(&repo, &[("ops/new_job.sh", "gcloud run jobs create other\n")], "a new job");
        let declared = write_commit(&repo, &[("ops/ci_tool.py", "x = 2\n")], "ci tool");
        let docs = write_commit(&repo, &[("docs/x.md", "doc 2\n")], "docs");
        let wf = write_commit(&repo, &[(".github/workflows/plane-deploy.yml", "run: bash ops/plane_deploy.sh service\n")], "workflow");
        // the lane declares ops/new_job.sh unused in the same landing that changes it: not read for that landing
        let self_decl = write_commit(&repo, &[("use_site.json", "{\"_not_used\": [{\"path\": \"ops/new_job.sh\", \"why\": \"a local tool\"}]}"),
                                              ("ops/new_job.sh", "echo local\n")], "declare and change");
        let after_decl = write_commit(&repo, &[("ops/new_job.sh", "echo local 2\n")], "change after the declaration");
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let reg = base.join("use_sites.json");
        let doc = json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "example-plane", "lane": "example", "repo": "o/a", "kind": "service",
             "paths": ["engine/", "ops/plane_deploy.sh#build", "ops/plane_deploy.sh#service"],
             "deploy": {"workflow": "plane-deploy.yml", "trigger": "dispatch"}},
            {"id": "example-bearer-rotate", "lane": "example", "repo": "o/a", "kind": "job",
             "paths": ["ops/vm/rotate-bearer.sh", "ops/plane_deploy.sh#bearer-rotation"],
             "deploy": {"route": "privileged_apply", "command": "bash ops/plane_deploy.sh bearer-rotation", "identity": "admin",
                        "observe": {"argv": ["true"]}}}],
            "not_used": {"example": [{"path": "ops/ci_tool.py", "why": "runs in CI only"}]}});
        fs::write(&reg, doc.to_string()).unwrap();
        let led = base.join("observations.jsonl");
        fs::write(&led, "").unwrap();
        let close = Close { kind: "fix".into(), condition_id: "OC-example-T-523".into(), observations: Some(led.clone()),
                            use_sites: Some(reg.clone()), project: "example".into(), ..Default::default() };
        let run = |sha: &str| {
            let (mut refused, mut unmeasurable) = (Vec::new(), Vec::new());
            let r = use_site_clause(&repo, &close, "OC-example-T-523", sha, &mut refused, &mut unmeasurable);
            refused.sort();
            (r, refused, unmeasurable)
        };
        let (r, refused, unm) = run(&job);
        assert_eq!(refused, vec!["use_site_awaiting_privileged_apply:example-bearer-rotate".to_string()], "{}", r);
        assert_eq!((r["state"].as_str(), unm.len()), (Some("refused"), 0), "{}", r);
        assert_eq!(r["sites"].as_array().map(|a| a.len()), Some(1), "the plane's deploy does not apply the job: {}", r);
        let (r, refused, _) = run(&build);
        assert_eq!(refused, vec!["use_site_not_deployed:example-plane".to_string()], "another arm is not the job's: {}", r);
        let (r, refused, _) = run(&shared);
        assert_eq!(refused, vec!["use_site_awaiting_privileged_apply:example-bearer-rotate".to_string(),
                                 "use_site_not_deployed:example-plane".to_string()], "the shared part runs in every arm: {}", r);
        let (r, refused, _) = run(&unmapped);
        assert_eq!(refused, vec!["use_site_unmapped:ops/new_job.sh".to_string()], "{}", r);
        assert_eq!((r["state"].as_str(), r["unmapped"].clone()), (Some("refused"), json!(["ops/new_job.sh"])), "{}", r);
        for (sha, what) in [(&declared, "declared unused"), (&docs, "documentation")] {
            let (r, refused, unm) = run(sha);
            assert!(refused.is_empty() && unm.is_empty(), "{}: {}", what, r);
            assert_eq!(r["state"], json!("not_touched"), "{}: {}", what, r);
        }
        let (r, refused, _) = run(&wf);
        assert_eq!(refused, vec!["use_site_not_deployed:example-plane".to_string()], "the site's workflow reaches it: {}", r);
        let (r, refused, _) = run(&self_decl);
        assert_eq!(refused, vec!["use_site_unmapped:ops/new_job.sh".to_string()], "a landing does not declare itself: {}", r);
        let (r, refused, _) = run(&after_decl);
        assert!(refused.is_empty(), "declared by the lane before this landing: {}", r);
        // the job applied from a head that carries the landing and read back: then the check there decides
        fs::write(&led, format!("{}\n", json!({"id": "d1", "kind": "deployment", "site": "example-bearer-rotate",
                                                "run_id": "apply:x", "head_sha": job, "conclusion": "success"}))).unwrap();
        let (r, refused, unm) = run(&job);
        assert!(refused.is_empty() && unm.is_empty(), "{}", r);
        assert_eq!((r["state"].as_str(), r["sites"][0]["state"].as_str()), (Some("ok"), Some("deployed_no_url")), "{}", r);
        // … while the same site with a public url still needs the operator's check there
        let mut with_url = doc.clone();
        for st in with_url["sites"].as_array_mut().unwrap() {
            if st["id"] == json!("example-bearer-rotate") {
                st["url"] = json!("https://rotate.example.test");
            }
        }
        let url_less_reg = fs::read_to_string(&reg).unwrap();
        fs::write(&reg, with_url.to_string()).unwrap();
        let (r, refused, _) = run(&job);
        assert_eq!(refused, vec!["use_site_check_missing:example-bearer-rotate".to_string()], "{}", r);
        fs::write(&reg, url_less_reg).unwrap();
        // a registry entry without its reason is unreadable, never "declared"
        let mut bad = doc.clone();
        bad["not_used"]["example"][0]["why"] = json!("");
        fs::write(&reg, bad.to_string()).unwrap();
        let (r, _, unm) = run(&declared);
        assert_eq!((r["state"].as_str(), unm), (Some("unmeasurable"), vec!["use_sites_registry_unreadable".to_string()]), "{}", r);
        // the old reading (a whitelist): the same landing with no site naming its files was Done without a check
        let old = json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "example-plane", "lane": "example", "repo": "o/a", "kind": "service", "paths": ["engine/"],
             "deploy": {"workflow": "plane-deploy.yml"}}]});
        fs::write(&reg, old.to_string()).unwrap();
        let (r, refused, _) = run(&job);
        assert_eq!(refused, vec!["use_site_unmapped:ops/plane_deploy.sh".to_string(),
                                 "use_site_unmapped:ops/vm/rotate-bearer.sh".to_string()], "{}", r);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn i383_a_function_belongs_to_the_arms_that_call_it() {
        let s = "#!/bin/bash\ncommon() {\n  echo c\n}\ntag_gate() {\n  echo t\n}\ninner() {\n  echo i\n}\nouter() {\n  inner\n}\ncommon\ncase \"$1\" in\n  build)\n    tag_gate\n    ;;\n  job)\n    outer\n    ;;\nesac\n";
        let o = line_owners(s);
        assert_eq!(o.get(&3).cloned().flatten(), None, "common: the top level calls it");
        assert_eq!(o.get(&6).cloned().flatten(), Some(vec!["build".to_string()]), "tag_gate");
        assert_eq!(o.get(&9).cloned().flatten(), Some(vec!["job".to_string()]), "inner, through outer");
        assert_eq!(o.get(&17).cloned().flatten(), Some(vec!["build".to_string()]), "the arm's own line");
        // a function the top level calls is shared even when an arm calls it too
        let b = line_owners("both() {\n  x\n}\nboth\ncase \"$1\" in\n  a)\n    both\n    ;;\n  b)\n    y\n    ;;\nesac\n");
        assert_eq!(b.get(&2).cloned().flatten(), None);
        assert_eq!(b.get(&7).cloned().flatten(), Some(vec!["a".to_string()]));
        // comments and blank lines change no unit, except inside a heredoc (data)
        let mut inert: Vec<usize> = inert_lines("x.sh", "a\n\n# c\ncat <<E\n# d\nE\n").into_iter().collect();
        inert.sort();
        assert_eq!(inert, vec![2, 3]);
        let mut env: Vec<usize> = inert_lines("x.env", "A=1\n\n# c\n").into_iter().collect();
        env.sort();
        assert_eq!(env, vec![2, 3]);
    }

    #[test]
    fn i383_an_env_files_variable_is_a_unit_of_its_own() {
        let base = std::env::temp_dir().join(format!("done_i383_env_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (origin, repo) = (base.join("origin.git"), base.join("repo"));
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        let env = |a: &str, b: &str, c: &str| format!("# tenant\nPLANE_IMAGE={}\nGATEWAY_IMAGE={}\n{}", a, b, c);
        write_commit(&repo, &[("tenants/t.env", &env("p1", "g1", ""))], "init");
        let plane = write_commit(&repo, &[("tenants/t.env", &env("p2", "g1", ""))], "plane tag");
        let gate = write_commit(&repo, &[("tenants/t.env", &env("p2", "g2", ""))], "gateway tag");
        let note = write_commit(&repo, &[("tenants/t.env", &env("p2", "g2", "").replace("# tenant", "# the tenant"))], "comment");
        let added = write_commit(&repo, &[("tenants/t.env", &env("p2", "g2", "NEW_KNOB=1\n"))], "a new variable");
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let reg = base.join("use_sites.json");
        fs::write(&reg, json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "plane", "lane": "a", "repo": "o/a", "kind": "service", "paths": ["tenants/t.env#PLANE_IMAGE"],
             "deploy": {"workflow": "plane.yml"}},
            {"id": "gw", "lane": "a", "repo": "o/a", "kind": "service", "paths": ["tenants/t.env#GATEWAY_IMAGE"],
             "deploy": {"workflow": "gw.yml"}}]}).to_string()).unwrap();
        let led = base.join("observations.jsonl");
        fs::write(&led, "").unwrap();
        let close = Close { kind: "fix".into(), condition_id: "C".into(), observations: Some(led), use_sites: Some(reg),
                            project: "a".into(), ..Default::default() };
        let run = |sha: &str| {
            let (mut refused, mut unm) = (Vec::new(), Vec::new());
            let r = use_site_clause(&repo, &close, "C", sha, &mut refused, &mut unm);
            refused.sort();
            (r, refused)
        };
        assert_eq!(run(&plane).1, vec!["use_site_not_deployed:plane".to_string()]);
        assert_eq!(run(&gate).1, vec!["use_site_not_deployed:gw".to_string()]);
        let (r, refused) = run(&note);
        assert!(refused.is_empty() && r["state"] == json!("not_touched"), "a comment sets nothing: {}", r);
        assert_eq!(run(&added).1, vec!["use_site_unmapped:tenants/t.env#NEW_KNOB".to_string()]);
        assert_eq!(file_parts("x.env", "A=1\n  B=2\nexport C=3\n#D=4\n").iter().map(|(n, _, _)| n.join("")).collect::<Vec<_>>(),
                   vec!["A", "C"]);
        let reg2 = base.join("use_sites2.json");
        fs::write(&reg2, json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "plane", "lane": "a", "repo": "o/a", "kind": "service", "paths": ["tenants/t.env"],
             "except": ["tenants/t.env#GATEWAY_IMAGE"], "deploy": {"workflow": "plane.yml"}},
            {"id": "gw", "lane": "a", "repo": "o/a", "kind": "service", "paths": ["tenants/t.env"],
             "except": ["tenants/t.env#PLANE_IMAGE"], "deploy": {"workflow": "gw.yml"}}]}).to_string()).unwrap();
        let close2 = Close { use_sites: Some(reg2), ..close.clone() };
        let run2 = |sha: &str| {
            let (mut refused, mut unm) = (Vec::new(), Vec::new());
            let _ = use_site_clause(&repo, &close2, "C", sha, &mut refused, &mut unm);
            refused.sort();
            refused
        };
        assert_eq!(run2(&plane), vec!["use_site_not_deployed:plane".to_string()], "the gateway does not use the plane's tag");
        assert_eq!(run2(&gate), vec!["use_site_not_deployed:gw".to_string()]);
        assert_eq!(run2(&added), vec!["use_site_not_deployed:gw".to_string(), "use_site_not_deployed:plane".to_string()]);
        assert!(run2(&note).is_empty(), "a comment sets nothing");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d5903_a_site_the_lane_declares_in_use_site_json_is_a_site_of_the_lane() {
        let f = use_site_fixture("declared");
        let decl = json!({"docs-site": {"url": "https://docs.example", "paths": ["docs/"]},
                          "www": {"paths": ["docs/"]}, "_not_sites": ["mail.example"]});
        fs::write(f.repo.join("use_site.json"), decl.to_string()).unwrap();
        sh(&f.repo, &["add", "use_site.json"]);
        sh(&f.repo, &["commit", "-qm", "declare docs-site"]);
        sh(&f.repo, &["push", "-q", "origin", "main"]);
        sh(&f.repo, &["fetch", "-q", "origin"]);
        let got = declared_sites(&f.repo, &f.reg).unwrap();
        assert_eq!(got.iter().map(|s| s.id.clone()).collect::<Vec<_>>(), vec!["docs-site".to_string()]);
        let close = Close { kind: "fix".into(), condition_id: "OC-x-T-10".into(), observations: Some(f.led.clone()),
                            use_sites: Some(f.reg.clone()), project: "lane-x".into(), ..Default::default() };
        let (mut refused, mut unmeasurable) = (Vec::new(), Vec::new());
        let r = use_site_clause(&f.repo, &close, "OC-x-T-10", &f.docs, &mut refused, &mut unmeasurable);
        assert_eq!(r["state"], json!("refused"), "{}", r);
        assert_eq!(refused, vec!["use_site_not_deployed:docs-site".to_string()], "{}", r);
        fs::write(f.repo.join("use_site.json"), "{not json").unwrap();
        sh(&f.repo, &["commit", "-qam", "break it"]);
        sh(&f.repo, &["push", "-q", "origin", "main"]);
        sh(&f.repo, &["fetch", "-q", "origin"]);
        let (mut refused, mut unmeasurable) = (Vec::new(), Vec::new());
        let r = use_site_clause(&f.repo, &close, "OC-x-T-10", &f.docs, &mut refused, &mut unmeasurable);
        assert_eq!(r["state"], json!("unmeasurable"), "{}", r);
        assert_eq!(unmeasurable, vec!["use_site_declaration_unreadable".to_string()]);
        let _ = fs::remove_dir_all(&f.base);
    }

    #[test]
    fn d8225_use_site_d_fragments_are_read_as_scripts_use_sites_reads_them() {
        let base = std::env::temp_dir().join(format!("done_d8225_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (origin, repo) = (base.join("origin.git"), base.join("repo"));
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        write_commit(&repo, &[("ops/base.py", "1")], "init");
        // a landing whose parent has no fragment yet: still unmapped (control)
        let before = write_commit(&repo, &[("ops/verify.py", "1")], "feat: T-1 verifier");
        let why = "nothing in production runs it";
        write_commit(&repo, &[
            ("use_site.d/a.json", &json!({"_not_used": [{"path": "ops/verify.py", "why": why}]}).to_string()),
            // a `_not_used` entry without a reason is not read (Python lane_not_used): its path stays held
            ("use_site.d/b.json", &json!({"_not_used": [{"path": "ops/b.py"}]}).to_string()),
            // a fragment that is not JSON, and one that is not a mapping, are left out (Python says so and goes on)
            ("use_site.d/c.json", "{not json"),
            ("use_site.d/d.json", "[1]"),
            ("use_site.d/e.json", &json!({"verifier": {"paths": ["ops/v2.py"]}}).to_string()),
        ], "declare in fragments");
        let after = write_commit(&repo, &[("ops/verify.py", "2")], "feat: T-2 verifier again");
        let b_py = write_commit(&repo, &[("ops/b.py", "1")], "feat: T-3 b");
        let v2 = write_commit(&repo, &[("ops/v2.py", "1")], "feat: T-4 v2");
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let reg = base.join("use_sites.json");
        fs::write(&reg, json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "sales", "lane": "lane-x", "repo": "o/x", "kind": "web", "url": "https://sales.example", "paths": ["svc/"]}]}).to_string()).unwrap();
        let led = base.join("observations.jsonl");
        fs::write(&led, "").unwrap();
        let close = Close { kind: "fix".into(), condition_id: "C".into(), observations: Some(led), use_sites: Some(reg.clone()),
                            project: "lane-x".into(), ..Default::default() };
        let run = |sha: &str| {
            let (mut refused, mut unm) = (Vec::new(), Vec::new());
            let r = use_site_clause(&repo, &close, "C", sha, &mut refused, &mut unm);
            (r, refused, unm)
        };
        assert_eq!(declared_not_used(&repo, &after).unwrap(), vec!["ops/verify.py".to_string()], "a fragment's _not_used (with its why)");
        assert!(declared_not_used(&repo, &before).unwrap().is_empty(), "the parent had no fragment");
        assert_eq!(declared_sites(&repo, &reg).unwrap().iter().map(|s| s.id.clone()).collect::<Vec<_>>(), vec!["verifier".to_string()]);
        let (r, refused, _) = run(&before);
        assert_eq!(refused, vec!["use_site_unmapped:ops/verify.py".to_string()], "{}", r);
        let (r, refused, unm) = run(&after);
        assert!(refused.is_empty() && unm.is_empty() && r["state"] == json!("not_touched"), "declared unused in a fragment: {}", r);
        let (r, refused, _) = run(&b_py);
        assert_eq!(refused, vec!["use_site_unmapped:ops/b.py".to_string()], "no why, so not declared: {}", r);
        let (r, refused, _) = run(&v2);
        assert!(!refused.iter().any(|x| x.starts_with("use_site_unmapped")), "a fragment's site holds its paths: {}", r);
        assert!(refused.iter().any(|x| x.ends_with(":verifier")), "{}", r);
        // a root file that is not an object stays unreadable (the kernel's own reading); a root file and a fragment merge
        // with Python's rules: a scalar the root holds stays, a null is filled, a list gains the fragment's items
        let m = merge_declarations(json!({"s": {"url": "root", "health": null, "paths": [{"id": "a", "v": 1}]}, "_not_used": [{"path": "p", "why": "w"}]}),
                                   json!({"s": {"url": "frag", "health": "/h", "paths": [{"id": "a", "v": 2}, {"id": "b"}]}, "_not_used": [{"path": "q", "why": "w"}]}));
        assert_eq!(m, json!({"s": {"url": "root", "health": "/h", "paths": [{"id": "a", "v": 2}, {"id": "b"}]},
                             "_not_used": [{"path": "p", "why": "w"}, {"path": "q", "why": "w"}]}));
        fs::write(repo.join("use_site.json"), "[1]").unwrap();
        sh(&repo, &["add", "-A"]);
        sh(&repo, &["commit", "-qm", "bad root"]);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        assert_eq!(declared_sites(&repo, &reg).err().as_deref(), Some("use_site_declaration_unreadable:not_an_object"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d8228_a_main_ci_condition_is_met_by_a_green_main_head_over_its_red_landing() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let base = std::env::temp_dir().join(format!("done_d8228_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (origin, repo) = (base.join("origin.git"), base.join("repo"));
        fs::create_dir_all(&base).unwrap();
        assert!(Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&origin).output().unwrap().status.success());
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        sh(&repo, &["remote", "add", "origin", origin.to_str().unwrap()]);
        write_commit(&repo, &[("a.txt", "0")], "init");
        sh(&repo, &["checkout", "-q", "-b", "side"]);
        let side = write_commit(&repo, &[("side.txt", "1")], "fix: T-9 (side)");
        sh(&repo, &["checkout", "-q", "main"]);
        let landed = write_commit(&repo, &[("l.txt", "1")], "fix: T-9 landing");
        let head = write_commit(&repo, &[("h.txt", "1")], "later work");
        sh(&repo, &["cherry-pick", &side]);
        let picked = self::head(&repo);
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let tip = picked; // origin/main's head
        let _ = head;
        let fix = |landing_state: &str, head_state: &str| {
            json!({"required": ["devos-ci"], "commit": {"devos-ci": "failure"}, "by_sha": {
                landed.clone(): {"devos-ci": landing_state}, side.clone(): {"devos-ci": landing_state},
                tip.clone(): {"devos-ci": head_state}}}).to_string()
        };
        let tasks = base.join("tasks.jsonl");
        let row = |extra: Value| {
            let mut r = json!({"id": "OC-x-S-ci-status-devos-ci", "condition_id": "OC-x-S-ci-status-devos-ci", "condition_kind": "fix"});
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            Close { use_sites: None, ..Close::from_row(&r, &tasks) }
        };
        let status_row = || row(json!({"ci_status": "devos-ci"}));
        let ordinary = || row(json!({"id": "OC-x-T-9", "condition_id": "OC-x-T-9"}));
        let id_only = || row(json!({"id": "OC-x-S-ci-main-ci.yml", "condition_id": "OC-x-S-ci-main-ci.yml"}));
        let run = |close: &Close, sha: &str, ci: &str| {
            std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", ci);
            let r = verify_done(&repo, "T-9", "", sha, "PASS", "PASS", false, &acc_ok(), close);
            std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
            r
        };
        let not_green = |r: &Value| r["refused"].as_array().unwrap().iter().any(|x| x == "ci_not_green");
        let r = run(&status_row(), &landed, &fix("failure", "success"));
        assert!(!not_green(&r) && r["ok"] == json!(true), "red landing, green descendant main: {}", r);
        assert!(r["ci"].as_str().unwrap().starts_with("green_on_main_head:"), "{}", r);
        assert!(receipt_signature_valid(&r), "{}", r);
        let r = run(&id_only(), &landed, &fix("failure", "success"));
        assert!(!not_green(&r), "the producer's id mark names a main-CI condition too: {}", r);
        // controls
        assert!(not_green(&run(&ordinary(), &landed, &fix("failure", "success"))), "an ordinary row is judged on its own commit");
        assert!(not_green(&run(&status_row(), &landed, &fix("failure", "failure"))), "main's head red: still refused");
        assert!(not_green(&run(&status_row(), &landed, &fix("failure", "pending"))), "main's head not finished: still refused");
        let r = run(&status_row(), &side, &fix("failure", "success"));
        assert_eq!(r["on_main"]["how"], json!("same_patch"), "{}", r);
        assert!(not_green(&r), "the landing is not an ancestor of origin/main: still refused: {}", r);
        assert!(not_green(&run(&status_row(), &tip, &fix("failure", "failure"))), "the head itself red");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn d5840_a_lane_named_by_the_domain_token_is_resolved_from_the_org_identifiers() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("use_site_token_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("home/.incierge/config")).unwrap();
        fs::write(base.join("home/.incierge/config/org_identifiers.yaml"),
                  "other:\n  domain: wrong.example\norg:\n  github_org: x\n  domain: \"example.org\"  # the company\n").unwrap();
        let reg = base.join("use_sites.json");
        fs::write(&reg, json!({"schema": "incierge.use_sites.v1", "sites": [
            {"id": "www", "lane": "{org_domain}", "repo": "o/{org_domain}", "kind": "web", "url": "https://www.{org_domain}",
             "paths": ["index.html"]}],
            "not_used": {"{org_domain}": [{"path": "metadata.json", "why": "nothing reads it"}]}}).to_string()).unwrap();
        let home = std::env::var("HOME").ok();
        let env_dom = std::env::var("INCIERGE_ORG_DOMAIN").ok();
        std::env::remove_var("INCIERGE_ORG_DOMAIN");
        std::env::set_var("HOME", base.join("home"));
        let got = use_sites_of(&reg, "example.org").map(|v| v.iter().map(|s| s.id.clone()).collect::<Vec<_>>());
        let unused = not_used_of(&reg, "example.org");
        std::env::set_var("HOME", base.join("nohome"));
        let blind = use_sites_of(&reg, "example.org");
        let unused_blind = not_used_of(&reg, "example.org");
        std::env::set_var("INCIERGE_ORG_DOMAIN", "env.example");
        let by_env = use_sites_of(&reg, "env.example").map(|v| v.len());
        assert_eq!(unused, Ok(vec!["metadata.json".to_string()]));
        assert!(unused_blind.is_err(), "unresolvable is unreadable, never 'nothing declared': {:?}", unused_blind);
        match home { Some(h) => std::env::set_var("HOME", h), None => std::env::remove_var("HOME") }
        match env_dom { Some(v) => std::env::set_var("INCIERGE_ORG_DOMAIN", v), None => std::env::remove_var("INCIERGE_ORG_DOMAIN") }
        let _ = fs::remove_dir_all(&base);
        assert_eq!(got, Ok(vec!["www".to_string()]));
        assert!(blind.is_err(), "{:?}", blind.map(|v| v.len()));
        assert_eq!(by_env, Ok(1));
    }

    #[test]
    fn d5840_site_touches_is_the_same_prefix_rule_as_use_sites_py() {
        let st = UseSite { id: "s".into(), paths: vec!["ops/uploader/".into(), "Dockerfile".into()], ..Default::default() };
        assert!(site_touches(&st, "ops/uploader/server.py"));
        assert!(site_touches(&st, "./ops/uploader/a/b.js"));
        assert!(site_touches(&st, "ops/uploader"), "the directory itself");
        assert!(site_touches(&st, "Dockerfile"));
        assert!(!site_touches(&st, "ops/uploader2/x.py"));
        assert!(!site_touches(&st, "Dockerfile.dev"), "a file prefix is the file only");
        assert!(!site_touches(&st, "docs/ops/uploader/x.md"));
        assert_eq!(lane_of_ledger_path(Path::new("/h/.incierge/beads/example-web/data/tasks.jsonl")), "example-web");
        assert_eq!(lane_of_ledger_path(Path::new("/h/projects/incierge/docs/tasks.jsonl")), "incierge");
        assert_eq!(lane_of_ledger_path(Path::new("/tmp/x/tasks.jsonl")), "");
    }

    #[test]
    fn d6818_a_test_at_any_depth_is_judged_in_the_tree_and_reaches_no_site_through_a_directory_entry() {
        use crate::native_loop::{is_non_runtime_path, is_test_path};
        for p in ["engine/example_mcp_relay/tests/remote_relay.rs", "engine/x/src/tests/s086_planes.rs", "tests/a.py",
                  "pkg/test/helpers.py", "web/__tests__/a.tsx", "ops/test_deploy.py", "ops/deploy_test.py",
                  "src/conftest.py", "core/x_test.rs", "svc/main_test.go", "ui/App.test.tsx", "ui/a.spec.js",
                  "./Engine/Crate/Tests/x.rs"] {
            assert!(is_test_path(p), "{} is a test", p);
            assert!(is_non_runtime_path(p), "{} is not run by the product", p);
        }
        // negative: what runs, including names that only resemble a test
        for p in ["engine/example_gateway/src/main.rs", "ops/job/ocr_selftest.py", "ops/testing_tools.py",
                  "src/attest.rs", "ops/fixtures/data_ref_drill/drill.json", "latest/x.py", "contest.py",
                  "_test.rs", "test_", "ui/.test.ts", "tests", "ops/tests.py", "ui/App.tsx", ""] {
            assert!(!is_test_path(p), "{} is not a test", p);
        }
        assert!(!is_non_runtime_path("engine/example_gateway/src/main.rs"));
        // a directory entry does not carry the tests beneath it to the site; an entry naming the file does
        let st = UseSite { id: "gw".into(), paths: vec!["engine/".into(), "ops/smoke_test.py".into()], ..Default::default() };
        assert!(site_touches(&st, "engine/example_gateway/src/main.rs"));
        assert!(!site_touches(&st, "engine/example_mcp_relay/tests/remote_relay.rs"));
        assert!(!site_touches(&st, "engine/example-decide-plane/src/tests/s086_planes.rs"));
        assert!(site_touches(&st, "ops/smoke_test.py"), "the registry names this test file as deployed");
        assert!(!site_touches(&st, "ops/other_test.py"));
    }

    #[test]
    fn d6818_a_landing_of_tests_alone_is_not_held_for_a_use_site_check_and_one_with_runtime_code_still_is() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let fx = use_site_fixture("d6818");
        let repo = fx.repo.clone();
        let tests_only = commit_path(&repo, "ops/uploader/tests/test_app.py", "test: T-11 pins the uploader (#23)");
        fs::write(repo.join("ops/uploader/app.js"), "changed\n").unwrap();
        let mixed = commit_path(&repo, "ops/uploader/tests/test_b.py", "feat: T-12 lands with its test (#24)");
        sh(&repo, &["push", "-q", "origin", "main"]);
        sh(&repo, &["fetch", "-q", "origin"]);
        let fix = Close {
            kind: "fix".into(),
            condition_id: "OC-X".into(),
            observations: Some(fx.led.clone()),
            project: "lane-x".into(),
            use_sites: Some(fx.reg.clone()),
            ..Default::default()
        };
        // positive: the tests under the site's `ops/uploader/` entry reach no site — the landing closes in the tree
        let r = verify_done(&repo, "T-11", "#23", &tests_only, "PASS", "PASS", true, &acc_ok(), &fix);
        assert_eq!((r["ok"].as_bool(), r["use_site"]["state"].as_str()), (Some(true), Some("not_touched")), "{}", r);
        // negative: runtime code beside a test still reaches the site and waits for its deploy and check
        let r = verify_done(&repo, "T-12", "#24", &mixed, "PASS", "PASS", true, &acc_ok(), &fix);
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(r["refused"].as_array().map(|a| a.iter().any(|x| x == "use_site_not_deployed:sales")).unwrap_or(false), "{}", r);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn d5840_a_landing_that_reaches_a_use_site_is_done_only_when_deployed_and_checked_there() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let fx = use_site_fixture("clause");
        let (repo, led, reg) = (fx.repo.clone(), fx.led.clone(), fx.reg.clone());
        let (before, landed, later) = (fx.before.clone(), fx.landed.clone(), fx.later.clone());
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().map(|a| a.iter().any(|x| x == want)).unwrap_or(false);
        let close = |kind: &str, project: &str, registry: Option<&Path>| Close {
            kind: kind.into(),
            condition_id: "OC-X".into(),
            observations: Some(led.clone()),
            project: project.into(),
            use_sites: registry.map(Path::to_path_buf),
            ..Default::default()
        };
        let fix = close("fix", "lane-x", Some(&reg));
        let verify = |c: &Close| verify_done(&repo, "T-9", "#21", &landed, "PASS", "PASS", true, &acc_ok(), c);
        // no ledger rows: the landing reaches `sales` and nothing deployed it — refused (a fix too: merge is not a close)
        let r = verify(&fix);
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(has(&r, "refused", "use_site_not_deployed:sales"), "{}", r);
        assert_eq!(r["use_site"]["state"], json!("refused"));
        assert_eq!(r["use_site"]["sites"][0]["state"], json!("not_deployed"));
        // a failed deploy run, and a successful deploy from before the landing, do not carry it
        fs::write(&led, format!("{}\n{}\n", deploy_row("OB-d1", &later, "failure"), deploy_row("OB-d0", &before, "success"))).unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_not_deployed:sales"));
        // a successful deploy of a later main carries it — the operator has not checked it there yet
        let deployed = format!(
            "{}\n{}\n{}\n",
            deploy_row("OB-d1", &later, "failure"),
            deploy_row("OB-d0", &before, "success"),
            deploy_row("OB-d2", &later, "success")
        );
        fs::write(&led, &deployed).unwrap();
        let r = verify(&fix);
        assert!(has(&r, "refused", "use_site_check_missing:sales"), "{}", r);
        assert_eq!(r["use_site"]["sites"][0]["deployment_run"], json!("run-OB-d2"));
        // positive: the operator checked the condition on the deployed tree and saw it work
        fs::write(&led, format!("{}{}\n", deployed, check_row("OB-c1", "OC-X", &later, json!(true)))).unwrap();
        let r = verify(&fix);
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["use_site"]["state"], json!("ok"));
        assert_eq!(r["use_site"]["sites"][0]["check_observation"], json!("OB-c1"));
        assert!(receipt_admits_done(Some(&r), &landed).is_ok());
        // a check of another condition is not this one's
        fs::write(&led, format!("{}{}\n", deployed, check_row("OB-c9", "OC-OTHER", &later, json!(true)))).unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_check_missing:sales"));
        // it does not work there (the latest check is the verdict)
        fs::write(
            &led,
            format!("{}{}\n{}\n", deployed, check_row("OB-c1", "OC-X", &later, json!(true)), check_row("OB-c2", "OC-X", &later, json!(false))),
        )
        .unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_not_working:sales"));
        // the operator could not observe (e.g. sign-in refused): no verdict, never a pass
        fs::write(&led, format!("{}{}\n", deployed, check_row("OB-c3", "OC-X", &later, Value::Null))).unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_check_unmeasured:sales"));
        // a check of a tree without the landing is stale
        fs::write(&led, format!("{}{}\n", deployed, check_row("OB-c4", "OC-X", &before, json!(true)))).unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_check_stale:sales"));
        // an incomplete check (no evidence) is not one; the missing field is in the site's entry
        let mut inc: Value = serde_json::from_str(&check_row("OB-c5", "OC-X", &later, json!(true))).unwrap();
        inc["evidence"] = json!([]);
        fs::write(&led, format!("{}{}\n", deployed, inc)).unwrap();
        let r = verify(&fix);
        assert!(has(&r, "refused", "use_site_check_incomplete:sales"), "{}", r);
        assert_eq!(r["use_site"]["sites"][0]["field"], json!("evidence"));
        let aud = |id: &str, agrees: Value| json!({"id": id, "kind": "audit", "observation_id": "OB-c1", "agrees": agrees}).to_string();
        let ok_check = check_row("OB-c1", "OC-X", &later, json!(true));
        for agrees in [json!(false), Value::Null] {
            fs::write(&led, format!("{}{}\n{}\n", deployed, ok_check, aud("OB-off", agrees))).unwrap();
            let r = verify(&fix);
            assert!(!has(&r, "refused", "use_site_audit_disagreed:sales") && !has(&r, "unmeasurable", "use_site_audit_unresolved:sales"), "{}", r);
            assert_eq!(r["use_site"]["state"], json!("ok"), "{}", r);
        }
        // enabled (INCIERGE_DOGFOOD_AUDIT=1): a sampled audit that disagrees refuses; one without a verdict is unmeasurable
        let _audit_on = audit_on();
        fs::write(&led, format!("{}{}\n{}\n", deployed, ok_check, aud("OB-a1", json!(false)))).unwrap();
        assert!(has(&verify(&fix), "refused", "use_site_audit_disagreed:sales"));
        fs::write(&led, format!("{}{}\n{}\n", deployed, ok_check, aud("OB-a2", Value::Null))).unwrap();
        let r = verify(&fix);
        assert!(has(&r, "unmeasurable", "use_site_audit_unresolved:sales"), "{}", r);
        assert_eq!(r["use_site"]["state"], json!("unmeasurable"));
        fs::write(&led, &deployed).unwrap();
        let r = verify(&close("feature", "lane-x", Some(&reg)));
        assert!(has(&r, "refused", "dogfood_observation_missing") && has(&r, "refused", "use_site_check_missing:sales"), "{}", r);
        let r = verify_done(&repo, "T-10", "#22", &fx.docs, "PASS", "PASS", true, &acc_ok(), &fix);
        assert_eq!((r["ok"].as_bool(), r["use_site"]["state"].as_str()), (Some(true), Some("not_touched")), "{}", r);
        let r = verify(&close("fix", "lane-z", Some(&reg)));
        assert_eq!((r["ok"].as_bool(), r["use_site"]["state"].as_str()), (Some(false), Some("refused")), "{}", r);
        assert!(has(&r, "refused", "use_site_unmapped:ops/uploader/app.js"), "{}", r);
        let close_z_docs = Close { project: "lane-z".into(), ..close("fix", "lane-z", Some(&reg)) };
        let r = verify_done(&repo, "T-10", "#22", &fx.docs, "PASS", "PASS", true, &acc_ok(), &close_z_docs);
        assert_eq!((r["ok"].as_bool(), r["use_site"]["state"].as_str()), (Some(true), Some("no_site")), "{}", r);
        // an unreadable or invalid registry, or a lane nobody named, is unmeasurable — never "no site"
        let r = verify(&close("fix", "lane-x", Some(&fx.base.join("absent.json"))));
        assert!(r["ok"] == json!(false) && has(&r, "unmeasurable", "use_sites_registry_unreadable"), "{}", r);
        let bad = fx.base.join("bad.json");
        fs::write(&bad, r#"{"schema": "incierge.use_sites.v1", "sites": [{"id": "s", "lane": "lane-x", "paths": []}]}"#).unwrap();
        assert!(has(&verify(&close("fix", "lane-x", Some(&bad))), "unmeasurable", "use_sites_registry_unreadable"));
        let r = verify(&close("fix", "", Some(&reg)));
        assert!(r["ok"] == json!(false) && has(&r, "unmeasurable", "use_site_lane_unknown"), "{}", r);
        // a deploy whose head cannot be read is unmeasurable, not "not deployed"
        fs::write(&led, format!("{}\n", deploy_row("OB-d9", "0123456789abcdef0123456789abcdef01234567", "success"))).unwrap();
        assert!(has(&verify(&fix), "unmeasurable", "use_site_deploy_unmeasurable:sales"));
        // without a registry given (tests' Close::default) the clause says so in the receipt
        let r = verify(&close("fix", "lane-x", None));
        assert_eq!(r["use_site"], json!({"state": "not_given"}));
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn d8232_an_internal_only_binding_passes_dogfood_and_use_site_only_beside_ci_acceptance_and_evaluation() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let green = r#"{"required":["ci"],"commit":{"ci":"success"}}"#;
        let red = r#"{"required":["ci"],"commit":{"ci":"failure"}}"#;
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", green);
        let fx = use_site_fixture("d8232");
        let (repo, led, reg) = (fx.repo.clone(), fx.led.clone(), fx.reg.clone());
        let (landed, later) = (fx.landed.clone(), fx.later.clone());
        let plans = fx.base.join("evaluation_plans.jsonl");
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().map(|a| a.iter().any(|x| x == want)).unwrap_or(false);
        let feature = Close {
            kind: "feature".into(),
            condition_id: "OC-X".into(),
            observations: Some(led.clone()),
            plans: Some(plans.clone()),
            open: true,
            project: "lane-x".into(),
            use_sites: Some(reg.clone()),
            ..Default::default()
        };
        let verify_av = |av: &str| verify_done(&repo, "T-9", "#21", &landed, "PASS", av, false, &acc_ok(), &feature);
        let verify = || verify_av("PASS");
        let deployed = deploy_row("OB-d2", &later, "success");
        let answer = |id: &str, scen: &str| {
            json!({"id": id, "kind": "dogfood", "condition_id": "OC-X", "as_expected": null, "state": "unmeasurable",
                   "not_operable": true, "scenario_sha256": scen, "landed_commit": landed, "observed_commit": later,
                   "operator": "azure|m", "why": "not operable: no step"})
            .to_string()
        };
        let review = |id: &str, scen: &str, on: &str, disp: &str| {
            json!({"id": id, "kind": "operability_review", "condition_id": "OC-X", "state": "ok", "answers": "OB-n1",
                   "scenario_sha256": scen, "landed_commit": on, "operability_disposition": disp, "verdict": "NOT_OPERABLE"})
            .to_string()
        };
        let write = |rows: &[String]| fs::write(&led, rows.iter().map(|l| format!("{}\n", l)).collect::<String>()).unwrap();
        // before: the operator's not-operable answer alone — refused for the observation and the site's check
        write(&[deployed.clone(), answer("OB-n1", "s1")]);
        let r = verify();
        assert!(has(&r, "refused", "dogfood_observation_unmeasured") && has(&r, "refused", "use_site_check_missing:sales"), "{}", r);
        assert!(r.get("internal_exit").is_none(), "no binding: the receipt is as before {}", r);
        // the settled internal-only review of this scenario and landing + CI green + acceptance + no plan pending: Done
        let settled = review("OR-1", "s1", &landed, "internal_only");
        write(&[deployed.clone(), answer("OB-n1", "s1"), settled.clone()]);
        let r = verify();
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!((r["dogfood"]["state"].as_str(), r["dogfood"]["exit"].as_str()), (Some("internal_verified"), Some("internal_verified:OR-1")));
        assert_eq!(r["use_site"]["sites"][0]["state"], json!("internal_verified"), "{}", r);
        assert_eq!((r["internal_exit"]["exit"].as_str(), r["internal_exit"]["passed"].as_bool()), (Some(INTERNAL_EXIT), Some(true)));
        assert!(receipt_admits_done(Some(&r), &landed).is_ok());
        // a site check that could not observe (not_observed) is passed the same way
        write(&[deployed.clone(), check_row("OB-c1", "OC-X", &later, Value::Null), answer("OB-n1", "s1"), settled.clone()]);
        let r = verify();
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["use_site"]["sites"][0]["check_state"], json!("check_unmeasured"));
        // control: CI red — refused, and the exit says what it waits on (no operator is asked again)
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", red);
        let r = verify();
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(has(&r, "refused", "ci_not_green") && has(&r, "refused", "dogfood_internal_only_awaiting:ci"), "{}", r);
        assert!(has(&r, "refused", "use_site_internal_only_awaiting:sales") && !has(&r, "refused", "dogfood_observation_unmeasured"), "{}", r);
        assert_eq!((r["dogfood"]["state"].as_str(), r["use_site"]["state"].as_str()), (Some("unmeasured"), Some("refused")));
        assert_eq!(r["use_site"]["sites"][0]["state"], json!("check_unmeasured"));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", green);
        // control: no independent acceptance — refused; that alone is the acceptance path's (structural) work
        let r = verify_av("");
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(has(&r, "refused", "dogfood_internal_only_awaiting:ci|acceptance"), "{}", r);
        assert!(structural_only(&r), "only the acceptance is missing (CI not measured behind it): the acceptance path {}", r);
        let r = verify_done(&repo, "T-9", "#21", &landed, "WARN", "PASS", false, &acc_ok(), &feature);
        assert!(r["ok"] == json!(false) && has(&r, "refused", "dogfood_internal_only_awaiting:ci|acceptance"), "{}", r);
        assert!(!structural_only(&r), "a negative slice verdict is measured {}", r);
        // control: the evaluation plan has a required scenario not run — never passed on the exit's word
        let plan = json!({"id": "EP-1", "condition_id": "OC-X", "commit": landed, "base": fx.before, "binding": true,
                          "operation_check": {"required": false}, "required": [{"scenario_id": "SC-1", "version": "v1"}], "gaps": []});
        fs::write(&plans, format!("{}\n", plan)).unwrap();
        let pr = json!({"id": "PR-1", "kind": "plan_review", "plan_id": "EP-1", "verdict": "adequate"}).to_string();
        write(&[deployed.clone(), answer("OB-n1", "s1"), settled.clone(), pr]);
        let r = verify();
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(r["refused"].as_array().unwrap().iter().any(|x| x.as_str().unwrap_or("").starts_with("dogfood_internal_only_awaiting:") && x.as_str().unwrap().contains("evaluation")), "{}", r);
        fs::remove_file(&plans).unwrap();
        // a binding for another scenario digest, or for another landing: as before
        for other in [review("OR-2", "s2", &landed, "internal_only"), review("OR-3", "s1", &fx.docs, "internal_only")] {
            write(&[deployed.clone(), answer("OB-n1", "s1"), other]);
            let r = verify();
            assert!(r["ok"] == json!(false) && has(&r, "refused", "dogfood_observation_unmeasured"), "{}", r);
            assert!(has(&r, "refused", "use_site_check_missing:sales"), "{}", r);
        }
        // a changed scenario: the operator's newer answer (another digest) re-opens it
        write(&[deployed.clone(), answer("OB-n1", "s1"), settled.clone(), answer("OB-n2", "s2")]);
        assert!(has(&verify(), "refused", "dogfood_observation_unmeasured"));
        // recipe_gap stays as today — and a later recipe_gap review of the same binding replaces an internal_only one
        write(&[deployed.clone(), answer("OB-n1", "s1"), review("OR-4", "s1", &landed, "recipe_gap")]);
        assert!(has(&verify(), "refused", "dogfood_observation_unmeasured"));
        write(&[deployed.clone(), answer("OB-n1", "s1"), settled.clone(), review("OR-5", "s1", &landed, "recipe_gap")]);
        assert!(has(&verify(), "refused", "dogfood_observation_unmeasured"));
        // a use-site check that saw it not working is never overridden
        write(&[deployed.clone(), check_row("OB-c2", "OC-X", &later, json!(false)), answer("OB-n1", "s1"), settled.clone()]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_not_working:sales"), "{}", r);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn wp3_an_internal_only_review_settles_a_no_probe_use_site_check_only_beside_ci_acceptance_and_evaluation() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        let green = r#"{"required":["ci"],"commit":{"ci":"success"}}"#;
        let red = r#"{"required":["ci"],"commit":{"ci":"failure"}}"#;
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", green);
        let fx = use_site_fixture("wp3");
        let (repo, led, reg) = (fx.repo.clone(), fx.led.clone(), fx.reg.clone());
        let (landed, later) = (fx.landed.clone(), fx.later.clone());
        let plans = fx.base.join("evaluation_plans.jsonl");
        let has = |r: &Value, key: &str, want: &str| r[key].as_array().map(|a| a.iter().any(|x| x == want)).unwrap_or(false);
        let feature = Close {
            kind: "feature".into(),
            condition_id: "OC-X".into(),
            observations: Some(led.clone()),
            plans: Some(plans.clone()),
            open: true,
            project: "lane-x".into(),
            use_sites: Some(reg.clone()),
            ..Default::default()
        };
        let verify_av = |av: &str| verify_done(&repo, "T-9", "#21", &landed, "PASS", av, false, &acc_ok(), &feature);
        let verify = || verify_av("PASS");
        let deployed = deploy_row("OB-d2", &later, "success");
        let dogfood_ok = json!({"id": "OB-dg", "kind": "dogfood", "condition_id": "OC-X", "as_expected": true, "state": "ok",
                                "operator": "azure|m", "scenario_sha256": "d1", "evidence": ["cli_1.txt"],
                                "landed_commit": landed, "observed_commit": later})
        .to_string();
        let nop = |id: &str, scen: &str, site: &str| {
            json!({"id": id, "kind": "use_site_check", "site": site, "condition_id": "OC-X", "as_expected": null,
                   "state": "unmeasurable", "unmeasured_reason": "not_observed", "operator": "deployed_probe",
                   "scenario_sha256": scen, "landed_commit": landed, "observed_commit": later,
                   "why": "the operator found nothing to do on the site for these items; and the deployed head cannot be judged by the condition's probe: OC-X names no e2e probe",
                   "no_instrument": {"cause": "no_probe", "probe_sha256": "", "absent": [], "deployed_commit": later, "item_paths_sha256": ""}})
            .to_string()
        };
        let other_reason = |id: &str, scen: &str, reason: &str, cause: Option<&str>| {
            let mut v = json!({"id": id, "kind": "use_site_check", "site": "sales", "condition_id": "OC-X", "as_expected": null,
                               "state": "unmeasurable", "unmeasured_reason": reason, "operator": "deployed_probe",
                               "scenario_sha256": scen, "landed_commit": landed, "observed_commit": later, "why": "x"});
            if let Some(c) = cause {
                v["no_instrument"] = json!({"cause": c});
            }
            v.to_string()
        };
        let review = |id: &str, scen: &str, on: &str, disp: &str| {
            json!({"id": id, "kind": "operability_review", "condition_id": "OC-X", "state": "ok", "answers": "OB-n1",
                   "scenario_sha256": scen, "landed_commit": on, "operability_disposition": disp, "verdict": "NOT_OPERABLE"})
            .to_string()
        };
        let write = |rows: &[String]| fs::write(&led, rows.iter().map(|l| format!("{}\n", l)).collect::<String>()).unwrap();
        let settled = review("OR-1", "n1", &landed, "internal_only");
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales")]);
        let r = verify();
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(has(&r, "refused", "use_site_check_unmeasured:sales"), "{}", r);
        assert!(r.get("internal_exit").is_none() || r["internal_exit"].is_null(), "no binding: as before {}", r);
        // the settled internal-only review of this check's digest and landing + CI green + acceptance + no plan: Done
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone()]);
        let r = verify();
        assert_eq!(r["ok"], json!(true), "{}", r);
        assert_eq!(r["dogfood"]["state"], json!("as_expected"), "the dogfood clause is its own: {}", r);
        assert_eq!(r["use_site"]["sites"][0]["state"], json!("internal_verified"), "{}", r);
        assert_eq!(r["use_site"]["sites"][0]["internal_review"], json!("OR-1"));
        assert_eq!((r["internal_exit"]["exit"].as_str(), r["internal_exit"]["passed"].as_bool()), (Some(INTERNAL_EXIT), Some(true)));
        assert!(receipt_admits_done(Some(&r), &landed).is_ok());
        // a newer check row of the same shape and digest (the planner asked again) stays settled
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone(), nop("OB-n2", "n1", "sales")]);
        assert_eq!(verify()["ok"], json!(true));
        // control: CI red / no acceptance / an evaluation scenario not run — never passed on the exit's word
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone()]);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", red);
        let r = verify();
        assert_eq!(r["ok"], json!(false), "{}", r);
        assert!(has(&r, "refused", "ci_not_green") && has(&r, "refused", "use_site_internal_only_awaiting:sales"), "{}", r);
        assert_eq!(r["use_site"]["sites"][0]["state"], json!("check_unmeasured"), "{}", r);
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", green);
        let r = verify_av("");
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_internal_only_awaiting:sales"), "{}", r);
        let plan = json!({"id": "EP-1", "condition_id": "OC-X", "commit": landed, "base": fx.before, "binding": true,
                          "operation_check": {"required": false}, "required": [{"scenario_id": "SC-1", "version": "v1"}], "gaps": []});
        fs::write(&plans, format!("{}\n", plan)).unwrap();
        let pr = json!({"id": "PR-1", "kind": "plan_review", "plan_id": "EP-1", "verdict": "adequate"}).to_string();
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone(), pr]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_internal_only_awaiting:sales"), "{}", r);
        fs::remove_file(&plans).unwrap();
        // control: a review of another digest, another landing, or a recipe_gap one (a later one replaces internal_only)
        for other in [review("OR-2", "n2", &landed, "internal_only"), review("OR-3", "n1", &fx.docs, "internal_only"),
                      review("OR-4", "n1", &landed, "recipe_gap")] {
            write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), other]);
            let r = verify();
            assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_check_unmeasured:sales"), "{}", r);
        }
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone(), review("OR-5", "n1", &landed, "recipe_gap")]);
        assert!(has(&verify(), "refused", "use_site_check_unmeasured:sales"));
        // control: a changed check (another digest) re-opens it
        write(&[deployed.clone(), dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone(), nop("OB-n3", "n3", "sales")]);
        assert!(has(&verify(), "refused", "use_site_check_unmeasured:sales"));
        // control: a check that could not observe for ANY OTHER reason is never settled: the site was down, no way in,
        // the probe reads a record / is absent on the head, or the row carries no no_instrument mark at all
        for row in [other_reason("OB-n1", "n1", "site_down", None), other_reason("OB-n1", "n1", "operator_identity_unavailable", None),
                    other_reason("OB-n1", "n1", "not_observed", Some("probe_reads_record")),
                    other_reason("OB-n1", "n1", "not_observed", Some("probe_absent_on_head")),
                    other_reason("OB-n1", "n1", "not_observed", None)] {
            write(&[deployed.clone(), dogfood_ok.clone(), row, settled.clone()]);
            let r = verify();
            assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_check_unmeasured:sales"), "{}", r);
            assert!(r.get("internal_exit").is_none() || r["internal_exit"].is_null(), "{}", r);
        }
        // control: a check that saw it not working (the latest one, or another site's latest) is never overridden
        let failed = |id: &str, site: &str| {
            json!({"id": id, "kind": "use_site_check", "site": site, "condition_id": "OC-X", "as_expected": false,
                   "state": "ok", "operator": "muse|m", "scenario_sha256": "ab", "evidence": ["steps.json"],
                   "landed_commit": landed, "observed_commit": later})
            .to_string()
        };
        write(&[deployed.clone(), dogfood_ok.clone(), failed("OB-f1", "sales"), nop("OB-n1", "n1", "sales"), settled.clone(), failed("OB-f2", "sales")]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_not_working:sales"), "{}", r);
        write(&[deployed.clone(), dogfood_ok.clone(), failed("OB-f3", "other"), nop("OB-n1", "n1", "sales"), settled.clone()]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_check_unmeasured:sales"), "a failure on any site: {}", r);
        let dogfood_bad = json!({"id": "OB-dg", "kind": "dogfood", "condition_id": "OC-X", "as_expected": false, "state": "ok",
                                 "operator": "azure|m", "scenario_sha256": "d1", "evidence": ["x"], "landed_commit": landed, "observed_commit": later})
        .to_string();
        write(&[deployed.clone(), dogfood_bad, nop("OB-n1", "n1", "sales"), settled.clone()]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "dogfood_not_as_expected") && has(&r, "refused", "use_site_check_unmeasured:sales"), "{}", r);
        // control: no check row at all (a missing check) is not a no-probe answer: no binding, refused as before
        write(&[deployed.clone(), dogfood_ok.clone(), settled.clone()]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_check_missing:sales"), "{}", r);
        // control: a deployment that does not carry the landing is never overridden
        write(&[dogfood_ok.clone(), nop("OB-n1", "n1", "sales"), settled.clone()]);
        let r = verify();
        assert!(r["ok"] == json!(false) && has(&r, "refused", "use_site_not_deployed:sales"), "{}", r);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&fx.base);
    }

    #[test]
    fn d5840_reconcile_holds_a_landing_waiting_on_its_use_site_and_closes_it_once_checked_there() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        std::env::set_var("INCIERGE_DONE_CI_FIXTURE_JSON", r#"{"required":[],"commit":{}}"#);
        let fx = use_site_fixture("reconcile");
        let _state_guard = set_test_reconcile_state_dir(fx.base.join("state"));
        TEST_USE_SITES.with(|c| *c.borrow_mut() = Some(fx.reg.clone()));
        let tasks = fx.base.join("tasks.jsonl");
        let row = json!({"id": "OC-X", "condition_id": "OC-X", "condition_kind": "fix", "sprint_id": "S0", "title": "x",
                         "status": "Todo", "lifecycle_stage": "awaiting_done_receipt", "landed_commit_sha": fx.landed,
                         "external_issue": "#21", "local_verify_passed": true, "audit_verdict": "PASS",
                         "audited_by": "cross_vendor:codex", "audit_builder_runner": "claude",
                         "audit_evidence_sha256": "a".repeat(64)});
        fs::write(&tasks, format!("{}\n", row)).unwrap();
        // the ledger's path names no lane; done-reconcile --project names it
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(
            (r["promoted_to_done"].clone(), r["routed_to_intake"].clone(), r["still_held"].clone()),
            (json!([]), json!([]), json!(1)),
            "a use-site refusal is measured: held, not sent to intake: {}",
            r
        );
        let latest = crate::gate::read_latest_jsonl(&tasks);
        let t = latest.iter().find(|t| t["id"] == json!("OC-X")).unwrap();
        assert_eq!((t["status"].as_str(), t["lifecycle_stage"].as_str()), (Some("Todo"), Some("awaiting_done_receipt")));
        assert!(t["done_refused"]["refused"].as_array().unwrap().iter().any(|x| x == "use_site_not_deployed:sales"), "{}", t);
        assert!(!structural_only(&t["done_refused"]));
        // deployed and checked there: the next measurement closes it
        let rows = format!("{}\n{}\n", deploy_row("OB-d2", &fx.later, "success"), check_row("OB-c1", "OC-X", &fx.later, json!(true)));
        fs::write(&fx.led, rows).unwrap();
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(r["promoted_to_done"], json!(["OC-X"]), "{}", r);
        let latest = crate::gate::read_latest_jsonl(&tasks);
        let t = latest.iter().find(|t| t["id"] == json!("OC-X")).unwrap();
        assert_eq!(t["status"], json!("Done"));
        assert_eq!(t["done_receipt"]["use_site"]["state"], json!("ok"));
        TEST_USE_SITES.with(|c| *c.borrow_mut() = None);
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let _ = fs::remove_dir_all(&fx.base);
    }


    fn spawns() -> usize {
        GIT_SPAWNS.with(|c| c.get())
    }

    fn gh_spawns() -> usize {
        GH_SPAWNS.with(|c| c.get())
    }

    /// a repo with a linear history c1 <- c2 <- c3 and a side commit `side` (a child of c1 that c2 / c3 do not contain)
    fn facts_repo(tag: &str) -> (std::path::PathBuf, String, String, String, String) {
        let base = std::env::temp_dir().join(format!("wp4c_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();
        assert!(Command::new("git").args(["init", "-q", "-b", "main"]).arg(&repo).output().unwrap().status.success());
        let c1 = commit_path(&repo, "a.txt", "c1");
        sh(&repo, &["checkout", "-q", "-b", "side"]);
        let side = commit_path(&repo, "side.txt", "side");
        sh(&repo, &["checkout", "-q", "main"]);
        let c2 = commit_path(&repo, "b.txt", "c2");
        let c3 = commit_path(&repo, "c.txt", "c3");
        if let Some(f) = facts_path(&repo) {
            let _ = fs::remove_file(f);     // a facts file left by an earlier run of the same pid
        }
        (repo, c1, c2, c3, side)
    }

    /// the in-process store forgotten, as a new process would start
    fn new_process(repo: &Path) {
        fact_stores().lock().unwrap_or_else(|p| p.into_inner()).remove(repo);
    }

    #[test]
    fn wp4c_ancestry_fact_is_measured_once_and_kept_for_the_next_process() {
        let (repo, c1, c2, c3, side) = facts_repo("facts");
        let file = facts_path(&repo).unwrap();
        assert!(!file.starts_with(&repo), "D-0001: the facts are incierge's state, not the product repo's: {}", file.display());
        let s0 = spawns();
        assert_eq!(commit_contains(&repo, &c2, &c1), Some(true));
        let cost = spawns() - s0;
        assert!(cost > 0, "the first question asks git");
        let s1 = spawns();
        assert_eq!(commit_contains(&repo, &c2, &c1), Some(true));
        assert_eq!(spawns(), s1, "the same pair again in the process spawns nothing");
        // not written until flushed; written, a new process reads it instead of asking git
        assert!(!file.exists());
        flush_facts(&repo);
        assert!(file.is_file());
        new_process(&repo);
        let s2 = spawns();
        assert_eq!(commit_contains(&repo, &c2, &c1), Some(true));
        assert_eq!(spawns(), s2, "the next process spawns nothing for a fact on file");
        // a "no" is a fact too, and it is the same answer a fresh measurement gives
        let fresh = {
            new_process(&repo);
            let _ = fs::remove_file(&file);
            commit_contains(&repo, &side, &c2)
        };
        assert_eq!(fresh, Some(false), "a side commit does not hold c2");
        let s3 = spawns();
        assert_eq!(commit_contains(&repo, &side, &c2), Some(false));
        assert_eq!(spawns(), s3);
        // FALSE SIDE: any other pair (a different tree, a different sha, the other direction) asks git again
        for (tree, sha, want) in [(&c3, &c1, true), (&c3, &c2, true), (&c1, &c2, false), (&c2, &c3, false)] {
            let before = spawns();
            let got = commit_contains(&repo, tree, sha);
            assert!(spawns() > before, "a pair never asked is measured: {} {}", tree, sha);
            assert_eq!(got, Some(want), "{} {}", tree, sha);
        }
        // the deploy question has its own key (a "c" fact is not a "d" fact)
        let before = spawns();
        assert_eq!(deploy_contains(&repo, &c3, &c1), Some(true));
        assert!(spawns() > before);
        let before = spawns();
        assert_eq!(deploy_contains(&repo, &c3, &c1), Some(true));
        assert_eq!(spawns(), before);
        let _ = fs::remove_dir_all(repo.parent().unwrap());
    }

    #[test]
    fn wp4c_a_fact_is_kept_only_for_two_full_ids_a_definite_answer_and_a_complete_repo() {
        let (repo, c1, c2, _c3, _side) = facts_repo("nokeep");
        let file = facts_path(&repo).unwrap();
        // a short id and a ref name are not keys: asked every time
        for (tree, sha) in [(c2[..12].to_string(), c1[..12].to_string()), ("main".to_string(), c1.clone()), (c2.clone(), "HEAD~1".to_string())] {
            let b = spawns();
            assert_eq!(commit_contains(&repo, &tree, &sha), Some(true), "{} {}", tree, sha);
            let mid = spawns();
            assert!(mid > b);
            assert_eq!(commit_contains(&repo, &tree, &sha), Some(true));
            assert_eq!(spawns() - mid, mid - b, "asked again, the same number of times: {} {}", tree, sha);
        }
        // a question git cannot answer (an id it does not hold) is None, and is not kept: it may be there next tick
        let unknown = "ab".repeat(20);
        let b = spawns();
        assert_eq!(commit_contains(&repo, &c2, &unknown), None);
        let mid = spawns();
        assert!(mid > b);
        assert_eq!(commit_contains(&repo, &c2, &unknown), None);
        assert!(spawns() > mid, "None is asked again");
        flush_facts(&repo);
        assert!(!file.exists() || !fs::read_to_string(&file).unwrap().contains(&unknown), "None never reaches the file");
        // a shallow repository keeps nothing (an unfetched ancestor would read as "no")
        fs::write(repo.join(".git").join("shallow"), format!("{}\n", c1)).unwrap();
        let (b, _) = (spawns(), 0);
        let _ = commit_contains(&repo, &c2, &c1);
        let mid = spawns();
        assert!(mid > b);
        let _ = commit_contains(&repo, &c2, &c1);
        assert!(spawns() > mid, "shallow: asked again");
        flush_facts(&repo);
        assert!(!file.exists(), "shallow: nothing written");
        let _ = fs::remove_dir_all(repo.parent().unwrap());
    }

    #[test]
    fn wp4c_an_unusable_facts_file_is_ignored_and_replaced() {
        let (repo, c1, c2, _c3, _side) = facts_repo("corrupt");
        let file = facts_path(&repo).unwrap();
        let key = format!("c|{}|{}", c2, c1);
        // a file that says "no" for a true pair, but is not valid for this reader: the version, a non-bool entry, garbage
        for bad in [
            format!("{{\"v\":2,\"facts\":{{\"{}\":false}}}}", key),
            format!("{{\"v\":1,\"facts\":{{\"{}\":false,\"x\":\"yes\"}}}}", key),
            "not json at all".to_string(),
            format!("{{\"v\":1}}"),
        ] {
            fs::write(&file, &bad).unwrap();
            new_process(&repo);
            let b = spawns();
            assert_eq!(commit_contains(&repo, &c2, &c1), Some(true), "{}", bad);
            assert!(spawns() > b, "an unusable file is not believed: {}", bad);
            flush_facts(&repo);
            assert!(read_facts_file(&file).is_ok(), "replaced by a readable file");
            assert_eq!(read_facts_file(&file).unwrap().get(&key), Some(&true));
        }
        let _ = fs::remove_dir_all(repo.parent().unwrap());
    }

    #[test]
    fn wp4c_the_facts_file_is_bounded() {
        let (repo, c1, c2, _c3, _side) = facts_repo("bound");
        let file = facts_path(&repo).unwrap();
        let mut facts = serde_json::Map::new();
        for i in 0..=FACTS_MAX {
            facts.insert(format!("c|{:040x}|{:040x}", i, i + 1), json!(true));
        }
        fs::write(&file, json!({"v": FACTS_VERSION, "facts": facts}).to_string()).unwrap();
        new_process(&repo);
        assert_eq!(commit_contains(&repo, &c2, &c1), Some(true));
        flush_facts(&repo);
        let kept = read_facts_file(&file).unwrap();
        assert!(kept.len() <= FACTS_MAX, "{}", kept.len());
        assert_eq!(kept.len(), 1, "over the bound only the facts this run asked for stay: {}", kept.len());
        assert_eq!(kept.get(&format!("c|{}|{}", c2, c1)), Some(&true));
        // control: under the bound everything stays
        fs::write(&file, json!({"v": FACTS_VERSION, "facts": {format!("c|{:040x}|{:040x}", 1, 2): true}}).to_string()).unwrap();
        new_process(&repo);
        assert_eq!(commit_contains(&repo, &c2, &c1), Some(true));
        flush_facts(&repo);
        assert_eq!(read_facts_file(&file).unwrap().len(), 2);
        let _ = fs::remove_dir_all(repo.parent().unwrap());
    }

    /// plan + results for OC-1 on `on`, with the scenario's one result observed on `seen`
    fn eval_ledgers(base: &Path, on: &str, before: &str, seen: &str, as_expected: bool) -> (std::path::PathBuf, std::path::PathBuf) {
        let (plans, obs) = (base.join("evaluation_plans.jsonl"), base.join("observations.jsonl"));
        let plan = json!({"id": "EP-1", "condition_id": "OC-1", "commit": on, "base": before, "binding": true,
                          "required": [{"scenario_id": "SC-1", "version": "v1"}], "gaps": []});
        fs::write(&plans, format!("{}\n", plan)).unwrap();
        let rows = [
            json!({"id": "OB-1", "kind": "scenario", "scenario_id": "SC-1", "scenario_version": "v1", "observed_commit": seen,
                   "as_expected": as_expected, "state": "ok"}),
            json!({"id": "PR-1", "kind": "plan_review", "plan_id": "EP-1", "verdict": "adequate"}),
        ];
        fs::write(&obs, rows.iter().map(|r| format!("{}\n", r)).collect::<String>()).unwrap();
        (plans, obs)
    }

    #[test]
    fn wp4c_evaluation_asks_git_once_per_pair_and_still_reads_the_ledger_fresh() {
        let (repo, c1, c2, _c3, side) = facts_repo("eval");
        let base = repo.parent().unwrap().to_path_buf();
        let (plans, obs) = eval_ledgers(&base, &c1, &c1, &c2, true); // c1 is the plan's commit; the result is on c2 (holds c1)
        let ev = || evaluation_state(Some(&plans), Some(&obs), "OC-1", &c1, Some(&repo));
        let s0 = spawns();
        assert!(matches!(ev(), Ok(Evaluation::Met { .. })), "a pass on a later commit that holds the landing counts");
        let cost = spawns() - s0;
        assert!(cost > 0);
        let s1 = spawns();
        assert!(matches!(ev(), Ok(Evaluation::Met { .. })));
        assert_eq!(spawns(), s1, "the same evaluation again asks git nothing (before: {} spawns each time)", cost);
        // the verdict is the ledger's, never the cache's: the same pair, a result that now fails -> not Met
        let (plans2, obs2) = eval_ledgers(&base, &c1, &c1, &c2, false);
        let r = evaluation_state(Some(&plans2), Some(&obs2), "OC-1", &c1, Some(&repo));
        assert!(!matches!(r, Ok(Evaluation::Met { .. })), "a failing result is not met although the pair is on file: {:?}", r);
        assert_eq!(spawns(), s1, "and it needed no git call either");
        // control: a result on a commit that does NOT hold the landing never counts (its pair is measured, then false)
        let (plans3, obs3) = eval_ledgers(&base, &c2, &c1, &side, true);
        let b = spawns();
        let r = evaluation_state(Some(&plans3), Some(&obs3), "OC-1", &c2, Some(&repo));
        assert!(spawns() > b, "a new pair is measured");
        assert!(matches!(r, Ok(Evaluation::Pending { .. })), "not run on the plan's commit, not held downstream: {:?}", r);
        let _ = fs::remove_dir_all(&base);
    }

    fn fake_gh(base: &Path) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = base.join("fake_gh");
        let body = "#!/bin/sh\ncase \"$2\" in\n  */protection/required_status_checks) echo '{\"contexts\":[\"ci\"]}';;\n  */rules/branches/main) echo '[]';;\n  *fail*) echo 'boom' >&2; exit 1;;\n  *missing*) echo 'gh: Not Found (HTTP 404)' >&2; exit 1;;\n  */check-runs*) echo '{\"check_runs\":[{\"name\":\"ci\",\"status\":\"completed\",\"conclusion\":\"success\",\"completed_at\":\"2026-01-01T00:00:00Z\"}]}';;\n  */status) echo '{\"statuses\":[]}';;\n  *) echo '{}';;\nesac\n";
        fs::write(&bin, body).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[test]
    fn wp4c_github_answers_are_shared_inside_one_reconcile_and_not_beyond_it() {
        let base = std::env::temp_dir().join(format!("wp4c_gh_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        TEST_GH_BIN.with(|b| *b.borrow_mut() = Some(fake_gh(&base)));
        let path = "repos/o/r/commits/abc/status";
        // no scope: every call is a spawn (nothing is kept between reconciles)
        let b = gh_spawns();
        assert_eq!(gh_json(path).unwrap(), Some(json!({"statuses": []})));
        assert_eq!(gh_json(path).unwrap(), Some(json!({"statuses": []})));
        assert_eq!(gh_spawns() - b, 2);
        {
            let _scope = GhMemoScope::open();
            let b = gh_spawns();
            let first = gh_json(path).unwrap();
            assert_eq!(gh_json(path).unwrap(), first);
            assert_eq!(gh_spawns() - b, 1, "inside a scope the same path is asked once");
            // a different path (another commit) is its own question
            assert_eq!(gh_json("repos/o/r/commits/def/status").unwrap(), Some(json!({"statuses": []})));
            assert_eq!(gh_spawns() - b, 2);
            // a 404 is a measured answer (no such declaration) and is kept; a failure is not
            let b = gh_spawns();
            assert_eq!(gh_json("repos/o/r/missing").unwrap(), None);
            assert_eq!(gh_json("repos/o/r/missing").unwrap(), None);
            assert_eq!(gh_spawns() - b, 1);
            let b = gh_spawns();
            assert!(gh_json("repos/o/r/fail").is_err());
            assert!(gh_json("repos/o/r/fail").is_err());
            assert_eq!(gh_spawns() - b, 2, "an error is asked again");
        }
        // the scope's end forgets everything
        let b = gh_spawns();
        let _ = gh_json(path).unwrap();
        assert_eq!(gh_spawns() - b, 1, "a new reconcile asks again");
        TEST_GH_BIN.with(|b| *b.borrow_mut() = None);
        let _ = fs::remove_dir_all(&base);
    }

    /// two held rows landed by the same commit, a GitHub origin and a (fake) gh: one reconcile asks GitHub for the
    /// repo's required checks and the commit's states once, not once per row; each row is still judged on its own inputs
    #[test]
    fn wp4c_reconcile_asks_github_once_for_rows_that_share_a_commit_and_judges_each_row_itself() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("INCIERGE_TEST_RECEIPT_KEY_FILE", std::env::temp_dir().join("incierge_test_receipt.key"));
        std::env::remove_var("INCIERGE_DONE_CI_FIXTURE_JSON");
        let fx = use_site_fixture("wp4c_rec");
        sh(&fx.repo, &["remote", "set-url", "origin", "https://github.com/o/r.git"]);
        let _state_guard = set_test_reconcile_state_dir(fx.base.join("state"));
        TEST_GH_BIN.with(|b| *b.borrow_mut() = Some(fake_gh(&fx.base)));
        let tasks = fx.base.join("tasks.jsonl");
        let row = |id: &str, audit: &str| {
            json!({"id": id, "condition_id": id, "condition_kind": "fix", "sprint_id": "S0", "title": "x",
                   "status": "Todo", "lifecycle_stage": "awaiting_done_receipt", "landed_commit_sha": fx.landed,
                   "external_issue": "#21", "local_verify_passed": true, "audit_verdict": audit,
                   "audited_by": "cross_vendor:codex", "audit_builder_runner": "claude",
                   "audit_evidence_sha256": "a".repeat(64)})
        };
        let write = |rows: &[Value]| fs::write(&tasks, rows.iter().map(|r| format!("{}\n", r)).collect::<String>()).unwrap();
        let state_of = |id: &str| {
            crate::gate::read_latest_jsonl(&tasks).iter().find(|t| t["id"] == json!(id)).cloned().unwrap()
        };
        // the same commit, two rows: required checks (2 calls) + check-runs + status = 4 calls, not 8
        write(&[row("OC-A", "PASS"), row("OC-B", "BLOCK")]);
        let b = gh_spawns();
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(r["checked"], json!(2), "{}", r);
        // OC-B is refused by its own audit verdict before CI is asked: the one that asks is OC-A
        assert_eq!(gh_spawns() - b, 4, "{}", r);
        assert_eq!((state_of("OC-A")["status"].clone(), state_of("OC-B")["status"].clone()), (json!("Done"), json!("Todo")), "{}", r);
        // two rows that both reach CI: the second is answered from the first's GitHub answers
        write(&[row("OC-C", "PASS"), row("OC-D", "PASS")]);
        let b = gh_spawns();
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(gh_spawns() - b, 4, "{}", r);
        assert_eq!((state_of("OC-C")["status"].clone(), state_of("OC-D")["status"].clone()), (json!("Done"), json!("Done")), "{}", r);
        // a Done is computed fresh from the row each time: the same landing, an audit that now blocks, is held
        write(&[row("OC-E", "BLOCK")]);
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(r["still_held"], json!(1), "{}", r);
        assert_eq!(state_of("OC-E")["status"], json!("Todo"));
        write(&[row("OC-E", "PASS")]);
        let r = reconcile_for(&fx.repo, &tasks, "2026-11-03T00:00:00Z", true, 50, Some("lane-x"));
        assert_eq!(r["promoted_to_done"], json!(["OC-E"]), "the changed input promotes it at once: {}", r);
        // nothing of the reconcile's GitHub memo outlives it
        assert!(GH_MEMO.with(|m| m.borrow().is_none()));
        TEST_GH_BIN.with(|b| *b.borrow_mut() = None);
        let _ = fs::remove_dir_all(&fx.base);
    }
}
