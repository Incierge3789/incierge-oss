
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub const PACKET_SCHEMA: &str = "incierge.bus.packet.v2";
/// A body carries facts and references, not logs or diffs: those are passed by reference (`evidence_refs`).
pub const BODY_MAX_BYTES: usize = 16 * 1024;
pub const TEXT_MAX_CHARS: usize = 2000;
pub const TTL_MAX_SEC: i64 = 7 * 86_400;
pub const LEASE_MAX_SEC: i64 = 24 * 3600;
pub const EVIDENCE_REF_MAX_CHARS: usize = 300;

pub const INTENTS: [&str; 11] = [
    "CONSULT_BOTTLENECK",
    "PROPOSE_PLAN",
    "CHALLENGE",
    "AMEND_PLAN",
    "CLAIM_LEASE",
    "RELEASE_LEASE",
    "DELEGATE_TASK",
    "SUBMIT_PATCH",
    "REPORT_EVIDENCE",
    "BOTTLENECK_SHIFT",
    "HUMAN_GATE_ESCALATION",
];
/// The intents that assert something about the system or about another's plan: each needs evidence.
pub const EVIDENCE_REQUIRED: [&str; 5] =
    ["CONSULT_BOTTLENECK", "PROPOSE_PLAN", "CHALLENGE", "AMEND_PLAN", "REPORT_EVIDENCE"];
/// A review of another's packet: its sender must not be of the reviewed sender's model family.
pub const REVIEW_INTENTS: [&str; 2] = ["CHALLENGE", "AMEND_PLAN"];
pub const ROLES: [&str; 4] = ["architect", "implementer", "cross-judge", "integrator"];
pub const VERDICTS: [&str; 3] = ["approve", "approve_with_amendment", "reject"];
pub const OUTCOMES: [&str; 3] = ["verified", "refuted", "blocked"];

pub const THREAD_OPEN: &str = "OPEN";
pub const THREAD_CLAIMED: &str = "CLAIMED";
pub const THREAD_REPLIED: &str = "REPLIED";
pub const THREAD_RESOLVED: &str = "RESOLVED";
pub const THREAD_EXPIRED: &str = "EXPIRED_ESCALATED";
pub const THREAD_EVENTS: [&str; 4] = ["claim", "reply", "resolve", "expire"];

/// What a body field must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// a non-empty string of at most TEXT_MAX_CHARS
    Text,
    /// a non-empty array of Text
    Texts,
    /// an array of Text that may be empty
    TextsOrEmpty,
    /// a non-empty array of {metric: Text, value: number | string | bool, window: Text}
    Facts,
    /// a non-empty array of {order: integer >= 1, action: Text, target_paths?: Claims}
    Steps,
    /// one of VERDICTS
    Verdict,
    /// an array of {target, failure_mode, countermeasure: Text}; empty only with verdict approve
    BlindSpots,
    /// a non-empty array of path claims (`normalize_claim`)
    Claims,
    /// an integer in 1..=LEASE_MAX_SEC
    LeaseSec,
    /// 7 to 40 hex digits
    Sha,
    /// Sha or null
    ShaOrNull,
    /// one of OUTCOMES
    Outcome,
    /// a non-empty object
    Object,
    /// an object or an array, possibly empty
    Structure,
    /// an integer in 1..=7 (the blocking conditions)
    BlockingCategory,
    /// an array of at least two Text
    Options,
}

struct BodySpec {
    required: &'static [(&'static str, Kind)],
    optional: &'static [(&'static str, Kind)],
}

fn body_spec(intent: &str) -> Option<BodySpec> {
    use Kind::*;
    let spec = match intent {
        "CONSULT_BOTTLENECK" => BodySpec {
            required: &[("observed_facts", Facts), ("hypothesis", Text), ("proposed_steps", Steps)],
            optional: &[("goal_ref", Text), ("open_risks", TextsOrEmpty)],
        },
        "PROPOSE_PLAN" => BodySpec {
            required: &[("goal_ref", Text), ("proposed_steps", Steps), ("invariants", Texts), ("falsifiable_check", Text)],
            optional: &[("open_risks", TextsOrEmpty)],
        },
        "CHALLENGE" | "AMEND_PLAN" => BodySpec {
            required: &[("verdict", Verdict), ("blind_spots", BlindSpots)],
            optional: &[("proposed_steps", Steps)],
        },
        "CLAIM_LEASE" => BodySpec {
            required: &[("target_paths", Claims), ("lease_sec", LeaseSec), ("reason_ref", Text)],
            optional: &[],
        },
        "RELEASE_LEASE" => BodySpec {
            required: &[("target_paths", Claims), ("reason_ref", Text)],
            optional: &[("lease_sec", LeaseSec)],
        },
        "DELEGATE_TASK" => BodySpec {
            required: &[("item_id", Text), ("target_paths", Claims), ("acceptance_probe", Text), ("constraints", Structure)],
            optional: &[("goal_ref", Text), ("lease_sec", LeaseSec)],
        },
        "SUBMIT_PATCH" => BodySpec {
            required: &[("base_sha", Sha), ("target_paths", Claims), ("patch_artifact_path", Text), ("probe_cmd", Text)],
            optional: &[("goal_ref", Text)],
        },
        "REPORT_EVIDENCE" => BodySpec {
            required: &[("outcome", Outcome), ("measured_metrics", Facts), ("commit_sha", ShaOrNull), ("artifact_paths", TextsOrEmpty)],
            optional: &[("goal_ref", Text), ("synced_sha", Sha)],
        },
        "BOTTLENECK_SHIFT" => BodySpec {
            required: &[("prev_bottleneck", Text), ("current_bottleneck", Text), ("stage_weights", Object)],
            optional: &[("recommended_shift", Text), ("observed_facts", Facts)],
        },
        "HUMAN_GATE_ESCALATION" => BodySpec {
            required: &[("blocking_category", BlockingCategory), ("minimal_decision_needed", Text), ("options", Options)],
            optional: &[("goal_ref", Text)],
        },
        _ => return None,
    };
    Some(spec)
}

/// The mailbox's identity form: a letter or digit, then up to 63 of letters, digits, `_`, `.`, `-`.
pub fn is_identity(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    s.len() <= 64 && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_text(v: &Value) -> bool {
    v.as_str().map(|s| !s.trim().is_empty() && s.chars().count() <= TEXT_MAX_CHARS).unwrap_or(false)
}

fn is_sha(v: &Value) -> bool {
    v.as_str()
        .map(|s| (7..=40).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn int_in(v: &Value, lo: i64, hi: i64) -> bool {
    // an integer written as an integer: 1.0, "1" and true are not one
    (v.is_i64() || v.is_u64()) && v.as_i64().map(|n| n >= lo && n <= hi).unwrap_or(false)
}

fn texts(v: &Value, allow_empty: bool) -> bool {
    v.as_array().map(|a| (allow_empty || !a.is_empty()) && a.iter().all(is_text)).unwrap_or(false)
}

fn only_keys(obj: &Map<String, Value>, allowed: &[&str]) -> bool {
    obj.keys().all(|k| allowed.contains(&k.as_str()))
}

fn claims_ok(v: &Value) -> bool {
    v.as_array()
        .map(|a| !a.is_empty() && a.iter().all(|c| c.as_str().map(|s| normalize_claim(s).is_ok()).unwrap_or(false)))
        .unwrap_or(false)
}

fn kind_ok(kind: Kind, v: &Value, body: &Map<String, Value>) -> bool {
    match kind {
        Kind::Text => is_text(v),
        Kind::Texts => texts(v, false),
        Kind::TextsOrEmpty => texts(v, true),
        Kind::Facts => v
            .as_array()
            .map(|a| {
                !a.is_empty()
                    && a.iter().all(|f| {
                        f.as_object()
                            .map(|o| {
                                only_keys(o, &["metric", "value", "window"])
                                    && o.get("metric").map(is_text).unwrap_or(false)
                                    && o.get("window").map(is_text).unwrap_or(false)
                                    && o.get("value")
                                        .map(|x| x.is_number() || x.is_boolean() || is_text(x))
                                        .unwrap_or(false)
                            })
                            .unwrap_or(false)
                    })
            })
            .unwrap_or(false),
        Kind::Steps => v
            .as_array()
            .map(|a| {
                !a.is_empty()
                    && a.iter().all(|s| {
                        s.as_object()
                            .map(|o| {
                                only_keys(o, &["order", "action", "target_paths"])
                                    && o.get("order").map(|x| int_in(x, 1, 10_000)).unwrap_or(false)
                                    && o.get("action").map(is_text).unwrap_or(false)
                                    && o.get("target_paths").map(claims_ok).unwrap_or(true)
                            })
                            .unwrap_or(false)
                    })
            })
            .unwrap_or(false),
        Kind::Verdict => v.as_str().map(|s| VERDICTS.contains(&s)).unwrap_or(false),
        Kind::BlindSpots => v
            .as_array()
            .map(|a| {
                let approve = body.get("verdict").and_then(|x| x.as_str()) == Some("approve");
                (approve || !a.is_empty())
                    && a.iter().all(|b| {
                        b.as_object()
                            .map(|o| {
                                only_keys(o, &["target", "failure_mode", "countermeasure"])
                                    && ["target", "failure_mode", "countermeasure"]
                                        .iter()
                                        .all(|k| o.get(*k).map(is_text).unwrap_or(false))
                            })
                            .unwrap_or(false)
                    })
            })
            .unwrap_or(false),
        Kind::Claims => claims_ok(v),
        Kind::LeaseSec => int_in(v, 1, LEASE_MAX_SEC),
        Kind::Sha => is_sha(v),
        Kind::ShaOrNull => v.is_null() || is_sha(v),
        Kind::Outcome => v.as_str().map(|s| OUTCOMES.contains(&s)).unwrap_or(false),
        Kind::Object => v.as_object().map(|o| !o.is_empty()).unwrap_or(false),
        Kind::Structure => v.is_object() || v.is_array(),
        Kind::BlockingCategory => int_in(v, 1, 7),
        Kind::Options => v.as_array().map(|a| a.len() >= 2 && a.iter().all(is_text)).unwrap_or(false),
    }
}

/// `@role/<one of ROLES>`, `@session/<id>` or `@host/<name>`: a role, a session or a host — never a vendor name.
pub fn address_ok(to: &str) -> bool {
    if let Some(role) = to.strip_prefix("@role/") {
        return ROLES.contains(&role);
    }
    if let Some(rest) = to.strip_prefix("@session/").or_else(|| to.strip_prefix("@host/")) {
        return is_identity(rest);
    }
    false
}

/// A reference to evidence: `path:line`, `path#anchor`, a path, or a commit — one token, nothing pasted.
pub fn evidence_ref_ok(r: &str) -> bool {
    !r.is_empty()
        && r.chars().count() <= EVIDENCE_REF_MAX_CHARS
        && !r.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn envelope_errors(env: &Map<String, Value>, errors: &mut Vec<String>) {
    const KEYS: [&str; 9] =
        ["thread_id", "reply_to", "from", "to", "intent", "priority", "ttl_sec", "expect_reply_intent", "idempotency_key"];
    for k in env.keys() {
        if !KEYS.contains(&k.as_str()) {
            errors.push(format!("envelope.unknown_field:{k}"));
        }
    }
    for k in KEYS {
        if !env.contains_key(k) {
            errors.push(format!("envelope.missing:{k}"));
        }
    }
    if let Some(v) = env.get("thread_id") {
        if !v.as_str().map(is_identity).unwrap_or(false) {
            errors.push("envelope.thread_id_invalid".into());
        }
    }
    if let Some(v) = env.get("reply_to") {
        if !(v.is_null() || int_in(v, 1, i64::MAX)) {
            errors.push("envelope.reply_to_invalid".into());
        }
    }
    match env.get("from").and_then(|v| v.as_object()) {
        Some(from) => {
            const FROM: [&str; 5] = ["runner", "model", "model_family", "host", "session_id"];
            for k in from.keys() {
                if !FROM.contains(&k.as_str()) {
                    errors.push(format!("envelope.from.unknown_field:{k}"));
                }
            }
            for k in ["runner", "model_family", "host", "session_id"] {
                if !from.get(k).and_then(|v| v.as_str()).map(is_identity).unwrap_or(false) {
                    errors.push(format!("envelope.from.{k}_invalid"));
                }
            }
            if let Some(m) = from.get("model") {
                if !m.as_str().map(is_identity).unwrap_or(false) {
                    errors.push("envelope.from.model_invalid".into());
                }
            }
        }
        None => {
            if env.contains_key("from") {
                errors.push("envelope.from_invalid".into());
            }
        }
    }
    if let Some(v) = env.get("to") {
        if !v.as_str().map(address_ok).unwrap_or(false) {
            errors.push("envelope.to_invalid".into());
        }
    }
    if let Some(v) = env.get("intent") {
        if !v.as_str().map(|s| INTENTS.contains(&s)).unwrap_or(false) {
            errors.push("envelope.intent_unknown".into());
        }
    }
    if let Some(v) = env.get("priority") {
        if !int_in(v, 0, 9) {
            errors.push("envelope.priority_invalid".into());
        }
    }
    if let Some(v) = env.get("ttl_sec") {
        if !int_in(v, 1, TTL_MAX_SEC) {
            errors.push("envelope.ttl_sec_invalid".into());
        }
    }
    if let Some(v) = env.get("expect_reply_intent") {
        let ok = v
            .as_array()
            .map(|a| {
                let mut seen = BTreeSet::new();
                a.iter().all(|x| x.as_str().map(|s| INTENTS.contains(&s) && seen.insert(s)).unwrap_or(false))
            })
            .unwrap_or(false);
        if !ok {
            errors.push("envelope.expect_reply_intent_invalid".into());
        }
    }
    if let Some(v) = env.get("idempotency_key") {
        if !v.as_str().map(is_identity).unwrap_or(false) {
            errors.push("envelope.idempotency_key_invalid".into());
        }
    }
}

fn body_errors(intent: &str, body: &Map<String, Value>, errors: &mut Vec<String>) {
    let Some(spec) = body_spec(intent) else { return };
    for (name, kind) in spec.required {
        match body.get(*name) {
            None => errors.push(format!("body.missing:{name}")),
            Some(v) if !kind_ok(*kind, v, body) => errors.push(format!("body.invalid:{name}")),
            Some(_) => {}
        }
    }
    for (name, v) in body {
        if spec.required.iter().any(|(n, _)| n == name) {
            continue;
        }
        match spec.optional.iter().find(|(n, _)| n == name) {
            None => errors.push(format!("body.unknown_field:{name}")),
            Some((_, kind)) if !kind_ok(*kind, v, body) => errors.push(format!("body.invalid:{name}")),
            Some(_) => {}
        }
    }
}

/// Every reason a packet is not a valid `incierge.bus.packet.v2` (empty = valid). `parent` is the packet that
/// `envelope.reply_to` names, as the store holds it; it must be given exactly when the packet is a reply.
pub fn packet_errors(packet: &Value, parent: Option<&Value>) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let Some(top) = packet.as_object() else {
        return vec!["not_an_object".into()];
    };
    const TOP: [&str; 4] = ["schema", "envelope", "body", "evidence_refs"];
    if !top.contains_key("envelope") && !top.contains_key("body") {
        // `{"message": "..."}` and its relatives: prose in a field of the sender's own naming
        errors.push("free_text_only".into());
    }
    for k in top.keys() {
        if !TOP.contains(&k.as_str()) {
            errors.push(format!("unknown_field:{k}"));
        }
    }
    if top.get("schema").and_then(|v| v.as_str()) != Some(PACKET_SCHEMA) {
        errors.push("schema_mismatch".into());
    }
    let envelope = top.get("envelope").and_then(|v| v.as_object());
    match envelope {
        Some(env) => envelope_errors(env, &mut errors),
        None => errors.push("envelope_missing".into()),
    }
    let intent = envelope.and_then(|e| e.get("intent")).and_then(|v| v.as_str()).unwrap_or("");
    match top.get("body").and_then(|v| v.as_object()) {
        Some(body) => {
            if serde_json::to_string(body).map(|s| s.len()).unwrap_or(usize::MAX) > BODY_MAX_BYTES {
                errors.push("body_too_large".into());
            }
            body_errors(intent, body, &mut errors);
        }
        None => errors.push("body_missing".into()),
    }
    match top.get("evidence_refs") {
        Some(v) => match v.as_array() {
            Some(refs) => {
                if !refs.iter().all(|r| r.as_str().map(evidence_ref_ok).unwrap_or(false)) {
                    errors.push("evidence_refs_invalid".into());
                }
                if refs.is_empty() && EVIDENCE_REQUIRED.contains(&intent) {
                    errors.push("evidence_refs_required".into());
                }
            }
            None => errors.push("evidence_refs_invalid".into()),
        },
        None => errors.push("evidence_refs_missing".into()),
    }
    reply_errors(envelope, intent, parent, &mut errors);
    errors
}

fn reply_errors(envelope: Option<&Map<String, Value>>, intent: &str, parent: Option<&Value>, errors: &mut Vec<String>) {
    let Some(env) = envelope else { return };
    // an invalid reply_to is already named by the envelope check; the reply contract is judged on a readable one
    let is_reply = env.get("reply_to").map(|v| int_in(v, 1, i64::MAX)).unwrap_or(false);
    if !is_reply && env.get("reply_to").map(|v| !v.is_null()).unwrap_or(false) {
        return;
    }
    match (is_reply, parent) {
        (false, None) => {}
        (false, Some(_)) => errors.push("reply.parent_given_without_reply_to".into()),
        (true, None) => errors.push("reply.parent_required".into()),
        (true, Some(p)) => {
            let penv = p.get("envelope").and_then(|v| v.as_object());
            let Some(penv) = penv else {
                errors.push("reply.parent_unreadable".into());
                return;
            };
            if penv.get("thread_id") != env.get("thread_id") {
                errors.push("reply.thread_mismatch".into());
            }
            let expected: Vec<&str> = penv
                .get("expect_reply_intent")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            if !expected.contains(&intent) {
                errors.push("reply.intent_not_expected".into());
            }
            if REVIEW_INTENTS.contains(&intent) {
                let family = |e: &Map<String, Value>| {
                    e.get("from").and_then(|f| f.get("model_family")).and_then(|v| v.as_str()).map(|s| s.to_string())
                };
                match (family(env), family(penv)) {
                    (Some(a), Some(b)) if a != b => {}
                    // the same family, or a family that cannot be read: not an independent review
                    _ => errors.push("reply.review_same_model_family".into()),
                }
            }
        }
    }
}

/// The thread event a valid packet causes when it arrives as a reply: a release of the lease the thread claimed and
/// a report that settled the question close the thread; anything else keeps it open as REPLIED.
pub fn reply_event(packet: &Value) -> &'static str {
    let intent = packet.get("envelope").and_then(|e| e.get("intent")).and_then(|v| v.as_str()).unwrap_or("");
    let outcome = packet.get("body").and_then(|b| b.get("outcome")).and_then(|v| v.as_str()).unwrap_or("");
    match intent {
        "RELEASE_LEASE" => "resolve",
        "REPORT_EVIDENCE" if outcome == "verified" || outcome == "refuted" => "resolve",
        _ => "reply",
    }
}

/// OPEN -> CLAIMED / REPLIED -> RESOLVED | EXPIRED_ESCALATED. A closed thread accepts nothing.
pub fn thread_next(status: &str, event: &str) -> Result<&'static str, String> {
    if !THREAD_EVENTS.contains(&event) {
        return Err(format!("unknown_event:{event}"));
    }
    match (status, event) {
        (THREAD_RESOLVED, _) | (THREAD_EXPIRED, _) => Err(format!("thread_closed:{status}")),
        (THREAD_OPEN, "claim") => Ok(THREAD_CLAIMED),
        (THREAD_CLAIMED, "claim") | (THREAD_REPLIED, "claim") => Err(format!("already_taken:{status}")),
        (THREAD_OPEN, "reply") | (THREAD_CLAIMED, "reply") | (THREAD_REPLIED, "reply") => Ok(THREAD_REPLIED),
        (THREAD_OPEN, "resolve") | (THREAD_CLAIMED, "resolve") | (THREAD_REPLIED, "resolve") => Ok(THREAD_RESOLVED),
        (THREAD_OPEN, "expire") | (THREAD_CLAIMED, "expire") | (THREAD_REPLIED, "expire") => Ok(THREAD_EXPIRED),
        _ => Err(format!("unknown_status:{status}")),
    }
}

// ── path claims ──────────────────────────────────────────────────────────────────────────────────────────

/// One spelling per claim: repo-relative, `/`-separated, no `.` / `..` / empty segment.
/// `*` and `?` match inside one segment, a segment `**` matches any number of segments. A claim written with a
/// trailing `/` is a directory and becomes `dir/**`; without it a claim with no wildcard is exactly that path
/// (this module reads no file system — whoever knows the tree spells a directory as one). A character class, a
/// backslash, an absolute or home path and a `**` glued to other characters are refused — a claim this module
/// cannot compare must not be granted.
pub fn normalize_claim(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty_claim".into());
    }
    let directory = s.ends_with('/');
    if s.starts_with('/') || s.starts_with('~') {
        return Err("absolute_claim".into());
    }
    if s.chars().any(|c| c == '\\' || c == '[' || c == ']' || c == '{' || c == '}' || c.is_control()) {
        return Err("unsupported_pattern".into());
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err("parent_segment".into()),
            _ if seg.contains("**") && seg != "**" => return Err("unsupported_pattern".into()),
            _ => segments.push(seg),
        }
    }
    if segments.is_empty() {
        return Err("empty_claim".into());
    }
    if directory && segments.last() != Some(&"**") {
        segments.push("**");
    }
    Ok(segments.join("/"))
}

fn has_wildcard(claim: &str) -> bool {
    claim.contains(['*', '?'])
}

/// The directory a normalised pattern is fixed in: its segments before the first one with a wildcard.
fn fixed_root(claim: &str) -> String {
    claim.split('/').take_while(|seg| !has_wildcard(seg)).collect::<Vec<_>>().join("/")
}

fn inside(path: &str, dir: &str) -> bool {
    path == dir || path.starts_with(&format!("{dir}/"))
}

/// Whether some string is matched by both segment patterns (`*` any run of characters, `?` one character).
fn segments_meet(a: &str, b: &str) -> bool {
    let (p, q): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    // seen[i][j]: the pair (p[i..], q[j..]) was already tried and failed
    let mut dead = vec![vec![false; q.len() + 1]; p.len() + 1];
    fn go(p: &[char], q: &[char], i: usize, j: usize, dead: &mut Vec<Vec<bool>>) -> bool {
        if dead[i][j] {
            return false;
        }
        let found = if i == p.len() && j == q.len() {
            true
        } else if i < p.len() && p[i] == '*' {
            go(p, q, i + 1, j, dead) || (j < q.len() && go(p, q, i, j + 1, dead))
        } else if j < q.len() && q[j] == '*' {
            go(p, q, i, j + 1, dead) || (i < p.len() && go(p, q, i + 1, j, dead))
        } else if i < p.len() && j < q.len() {
            (p[i] == '?' || q[j] == '?' || p[i] == q[j]) && go(p, q, i + 1, j + 1, dead)
        } else {
            false
        };
        if !found {
            dead[i][j] = true;
        }
        found
    }
    go(&p, &q, 0, 0, &mut dead)
}

/// Whether some path is matched by both patterns (`**` any number of segments).
fn patterns_meet(a: &[&str], b: &[&str]) -> bool {
    let mut dead = vec![vec![false; b.len() + 1]; a.len() + 1];
    fn go(a: &[&str], b: &[&str], i: usize, j: usize, dead: &mut Vec<Vec<bool>>) -> bool {
        if dead[i][j] {
            return false;
        }
        let found = if i == a.len() && j == b.len() {
            true
        } else if i < a.len() && a[i] == "**" {
            go(a, b, i + 1, j, dead) || (j < b.len() && go(a, b, i, j + 1, dead))
        } else if j < b.len() && b[j] == "**" {
            go(a, b, i, j + 1, dead) || (i < a.len() && go(a, b, i + 1, j, dead))
        } else if i < a.len() && j < b.len() {
            segments_meet(a[i], b[j]) && go(a, b, i + 1, j + 1, dead)
        } else {
            false
        };
        if !found {
            dead[i][j] = true;
        }
        found
    }
    go(a, b, 0, 0, &mut dead)
}

/// Whether two claims cover a common path: some path is matched by both patterns. A plain path that another claim
/// reaches into is a directory, so it holds that claim too — `scripts/allocation` meets
/// `scripts/allocation/rank.py` and `scripts/allocation/*.py`. A plain path is not assumed to be a directory
/// otherwise: `scripts/allocation/facts.py` does not meet `scripts/**/rank.py`.
pub fn claims_conflict(a: &str, b: &str) -> Result<bool, String> {
    let (na, nb) = (normalize_claim(a)?, normalize_claim(b)?);
    let (xs, ys): (Vec<&str>, Vec<&str>) = (na.split('/').collect(), nb.split('/').collect());
    if patterns_meet(&xs, &ys) {
        return Ok(true);
    }
    let reaches_into = |other: &str, plain: &str| !has_wildcard(plain) && inside(&fixed_root(other), plain);
    Ok(reaches_into(&na, &nb) || reaches_into(&nb, &na))
}

/// Whether a lease may be granted: `request` = {holder, target_paths, lease_sec}, `active` = the store's leases
/// [{lease_id, holder, target_paths, expires_at}], `now` in epoch seconds. A lease another holder has that is not
/// expired and covers a common path refuses the request; one whose row cannot be read refuses it too (a lease this
/// module cannot compare is not assumed to be elsewhere). The holder's own leases never conflict (a renewal).
pub fn lease_check(request: &Value, active: &Value, now: i64) -> Value {
    let mut errors: Vec<String> = Vec::new();
    let holder = request.get("holder").and_then(|v| v.as_str()).filter(|s| is_identity(s));
    if holder.is_none() {
        errors.push("request.holder_invalid".into());
    }
    let mut wanted: Vec<String> = Vec::new();
    match request.get("target_paths").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
        Some(paths) => {
            for p in paths {
                match p.as_str().map(normalize_claim) {
                    Some(Ok(n)) => wanted.push(n),
                    Some(Err(e)) => errors.push(format!("request.target_path_invalid:{e}")),
                    None => errors.push("request.target_path_invalid:not_text".into()),
                }
            }
        }
        None => errors.push("request.target_paths_missing".into()),
    }
    if !request.get("lease_sec").map(|v| int_in(v, 1, LEASE_MAX_SEC)).unwrap_or(false) {
        errors.push("request.lease_sec_invalid".into());
    }
    let Some(rows) = active.as_array() else {
        errors.push("active_leases_unreadable".into());
        return json!({"ok": false, "errors": errors, "conflicts": []});
    };
    if !errors.is_empty() {
        return json!({"ok": false, "errors": errors, "conflicts": []});
    }
    let holder = holder.unwrap_or("");
    let mut conflicts: Vec<Value> = Vec::new();
    for row in rows {
        let id = row.get("lease_id").cloned().unwrap_or(Value::Null);
        let (Some(other), Some(expires), Some(paths)) = (
            row.get("holder").and_then(|v| v.as_str()),
            row.get("expires_at").and_then(|v| v.as_i64()),
            row.get("target_paths").and_then(|v| v.as_array()),
        ) else {
            conflicts.push(json!({"lease_id": id, "reason": "unreadable_lease"}));
            continue;
        };
        if other == holder || expires <= now {
            continue;
        }
        for held in paths {
            let Some(held) = held.as_str() else {
                conflicts.push(json!({"lease_id": id, "holder": other, "reason": "unreadable_lease"}));
                continue;
            };
            for want in &wanted {
                match claims_conflict(want, held) {
                    Ok(false) => {}
                    Ok(true) => conflicts.push(json!({"lease_id": id, "holder": other, "requested": want,
                                                      "held": held, "expires_at": expires, "reason": "held_by_another"})),
                    Err(e) => conflicts.push(json!({"lease_id": id, "holder": other, "held": held,
                                                    "reason": format!("unreadable_lease:{e}")})),
                }
            }
        }
    }
    json!({"ok": conflicts.is_empty(), "errors": [], "conflicts": conflicts, "target_paths": wanted})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consult() -> Value {
        json!({
            "schema": PACKET_SCHEMA,
            "envelope": {
                "thread_id": "thr_20261115_001", "reply_to": null,
                "from": {"runner": "r1", "model": "m-1", "model_family": "fam-a", "host": "host-b", "session_id": "sess_abc123"},
                "to": "@role/architect", "intent": "CONSULT_BOTTLENECK", "priority": 8, "ttl_sec": 900,
                "expect_reply_intent": ["PROPOSE_PLAN", "CHALLENGE", "AMEND_PLAN"],
                "idempotency_key": "consult-thr_20261115_001-r1"
            },
            "body": {
                "goal_ref": "goal-386",
                "observed_facts": [{"metric": "live_verified_count", "value": 0, "window": "current"}],
                "hypothesis": "the same head is dispatched twice and fills the one runner",
                "proposed_steps": [{"order": 1, "action": "dedupe_inflight_sha_dispatch", "target_paths": ["scripts/use_site_check.py"]}],
                "open_risks": []
            },
            "evidence_refs": ["scripts/use_site_check.py:142", "crates/incierge-kernel/src/done_gate.rs:88"]
        })
    }

    fn amend(family: &str) -> Value {
        json!({
            "schema": PACKET_SCHEMA,
            "envelope": {
                "thread_id": "thr_20261115_001", "reply_to": 1,
                "from": {"runner": "r2", "model_family": family, "host": "host-a", "session_id": "sess_def"},
                "to": "@session/sess_abc123", "intent": "AMEND_PLAN", "priority": 8, "ttl_sec": 900,
                "expect_reply_intent": ["REPORT_EVIDENCE"], "idempotency_key": "amend-1"
            },
            "body": {"verdict": "approve_with_amendment",
                     "blind_spots": [{"target": "step 1", "failure_mode": "a retry after a failed run is deduped too",
                                      "countermeasure": "dedupe only while a run is in progress"}]},
            "evidence_refs": ["scripts/use_site_check.py:150"]
        })
    }

    fn report(outcome: &str) -> Value {
        json!({
            "schema": PACKET_SCHEMA,
            "envelope": {
                "thread_id": "thr_20261115_001", "reply_to": 2,
                "from": {"runner": "r1", "model_family": "fam-a", "host": "host-b", "session_id": "sess_abc123"},
                "to": "@role/architect", "intent": "REPORT_EVIDENCE", "priority": 5, "ttl_sec": 600,
                "expect_reply_intent": [], "idempotency_key": "report-1"
            },
            "body": {"outcome": outcome, "measured_metrics": [{"metric": "live_verified_count", "value": 3, "window": "1h"}],
                     "commit_sha": "d5aff6019", "artifact_paths": []},
            "evidence_refs": ["d5aff6019"]
        })
    }

    fn with(mut packet: Value, pointer: &str, value: Value) -> Value {
        *packet.pointer_mut(pointer).expect("pointer exists") = value;
        packet
    }

    fn without(mut packet: Value, parent: &str, key: &str) -> Value {
        packet.pointer_mut(parent).and_then(|v| v.as_object_mut()).expect("object exists").remove(key);
        packet
    }

    #[test]
    fn a_whole_thread_of_valid_packets_is_accepted_and_closes() {
        assert_eq!(packet_errors(&consult(), None), Vec::<String>::new());
        assert_eq!(packet_errors(&amend("fam-b"), Some(&consult())), Vec::<String>::new());
        assert_eq!(packet_errors(&report("verified"), Some(&amend("fam-b"))), Vec::<String>::new());
        let mut status = THREAD_OPEN;
        for packet in [amend("fam-b"), report("verified")] {
            status = thread_next(status, reply_event(&packet)).expect("open thread moves");
        }
        assert_eq!(status, THREAD_RESOLVED);
        // a report that settled nothing keeps the thread open
        assert_eq!(reply_event(&report("blocked")), "reply");
        assert_eq!(reply_event(&report("refuted")), "resolve");
        assert_eq!(reply_event(&amend("fam-b")), "reply");
        // giving a lease back closes the thread that claimed it
        assert_eq!(reply_event(&with(report("blocked"), "/envelope/intent", json!("RELEASE_LEASE"))), "resolve");
    }

    #[test]
    fn prose_unknown_intents_and_unknown_fields_are_refused() {
        let prose = packet_errors(&json!({"message": "please look at the gateway, it seems slow"}), None);
        assert!(prose.contains(&"free_text_only".to_string()) && prose.contains(&"schema_mismatch".to_string()));
        assert_eq!(packet_errors(&json!("just text"), None), vec!["not_an_object".to_string()]);
        let unknown = packet_errors(&with(consult(), "/envelope/intent", json!("CHAT")), None);
        assert!(unknown.contains(&"envelope.intent_unknown".to_string()));
        let extra = packet_errors(&with(consult(), "/body/open_risks", json!(["x"])), None);
        assert_eq!(extra, Vec::<String>::new());
        let mut smuggled = consult();
        smuggled["body"]["message"] = json!("and by the way, a long story");
        assert_eq!(packet_errors(&smuggled, None), vec!["body.unknown_field:message".to_string()]);
        let mut top = consult();
        top["note"] = json!("free note");
        assert_eq!(packet_errors(&top, None), vec!["unknown_field:note".to_string()]);
        assert_eq!(packet_errors(&with(consult(), "/schema", json!("incierge.bus.packet.v1")), None),
                   vec!["schema_mismatch".to_string()]);
    }

    #[test]
    fn each_required_body_field_is_required_and_typed() {
        for field in ["observed_facts", "hypothesis", "proposed_steps"] {
            assert_eq!(packet_errors(&without(consult(), "/body", field), None), vec![format!("body.missing:{field}")]);
        }
        assert_eq!(packet_errors(&with(consult(), "/body/observed_facts", json!([])), None),
                   vec!["body.invalid:observed_facts".to_string()]);
        assert_eq!(packet_errors(&with(consult(), "/body/hypothesis", json!("   ")), None),
                   vec!["body.invalid:hypothesis".to_string()]);
        assert_eq!(packet_errors(&with(consult(), "/body/proposed_steps/0/order", json!("1")), None),
                   vec!["body.invalid:proposed_steps".to_string()]);
        assert_eq!(packet_errors(&with(consult(), "/body/proposed_steps/0/target_paths", json!(["../outside"])), None),
                   vec!["body.invalid:proposed_steps".to_string()]);
        // a reject with no blind spot named is not a review; an approve may have none
        let bare = with(amend("fam-b"), "/body/blind_spots", json!([]));
        assert_eq!(packet_errors(&bare, Some(&consult())), vec!["body.invalid:blind_spots".to_string()]);
        let approve = with(bare, "/body/verdict", json!("approve"));
        assert_eq!(packet_errors(&approve, Some(&consult())), Vec::<String>::new());
        assert_eq!(packet_errors(&with(amend("fam-b"), "/body/verdict", json!("maybe")), Some(&consult())),
                   vec!["body.invalid:verdict".to_string()]);
        assert_eq!(packet_errors(&with(report("verified"), "/body/outcome", json!("done")), Some(&amend("fam-b"))),
                   vec!["body.invalid:outcome".to_string()]);
        assert_eq!(packet_errors(&with(report("verified"), "/body/commit_sha", json!(null)), Some(&amend("fam-b"))),
                   Vec::<String>::new());
        assert_eq!(packet_errors(&with(report("verified"), "/body/commit_sha", json!("not-a-sha")), Some(&amend("fam-b"))),
                   vec!["body.invalid:commit_sha".to_string()]);
    }

    #[test]
    fn every_intent_has_a_body_contract_and_the_envelope_is_checked_field_by_field() {
        for intent in INTENTS {
            assert!(body_spec(intent).is_some(), "{intent} has no body contract");
        }
        assert!(body_spec("CHAT").is_none());
        for (pointer, bad, code) in [
            ("/envelope/thread_id", json!("has space"), "envelope.thread_id_invalid"),
            ("/envelope/reply_to", json!("1"), "envelope.reply_to_invalid"),
            ("/envelope/to", json!("claude"), "envelope.to_invalid"),
            ("/envelope/to", json!("@role/boss"), "envelope.to_invalid"),
            ("/envelope/priority", json!(10), "envelope.priority_invalid"),
            ("/envelope/ttl_sec", json!(0), "envelope.ttl_sec_invalid"),
            ("/envelope/ttl_sec", json!(900.5), "envelope.ttl_sec_invalid"),
            ("/envelope/expect_reply_intent", json!(["PROPOSE_PLAN", "PROPOSE_PLAN"]), "envelope.expect_reply_intent_invalid"),
            ("/envelope/expect_reply_intent", json!(["CHAT"]), "envelope.expect_reply_intent_invalid"),
            ("/envelope/idempotency_key", json!(""), "envelope.idempotency_key_invalid"),
            ("/envelope/from/model_family", json!(""), "envelope.from.model_family_invalid"),
            ("/envelope/from/session_id", json!(7), "envelope.from.session_id_invalid"),
        ] {
            assert_eq!(packet_errors(&with(consult(), pointer, bad), None), vec![code.to_string()], "{pointer}");
        }
        assert_eq!(packet_errors(&without(consult(), "/envelope", "ttl_sec"), None), vec!["envelope.missing:ttl_sec".to_string()]);
        assert!(address_ok("@host/host-a") && address_ok("@session/sess_1") && address_ok("@role/cross-judge"));
        assert!(!address_ok("@role/") && !address_ok("role/architect") && !address_ok("@host/a b"));
    }

    #[test]
    fn a_claim_or_a_rebuttal_without_evidence_and_a_pasted_log_are_refused() {
        assert_eq!(packet_errors(&with(amend("fam-b"), "/evidence_refs", json!([])), Some(&consult())),
                   vec!["evidence_refs_required".to_string()]);
        assert_eq!(packet_errors(&without(consult(), "", "evidence_refs"), None), vec!["evidence_refs_missing".to_string()]);
        assert_eq!(packet_errors(&with(consult(), "/evidence_refs", json!(["two words"])), None),
                   vec!["evidence_refs_invalid".to_string()]);
        // an intent that asserts nothing may carry no evidence
        let lease = json!({
            "schema": PACKET_SCHEMA,
            "envelope": {"thread_id": "thr_lease_1", "reply_to": null,
                         "from": {"runner": "r1", "model_family": "fam-a", "host": "host-b", "session_id": "s1"},
                         "to": "@role/integrator", "intent": "CLAIM_LEASE", "priority": 5, "ttl_sec": 600,
                         "expect_reply_intent": ["RELEASE_LEASE"], "idempotency_key": "lease-1"},
            "body": {"target_paths": ["scripts/allocation/**"], "lease_sec": 600, "reason_ref": "item-1"},
            "evidence_refs": []
        });
        assert_eq!(packet_errors(&lease, None), Vec::<String>::new());
        assert_eq!(packet_errors(&with(lease.clone(), "/body/lease_sec", json!(LEASE_MAX_SEC + 1)), None),
                   vec!["body.invalid:lease_sec".to_string()]);
        let big = "x".repeat(TEXT_MAX_CHARS);
        let facts: Vec<Value> = (0..12).map(|i| json!({"metric": format!("m{i}"), "value": big, "window": "1h"})).collect();
        let pasted = packet_errors(&with(consult(), "/body/observed_facts", json!(facts)), None);
        assert_eq!(pasted, vec!["body_too_large".to_string()]);
        let long_text = packet_errors(&with(consult(), "/body/hypothesis", json!("y".repeat(TEXT_MAX_CHARS + 1))), None);
        assert_eq!(long_text, vec!["body.invalid:hypothesis".to_string()]);
    }

    #[test]
    fn a_reply_must_be_what_its_parent_asked_for_in_its_thread_from_another_family() {
        assert_eq!(packet_errors(&amend("fam-b"), None), vec!["reply.parent_required".to_string()]);
        assert_eq!(packet_errors(&consult(), Some(&consult())), vec!["reply.parent_given_without_reply_to".to_string()]);
        let other_thread = with(amend("fam-b"), "/envelope/thread_id", json!("thr_other"));
        assert_eq!(packet_errors(&other_thread, Some(&consult())), vec!["reply.thread_mismatch".to_string()]);
        // the parent asked for PROPOSE_PLAN / CHALLENGE / AMEND_PLAN: a report is not an answer to it
        let early = with(report("verified"), "/envelope/reply_to", json!(1));
        assert_eq!(packet_errors(&early, Some(&consult())), vec!["reply.intent_not_expected".to_string()]);
        // a parent that expects nothing accepts no reply
        let closed_parent = report("verified");
        let after = with(with(amend("fam-b"), "/envelope/reply_to", json!(3)), "/envelope/intent", json!("AMEND_PLAN"));
        assert!(packet_errors(&after, Some(&closed_parent)).contains(&"reply.intent_not_expected".to_string()));
        // the sender's own family reviewing itself, and a parent whose family cannot be read
        assert_eq!(packet_errors(&amend("fam-a"), Some(&consult())), vec!["reply.review_same_model_family".to_string()]);
        let anonymous_parent = without(consult(), "/envelope/from", "model_family");
        assert_eq!(packet_errors(&amend("fam-b"), Some(&anonymous_parent)), vec!["reply.review_same_model_family".to_string()]);
        assert_eq!(packet_errors(&amend("fam-b"), Some(&json!({"body": {}}))), vec!["reply.parent_unreadable".to_string()]);
        // a report is not a review: the same family may report on its own work
        assert_eq!(packet_errors(&report("verified"), Some(&amend("fam-a"))), Vec::<String>::new());
    }

    #[test]
    fn a_thread_moves_only_forward_and_a_closed_one_accepts_nothing() {
        assert_eq!(thread_next(THREAD_OPEN, "claim"), Ok(THREAD_CLAIMED));
        assert_eq!(thread_next(THREAD_CLAIMED, "reply"), Ok(THREAD_REPLIED));
        assert_eq!(thread_next(THREAD_REPLIED, "reply"), Ok(THREAD_REPLIED));
        assert_eq!(thread_next(THREAD_REPLIED, "resolve"), Ok(THREAD_RESOLVED));
        assert_eq!(thread_next(THREAD_OPEN, "expire"), Ok(THREAD_EXPIRED));
        assert_eq!(thread_next(THREAD_REPLIED, "expire"), Ok(THREAD_EXPIRED));
        assert!(thread_next(THREAD_CLAIMED, "claim").is_err());
        assert!(thread_next(THREAD_REPLIED, "claim").is_err());
        for closed in [THREAD_RESOLVED, THREAD_EXPIRED] {
            for event in THREAD_EVENTS {
                assert_eq!(thread_next(closed, event), Err(format!("thread_closed:{closed}")));
            }
        }
        assert_eq!(thread_next(THREAD_OPEN, "reopen"), Err("unknown_event:reopen".to_string()));
        assert_eq!(thread_next("PENDING", "reply"), Err("unknown_status:PENDING".to_string()));
    }

    #[test]
    fn claims_are_normalised_to_one_spelling_and_what_cannot_be_compared_is_refused() {
        assert_eq!(normalize_claim("./scripts//allocation/"), Ok("scripts/allocation/**".to_string()));
        assert_eq!(normalize_claim("scripts/allocation"), Ok("scripts/allocation".to_string()));
        assert_eq!(normalize_claim("scripts/allocation/**/"), Ok("scripts/allocation/**".to_string()));
        assert_eq!(normalize_claim(" scripts/./allocation/rank.py "), Ok("scripts/allocation/rank.py".to_string()));
        assert_eq!(normalize_claim("scripts/**"), Ok("scripts/**".to_string()));
        for (bad, code) in [("", "empty_claim"), ("./", "empty_claim"), ("/etc/passwd", "absolute_claim"),
                            ("~/x", "absolute_claim"), ("a/../b", "parent_segment"), ("a/[bc].py", "unsupported_pattern"),
                            ("a\\b", "unsupported_pattern"), ("a/**b/c", "unsupported_pattern"), ("a/{b,c}", "unsupported_pattern")] {
            assert_eq!(normalize_claim(bad), Err(code.to_string()), "{bad}");
        }
    }

    #[test]
    fn two_claims_conflict_exactly_when_some_path_is_covered_by_both() {
        let meet = [
            ("scripts/allocation/**", "scripts/allocation/rank.py"),
            ("scripts/allocation/**", "scripts/allocation/*.py"),
            ("scripts/allocation", "scripts/allocation/rank.py"),      // a plain path another claim reaches into
            ("scripts/allocation", "scripts/allocation/*.py"),
            ("scripts/allocation", "scripts/allocation/sub/**"),
            ("scripts/allocation/", "scripts/**/rank.py"),              // a directory, spelled as one
            ("scripts/allocation/", "scripts/allocation/rank.py"),
            ("**/*.md", "docs/"),
            ("scripts/allocation/rank.py", "./scripts//allocation/rank.py"),
            ("scripts/**/rank.py", "scripts/allocation/r*.py"),
            ("**", "anything/at/all.txt"),
            ("docs/*.md", "docs/a?.md"),
            ("docs/a?.md", "docs/ab.md"),                               // `?` is one character, any one
            ("tests/**", "tests/**"),                                   // the same glob twice does meet
            ("a/*/c", "a/**"),
            ("scripts/job*.py", "scripts/job_runner.py"),
            ("**/rank.py", "scripts/allocation/**"),
        ];
        for (a, b) in meet {
            assert_eq!(claims_conflict(a, b), Ok(true), "{a} vs {b}");
            assert_eq!(claims_conflict(b, a), Ok(true), "{b} vs {a}");
        }
        let apart = [
            ("scripts/allocation/**", "scripts/intake_routing/route.py"),
            ("scripts/allocation/rank.py", "scripts/allocation/facts.py"),
            ("scripts/allocation", "scripts/allocation_cli.py"),       // a name that only starts the same
            ("docs/*.md", "docs/sub/a.md"),                             // `*` does not cross a segment
            ("docs/a?.md", "docs/abc.md"),
            ("scripts/**/rank.py", "scripts/allocation/facts.py"),     // a plain path is not assumed a directory
            ("**/*.md", "scripts/x.py"),
            ("scripts/allocation/", "scripts/allocation_cli.py"),
            ("tests/unit/**", "tests/probes/**"),
            ("scripts/job*.py", "scripts/jab.py"),
        ];
        for (a, b) in apart {
            assert_eq!(claims_conflict(a, b), Ok(false), "{a} vs {b}");
            assert_eq!(claims_conflict(b, a), Ok(false), "{b} vs {a}");
        }
        assert_eq!(claims_conflict("a/[x]", "a/x"), Err("unsupported_pattern".to_string()));
    }

    #[test]
    fn a_lease_another_holder_has_refuses_an_overlapping_request_until_it_expires_or_is_the_holders_own() {
        let active = json!([{"lease_id": 7, "holder": "agent-a", "target_paths": ["scripts/allocation/**"], "expires_at": 1000}]);
        let ask = |holder: &str, path: &str| json!({"holder": holder, "target_paths": [path], "lease_sec": 300});
        let refused = lease_check(&ask("agent-b", "scripts/allocation/rank.py"), &active, 500);
        assert_eq!(refused["ok"], json!(false));
        assert_eq!(refused["conflicts"][0]["lease_id"], json!(7));
        assert_eq!(refused["conflicts"][0]["reason"], json!("held_by_another"));
        assert_eq!(lease_check(&ask("agent-b", "scripts/intake_routing/route.py"), &active, 500)["ok"], json!(true));
        assert_eq!(lease_check(&ask("agent-b", "scripts/allocation/rank.py"), &active, 1000)["ok"], json!(true)); // expired
        assert_eq!(lease_check(&ask("agent-b", "scripts/allocation/rank.py"), &active, 999)["ok"], json!(false));
        assert_eq!(lease_check(&ask("agent-a", "scripts/allocation/rank.py"), &active, 500)["ok"], json!(true)); // own
        assert_eq!(lease_check(&ask("agent-b", "scripts/allocation/rank.py"), &json!([]), 500)["ok"], json!(true));
    }

    #[test]
    fn a_request_or_a_stored_lease_that_cannot_be_read_is_refused_not_passed() {
        let active = json!([{"lease_id": 7, "holder": "agent-a", "target_paths": ["scripts/**"], "expires_at": 1000}]);
        let bad_request = lease_check(&json!({"holder": "agent b", "target_paths": [], "lease_sec": 0}), &active, 1);
        assert_eq!(bad_request["ok"], json!(false));
        assert_eq!(bad_request["errors"], json!(["request.holder_invalid", "request.target_paths_missing", "request.lease_sec_invalid"]));
        let bad_path = lease_check(&json!({"holder": "b", "target_paths": ["../x"], "lease_sec": 5}), &active, 1);
        assert_eq!(bad_path["errors"], json!(["request.target_path_invalid:parent_segment"]));
        let ask = json!({"holder": "agent-b", "target_paths": ["docs/a.md"], "lease_sec": 300});
        assert_eq!(lease_check(&ask, &json!({"not": "a list"}), 1)["errors"], json!(["active_leases_unreadable"]));
        // a stored row without an expiry, and one holding a pattern this module cannot compare
        let no_expiry = json!([{"lease_id": 8, "holder": "agent-a", "target_paths": ["src/x.rs"]}]);
        let got = lease_check(&ask, &no_expiry, 1);
        assert_eq!((got["ok"].clone(), got["conflicts"][0]["reason"].clone()), (json!(false), json!("unreadable_lease")));
        let odd = json!([{"lease_id": 9, "holder": "agent-a", "target_paths": ["src/[ab].rs"], "expires_at": 1000}]);
        let got = lease_check(&ask, &odd, 1);
        assert_eq!((got["ok"].clone(), got["conflicts"][0]["reason"].clone()),
                   (json!(false), json!("unreadable_lease:unsupported_pattern")));
    }
}
