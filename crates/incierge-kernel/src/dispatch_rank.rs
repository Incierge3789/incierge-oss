
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Features = BTreeMap<String, String>;

/// What dispatch knows about a unit of work before it runs (kernel candidate + task row).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkInput {
    pub stage: String,
    pub source_engine: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub defect_class: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub write_files: Vec<String>,
    #[serde(default)]
    pub prior_attempts: u32,
    #[serde(default)]
    pub judge_fails: u32,
}

fn surface_of(path: &str) -> &'static str {
    let p = path.to_ascii_lowercase();
    if p.ends_with("dockerfile") || p.contains(".github/workflows/") || p.contains("terraform/") {
        return "infra";
    }
    match p.rsplit('.').next().unwrap_or("") {
        "rs" => "rust",
        "py" => "python",
        "ts" | "tsx" | "js" | "jsx" | "html" | "css" | "vue" | "svelte" => "web",
        "yaml" | "yml" | "toml" | "tf" | "json" | "sh" | "plist" => "infra",
        "md" | "txt" | "rst" => "docs",
        _ => "",
    }
}

/// Facts known before dispatch, as features. Values are recorded facts or their order of magnitude (log2 buckets of
/// counts), never words read from a title.
pub fn features(w: &WorkInput) -> Features {
    let mut f = Features::new();
    let role = if w.labels.iter().any(|l| l == "goal-loop") {
        "goal"
    } else if w.source_engine == "immune_mahoraga" {
        "maho"
    } else {
        match w.stage.to_ascii_lowercase().as_str() {
            "probe" => "probe",
            "verify" => "verify",
            "dogfood" => "dogfood",
            "audit" => "audit",
            "intake" | "intake_review" | "triage" => "intake",
            "judge" | "review" | "adversarial" => "judge",
            _ => "build",
        }
    };
    f.insert("role".into(), role.into());
    let kinds: BTreeSet<&str> = w
        .write_files
        .iter()
        .map(|p| surface_of(p))
        .filter(|s| !s.is_empty())
        .collect();
    let code: Vec<&str> = kinds
        .iter()
        .copied()
        .filter(|s| matches!(*s, "rust" | "python" | "web"))
        .collect();
    let surface = match (code.len(), kinds.len()) {
        (1, _) => code[0].to_string(),
        (0, 1) => kinds.iter().next().unwrap().to_string(),
        (0, 0) => "unknown".to_string(),
        _ => "mixed".to_string(),
    };
    f.insert("surface".into(), surface);
    let mag = |n: u32| -> String { format!("2^{}", 32 - n.leading_zeros()) }; // 0→2^0, 1→2^1, 2-3→2^2, 4-7→2^3
    f.insert("size".into(), mag(w.write_files.len() as u32));
    f.insert(
        "history".into(),
        mag(w.prior_attempts.max(w.judge_fails)),
    );
    if !w.repo.is_empty() {
        f.insert("repo".into(), w.repo.clone());
    }
    if !w.defect_class.is_empty() {
        f.insert("defect_class".into(), w.defect_class.clone());
    }
    let mut labels: Vec<&String> = w.labels.iter().collect();
    labels.sort();
    if !labels.is_empty() {
        f.insert(
            "labels".into(),
            labels
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    f
}

/// One past run: the work's features, who ran it, whether it ended in a correct completion, and when.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOutcome {
    pub features: Features,
    pub candidate: String,
    pub correct: bool,
    pub ts_epoch: u64,
    #[serde(default)]
    pub p_correct: Option<f64>,
    #[serde(default)]
    pub duration_s: Option<f64>,
}

impl RunOutcome {
    /// How much of this run counts as a correct completion: 1 or 0 when resolved, the measured rate when partial.
    pub fn ok(&self) -> f64 {
        self.p_correct.map(|p| p.clamp(0.0, 1.0)).unwrap_or(if self.correct { 1.0 } else { 0.0 })
    }
}

// ---------------------------------------------------------------- numerics (no external crate)

fn ln_gamma(x: f64) -> f64 {
    // Lanczos (g = 7, n = 9)
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        return (std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = C[0];
    let t = x + 7.5;
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

fn beta_cf(a: f64, b: f64, x: f64) -> f64 {
    let (fpmin, eps) = (1e-300, 3e-14);
    let (qab, qap, qam) = (a + b, a + 1.0, a - 1.0);
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < fpmin {
        d = fpmin;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..300 {
        let m = m as f64;
        let m2 = 2.0 * m;
        let aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < fpmin {
            d = fpmin;
        }
        c = 1.0 + aa / c;
        if c.abs() < fpmin {
            c = fpmin;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < fpmin {
            d = fpmin;
        }
        c = 1.0 + aa / c;
        if c.abs() < fpmin {
            c = fpmin;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < eps {
            break;
        }
    }
    h
}

/// Regularized incomplete beta I_x(a, b).
fn beta_inc(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let lbt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    if x < (a + 1.0) / (a + b + 2.0) {
        lbt.exp() * beta_cf(a, b, x) / a
    } else {
        1.0 - lbt.exp() * beta_cf(b, a, 1.0 - x) / b
    }
}

/// Quantile of Beta(a, b) by bisection (monotone CDF).
pub fn beta_quantile(a: f64, b: f64, q: f64) -> f64 {
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if beta_inc(a, b, mid) < q {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    0.5 * (lo + hi)
}

// ---------------------------------------------------------------- fitting

fn entropy(p: f64) -> f64 {
    if p <= 0.0 || p >= 1.0 {
        0.0
    } else {
        -(p * p.ln() + (1.0 - p) * (1.0 - p).ln())
    }
}

fn weight(ts: u64, now: u64, half_life: Option<f64>) -> f64 {
    match half_life {
        None => 1.0,
        Some(h) => 0.5_f64.powf(now.saturating_sub(ts) as f64 / h),
    }
}

/// Gain ratio of each feature about correct completion (weighted runs). Features that do not separate outcomes
/// (gain ≈ 0) are left out; order is by gain ratio, ties by name.
pub fn feature_order(runs: &[RunOutcome], now: u64, half_life: Option<f64>) -> Vec<String> {
    let total_w: f64 = runs.iter().map(|r| weight(r.ts_epoch, now, half_life)).sum();
    if total_w <= 0.0 {
        return Vec::new();
    }
    let ok_w: f64 = runs.iter().map(|r| weight(r.ts_epoch, now, half_life) * r.ok()).sum();
    let base = entropy(ok_w / total_w);
    let names: BTreeSet<&String> = runs.iter().flat_map(|r| r.features.keys()).collect();
    let mut scored: Vec<(f64, String)> = Vec::new();
    for name in names {
        let mut by: BTreeMap<&str, (f64, f64)> = BTreeMap::new();
        for r in runs {
            let w = weight(r.ts_epoch, now, half_life);
            let v = r.features.get(name).map(|s| s.as_str()).unwrap_or("");
            let e = by.entry(v).or_insert((0.0, 0.0));
            e.0 += w;
            e.1 += w * r.ok();
        }
        if by.len() < 2 {
            continue;
        }
        let cond: f64 = by
            .values()
            .map(|(n, k)| n / total_w * entropy(k / n))
            .sum();
        let split: f64 = by
            .values()
            .map(|(n, _)| {
                let p = n / total_w;
                -p * p.ln()
            })
            .sum();
        let gain = base - cond;
        // a gain smaller than one run's worth of information is noise, not structure
        if gain * total_w <= 1.0 || split <= 0.0 {
            continue;
        }
        scored.push((gain / split, name.clone()));
    }
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    scored.into_iter().map(|(_, n)| n).collect()
}

fn path_keys(order: &[String], f: &Features) -> Vec<String> {
    let mut keys = vec![String::new()];
    let mut cur = String::new();
    for name in order {
        let v = f.get(name).map(|s| s.as_str()).unwrap_or("");
        cur = if cur.is_empty() {
            format!("{name}={v}")
        } else {
            format!("{cur}|{name}={v}")
        };
        keys.push(cur.clone());
    }
    keys
}

/// A fitted model: feature order, decay, weighted tallies per (path key, candidate), borrow strength per parent key.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Model {
    pub order: Vec<String>,
    pub half_life_s: Option<f64>,
    pub tallies: BTreeMap<String, BTreeMap<String, (f64, f64)>>, // key -> candidate -> (weighted runs, weighted correct)
    pub strength: BTreeMap<String, f64>,                          // parent key -> pseudo-runs a child borrows
    #[serde(default)]
    pub durations: BTreeMap<String, BTreeMap<String, (f64, f64, f64)>>,
}

pub fn throughput_role(role: &str) -> bool {
    matches!(role, "build" | "probe" | "goal" | "maho")
}

fn duration_key(f: &Features) -> String {
    format!("role={}", f.get("role").map(|s| s.as_str()).unwrap_or(""))
}

fn duration_tally(
    runs: &[RunOutcome],
    now: u64,
    half_life: Option<f64>,
) -> BTreeMap<String, BTreeMap<String, (f64, f64, f64)>> {
    let mut t: BTreeMap<String, BTreeMap<String, (f64, f64, f64)>> = BTreeMap::new();
    for r in runs {
        let Some(d) = r.duration_s.filter(|d| d.is_finite() && *d > 0.0) else { continue };
        let w = weight(r.ts_epoch, now, half_life);
        if w <= 0.0 {
            continue;
        }
        let y = d.ln();
        let e = t.entry(duration_key(&r.features)).or_default().entry(r.candidate.clone()).or_insert((0.0, 0.0, 0.0));
        e.0 += w;
        e.1 += w * y;
        e.2 += w * y * y;
    }
    t
}

pub fn speed_factors(m: &Model, work: &Features, candidates: &[&String]) -> BTreeMap<String, f64> {
    let ones = || candidates.iter().map(|c| ((*c).clone(), 1.0)).collect::<BTreeMap<String, f64>>();
    let role = work.get("role").map(|s| s.as_str()).unwrap_or("");
    if !throughput_role(role) {
        return ones();
    }
    let Some(boxed) = m.durations.get(&duration_key(work)) else { return ones() };
    let stats: Vec<(&String, f64, f64, f64)> = boxed
        .iter()
        .filter(|(_, (n, _, _))| *n > 0.0)
        .map(|(c, (n, s1, s2))| (c, *n, s1 / n, (s2 - s1 * s1 / n).max(0.0)))
        .collect();
    let k = stats.len() as f64;
    let n_all: f64 = stats.iter().map(|s| s.1).sum();
    let dof: f64 = stats.iter().map(|s| (s.1 - 1.0).max(0.0)).sum();
    if k < 2.0 || dof <= 0.0 || n_all <= 0.0 {
        return ones();
    }
    let mu = stats.iter().map(|s| s.1 * s.2).sum::<f64>() / n_all;
    let within = stats.iter().map(|s| s.3).sum::<f64>() / dof;
    let n0 = n_all - stats.iter().map(|s| s.1 * s.1).sum::<f64>() / n_all;
    let between_ss: f64 = stats.iter().map(|s| s.1 * (s.2 - mu).powi(2)).sum();
    let tau2 = if n0 > 0.0 { (between_ss - (k - 1.0) * within) / n0 } else { 0.0 };
    if !(tau2 > 0.0) || !tau2.is_finite() {
        return ones();
    }
    let strength = within / tau2;
    let est: BTreeMap<&String, f64> = candidates
        .iter()
        .map(|c| {
            let y = stats
                .iter()
                .find(|s| s.0 == *c)
                .map(|s| (s.1 * s.2 + strength * mu) / (s.1 + strength))
                .unwrap_or(mu);
            (*c, y)
        })
        .collect();
    let fast = est.values().copied().fold(f64::INFINITY, f64::min);
    est.into_iter().map(|(c, y)| (c.clone(), (fast - y).exp().clamp(0.0, 1.0))).collect()
}

fn tally(runs: &[RunOutcome], order: &[String], now: u64, half_life: Option<f64>) -> BTreeMap<String, BTreeMap<String, (f64, f64)>> {
    let mut t: BTreeMap<String, BTreeMap<String, (f64, f64)>> = BTreeMap::new();
    for r in runs {
        let w = weight(r.ts_epoch, now, half_life);
        for k in path_keys(order, &r.features) {
            let e = t.entry(k).or_default().entry(r.candidate.clone()).or_insert((0.0, 0.0));
            e.0 += w;
            e.1 += w * r.ok();
        }
    }
    t
}

/// Empirical Bayes borrow strength m for each parent key: from how far sibling boxes' rates spread around the parent
/// beyond binomial noise (method of moments, pooled over candidates). No spread → borrow fully (m = parent runs);
/// spread not measurable (fewer than 2 siblings with runs) → one Beta(1, 1) of evidence (m = 2).
fn strengths(t: &BTreeMap<String, BTreeMap<String, (f64, f64)>>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for (parent, pc) in t {
        let children: Vec<(&String, &BTreeMap<String, (f64, f64)>)> = t
            .iter()
            .filter(|(k, _)| {
                let pfx = if parent.is_empty() { String::new() } else { format!("{parent}|") };
                k.as_str() != parent.as_str() && k.starts_with(&pfx) && !k[pfx.len()..].contains('|')
            })
            .collect();
        let (mut num, mut den, mut parent_runs) = (0.0, 0.0, 0.0);
        let mut siblings_with_runs = 0usize;
        for (cand, (pn, pk)) in pc {
            if *pn <= 0.0 {
                continue;
            }
            parent_runs += pn;
            let p = (pk / pn).clamp(1e-6, 1.0 - 1e-6);
            for (_, cc) in &children {
                if let Some((n, k)) = cc.get(cand) {
                    if *n >= 1.0 {
                        siblings_with_runs += 1;
                        let r = k / n;
                        num += n * ((r - p).powi(2) - p * (1.0 - p) / n);
                        den += n;
                    }
                }
            }
        }
        let m = if siblings_with_runs < 2 || den <= 0.0 {
            2.0
        } else {
            let between = num / den;
            let pbar = pc.values().map(|(_, k)| k).sum::<f64>() / pc.values().map(|(n, _)| n).sum::<f64>().max(1e-9);
            let pv = (pbar * (1.0 - pbar)).max(1e-9);
            if between <= 0.0 {
                parent_runs.max(2.0)
            } else {
                (pv / between - 1.0).clamp(2.0, parent_runs.max(2.0))
            }
        };
        out.insert(parent.clone(), m);
    }
    out
}

/// Choose the half-life (or none) that best predicts the most recent runs from the earlier ones. Candidates are
/// fractions of the data's own time span (1/8, 1/4, 1/2, 1, ∞); fewer than 2 distinct times → no decay.
pub fn fit_half_life(runs: &[RunOutcome]) -> Option<f64> {
    let mut ts: Vec<u64> = runs.iter().map(|r| r.ts_epoch).collect();
    ts.sort();
    ts.dedup();
    if ts.len() < 4 {
        return None;
    }
    let span = (ts[ts.len() - 1] - ts[0]) as f64;
    if span <= 0.0 {
        return None;
    }
    let cut = ts[ts.len() * 3 / 4];
    let (train, test): (Vec<&RunOutcome>, Vec<&RunOutcome>) = runs.iter().partition(|r| r.ts_epoch < cut);
    if train.is_empty() || test.is_empty() {
        return None;
    }
    let train: Vec<RunOutcome> = train.into_iter().cloned().collect();
    // A half-life is one extra parameter: it must improve the held-out log-likelihood by more than 1 nat (AIC) over
    // no decay, or a periodic coincidence in the last quarter would be read as drift.
    let mut best: (f64, Option<f64>) = (f64::NEG_INFINITY, None);
    let mut none_ll = f64::NEG_INFINITY;
    for hl in [None, Some(span), Some(span / 2.0), Some(span / 4.0), Some(span / 8.0)] {
        let m = fit_with(&train, cut, hl);
        let ll: f64 = test
            .iter()
            .map(|r| {
                let p = posterior_ab(&m, &r.features, &r.candidate);
                let mean = (p.0 / (p.0 + p.1)).clamp(1e-6, 1.0 - 1e-6);
                r.ok() * mean.ln() + (1.0 - r.ok()) * (1.0 - mean).ln()
            })
            .sum();
        if hl.is_none() {
            none_ll = ll;
        }
        if ll > best.0 + 1e-9 {
            best = (ll, hl);
        }
    }
    if best.1.is_some() && best.0 - none_ll <= 1.0 {
        return None;
    }
    best.1
}

fn fit_with(runs: &[RunOutcome], now: u64, half_life: Option<f64>) -> Model {
    let order = feature_order(runs, now, half_life);
    let tallies = tally(runs, &order, now, half_life);
    let strength = strengths(&tallies);
    let durations = duration_tally(runs, now, half_life);
    Model { order, half_life_s: half_life, tallies, strength, durations }
}

/// Fit everything from the run ledger as of `now`. Evidence fades relative to the latest observation, not the wall
/// clock: a quiet weekend must not erase what was measured before it.
pub fn fit(runs: &[RunOutcome], now: u64) -> Model {
    let hl = fit_half_life(runs);
    let anchor = runs.iter().map(|r| r.ts_epoch).max().unwrap_or(now).min(now);
    fit_with(runs, anchor, hl)
}

/// Posterior Beta(a, b) of `candidate` at the finest box `work` falls in: root Beta(1, 1) + root tallies, then each
/// level borrows its parent's mean with that parent's fitted strength.
fn posterior_ab(m: &Model, work: &Features, candidate: &str) -> (f64, f64) {
    let keys = path_keys(&m.order, work);
    let (mut a, mut b) = (1.0, 1.0);
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            let parent = &keys[i - 1];
            let mean = a / (a + b);
            let s = m.strength.get(parent).copied().unwrap_or(2.0);
            a = s * mean;
            b = s * (1.0 - mean);
        }
        if let Some((n, c)) = m.tallies.get(k).and_then(|t| t.get(candidate)) {
            a += c;
            b += n - c;
        }
    }
    (a, b)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ranked {
    pub candidate: String,
    pub posterior_mean: f64,
    pub upper: f64,
    pub alpha: f64,
    pub beta: f64,
}

/// Rank feasible candidates for one unit of work (Bayes-UCB at 1 − 1/(N+1), N = weighted runs of these candidates
/// in the finest box). Deterministic: same model and inputs, same order; ties break on candidate id.
pub fn rank(m: &Model, work: &Features, candidates: &[String]) -> Vec<Ranked> {
    let finest = path_keys(&m.order, work).pop().unwrap_or_default();
    let n: f64 = candidates
        .iter()
        .filter_map(|c| m.tallies.get(&finest).and_then(|t| t.get(c)).map(|x| x.0))
        .sum();
    let q = 1.0 - 1.0 / (n + 2.0);
    let mut out: Vec<Ranked> = candidates
        .iter()
        .map(|c| {
            let (a, b) = posterior_ab(m, work, c);
            Ranked { candidate: c.clone(), posterior_mean: a / (a + b), upper: beta_quantile(a, b, q), alpha: a, beta: b }
        })
        .collect();
    out.sort_by(|x, y| {
        y.upper
            .partial_cmp(&x.upper)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.candidate.cmp(&y.candidate))
    });
    out
}

/// SplitMix64 seeded from sha256(decision id): the same decision replays the same draws (auditable), different
/// decisions explore independently.
struct SplitMix(u64);

impl SplitMix {
    fn from_id(id: &str) -> Self {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(id.as_bytes());
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[..8]);
        SplitMix(u64::from_le_bytes(b))
    }
    fn next_f64(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64 + 0.5) / (1u64 << 53) as f64 // (0, 1)
    }
}

/// One dispatch decision: the chosen candidate, each candidate's probability of being chosen (propensity — what an
/// off-policy evaluation of a new policy needs from the log), and the draws that decided it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Decision {
    pub decision_id: String,
    pub chosen: String,
    pub propensity: BTreeMap<String, f64>,
    pub draws: BTreeMap<String, f64>,
    pub model_order: Vec<String>,
    pub half_life_s: Option<f64>,
    #[serde(default)]
    pub cost_penalty: BTreeMap<String, f64>,
    #[serde(default)]
    pub excluded: BTreeMap<String, String>,
    #[serde(default)]
    pub speed: BTreeMap<String, f64>,
}

/// Thompson sampling, seeded by the decision id: draw once from each candidate's posterior, choose the largest.
/// Propensities are measured by re-drawing from the same seed stream (64 draws per candidate: the estimate's
/// resolution grows with the choice set; it is not a model parameter). Ties break on candidate id.
pub fn choose(m: &Model, work: &Features, candidates: &[String], decision_id: &str) -> Option<Decision> {
    choose_costed(m, work, candidates, decision_id, &CostTerms::default())
}

pub fn choose_costed(
    m: &Model,
    work: &Features,
    candidates: &[String],
    decision_id: &str,
    cost: &CostTerms,
) -> Option<Decision> {
    let mut cands: Vec<&String> = candidates.iter().filter(|c| !cost.excluded.contains_key(*c)).collect();
    cands.sort();
    cands.dedup();
    if cands.is_empty() {
        return None;
    }
    let post: Vec<(f64, f64)> = cands.iter().map(|c| posterior_ab(m, work, c)).collect();
    let pen: Vec<f64> = cands.iter().map(|c| cost.penalty.get(*c).copied().unwrap_or(0.0)).collect();
    let speed_of = speed_factors(m, work, &cands);
    let speed: Vec<f64> = cands.iter().map(|c| speed_of.get(*c).copied().unwrap_or(1.0)).collect();
    let mut rng = SplitMix::from_id(decision_id);
    let draw_all = |rng: &mut SplitMix| -> Vec<f64> {
        post.iter()
            .zip(&pen)
            .zip(&speed)
            .map(|(((a, b), p), s)| beta_quantile(*a, *b, rng.next_f64()) * s - p)
            .collect()
    };
    let argmax = |d: &[f64]| -> usize {
        let mut best = 0;
        for i in 1..d.len() {
            if d[i] > d[best] {
                best = i;
            }
        }
        best
    };
    let first = draw_all(&mut rng);
    let chosen = argmax(&first);
    let reps = 64 * cands.len();
    let mut wins = vec![0usize; cands.len()];
    wins[chosen] += 1;
    for _ in 1..reps {
        let d = draw_all(&mut rng);
        wins[argmax(&d)] += 1;
    }
    Some(Decision {
        decision_id: decision_id.to_string(),
        chosen: cands[chosen].clone(),
        propensity: cands.iter().zip(&wins).map(|(c, w)| ((*c).clone(), *w as f64 / reps as f64)).collect(),
        draws: cands.iter().zip(&first).map(|(c, d)| ((*c).clone(), *d)).collect(),
        model_order: m.order.clone(),
        half_life_s: m.half_life_s,
        cost_penalty: cands.iter().zip(&pen).map(|(c, p)| ((*c).clone(), *p)).collect(),
        excluded: cost.excluded.clone(),
        speed: speed_of,
    })
}


/// Spend rates are measured per day: a unit, like the minute of a load average, not a threshold.
pub const DAY_S: u64 = 86_400;

/// One credit pool as the registry and the spend ledger record it (micro-USD). `None` remaining = unmeasured.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PoolState {
    pub remaining_micro_usd: Option<u64>,
    pub expires_epoch: Option<u64>,
    pub spent_window_micro_usd: u64,
    pub runs_in_window: u64,
    pub window_s: u64,
}

/// The cost side of one decision: each candidate's penalty (probability units), the candidates a pool cannot fund
/// (with the reason), and each pool's overrun ratio λ.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CostTerms {
    pub penalty: BTreeMap<String, f64>,
    pub excluded: BTreeMap<String, String>,
    pub lambda: BTreeMap<String, f64>,
}

pub fn cost_terms(
    pools: &BTreeMap<String, PoolState>,
    pool_of: &BTreeMap<String, String>,
    cost_per_run: &BTreeMap<String, f64>,
    candidates: &[String],
    now: u64,
) -> CostTerms {
    let mut t = CostTerms::default();
    for (pool, p) in pools {
        let Some(remaining) = p.remaining_micro_usd else { continue };
        let sustainable = match p.expires_epoch {
            Some(exp) if exp > now => remaining as f64 / (exp - now) as f64,
            _ => f64::NAN,
        };
        let paced = sustainable.is_finite() && sustainable > 0.0;
        let observed = if p.window_s > 0 { p.spent_window_micro_usd as f64 / p.window_s as f64 } else { 0.0 };
        let lambda = if paced { (observed / sustainable - 1.0).max(0.0) } else { 0.0 };
        t.lambda.insert(pool.clone(), lambda);
        let cost_ref = if paced { sustainable * p.window_s.max(1) as f64 / p.runs_in_window.max(1) as f64 } else { f64::NAN };
        for c in candidates {
            let runner = c.split('|').next().unwrap_or(c);
            if pool_of.get(c).or_else(|| pool_of.get(runner)) != Some(pool) {
                continue;
            }
            if remaining == 0 {
                t.excluded.insert(c.clone(), format!("pool {pool} exhausted"));
                continue;
            }
            let Some(cost) = cost_per_run.get(c).or_else(|| cost_per_run.get(runner)).copied() else { continue };
            if cost > remaining as f64 {
                t.excluded.insert(c.clone(), format!("pool {pool} cannot fund one run: remaining {remaining} < cost {cost:.0}"));
                continue;
            }
            if lambda > 0.0 && cost_ref.is_finite() && cost_ref > 0.0 {
                t.penalty.insert(c.clone(), lambda * cost / cost_ref);
            }
        }
    }
    t
}

/// Seconds since the epoch for a date (`YYYY-MM-DD`) or a timestamp; None when it does not parse.
fn parse_when(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() == 10 { parse_ts(&format!("{s}T00:00:00Z")) } else { parse_ts(s) }
}

pub fn read_pools(
    funding: &std::path::Path,
    gemini_budget: &std::path::Path,
    run_log: &std::path::Path,
    now: u64,
) -> (BTreeMap<String, PoolState>, BTreeMap<String, f64>, Vec<String>) {
    let mut pools: BTreeMap<String, PoolState> = BTreeMap::new();
    let mut unreadable = Vec::new();
    match std::fs::read_to_string(funding).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
        Some(doc) => {
            if let Some(obj) = doc.get("pools").and_then(|v| v.as_object()) {
                for (name, p) in obj {
                    let remaining = p.get("remaining_usd").and_then(|v| v.as_f64()).map(|u| (u.max(0.0) * 1e6).round() as u64);
                    let expires = p.get("expires_at").and_then(|v| v.as_str()).and_then(parse_when);
                    pools.insert(
                        name.clone(),
                        PoolState { remaining_micro_usd: remaining, expires_epoch: expires, spent_window_micro_usd: 0, runs_in_window: 0, window_s: DAY_S },
                    );
                }
            }
        }
        None => unreadable.push(funding.display().to_string()),
    }
    let since = now.saturating_sub(DAY_S);
    let mut spent = 0u64;
    match std::fs::read_to_string(gemini_budget) {
        Ok(t) => match serde_json::from_str::<serde_json::Value>(&t) {
            Ok(doc) => {
                if let Some(reqs) = doc.get("requests").and_then(|v| v.as_object()) {
                    for r in reqs.values() {
                        let at = r.get("created_at").and_then(|v| v.as_str()).and_then(parse_ts).unwrap_or(0);
                        if at >= since && r.get("status").and_then(|v| v.as_str()) != Some("refused") {
                            spent += r.get("reserved_micro_usd").and_then(|v| v.as_u64()).unwrap_or(0);
                        }
                    }
                }
            }
            Err(_) => unreadable.push(gemini_budget.display().to_string()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => unreadable.push(gemini_budget.display().to_string()),
    }
    let mut bad = 0;
    let relay_runs = read_jsonl(run_log, &mut bad)
        .iter()
        .filter(|r| r.get("backend").and_then(|v| v.as_str()) == Some("agy_api_relay"))
        .filter(|r| r.get("ts").and_then(|v| v.as_str()).and_then(parse_ts).unwrap_or(0) >= since)
        .count() as u64;
    if let Some(g) = pools.get_mut("gcp") {
        g.spent_window_micro_usd = spent;
        g.runs_in_window = relay_runs;
    }
    let mut cost = BTreeMap::new();
    if relay_runs > 0 && spent > 0 {
        cost.insert("agy".to_string(), spent as f64 / relay_runs as f64);
    }
    (pools, cost, unreadable)
}


/// Seconds since the epoch for `YYYY-MM-DDTHH:MM:SS...` (UTC); None when it does not parse.
pub fn parse_ts(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> { s.get(a..z)?.parse::<i64>().ok() };
    let (y, mo, d, h, mi, se) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = days * 86_400 + h * 3_600 + mi * 60 + se;
    if t < 0 { None } else { Some(t as u64) }
}

/// The candidate id a run is counted under: runner and model, with an effort suffix removed (effort is not the model).
pub fn candidate_id(runner: &str, model: &str) -> String {
    let m = model.trim();
    let m = ["-xhigh", "-high", "-medium", "-low", "-max"]
        .iter()
        .find_map(|s| m.strip_suffix(s))
        .unwrap_or(m);
    format!("{}|{}", runner.trim(), if m.is_empty() { "default" } else { m })
}

fn item_of(slice: &str, item: &str) -> String {
    if !item.is_empty() {
        return item.to_string();
    }
    ["-probe", "-dualB", "-scout"].iter().find_map(|s| slice.strip_suffix(s)).unwrap_or(slice).to_string()
}

fn short(c: &str) -> String {
    c.chars().take(12).collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OutcomeCounts {
    pub runs: u64,
    pub correct: u64,
    pub incorrect: u64,
    pub pending: u64,
    pub unreadable_lines: u64,
    #[serde(default)]
    pub partial: u64,
    #[serde(default)]
    pub pr_to_done_rate: Option<f64>,
}

fn read_jsonl(path: &std::path::Path, bad: &mut u64) -> Vec<serde_json::Value> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| match serde_json::from_str::<serde_json::Value>(l) {
            Ok(v) => Some(v),
            Err(_) => {
                *bad += 1;
                None
            }
        })
        .collect()
}

/// Resolve each run of `project` in the run ledger: correct when its judged commit is the commit of a receipted Done;
/// incorrect when it produced no commit, timed out, its commit was judge-blocked / builder-incomplete / failed its
/// acceptance probe, or a later run of the same item and stage superseded it without that commit reaching Done;
/// otherwise pending (left out — an unresolved run is neither a success nor a failure).
pub fn load_outcomes(
    project: &str,
    run_log: &std::path::Path,
    task_ledger: &std::path::Path,
    landing_log: &std::path::Path,
) -> (Vec<RunOutcome>, OutcomeCounts) {
    let mut c = OutcomeCounts::default();
    let mut done: BTreeMap<String, Option<u64>> = BTreeMap::new(); // done commit -> when it became Done
    for r in read_jsonl(task_ledger, &mut c.unreadable_lines) {
        if r.get("status").and_then(|v| v.as_str()) != Some("Done") {
            continue;
        }
        let at = r
            .get("completed_at_epoch")
            .and_then(|v| v.as_u64())
            .or_else(|| r.get("completed_at").and_then(|v| v.as_str()).and_then(parse_ts));
        let receipt = r.get("done_receipt").and_then(|v| v.get("commit_sha")).and_then(|v| v.as_str());
        for v in [receipt, r.get("landed_commit_sha").and_then(|v| v.as_str())] {
            if let Some(sha) = v {
                if sha.len() >= 7 {
                    done.entry(short(sha)).or_insert(at);
                }
            }
        }
    }
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let mut pr_opened: BTreeSet<String> = BTreeSet::new();
    for r in read_jsonl(landing_log, &mut c.unreadable_lines) {
        if r.get("project").and_then(|v| v.as_str()) != Some(project) {
            continue;
        }
        if r.get("result").and_then(|v| v.as_str()) == Some("pr_opened") {
            if let Some(sha) = r.get("landed").and_then(|v| v.as_str()) {
                if sha.len() >= 7 {
                    pr_opened.insert(short(sha));
                }
            }
        }
        let key = match r.get("result").and_then(|v| v.as_str()) {
            Some("judge_block_recorded") | Some("builder_incomplete_not_landed") => "commit",
            Some("post_merge_gate_failed") | Some("pre_judge_verify_failed") => "commit",
            Some("acceptance_probe_failed") | Some("intake_review_rejected") => "landed",
            _ => continue,
        };
        if let Some(sha) = r.get(key).and_then(|v| v.as_str()) {
            if sha.len() >= 7 {
                failed.insert(short(sha));
            }
        }
    }
    let mut rows: Vec<serde_json::Value> = read_jsonl(run_log, &mut c.unreadable_lines)
        .into_iter()
        .filter(|r| r.get("project").and_then(|v| v.as_str()) == Some(project))
        .collect();
    rows.sort_by_key(|r| r.get("ts").and_then(|v| v.as_str()).and_then(parse_ts).unwrap_or(0));
    let st = |r: &serde_json::Value, k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let keys: Vec<(String, String)> = rows.iter().map(|r| (item_of(&st(r, "slice"), &st(r, "item")), st(r, "stage"))).collect();
    let is_verdict_stage = |stage: &str| matches!(stage, "judge" | "dogfood" | "audit");
    let audit_disagreed: BTreeSet<String> = rows
        .iter()
        .filter(|r| st(r, "stage") == "audit" && r.get("agrees").and_then(|v| v.as_bool()) == Some(false))
        .map(|r| st(r, "observation_id"))
        .filter(|s| !s.is_empty())
        .collect();
    // A success shows up as a Done receipt; a failure often never shows up as anything. Without a horizon only
    // successes would be counted (survivorship). The horizon is measured: the time from launch to Done of the runs
    // that did reach Done (95th percentile, or the maximum while there are fewer than 20). A run older than that,
    // relative to the latest observation, that has not reached Done is a failure. No measured delay → no horizon.
    let ts_of = |r: &serde_json::Value| r.get("ts").and_then(|v| v.as_str()).and_then(parse_ts).unwrap_or(0);
    let mut delays: Vec<u64> = rows
        .iter()
        .filter(|r| !is_verdict_stage(&st(r, "stage")))
        .filter_map(|r| {
            let j = short(&st(r, "judged_commit"));
            let at = (*done.get(&j)?)?;
            at.checked_sub(ts_of(r))
        })
        .collect();
    delays.sort();
    let horizon: Option<u64> = if delays.is_empty() {
        None
    } else if delays.len() < 20 {
        delays.last().copied()
    } else {
        Some(delays[(delays.len() * 95 / 100).min(delays.len() - 1)])
    };
    let latest = rows
        .iter()
        .map(ts_of)
        .chain(done.values().filter_map(|v| *v))
        .max()
        .unwrap_or(0);
    let mut earlier: BTreeMap<String, u32> = BTreeMap::new();
    let mut out = Vec::new();
    let (mut pr_done, mut pr_resolved) = (0u64, 0u64);
    let mut partials: Vec<RunOutcome> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        c.runs += 1;
        let (item, stage) = &keys[i];
        let is_verdict_run = is_verdict_stage(stage);
        let attempts = *earlier.get(item).unwrap_or(&0);
        if !is_verdict_run {
            *earlier.entry(item.clone()).or_insert(0) += 1;
        }
        let judged = short(&st(r, "judged_commit"));
        let produced = r.get("produced_commit").and_then(|v| v.as_bool()).unwrap_or(false);
        let timed_out = r.get("timed_out").and_then(|v| v.as_bool()).unwrap_or(false);
        let superseded = keys[i + 1..].iter().any(|k| k.0 == *item && k.1 == *stage);
        let expired = horizon.map(|h| latest.saturating_sub(ts_of(r)) > h).unwrap_or(false);
        let correct = if stage == "judge" {
            Some(matches!(st(r, "verdict").as_str(), "PASS" | "BLOCK"))
        } else if stage == "dogfood" {
            let obs = st(r, "observation_id");
            Some(!obs.is_empty()
                && r.get("as_expected").and_then(|v| v.as_bool()).is_some()
                && !audit_disagreed.contains(&obs))
        } else if stage == "audit" {
            Some(r.get("agrees").and_then(|v| v.as_bool()).is_some())
        } else if !judged.is_empty() && done.contains_key(&judged) {
            Some(true)
        } else if !produced || timed_out || judged.is_empty() || failed.contains(&judged) || superseded || expired {
            Some(false)
        } else {
            None
        };
        let opened_pr = !is_verdict_run && !judged.is_empty() && pr_opened.contains(&judged);
        if opened_pr {
            if let Some(ok) = correct {
                pr_resolved += 1;
                pr_done += u64::from(ok);
            }
        }
        if correct.is_none() && !opened_pr {
            c.pending += 1;
            continue;
        }
        let ok = correct.unwrap_or(false);
        if correct.is_some() {
            if ok { c.correct += 1 } else { c.incorrect += 1 }
        }
        let files: Vec<String> = r
            .get("write_files")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let w = WorkInput {
            stage: stage.clone(),
            source_engine: if item.starts_with("MAHO") { "immune_mahoraga".into() } else { "main_outcome_diff".into() },
            repo: project.to_string(),
            write_files: files,
            prior_attempts: attempts,
            labels: match st(r, "mode").as_str() {
                "" => vec![],
                m => vec![format!("mode:{m}")],
            },
            ..Default::default()
        };
        let model = {
            let (req, res) = (st(r, "model_requested"), st(r, "model_resolved"));
            let res_named = !res.is_empty() && res != "unknown";
            if res_named && (is_verdict_run || req.is_empty()) { res } else { req }
        };
        let outcome = RunOutcome {
            features: features(&w),
            candidate: candidate_id(&st(r, "runner"), &model),
            correct: ok,
            ts_epoch: r.get("ts").and_then(|v| v.as_str()).and_then(parse_ts).unwrap_or(0),
            p_correct: None,
            duration_s: if produced && !timed_out {
                r.get("duration_s").and_then(|v| v.as_f64()).filter(|d| d.is_finite() && *d > 0.0)
            } else {
                None
            },
        };
        if correct.is_none() {
            partials.push(outcome); // waits for the measured PR -> Done rate below
        } else {
            out.push(outcome);
        }
    }
    let rate = (pr_done as f64 + 1.0) / (pr_resolved as f64 + 2.0);
    c.pr_to_done_rate = Some(rate);
    c.partial = partials.len() as u64;
    out.extend(partials.into_iter().map(|o| RunOutcome { p_correct: Some(rate), correct: rate >= 0.5, ..o }));
    (out, c)
}

/// Earlier runs of `item` in the run ledger (the history feature of the work being dispatched now).
pub fn prior_attempts(project: &str, item: &str, run_log: &std::path::Path) -> u32 {
    let mut bad = 0;
    read_jsonl(run_log, &mut bad)
        .iter()
        .filter(|r| r.get("project").and_then(|v| v.as_str()) == Some(project))
        .filter(|r| !matches!(r.get("stage").and_then(|v| v.as_str()), Some("judge") | Some("dogfood") | Some("audit")))
        .filter(|r| {
            let s = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            item_of(&s("slice"), &s("item")) == item
        })
        .count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wi(stage: &str, files: &[&str], attempts: u32) -> WorkInput {
        WorkInput {
            stage: stage.into(),
            source_engine: "main_outcome_diff".into(),
            write_files: files.iter().map(|f| f.to_string()).collect(),
            prior_attempts: attempts,
            ..Default::default()
        }
    }

    fn run(f: &[(&str, &str)], cand: &str, ok: bool, ts: u64) -> RunOutcome {
        RunOutcome {
            p_correct: None,
            features: f.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            candidate: cand.into(),
            correct: ok,
            ts_epoch: ts,
            duration_s: None,
        }
    }

    #[test]
    fn features_are_recorded_facts_and_a_new_kind_of_problem_is_just_a_new_value() {
        let f = features(&wi("build", &["engine/src/rest.rs", "engine/tests/x.rs"], 0));
        assert_eq!(f["role"], "build");
        assert_eq!(f["surface"], "rust");
        assert_eq!(f["size"], "2^2");
        assert_eq!(f["history"], "2^0");
        let f = features(&wi("build", &["ops/a.py", "docs/a.md", "x.yaml"], 3));
        assert_eq!((f["surface"].as_str(), f["history"].as_str()), ("python", "2^2"));
        assert_eq!(features(&wi("build", &["a.rs", "b.py"], 0))["surface"], "mixed");
        assert_eq!(features(&wi("build", &[], 0))["surface"], "unknown");
        let mut m = wi("build", &["a.py"], 0);
        m.source_engine = "immune_mahoraga".into();
        m.defect_class = "judge_regression".into();
        m.repo = "example-service".into();
        let f = features(&m);
        assert_eq!((f["role"].as_str(), f["defect_class"].as_str(), f["repo"].as_str()),
                   ("maho", "judge_regression", "example-service"));
    }

    #[test]
    fn dogfood_and_audit_are_allocator_roles_of_their_own() {
        assert_eq!(features(&wi("dogfood", &["app.py"], 0))["role"], "dogfood");
        assert_eq!(features(&wi("audit", &[], 0))["role"], "audit");
        // controls: the existing stages keep their roles
        assert_eq!(features(&wi("judge", &[], 0))["role"], "judge");
        assert_eq!(features(&wi("verify", &[], 0))["role"], "verify");
        assert_eq!(features(&wi("something_new", &[], 0))["role"], "build");
    }

    #[test]
    fn the_feature_that_separates_outcomes_leads_and_a_useless_one_is_dropped() {
        let mut runs = Vec::new();
        for i in 0..40u64 {
            // outcome depends on surface only; size is noise
            let surf = if i % 2 == 0 { "rust" } else { "python" };
            let size = if i % 3 == 0 { "2^1" } else { "2^2" };
            runs.push(run(&[("surface", surf), ("size", size)], "x", surf == "rust", 1_000 + i));
        }
        let order = feature_order(&runs, 2_000, None);
        assert_eq!(order.first().map(|s| s.as_str()), Some("surface"));
        assert!(!order.contains(&"size".to_string()), "noise feature kept: {order:?}");
    }

    #[test]
    fn a_feature_with_one_value_per_run_is_not_favoured_for_its_many_values() {
        let mut runs = Vec::new();
        for i in 0..40u64 {
            let ok = i % 2 == 0;
            let id = format!("T-{i}");
            runs.push(run(&[("surface", if ok { "rust" } else { "python" }), ("item_id", id.as_str())], "x", ok, 1_000 + i));
        }
        let order = feature_order(&runs, 2_000, None);
        assert_eq!(order.first().map(|s| s.as_str()), Some("surface")); // gain ratio, not raw gain
    }

    #[test]
    fn the_better_candidate_ranks_first_and_a_sparse_box_borrows_by_measured_spread() {
        let mut runs = Vec::new();
        for i in 0..60u64 {
            let surf = if i % 2 == 0 { "rust" } else { "python" };
            runs.push(run(&[("surface", surf)], "codex", i % 4 != 0, 1_000 + i)); // 75 %
            runs.push(run(&[("surface", surf)], "claude", i % 4 == 0, 1_000 + i)); // 25 %
        }
        let m = fit(&runs, 2_000);
        let work: Features = [("surface".to_string(), "rust".to_string())].into_iter().collect();
        let r = rank(&m, &work, &["claude".into(), "codex".into()]);
        assert_eq!(r[0].candidate, "codex"); // positive control
        assert!(r[0].posterior_mean > 0.6 && r[1].posterior_mean < 0.4);
        // a box this candidate never ran in borrows its parent's mean, not 0 % or 100 %
        let unseen: Features = [("surface".to_string(), "web".to_string())].into_iter().collect();
        let r = rank(&m, &unseen, &["codex".into()]);
        assert!(r[0].posterior_mean > 0.5 && r[0].posterior_mean < 0.95);
    }

    #[test]
    fn one_lucky_run_is_not_trusted_over_a_measured_record() {
        let mut runs = vec![run(&[("surface", "rust")], "new", true, 5_000)];
        for i in 0..30u64 {
            runs.push(run(&[("surface", "rust")], "old", i % 10 < 6, 1_000 + i)); // 60 %
            runs.push(run(&[("surface", "python")], "new", i % 10 == 0, 1_000 + i)); // 10 % elsewhere
        }
        let m = fit(&runs, 6_000);
        let work: Features = [("surface".to_string(), "rust".to_string())].into_iter().collect();
        let r = rank(&m, &work, &["new".into(), "old".into()]);
        let new = r.iter().find(|x| x.candidate == "new").unwrap();
        assert!(new.posterior_mean < 0.6, "1/1 read as certainty: {}", new.posterior_mean); // negative control
    }

    #[test]
    fn exploration_comes_from_uncertainty_and_fades_with_evidence() {
        let few: Vec<RunOutcome> = (0..3u64).map(|i| run(&[], "proven", i < 2, 1_000 + i)).collect();
        let m = fit(&few, 2_000);
        let r = rank(&m, &Features::new(), &["proven".into(), "untried".into()]);
        assert_eq!(r[0].candidate, "untried"); // early: the unknown one's upper quantile is higher
        let mut many: Vec<RunOutcome> = (0..200u64).map(|i| run(&[], "proven", i % 5 != 0, 1_000 + i)).collect();
        many.extend((0..30u64).map(|i| run(&[], "untried", i % 5 == 0, 1_000 + i)));
        let m = fit(&many, 2_000);
        let r = rank(&m, &Features::new(), &["proven".into(), "untried".into()]);
        assert_eq!(r[0].candidate, "proven"); // later: 80 % measured beats 20 % measured
    }

    #[test]
    fn a_vendor_that_got_worse_recently_is_followed_and_a_stable_record_is_not_decayed() {
        // drift: "v" was right 90 % for a long time, then 10 % in the most recent quarter
        let mut drift = Vec::new();
        for i in 0..400u64 {
            let ok = if i < 300 { i % 10 != 0 } else { i % 10 == 0 };
            drift.push(run(&[], "v", ok, 1_000 + i * 60));
        }
        assert!(fit_half_life(&drift).is_some());
        let stable: Vec<RunOutcome> = (0..400u64).map(|i| run(&[], "v", i % 2 == 0, 1_000 + i * 60)).collect();
        assert_eq!(fit_half_life(&stable), None); // control: no drift, no decay
        let m = fit(&drift, 1_000 + 400 * 60);
        let r = rank(&m, &Features::new(), &["v".into()]);
        assert!(r[0].posterior_mean < 0.6, "recent decline ignored: {}", r[0].posterior_mean);
    }

    #[test]
    fn no_data_is_an_honest_half_and_ranking_is_deterministic() {
        let m = fit(&[], 0);
        let a = rank(&m, &Features::new(), &["b".into(), "a".into()]);
        let b = rank(&m, &Features::new(), &["a".into(), "b".into()]);
        assert_eq!(a, b);
        assert_eq!(a[0].candidate, "a");
        assert!((a[0].posterior_mean - 0.5).abs() < 1e-9);
    }

    #[test]
    fn the_beta_quantile_matches_known_values() {
        assert!((beta_quantile(1.0, 1.0, 0.25) - 0.25).abs() < 1e-6); // uniform
        assert!((beta_quantile(2.0, 2.0, 0.5) - 0.5).abs() < 1e-6); // symmetric
        assert!((beta_quantile(2.0, 1.0, 0.25) - 0.5).abs() < 1e-6); // CDF x^2
    }

    #[test]
    fn thompson_choice_replays_from_its_id_and_logs_a_propensity_that_follows_the_evidence() {
        let mut runs: Vec<RunOutcome> = (0..200u64).map(|i| run(&[], "a", i % 5 != 0, 1_000 + i)).collect();
        runs.extend((0..20u64).map(|i| run(&[], "b", i % 5 == 0, 1_000 + i)));
        let m = fit(&runs, 2_000);
        let c: Vec<String> = vec!["b".into(), "a".into()];
        let d1 = choose(&m, &Features::new(), &c, "dec-1").unwrap();
        let d2 = choose(&m, &Features::new(), &c, "dec-1").unwrap();
        assert_eq!(d1, d2); // same id, same draws, same choice (audit replay)
        let total: f64 = d1.propensity.values().sum();
        assert!((total - 1.0).abs() < 1e-9);
        assert!(d1.propensity["a"] > 0.95, "evidence ignored: {:?}", d1.propensity); // 80 % vs 20 %
        let top = d1.draws.iter().max_by(|x, y| x.1.partial_cmp(y.1).unwrap()).unwrap().0.clone();
        assert_eq!(d1.chosen, top);
    }

    #[test]
    fn with_no_evidence_every_candidate_gets_an_even_share() {
        let m = fit(&[], 0);
        let c: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        let d = choose(&m, &Features::new(), &c, "dec-x").unwrap();
        for v in d.propensity.values() {
            assert!((v - 1.0 / 3.0).abs() < 0.12, "{:?}", d.propensity);
        }
        let picks: BTreeSet<String> = (0..60)
            .map(|i| choose(&m, &Features::new(), &c, &format!("d{i}")).unwrap().chosen)
            .collect();
        assert_eq!(picks.len(), 3); // different decisions explore every candidate
        assert!(choose(&m, &Features::new(), &[], "none").is_none());
    }

    fn write(path: &std::path::Path, rows: &[serde_json::Value]) {
        let text: String = rows.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(path, text).unwrap();
    }


    #[test]
    fn d4620_features_map_dogfood_and_audit_to_their_own_roles() {
        assert_eq!(features(&wi("dogfood", &[], 0))["role"], "dogfood");
        assert_eq!(features(&wi("Audit", &[], 0))["role"], "audit");
        assert_eq!(features(&wi("dogfoods", &[], 0))["role"], "build"); // negative: an unknown stage is a build
        assert_eq!(features(&wi("probe", &[], 0))["role"], "probe"); // the existing roles are unchanged
    }

    #[test]
    fn d4620_dogfood_and_audit_runs_are_verdict_roles_resolved_by_their_own_records() {
        let d = std::env::temp_dir().join(format!("dispatch-d4620-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let dog = |ts: &str, runner: &str, model: &str, obs: &str, as_expected: serde_json::Value| {
            serde_json::json!({"ts": ts, "project": "p", "slice": "OC-1-dogfood", "item": "OC-1", "stage": "dogfood",
                               "runner": runner, "model_requested": model, "model_resolved": "", "write_files": [],
                               "observation_id": obs, "as_expected": as_expected, "condition": "OC-1",
                               "judged_commit": "", "produced_commit": false, "timed_out": false, "rc": 0})
        };
        let aud = |ts: &str, runner: &str, obs: &str, agrees: serde_json::Value| {
            serde_json::json!({"ts": ts, "project": "p", "slice": "OC-1-audit", "item": "OC-1", "stage": "audit",
                               "runner": runner, "model_requested": "", "write_files": [], "observation_id": obs,
                               "agrees": agrees, "judged_commit": "", "produced_commit": false, "timed_out": false})
        };
        write(&runs, &[
            dog("2026-11-07T01:00:00Z", "muse", "phi-4", "OB-1", serde_json::json!(true)),   // verdict, no audit → correct
            dog("2026-11-07T01:01:00Z", "gemma", "", "OB-2", serde_json::json!(false)),     // a verdict is a verdict → correct
            dog("2026-11-07T01:02:00Z", "muse", "m2", "OB-3", serde_json::json!(true)),     // audit disagreed → incorrect
            dog("2026-11-07T01:03:00Z", "phi", "", "", serde_json::json!(true)),            // no observation written → incorrect
            dog("2026-11-07T01:04:00Z", "muse", "m3", "OB-4", serde_json::Value::Null),     // observation without a verdict → incorrect
            aud("2026-11-07T01:10:00Z", "claude", "OB-3", serde_json::json!(false)),        // returned a verdict → correct
            aud("2026-11-07T01:11:00Z", "codex", "OB-1", serde_json::Value::Null),          // no verdict → incorrect
            serde_json::json!({"ts": "2026-11-07T01:20:00Z", "project": "p", "slice": "OC-1", "item": "OC-1", "stage": "build",
                               "runner": "codex", "model_requested": "m", "write_files": ["a.py"], "judged_commit": "aaaaaaaaaaaa",
                               "produced_commit": true, "timed_out": false}),                 // the build: pending
        ]);
        write(&tasks, &[]);
        write(&land, &[]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        assert_eq!((c.runs, c.correct, c.incorrect, c.pending), (8, 3, 4, 1));
        let dogfood: Vec<&RunOutcome> = out.iter().filter(|o| o.features["role"] == "dogfood").collect();
        let audit: Vec<&RunOutcome> = out.iter().filter(|o| o.features["role"] == "audit").collect();
        assert_eq!((dogfood.len(), audit.len()), (5, 2));
        let by = |role: &[&RunOutcome], cand: &str| role.iter().find(|o| o.candidate == cand).map(|o| o.correct);
        assert_eq!(by(&dogfood, "muse|phi-4"), Some(true));
        assert_eq!(by(&dogfood, "gemma|default"), Some(true));
        assert_eq!(by(&dogfood, "muse|m2"), Some(false)); // the audit disagreed with its observation
        assert_eq!(by(&dogfood, "phi|default"), Some(false));
        assert_eq!(by(&dogfood, "muse|m3"), Some(false));
        assert_eq!(by(&audit, "claude|default"), Some(true));
        assert_eq!(by(&audit, "codex|default"), Some(false));
        // verdict runs are not attempts at the item: the build is the item's first attempt
        assert_eq!(prior_attempts("p", "OC-1", &runs), 1);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_pending_run_whose_pr_opened_counts_at_the_measured_pr_to_done_rate() {
        let d = std::env::temp_dir().join(format!("dispatch-rank-d4568-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let row = |ts: &str, slice: &str, runner: &str, judged: &str| {
            serde_json::json!({"ts": ts, "project": "p", "slice": slice, "item": "", "stage": "build",
                               "write_files": ["src/a.py"], "runner": runner, "model_requested": "m",
                               "model_resolved": "", "judged_commit": judged, "produced_commit": true,
                               "timed_out": false})
        };
        write(&runs, &[
            row("2026-11-07T01:00:00Z", "T-1", "codex", "aaaaaaaaaaaa11"),  // PR -> Done
            row("2026-11-07T01:05:00Z", "T-2", "codex", "bbbbbbbbbbbb22"),  // PR -> judge BLOCK after re-review
            row("2026-11-07T01:30:00Z", "T-3", "cursor", "cccccccccccc33"), // PR opened, outcome not yet in
            row("2026-11-07T01:31:00Z", "T-4", "claude", "dddddddddddd44"), // no PR, outcome not yet in
        ]);
        write(&tasks, &[serde_json::json!({"id": "T-1", "status": "Done", "completed_at": "2026-11-07T01:30:00Z",
                                           "done_receipt": {"commit_sha": "aaaaaaaaaaaa11ff"}})]);
        write(&land, &[
            serde_json::json!({"project": "p", "result": "pr_opened", "landed": "aaaaaaaaaaaa11ff"}),
            serde_json::json!({"project": "p", "result": "pr_opened", "landed": "bbbbbbbbbbbb22ff"}),
            serde_json::json!({"project": "p", "result": "judge_block_recorded", "commit": "bbbbbbbbbbbb22ff"}),
            serde_json::json!({"project": "p", "result": "pr_opened", "landed": "cccccccccccc33ff"}),
        ]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        // resolved PR runs: 1 Done of 2 -> (1 + 1) / (2 + 2) = 0.5
        assert_eq!(c.pr_to_done_rate, Some(0.5));
        assert_eq!((c.correct, c.incorrect, c.partial, c.pending), (1, 1, 1, 1));
        let t3 = out.iter().find(|o| o.candidate == "cursor|m").expect("the opened PR is evidence, not left out");
        assert_eq!(t3.p_correct, Some(0.5));
        assert!((t3.ok() - 0.5).abs() < 1e-12);
        assert!(!out.iter().any(|o| o.candidate.starts_with("claude")), "no PR: still pending, not evidence");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn fractional_evidence_moves_the_fit_by_its_weight() {
        let f: &[(&str, &str)] = &[("role", "build")];
        let mut runs = vec![run(f, "a", true, 1_000), run(f, "a", false, 1_000)];
        let base = super::fit(&runs, 2_000);
        let mut partial = run(f, "a", true, 1_000);
        partial.p_correct = Some(0.9);
        runs.push(partial);
        let m = super::fit(&runs, 2_000);
        let t0 = base.tallies.values().next().and_then(|c| c.get("a")).copied().unwrap();
        let t1 = m.tallies.values().next().and_then(|c| c.get("a")).copied().unwrap();
        assert!((t1.0 - t0.0 - 1.0).abs() < 1e-9 && (t1.1 - t0.1 - 0.9).abs() < 1e-9, "{t0:?} -> {t1:?}");
    }

    #[test]
    fn a_probe_rejected_at_intake_review_is_a_failed_run_not_a_pending_one() {
        let d = std::env::temp_dir().join(format!("dispatch-rank-d4547-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let row = |ts: &str, slice: &str, runner: &str, judged: &str| {
            serde_json::json!({"ts": ts, "project": "p", "slice": slice, "item": "", "stage": "probe",
                               "write_files": ["tests/probes/test_probe_t_1.py"], "runner": runner,
                               "model_requested": "m", "model_resolved": "", "judged_commit": judged,
                               "produced_commit": true, "timed_out": false})
        };
        write(&runs, &[row("2026-11-07T02:00:00Z", "T-1-probe", "cursor", "aaaaaaaaaaaa11"),
                       row("2026-11-07T02:05:00Z", "T-2-probe", "codex", "bbbbbbbbbbbb22")]);
        write(&tasks, &[]);
        write(&land, &[serde_json::json!({"project": "p", "result": "intake_review_rejected",
                                           "landed": "aaaaaaaaaaaa11ff"}),
                       // a rejection row without the probe commit (older format) cannot be attributed: no effect
                       serde_json::json!({"project": "p", "result": "intake_review_rejected"})]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        assert_eq!((c.incorrect, c.pending), (1, 1));
        assert!(out.iter().any(|o| o.candidate == "cursor|m" && !o.correct));
        assert!(!out.iter().any(|o| o.candidate.starts_with("codex"))); // not rejected, not done: still pending
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_landing_the_gate_refused_is_the_runners_failure_but_a_preexisting_red_is_not() {
        let d = std::env::temp_dir().join(format!("dispatch-rank-d4620-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let row = |ts: &str, slice: &str, runner: &str, judged: &str| {
            serde_json::json!({"ts": ts, "project": "p", "slice": slice, "item": "", "stage": "build",
                               "write_files": ["src/a.py"], "runner": runner, "model_requested": "m",
                               "model_resolved": "", "judged_commit": judged, "produced_commit": true,
                               "timed_out": false})
        };
        write(&runs, &[
            row("2026-11-07T03:00:00Z", "T-1", "codex", "aaaaaaaaaaaa11"),  // gate: head red, base green
            row("2026-11-07T03:01:00Z", "T-2", "cursor", "bbbbbbbbbbbb22"), // gate: red on the base too
            row("2026-11-07T03:02:00Z", "T-3", "claude", "cccccccccccc33"), // gate: base unmeasurable
            row("2026-11-07T03:03:00Z", "T-4", "agy", "dddddddddddd44"),    // suite red in its own worktree
        ]);
        write(&tasks, &[]);
        write(&land, &[
            serde_json::json!({"project": "p", "result": "post_merge_gate_failed", "commit": "aaaaaaaaaaaa11ff"}),
            serde_json::json!({"project": "p", "result": "post_merge_verify_preexisting", "commit": "bbbbbbbbbbbb22ff"}),
            serde_json::json!({"project": "p", "result": "post_merge_verify_unmeasured", "commit": "cccccccccccc33ff"}),
            serde_json::json!({"project": "p", "result": "pre_judge_verify_failed", "commit": "dddddddddddd44ff"}),
        ]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        assert_eq!((c.incorrect, c.pending), (2, 2), "{c:?}");
        assert!(out.iter().any(|o| o.candidate == "codex|m" && !o.correct));
        assert!(out.iter().any(|o| o.candidate == "agy|m" && !o.correct));
        assert!(!out.iter().any(|o| o.candidate.starts_with("cursor")), "pre-existing red: not this runner's doing");
        assert!(!out.iter().any(|o| o.candidate.starts_with("claude")), "unmeasured: no evidence either way");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn outcomes_are_resolved_from_the_ledgers_by_commit_and_unresolved_runs_are_left_out() {
        let d = std::env::temp_dir().join(format!("dispatch-rank-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let row = |ts: &str, slice: &str, runner: &str, model: &str, judged: &str, produced: bool| {
            serde_json::json!({"ts": ts, "project": "p", "slice": slice, "item": "", "stage": "build",
                               "write_files": ["src/a.py"], "runner": runner, "model_requested": model,
                               "model_resolved": "", "judged_commit": judged, "produced_commit": produced,
                               "timed_out": false})
        };
        write(&runs, &[
            row("2026-11-06T01:00:00Z", "T-1", "codex", "gpt-6.1-sol-high", "aaaaaaaaaaaa11", true), // → Done
            row("2026-11-06T01:10:00Z", "T-2", "claude", "claude-sonnet-5-5", "bbbbbbbbbbbb22", true), // → judge BLOCK
            row("2026-11-06T01:20:00Z", "T-3", "agy", "", "", false),                                // no commit
            row("2026-11-06T01:30:00Z", "T-4", "cursor", "auto", "dddddddddddd44", true),           // pending
            row("2026-11-06T01:40:00Z", "T-5", "codex", "gpt-6.1-sol", "eeeeeeeeeeee55", true),      // superseded
            row("2026-11-06T01:50:00Z", "T-5", "claude", "claude-sonnet-5-5", "ffffffffffff66", true), // pending
            serde_json::json!({"ts": "2026-11-06T02:00:00Z", "project": "other", "slice": "T-9", "runner": "codex"}),
        ]);
        // T-1 reached Done 30 min after its launch: the horizon is 30 min, and the latest observation is 01:50
        write(&tasks, &[serde_json::json!({"id": "T-1", "status": "Done", "completed_at": "2026-11-06T01:30:00Z",
                                           "done_receipt": {"commit_sha": "aaaaaaaaaaaa11ff"}})]);
        write(&land, &[serde_json::json!({"project": "p", "result": "judge_block_recorded", "commit": "bbbbbbbbbbbb22cc"})]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        // T-4 (01:30) and T-5b (01:50) are within the 30-min horizon of 01:50 → still pending
        assert_eq!((c.runs, c.correct, c.incorrect, c.pending), (6, 1, 3, 2));
        let by: BTreeMap<String, bool> = out.iter().map(|o| (o.candidate.clone(), o.correct)).collect();
        assert_eq!(by.get("codex|gpt-6.1-sol"), Some(&false)); // T-5 superseded (T-1 → true is overwritten in the map)
        assert!(out.iter().any(|o| o.candidate == "codex|gpt-6.1-sol" && o.correct)); // T-1 Done, effort suffix removed
        assert!(out.iter().any(|o| o.candidate == "claude|claude-sonnet-5-5" && !o.correct)); // judge BLOCK
        assert!(out.iter().any(|o| o.candidate == "agy|default" && !o.correct)); // no commit
        assert!(!out.iter().any(|o| o.candidate.starts_with("cursor"))); // pending: neither success nor failure
        let t5 = out.iter().find(|o| o.candidate == "codex|gpt-6.1-sol" && !o.correct).unwrap();
        assert_eq!(t5.features["repo"], "p");
        assert_eq!(prior_attempts("p", "T-5", &runs), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_missing_ledger_is_no_evidence_not_a_failure() {
        let nowhere = std::path::Path::new("/nonexistent/dispatch-rank");
        let (out, c) = load_outcomes("p", nowhere, nowhere, nowhere);
        assert!(out.is_empty() && c.runs == 0 && c.incorrect == 0);
        assert_eq!(parse_ts("2026-11-06T01:00:00Z"), Some(1_793_926_800)); // = Python datetime(2026,11,6,1,tz=utc)
        assert_eq!(parse_ts("bad"), None);
        assert_eq!(candidate_id("agy", "gemini-4-argon-medium"), "agy|gemini-4-argon");
    }

    #[test]
    fn a_run_that_never_reached_done_within_the_measured_horizon_counts_as_a_failure() {
        let d = std::env::temp_dir().join(format!("dispatch-horizon-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let row = |ts: &str, slice: &str, judged: &str| {
            serde_json::json!({"ts": ts, "project": "p", "slice": slice, "stage": "build", "write_files": ["a.py"],
                               "runner": "codex", "model_requested": "m", "judged_commit": judged,
                               "produced_commit": true, "timed_out": false})
        };
        write(&runs, &[
            row("2026-11-06T00:00:00Z", "T-ok", "aaaaaaaaaaaa"),   // Done after 10 min → horizon 10 min
            row("2026-11-06T00:05:00Z", "T-old", "bbbbbbbbbbbb"),  // never Done, 55 min before the latest → failure
            row("2026-11-06T00:55:00Z", "T-new", "cccccccccccc"),  // never Done, 5 min before the latest → pending
            row("2026-11-06T01:00:00Z", "T-last", "dddddddddddd"), // the latest observation → pending
        ]);
        write(&tasks, &[serde_json::json!({"id": "T-ok", "status": "Done", "completed_at": "2026-11-06T00:10:00Z",
                                           "done_receipt": {"commit_sha": "aaaaaaaaaaaa"}})]);
        write(&land, &[]);
        let (_out, c) = load_outcomes("p", &runs, &tasks, &land);
        assert_eq!((c.correct, c.incorrect, c.pending), (1, 1, 2));
        // control: with no Done at all there is no measured horizon, and nothing is declared a failure for its age
        write(&tasks, &[]);
        let (_out, c) = load_outcomes("p", &runs, &tasks, &land);
        assert_eq!((c.correct, c.incorrect, c.pending), (0, 0, 4));
        std::fs::remove_dir_all(&d).ok();
    }


    fn pool(remaining: Option<u64>, expires_in_days: Option<u64>, spent_day: u64, runs_day: u64, now: u64) -> PoolState {
        PoolState {
            remaining_micro_usd: remaining,
            expires_epoch: expires_in_days.map(|d| now + d * DAY_S),
            spent_window_micro_usd: spent_day,
            runs_in_window: runs_day,
            window_s: DAY_S,
        }
    }

    #[test]
    fn lambda_is_zero_while_a_pool_is_spent_no_faster_than_it_can_sustain_and_grows_with_the_overrun() {
        let now = 1_700_000_000u64;
        let cands = vec!["agy|g".to_string(), "codex|c".to_string()];
        let pool_of: BTreeMap<String, String> = [("agy".to_string(), "gcp".to_string())].into_iter().collect();
        let cost: BTreeMap<String, f64> = [("agy".to_string(), 50.0)].into_iter().collect();
        // 1000 over 10 days sustains 100 a day; 50 a day spent → no overrun, nothing charged
        let mut pools = BTreeMap::new();
        pools.insert("gcp".to_string(), pool(Some(1000), Some(10), 50, 2, now));
        let t = cost_terms(&pools, &pool_of, &cost, &cands, now);
        assert_eq!(t.lambda["gcp"], 0.0);
        assert!(t.penalty.is_empty() && t.excluded.is_empty());
        // 200 a day = 2× sustainable → λ = 1; sustainable spend per run at 2 runs a day = 50 → a 50 run loses 1.0
        pools.insert("gcp".to_string(), pool(Some(1000), Some(10), 200, 2, now));
        let t = cost_terms(&pools, &pool_of, &cost, &cands, now);
        assert!((t.lambda["gcp"] - 1.0).abs() < 1e-9);
        assert!((t.penalty["agy|g"] - 1.0).abs() < 1e-9);
        assert!(!t.penalty.contains_key("codex|c")); // another pool's candidate is not charged
        // a cheaper run under the same overrun loses proportionally less
        let cheap: BTreeMap<String, f64> = [("agy".to_string(), 25.0)].into_iter().collect();
        assert!((cost_terms(&pools, &pool_of, &cheap, &cands, now).penalty["agy|g"] - 0.5).abs() < 1e-9);
    }

    #[test]
    fn a_pool_that_cannot_fund_a_run_excludes_the_candidate_and_unmeasured_pools_charge_nothing() {
        let now = 1_700_000_000u64;
        let cands = vec!["agy|g".to_string()];
        let pool_of: BTreeMap<String, String> = [("agy".to_string(), "gcp".to_string())].into_iter().collect();
        let cost: BTreeMap<String, f64> = [("agy".to_string(), 50.0)].into_iter().collect();
        let mut pools = BTreeMap::new();
        pools.insert("gcp".to_string(), pool(Some(0), Some(10), 0, 0, now));
        assert!(cost_terms(&pools, &pool_of, &cost, &cands, now).excluded["agy|g"].contains("exhausted"));
        pools.insert("gcp".to_string(), pool(Some(40), Some(10), 0, 0, now));
        assert!(cost_terms(&pools, &pool_of, &cost, &cands, now).excluded["agy|g"].contains("cannot fund one run"));
        // remaining unmeasured → no term at all; expiry unmeasured → no pacing (λ 0), the affordability check stays
        pools.insert("gcp".to_string(), pool(None, Some(10), 999_999, 1, now));
        let t = cost_terms(&pools, &pool_of, &cost, &cands, now);
        assert!(t.penalty.is_empty() && t.excluded.is_empty() && !t.lambda.contains_key("gcp"));
        pools.insert("gcp".to_string(), pool(Some(1000), None, 999_999, 1, now));
        let t = cost_terms(&pools, &pool_of, &cost, &cands, now);
        assert_eq!(t.lambda["gcp"], 0.0);
        assert!(t.penalty.is_empty() && t.excluded.is_empty());
        // cost unmeasured → nothing charged (never a guessed price)
        pools.insert("gcp".to_string(), pool(Some(1000), Some(10), 999_999, 1, now));
        let t = cost_terms(&pools, &pool_of, &BTreeMap::new(), &cands, now);
        assert!(t.penalty.is_empty() && t.excluded.is_empty() && t.lambda["gcp"] > 0.0);
    }

    #[test]
    fn the_penalised_draw_decides_and_an_excluded_candidate_is_never_chosen() {
        let m = fit(&[], 0);
        let cands = vec!["a|m".to_string(), "b|m".to_string()];
        let mut cost = CostTerms::default();
        cost.penalty.insert("a|m".to_string(), 5.0); // more than any draw can reach
        let d = choose_costed(&m, &BTreeMap::new(), &cands, "id-1", &cost).unwrap();
        assert_eq!(d.chosen, "b|m");
        assert_eq!(d.propensity["a|m"], 0.0);
        assert_eq!(d.cost_penalty["a|m"], 5.0);
        let mut cost = CostTerms::default();
        cost.excluded.insert("b|m".to_string(), "pool x exhausted".into());
        let d = choose_costed(&m, &BTreeMap::new(), &cands, "id-1", &cost).unwrap();
        assert_eq!(d.chosen, "a|m");
        assert!(!d.propensity.contains_key("b|m") && d.excluded["b|m"].contains("exhausted"));
        cost.excluded.insert("a|m".to_string(), "pool y exhausted".into());
        assert!(choose_costed(&m, &BTreeMap::new(), &cands, "id-1", &cost).is_none());
        // control: without cost terms the decision is the plain seeded draw
        assert_eq!(
            choose(&m, &BTreeMap::new(), &cands, "id-1"),
            choose_costed(&m, &BTreeMap::new(), &cands, "id-1", &CostTerms::default())
        );
    }

    #[test]
    fn pools_are_read_from_the_registry_the_relay_ledger_and_the_run_ledger() {
        let d = std::env::temp_dir().join(format!("dispatch-pools-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (funding, budget, runs) = (d.join("funding_pools.json"), d.join("budget.json"), d.join("slice_runs.jsonl"));
        let now = parse_ts("2026-11-07T06:00:00Z").unwrap();
        std::fs::write(
            &funding,
            serde_json::json!({"pools": {
                "gcp": {"remaining_usd": 24562.84, "expires_at": "2028-10-06"},
                "aws": {"remaining_usd": 24923.26, "expires_at": null},
                "openai": {"remaining_usd": null}}})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            &budget,
            serde_json::json!({"requests": {
                "a": {"status": "responded", "reserved_micro_usd": 1000, "created_at": "2026-11-07T05:00:00.5+00:00"},
                "b": {"status": "refused", "reserved_micro_usd": 1000, "created_at": "2026-11-07T05:30:00+00:00"},
                "c": {"status": "responded", "reserved_micro_usd": 500, "created_at": "2026-11-05T05:00:00+00:00"}}})
            .to_string(),
        )
        .unwrap();
        write(
            &runs,
            &[
                serde_json::json!({"ts": "2026-11-07T05:10:00Z", "project": "p", "backend": "agy_api_relay"}),
                serde_json::json!({"ts": "2026-11-07T05:20:00Z", "project": "q", "backend": "agy_api_relay"}),
                serde_json::json!({"ts": "2026-11-07T05:20:00Z", "project": "p", "backend": "native"}),
                serde_json::json!({"ts": "2026-11-05T05:20:00Z", "project": "p", "backend": "agy_api_relay"}),
            ],
        );
        let (pools, cost, bad) = read_pools(&funding, &budget, &runs, now);
        assert!(bad.is_empty());
        let g = &pools["gcp"];
        assert_eq!((g.remaining_micro_usd, g.expires_epoch), (Some(24_562_840_000), parse_ts("2028-10-06T00:00:00Z")));
        assert_eq!((g.spent_window_micro_usd, g.runs_in_window, g.window_s), (1000, 2, DAY_S)); // refused and old rows left out
        assert_eq!(cost["agy"], 500.0);
        assert_eq!((pools["aws"].expires_epoch, pools["openai"].remaining_micro_usd), (None, None));
        // a missing relay ledger is no relay spend; an unreadable registry is named, not read as "no pools"
        let (pools2, cost2, bad2) = read_pools(&funding, &d.join("absent.json"), &runs, now);
        assert!(bad2.is_empty() && cost2.is_empty() && pools2["gcp"].spent_window_micro_usd == 0);
        std::fs::write(&funding, "{not json").unwrap();
        let (_p, _c, bad3) = read_pools(&funding, &budget, &runs, now);
        assert_eq!(bad3.len(), 1);
        std::fs::remove_dir_all(&d).ok();
    }


    #[test]
    fn a_judge_attempt_is_resolved_by_its_verdict_and_is_not_an_attempt_at_the_item() {
        let d = std::env::temp_dir().join(format!("dispatch-judge-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        let j = |ts: &str, runner: &str, verdict: &str, rc: i64| {
            serde_json::json!({
                "ts": ts, "project": "p", "slice": "T-1", "item": "T-1", "stage": "judge", "mode": "build",
                "runner": runner, "model_requested": "", "write_files": ["a.py"], "judged_commit": "aaaaaaaaaaaa",
                "produced_commit": false, "verdict": verdict, "rc": rc, "timed_out": false})
        };
        write(
            &runs,
            &[
                serde_json::json!({"ts": "2026-11-06T00:00:00Z", "project": "p", "slice": "T-1", "stage": "build",
                                   "runner": "claude", "model_requested": "m", "judged_commit": "aaaaaaaaaaaa",
                                   "produced_commit": true}),
                j("2026-11-06T00:05:00Z", "codex", "PASS", 0),
                j("2026-11-06T00:06:00Z", "cursor", "", 1),
                j("2026-11-06T00:07:00Z", "agy", "BLOCK", 0),
            ],
        );
        write(&tasks, &[]);
        write(&land, &[]);
        let (out, c) = load_outcomes("p", &runs, &tasks, &land);
        let judge: Vec<&RunOutcome> = out.iter().filter(|o| o.features["role"] == "judge").collect();
        assert_eq!(judge.len(), 3);
        let by: BTreeMap<&str, bool> = judge.iter().map(|o| (o.candidate.as_str(), o.correct)).collect();
        assert!(by["codex|default"]);
        assert!(!by["cursor|default"]); // no verdict: the judge's failure
        assert!(by["agy|default"]); // BLOCK is a usable verdict, as much as PASS
        assert_eq!(judge[0].features["labels"], "mode:build");
        assert_eq!(judge[0].features["surface"], "python");
        assert_eq!((c.correct, c.incorrect, c.pending), (2, 1, 1)); // the build is pending, the judges resolved
        assert_eq!(prior_attempts("p", "T-1", &runs), 1); // three judge rows did not become attempts
        // the judged commit reaching Done does not turn a verdict-less judge into a success
        write(&tasks, &[serde_json::json!({"id": "T-1", "status": "Done", "done_receipt": {"commit_sha": "aaaaaaaaaaaa"}})]);
        let (out, _) = load_outcomes("p", &runs, &tasks, &land);
        assert!(out.iter().any(|o| o.candidate == "cursor|default" && !o.correct));
        std::fs::remove_dir_all(&d).ok();
    }


    fn timed(role: &str, cand: &str, ok: bool, ts: u64, secs: f64) -> RunOutcome {
        let mut r = run(&[("role", role)], cand, ok, ts);
        r.duration_s = Some(secs);
        r
    }

    /// Both candidates complete 8 of 10; "fast" takes ~100 s, "slow" ~1,000 s (a 10 % spread run to run).
    fn two_speeds(role: &str) -> Vec<RunOutcome> {
        let mut runs = Vec::new();
        for i in 0..10u64 {
            let jitter = 1.0 + 0.1 * (i % 3) as f64;
            runs.push(timed(role, "fast", i % 5 != 0, 1_000 + i, 100.0 * jitter));
            runs.push(timed(role, "slow", i % 5 != 0, 1_000 + i, 1_000.0 * jitter));
        }
        runs
    }

    fn stripped(runs: &[RunOutcome]) -> Vec<RunOutcome> {
        runs.iter().cloned().map(|mut r| { r.duration_s = None; r }).collect()
    }

    fn share(m: &Model, role: &str, cands: &[String], who: &str) -> f64 {
        let w: Features = [("role".to_string(), role.to_string())].into_iter().collect();
        let n = 400;
        (0..n).filter(|i| choose(m, &w, cands, &format!("xwp2-{i}")).unwrap().chosen == who).count() as f64 / n as f64
    }

    #[test]
    fn xwp2_a_build_goes_to_the_candidate_that_completes_more_per_slot_hour() {
        let runs = two_speeds("build");
        let m = fit(&runs, 2_000);
        let c = vec!["fast".to_string(), "slow".to_string()];
        let (f, s) = (c[0].clone(), c[1].clone());
        let sp = speed_factors(&m, &[("role".to_string(), "build".to_string())].into_iter().collect(), &[&f, &s]);
        assert_eq!(sp["fast"], 1.0);
        assert!(sp["slow"] > 0.05 && sp["slow"] < 0.2, "slow is ~10x slower: {sp:?}");
        let with = share(&m, "build", &c, "fast");
        // control: the same outcomes with no recorded duration — the completion rates alone are equal
        let without = share(&fit(&stripped(&runs), 2_000), "build", &c, "fast");
        assert!(with > 0.9, "fast chosen {with}");
        assert!(without > 0.3 && without < 0.7, "without durations the two are even: {without}");
        let d = choose(&m, &[("role".to_string(), "build".to_string())].into_iter().collect(), &c, "xwp2-rec").unwrap();
        assert_eq!(d.speed, sp, "the decision records the factors that scaled its draws");
    }

    #[test]
    fn xwp2_a_verdict_role_and_runs_without_durations_decide_as_before() {
        let c = vec!["fast".to_string(), "slow".to_string()];
        let judge: Features = [("role".to_string(), "judge".to_string())].into_iter().collect();
        let runs = two_speeds("judge");
        let (m, m0) = (fit(&runs, 2_000), fit(&stripped(&runs), 2_000));
        for i in 0..50 {
            let (a, b) = (choose(&m, &judge, &c, &format!("j{i}")).unwrap(), choose(&m0, &judge, &c, &format!("j{i}")).unwrap());
            assert_eq!((a.chosen, a.draws, a.propensity), (b.chosen, b.draws, b.propensity));
            assert!(a.speed.values().all(|s| *s == 1.0));
        }
        // a build with no duration recorded anywhere: every factor is 1, the draws are the posterior's
        let build: Features = [("role".to_string(), "build".to_string())].into_iter().collect();
        let mb = fit(&stripped(&two_speeds("build")), 2_000);
        assert!(mb.durations.is_empty());
        let d = choose(&mb, &build, &c, "b0").unwrap();
        assert!(d.speed.values().all(|s| *s == 1.0), "{:?}", d.speed);
        // the positive side of the same check: with durations the factors are not all 1 (the check can fail)
        let d1 = choose(&fit(&two_speeds("build"), 2_000), &build, &c, "b0").unwrap();
        assert!(d1.speed.values().any(|s| *s < 1.0), "{:?}", d1.speed);
    }

    #[test]
    fn xwp2_no_speed_difference_beyond_the_noise_applies_no_factor() {
        // the same time distribution for both: the spread between them is within the run-to-run noise
        let mut runs = Vec::new();
        for i in 0..12u64 {
            let t = 300.0 * (1.0 + 0.3 * (i % 4) as f64);
            runs.push(timed("build", "a", true, 1_000 + i, t));
            runs.push(timed("build", "b", true, 1_000 + i, t * if i % 2 == 0 { 1.02 } else { 0.98 }));
        }
        let m = fit(&runs, 2_000);
        let (a, b) = ("a".to_string(), "b".to_string());
        let sp = speed_factors(&m, &[("role".to_string(), "build".to_string())].into_iter().collect(), &[&a, &b]);
        assert!(sp.values().all(|s| *s == 1.0), "no measured difference, no factor: {sp:?}");
        // one candidate's completions alone: the spread between candidates cannot be measured
        let solo: Vec<RunOutcome> = runs.iter().filter(|r| r.candidate == "a").cloned().collect();
        let sp = speed_factors(&fit(&solo, 2_000), &[("role".to_string(), "build".to_string())].into_iter().collect(), &[&a, &b]);
        assert!(sp.values().all(|s| *s == 1.0), "{sp:?}");
    }

    #[test]
    fn xwp2_a_candidate_with_no_timed_attempt_is_at_the_box_time() {
        let mut runs = two_speeds("build");
        for i in 0..20u64 {
            // fails without producing anything: the ledger gives such an attempt no duration (see the ledger test)
            runs.push(run(&[("role", "build")], "flaky", false, 1_000 + i));
        }
        let m = fit(&runs, 2_000);
        let (f, s, fl, new) = ("fast".to_string(), "slow".to_string(), "flaky".to_string(), "new".to_string());
        let sp = speed_factors(&m, &[("role".to_string(), "build".to_string())].into_iter().collect(), &[&f, &s, &fl, &new]);
        assert_eq!(sp["fast"], 1.0, "{sp:?}");
        assert!(sp["flaky"] < 1.0 && (sp["flaky"] - sp["new"]).abs() < 1e-12, "no timed attempt = the box time: {sp:?}");
        assert!(sp["slow"] < sp["new"] && sp["new"] < 1.0, "the box time lies between: {sp:?}");
    }

    #[test]
    fn xwp2_the_run_ledger_gives_durations_and_a_build_counts_under_its_dispatched_model() {
        let d = std::env::temp_dir().join(format!("dispatch-xwp2-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (runs, tasks, land) = (d.join("runs.jsonl"), d.join("tasks.jsonl"), d.join("land.jsonl"));
        write(&runs, &[
            serde_json::json!({"ts": "2026-11-19T00:00:00Z", "project": "p", "slice": "T-1", "stage": "build",
                               "runner": "agy", "model_requested": "gemini-4-carbon-medium",
                               "model_resolved": "claude-sonnet-5-5-medium", "judged_commit": "aaaaaaaaaaaa",
                               "produced_commit": true, "duration_s": 1834.0}),
            // a 5 s attempt that produced nothing: no duration (a fast failure is not speed)
            serde_json::json!({"ts": "2026-11-19T00:01:00Z", "project": "p", "slice": "T-2", "stage": "build",
                               "runner": "codex", "model_requested": "gpt-6.1-sol", "model_resolved": "unknown",
                               "judged_commit": "", "produced_commit": false, "duration_s": 5.0}),
            // an attempt cut at its limit: no duration (its time is the limit, not the work's)
            serde_json::json!({"ts": "2026-11-19T00:01:30Z", "project": "p", "slice": "T-3", "stage": "build",
                               "runner": "cursor", "model_requested": "auto", "judged_commit": "bbbbbbbbbbbb",
                               "produced_commit": true, "timed_out": true, "duration_s": 3600.0}),
            // a duration that is not a number: none
            serde_json::json!({"ts": "2026-11-19T00:01:40Z", "project": "p", "slice": "T-4", "stage": "build",
                               "runner": "claude", "model_requested": "claude-sonnet-5-5", "judged_commit": "",
                               "produced_commit": true, "duration_s": "n/a"}),
            serde_json::json!({"ts": "2026-11-19T00:02:00Z", "project": "p", "slice": "T-1", "stage": "judge",
                               "runner": "codex", "model_requested": "gpt-6-astra", "model_resolved": "unknown",
                               "verdict": "PASS", "duration_s": 0.0}),
            serde_json::json!({"ts": "2026-11-19T00:03:00Z", "project": "p", "slice": "T-1", "stage": "judge",
                               "runner": "claude", "model_requested": "claude-sonnet-5-5",
                               "model_resolved": "claude-opus-5-5", "verdict": "BLOCK"}),
        ]);
        write(&tasks, &[serde_json::json!({"id": "T-1", "status": "Done", "done_receipt": {"commit_sha": "aaaaaaaaaaaa"}})]);
        write(&land, &[]);
        let (out, _) = load_outcomes("p", &runs, &tasks, &land);
        let by: BTreeMap<&str, &RunOutcome> = out.iter().map(|o| (o.candidate.as_str(), o)).collect();
        assert!(by.contains_key("agy|gemini-4-carbon"), "the build counts under its dispatched arm: {:?}", by.keys());
        assert!(!by.contains_key("agy|claude-sonnet-5-5"));
        assert_eq!(by["agy|gemini-4-carbon"].duration_s, Some(1834.0));
        assert_eq!(by["codex|gpt-6.1-sol"].duration_s, None, "an attempt that produced nothing has no duration");
        assert_eq!(by["cursor|auto"].duration_s, None, "an attempt cut at its limit has no duration");
        assert_eq!(by["claude|claude-sonnet-5-5"].duration_s, None, "a duration that is not a number is none");
        assert!(by.contains_key("codex|gpt-6-astra") && !by.contains_key("codex|unknown"), "unknown is no model");
        assert_eq!(by["codex|gpt-6-astra"].duration_s, None);
        assert!(by.contains_key("claude|claude-opus-5-5"), "a verdict run keeps its resolved model");
        std::fs::remove_dir_all(&d).ok();
    }
}
