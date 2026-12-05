
use incierge_kernel::{diff_compute, mahoraga_scan};
use incierge_kernel::capacity::{CapacityLedger, DiffCandidateItem, SessionSplitPredicates};
use incierge_kernel::gate::{read_latest_jsonl, validate_beads_four_domains, IncrementalDagCache};
use incierge_kernel::identity::IdentityAuthority;
use incierge_kernel::native_loop::{
    compute_agentic_native_diff, compute_agentic_native_diff_cached, ensure_project_upstream_bootstrapped, ProbeCacheSpec,
    mahoraga_scan_and_promote_for, mahoraga_verify_class, reflux_scout_discovery_to_unk0, resolve_project_data_file,
    resolve_project_repo_root, sync_github_issues_with_tasks,
};
use incierge_kernel::state_machine::{CapabilityEngine, SliceDispatchToken};
use incierge_kernel::supervisor::{
    audit_three_layer_consolidation, classify_all_hooks, collect_four_runner_status,
    collect_three_runner_status, evaluate_hook_replay, evaluate_session_anomaly_5way,
    evaluate_shadow_agreement, resolve_runner_fallback_chain,
    verify_supervisor_corrigibility_boundary, PushRelayBridge, ReplayTaskCase, SessionFactSnapshot,
    ShadowSample,
};
use serde_json::json;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

macro_rules! println {
    () => {{
        if let Err(e) = writeln!(std::io::stdout()) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                process::exit(0);
            }
        }
    }};
    ($($arg:tt)*) => {{
        if let Err(e) = writeln!(std::io::stdout(), $($arg)*) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                process::exit(0);
            }
        }
    }};
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: incierge-kernel <beads-validate|dag-cache-check|dag-cache-record|capacity-allocate|supervisor-route|supervisor-status|runner-fallback|hook-classify|hook-replay-eval|push-relay|supervisor-corrigibility-check|supervisor-shadow-eval|consolidation-audit|diff-compute|mahoraga-scan|loop-diff-compute|loop-mahoraga-scan|mahoraga-verify-class|gate-authorize|slice-token-verify|slice-dispatch|dispatch-choose|scout-complete|github-issue-sync|done-verify|done-reconcile|done-backlog-route|issue-reconcile|linked-issues|post-merge-gate|host-capacity|bus-validate|bus-lease-check|bus-thread-next|self-test> [options]");
        process::exit(2);
    }

    match args[0].as_str() {
        "--help" | "-h" | "help" => {
            println!("usage: incierge-kernel <beads-validate|dag-cache-check|dag-cache-record|capacity-allocate|supervisor-route|supervisor-status|runner-fallback|hook-classify|hook-replay-eval|push-relay|supervisor-corrigibility-check|supervisor-shadow-eval|consolidation-audit|diff-compute|mahoraga-scan|loop-diff-compute|loop-mahoraga-scan|mahoraga-verify-class|gate-authorize|slice-token-verify|slice-dispatch|dispatch-choose|scout-complete|github-issue-sync|done-verify|done-reconcile|done-backlog-route|issue-reconcile|linked-issues|post-merge-gate|host-capacity|bus-validate|bus-lease-check|bus-thread-next|self-test> [options]");
            process::exit(0);
        }
        "beads-validate" => cmd_beads_validate(&args[1..]),
        "dag-cache-check" => cmd_dag_cache_check(&args[1..]),
        "dag-cache-record" => cmd_dag_cache_record(&args[1..]),
        "capacity-allocate" => cmd_capacity_allocate(&args[1..]),
        "supervisor-route" => cmd_supervisor_route(&args[1..]),
        "supervisor-status" => cmd_supervisor_status(&args[1..]),
        "runner-fallback" => cmd_runner_fallback(&args[1..]),
        "hook-classify" => cmd_hook_classify(&args[1..]),
        "hook-replay-eval" => cmd_hook_replay_eval(&args[1..]),
        "push-relay" => cmd_push_relay(&args[1..]),
        "supervisor-corrigibility-check" => cmd_supervisor_corrigibility_check(&args[1..]),
        "supervisor-shadow-eval" => cmd_supervisor_shadow_eval(&args[1..]),
        "consolidation-audit" => cmd_consolidation_audit(&args[1..]),
        "diff-compute" => cmd_oss_diff_compute(&args[1..]),
        "loop-diff-compute" => cmd_diff_compute(&args[1..]),
        "mahoraga-scan" => cmd_oss_mahoraga_scan(&args[1..]),
        "loop-mahoraga-scan" => cmd_mahoraga_scan(&args[1..]),
        "mahoraga-verify-class" => cmd_mahoraga_verify_class(&args[1..]),
        "gate-authorize" => cmd_gate_authorize(&args[1..]),
        "slice-token-verify" => cmd_slice_token_verify(&args[1..]),
        "slice-dispatch" => cmd_slice_dispatch(&args[1..]),
        "dispatch-choose" => cmd_dispatch_choose(&args[1..]),
        "scout-complete" => cmd_scout_complete(&args[1..]),
        "github-issue-sync" => cmd_github_issue_sync(&args[1..]),
        "done-verify" => cmd_done_verify(&args[1..]),
        "done-reconcile" => cmd_done_reconcile(&args[1..]),
        "done-backlog-route" => cmd_done_backlog_route(&args[1..]),
        "issue-reconcile" => cmd_issue_reconcile(&args[1..]),
        "linked-issues" => cmd_linked_issues(&args[1..]),
        "post-merge-gate" => cmd_post_merge_gate(&args[1..]),
        "host-capacity" => cmd_host_capacity(&args[1..]),
        "bus-validate" => cmd_bus_validate(),
        "bus-lease-check" => cmd_bus_lease_check(),
        "bus-thread-next" => cmd_bus_thread_next(),
        "self-test" => cmd_self_test(),
        other => {
            eprintln!("Unknown incierge-kernel subcommand: {}", other);
            process::exit(2);
        }
    }
}

fn cmd_beads_validate(args: &[String]) {
    let mut sprint_id = String::new();
    let mut project = "incierge".to_string();
    let mut beads_root = String::new();
    let mut sprint_md = String::new();
    let mut data_only = false;
    let mut enforce_cutoff = true;
    let mut ro_cutoff = true;
    let mut emit_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sprint" => {
                i += 1;
                sprint_id = args.get(i).cloned().unwrap_or_default();
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or_default();
            }
            "--beads-root" => {
                i += 1;
                beads_root = args.get(i).cloned().unwrap_or_default();
            }
            "--sprint-md" => {
                i += 1;
                sprint_md = args.get(i).cloned().unwrap_or_default();
            }
            "--data-only" => data_only = true,
            "--no-enforce-cutoff" => enforce_cutoff = false,
            "--no-ro-cutoff" => ro_cutoff = false,
            "--json" => emit_json = true,
            _ => {}
        }
        i += 1;
    }

    if sprint_id.is_empty() {
        eprintln!("Error: --sprint is required");
        process::exit(1);
    }

    let root_path = if !beads_root.is_empty() {
        PathBuf::from(beads_root)
    } else if project == "incierge" {
        PathBuf::from("./docs")
    } else {
        incierge_kernel::incierge_home()
            .join("beads")
            .join(&project)
            .join("data")
    };

    let tasks = read_latest_jsonl(&root_path.join("tasks.jsonl"));
    let decisions = read_latest_jsonl(&root_path.join("decision_log.jsonl"));
    let failures = read_latest_jsonl(&root_path.join("failure_log.jsonl"));

    let md_path_opt = if !sprint_md.is_empty() && Path::new(&sprint_md).exists() {
        Some(PathBuf::from(&sprint_md))
    } else if project == "incierge" {
        let num = sprint_id.trim_start_matches('S').trim_start_matches('s');
        let cand = PathBuf::from("./sprints")
            .join(format!("sprint_{}.md", num));
        if cand.exists() {
            Some(cand)
        } else {
            None
        }
    } else {
        None
    };

    let report = validate_beads_four_domains(
        &project,
        &sprint_id,
        &tasks,
        &decisions,
        &failures,
        md_path_opt.as_deref(),
        data_only,
        enforce_cutoff,
        ro_cutoff,
    );

    if emit_json {
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else {
        let total = report.stats.tasks + report.stats.decisions + report.stats.failures;
        println!("\n============================================================");
        println!("  beads-validate (Rust 4-Domain Kernel): {}", sprint_id);
        println!("============================================================");
        println!(
            "  Tasks: {}  Decisions: {}  Failures: {}  Total: {}",
            report.stats.tasks, report.stats.decisions, report.stats.failures, total
        );
        println!("  Domains: schema={} referential_integrity={} lifecycle_state={} anti_tautology={}",
            if report.domains["schema"].passed { "PASS" } else { "FAIL" },
            if report.domains["referential_integrity"].passed { "PASS" } else { "FAIL" },
            if report.domains["lifecycle_state"].passed { "PASS" } else { "FAIL" },
            if report.domains["anti_tautology"].passed { "PASS" } else { "FAIL" },
        );
        println!();
        if report.errors.is_empty() && report.warnings.is_empty() {
            println!("  ✓ ALL CLEAR (4/4 Core Domains PASS)");
            println!("============================================================");
        } else {
            if !report.errors.is_empty() {
                println!("  ✗ ERRORS ({}):", report.errors.len());
                for e in &report.errors {
                    println!("    • {}", e);
                }
                println!();
            }
            if !report.warnings.is_empty() {
                println!("  △ WARNINGS ({}):", report.warnings.len());
                for w in &report.warnings {
                    println!("    • {}", w);
                }
                println!();
            }
            if report.errors.is_empty() {
                println!("  ✓ PASS (warnings only — sprint gate unblocked)");
            }
            println!("============================================================");
        }
    }

    process::exit(if report.passed { 0 } else { 1 });
}

fn cmd_dag_cache_check(args: &[String]) {
    let mut component = String::new();
    let mut cache_file = String::new();
    let mut repo_root = ".".to_string();
    let mut max_age: u64 = 14_400; // 4 hours default
    let mut cmd_args: Vec<String> = Vec::new();

    let mut i = 0;
    let mut in_cmd = false;
    while i < args.len() {
        if in_cmd {
            cmd_args.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" | "--inputs" => in_cmd = true,
            "--component" => {
                i += 1;
                component = args.get(i).cloned().unwrap_or_default();
            }
            "--cache-file" | "--cache-path" => {
                i += 1;
                cache_file = args.get(i).cloned().unwrap_or_default();
            }
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or_default();
            }
            "--max-age" => {
                i += 1;
                max_age = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(14_400);
            }
            _ => {}
        }
        i += 1;
    }

    if cache_file.is_empty() || component.is_empty() {
        process::exit(1);
    }

    let cache = IncrementalDagCache::new(&cache_file);
    match cache.lookup(&component, &cmd_args, Path::new(&repo_root), max_age) {
        Some(hit) => {
            print!("{}", hit.stdout);
            process::exit(0);
        }
        None => process::exit(1),
    }
}

fn cmd_dag_cache_record(args: &[String]) {
    let mut component = String::new();
    let mut cache_file = String::new();
    let mut repo_root = ".".to_string();
    let mut rc: i32 = 0;
    let mut stdout_file = String::new();
    let mut stderr_file = String::new();
    let mut cmd_args: Vec<String> = Vec::new();

    let mut i = 0;
    let mut in_cmd = false;
    while i < args.len() {
        if in_cmd {
            cmd_args.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" | "--inputs" => in_cmd = true,
            "--component" => {
                i += 1;
                component = args.get(i).cloned().unwrap_or_default();
            }
            "--cache-file" | "--cache-path" => {
                i += 1;
                cache_file = args.get(i).cloned().unwrap_or_default();
            }
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or_default();
            }
            "--rc" | "--exit-code" => {
                i += 1;
                rc = args.get(i).and_then(|s| s.parse::<i32>().ok()).unwrap_or(1);
            }
            "--elapsed-ms" => {
                i += 1;
            }
            "--stdout-file" => {
                i += 1;
                stdout_file = args.get(i).cloned().unwrap_or_default();
            }
            "--stderr-file" => {
                i += 1;
                stderr_file = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    if cache_file.is_empty() || component.is_empty() {
        process::exit(1);
    }

    let out_str = if !stdout_file.is_empty() {
        fs::read_to_string(&stdout_file).unwrap_or_default()
    } else {
        format!("OK {}\n", component)
    };
    let err_str = if !stderr_file.is_empty() {
        fs::read_to_string(&stderr_file).unwrap_or_default()
    } else {
        String::new()
    };
    let cache = IncrementalDagCache::new(&cache_file);
    cache.record(
        &component,
        &cmd_args,
        Path::new(&repo_root),
        rc,
        &out_str,
        &err_str,
    );
    process::exit(0);
}

fn cmd_capacity_allocate(args: &[String]) {
    let mut item_id = "T-298".to_string();
    let mut sprint_id = "S174".to_string();
    let mut node_id = "laptop-local".to_string();
    let mut runner_cli = "claude".to_string();
    let mut tokens: u64 = 50_000;
    let mut predicates = SessionSplitPredicates::default();
    let mut exhaust_node = false;
    let mut exhaust_runner = false;
    let mut schedule_next_path = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--item-id" => {
                i += 1;
                item_id = args.get(i).cloned().unwrap_or_default();
            }
            "--sprint" => {
                i += 1;
                sprint_id = args.get(i).cloned().unwrap_or_default();
            }
            "--node" => {
                i += 1;
                node_id = args.get(i).cloned().unwrap_or_default();
            }
            "--runner" => {
                i += 1;
                runner_cli = args.get(i).cloned().unwrap_or_default();
            }
            "--tokens" => {
                i += 1;
                tokens = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(50_000);
            }
            "--bloat" => predicates.context_bloat_degradation = true,
            "--parallel" => predicates.parallel_disposable_independent = true,
            "--conflict" => predicates.role_or_prompt_conflict = true,
            "--exhaust-node" => exhaust_node = true,
            "--exhaust-runner" => exhaust_runner = true,
            "--schedule-next-out" => {
                i += 1;
                schedule_next_path = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    let now = IdentityAuthority::now_epoch();
    let mut ledger = CapacityLedger::canonical_terrain(now);
    if !schedule_next_path.is_empty() {
        ledger.schedule_next_path = Some(PathBuf::from(&schedule_next_path));
    }
    if exhaust_node {
        if let Some(n) = ledger.nodes.get_mut(&node_id) {
            n.active_sessions = n.max_concurrent_sessions;
        }
    }
    if exhaust_runner {
        if let Some(r) = ledger.runners.get_mut(&runner_cli) {
            r.window_tokens_used = r.window_token_limit;
        }
    }

    let decision = ledger.allocate(
        &item_id,
        &sprint_id,
        &node_id,
        &runner_cli,
        tokens,
        predicates,
        now,
    );
    println!("{}", serde_json::to_string(&decision).unwrap_or_default());
    match decision {
        incierge_kernel::capacity::AllocationDecision::FailClosedScheduled { .. } => {
            process::exit(2)
        }
        _ => process::exit(0),
    }
}

fn cmd_supervisor_route(args: &[String]) {
    let mut facts_json = String::new();
    let mut facts_file = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--facts-json" => {
                i += 1;
                facts_json = args.get(i).cloned().unwrap_or_default();
            }
            "--facts-file" => {
                i += 1;
                facts_file = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    let raw = if !facts_file.is_empty() {
        match fs::read_to_string(&facts_file) {
            Ok(txt) => txt,
            Err(e) => {
                eprintln!(
                    "unmeasurable (zero results are never read as success): supervisor-route failed to read --facts-file '{}': {}",
                    facts_file, e
                );
                process::exit(1);
            }
        }
    } else {
        facts_json
    };

    if raw.trim().is_empty() {
        eprintln!("indeterminate (an empty input is never read as a pass): supervisor-route received empty facts payload");
        process::exit(1);
    }

    let facts: SessionFactSnapshot = match serde_json::from_str(&raw) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "indeterminate (an empty input is never read as a pass): supervisor-route failed to parse SessionFactSnapshot JSON: {}",
                e
            );
            process::exit(1);
        }
    };
    let action = evaluate_session_anomaly_5way(&facts);
    println!("{}", serde_json::to_string(&action).unwrap_or_default());
    process::exit(0);
}

fn cmd_supervisor_status(args: &[String]) {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let mut cc_root = format!("{}/.claude/projects", home);
    let mut codex_root = format!("{}/.codex/sessions", home);
    let mut cursor_root: Option<String> = None;
    let mut agy_root = format!("{}/.gemini/antigravity-cli/brain", home);
    let mut four_runners = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cc-root" => {
                i += 1;
                cc_root = args.get(i).cloned().unwrap_or_default();
            }
            "--codex-root" => {
                i += 1;
                codex_root = args.get(i).cloned().unwrap_or_default();
            }
            "--cursor-root" => {
                i += 1;
                cursor_root = args.get(i).cloned();
                four_runners = true;
            }
            "--agy-root" => {
                i += 1;
                agy_root = args.get(i).cloned().unwrap_or_default();
            }
            "--four-runners" => {
                four_runners = true;
            }
            _ => {}
        }
        i += 1;
    }

    if four_runners {
        let cur_p = cursor_root.unwrap_or_else(|| format!("{}/.cursor/chats", home));
        let rep = collect_four_runner_status(
            Path::new(&cc_root),
            Path::new(&codex_root),
            Path::new(&cur_p),
            Path::new(&agy_root),
        );
        println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    } else {
        let rep = collect_three_runner_status(
            Path::new(&cc_root),
            Path::new(&codex_root),
            Path::new(&agy_root),
        );
        println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    }
    process::exit(0);
}

fn cmd_runner_fallback(args: &[String]) {
    let mut runner = "claude".to_string();
    let mut model: Option<String> = None;
    let mut effort: Option<String> = None;
    let mut unavailable: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--runner" | "--preferred-runner" => {
                i += 1;
                runner = args.get(i).cloned().unwrap_or_default();
            }
            "--model" | "--preferred-model" => {
                i += 1;
                model = args.get(i).cloned();
            }
            "--effort" | "--preferred-effort" => {
                i += 1;
                effort = args.get(i).cloned();
            }
            "--unavailable" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    for item in raw.split(',') {
                        let t = item.trim();
                        if !t.is_empty() {
                            unavailable.push(t.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    match resolve_runner_fallback_chain(&runner, model.as_deref(), effort.as_deref(), &unavailable) {
        Ok(res) => {
            println!("{}", serde_json::to_string(&res).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_hook_classify(args: &[String]) {
    let mut hooks_root =
        "./ops/meta/claude-hooks".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--hooks-root" {
            i += 1;
            hooks_root = args.get(i).cloned().unwrap_or(hooks_root);
        }
        i += 1;
    }

    match classify_all_hooks(Path::new(&hooks_root)) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_hook_replay_eval(args: &[String]) {
    let mut tasks_json = String::new();
    let mut tasks_file = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tasks-json" => {
                i += 1;
                tasks_json = args.get(i).cloned().unwrap_or_default();
            }
            "--tasks-file" => {
                i += 1;
                tasks_file = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    let raw = if !tasks_file.is_empty() {
        match fs::read_to_string(&tasks_file) {
            Ok(txt) => txt,
            Err(e) => {
                eprintln!(
                    "unmeasurable (zero results are never read as success): hook-replay-eval failed to read --tasks-file '{}': {}",
                    tasks_file, e
                );
                process::exit(1);
            }
        }
    } else {
        tasks_json
    };

    if raw.trim().is_empty() {
        eprintln!("indeterminate (an empty input is never read as a pass): hook-replay-eval received empty tasks payload");
        process::exit(1);
    }

    let tasks: Vec<ReplayTaskCase> = match serde_json::from_str(&raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "indeterminate (an empty input is never read as a pass): hook-replay-eval failed to parse ReplayTaskCase list JSON: {}",
                e
            );
            process::exit(1);
        }
    };

    match evaluate_hook_replay(&tasks) {
        Ok(rep) => {
            let passed = rep.passed_gate;
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(if passed { 0 } else { 2 });
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_push_relay(args: &[String]) {
    let mut from_session = "sess-from".to_string();
    let mut to_session = "sess-to".to_string();
    let mut target_runner = "cc".to_string();
    let mut artifact_path = String::new();
    let mut required_action = "process_relayed_artifact".to_string();
    let mut inbox_dir = "/tmp/incierge_push_relay_inbox".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from-session" => {
                i += 1;
                from_session = args.get(i).cloned().unwrap_or_default();
            }
            "--to-session" => {
                i += 1;
                to_session = args.get(i).cloned().unwrap_or_default();
            }
            "--target-runner" => {
                i += 1;
                target_runner = args.get(i).cloned().unwrap_or_default();
            }
            "--artifact" => {
                i += 1;
                artifact_path = args.get(i).cloned().unwrap_or_default();
            }
            "--action" => {
                i += 1;
                required_action = args.get(i).cloned().unwrap_or_default();
            }
            "--inbox-dir" => {
                i += 1;
                inbox_dir = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    let bridge = PushRelayBridge::new(&inbox_dir);
    match bridge.push_raw_artifact_relay(
        &from_session,
        &to_session,
        &target_runner,
        Path::new(&artifact_path),
        &required_action,
    ) {
        Ok(pkt) => {
            println!("{}", serde_json::to_string(&pkt).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_supervisor_corrigibility_check(args: &[String]) {
    let mut target_path = String::new();
    let mut operation = "write".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                target_path = args.get(i).cloned().unwrap_or_default();
            }
            "--op" => {
                i += 1;
                operation = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    match verify_supervisor_corrigibility_boundary(&target_path, &operation) {
        Ok(()) => {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "allowed": true,
                    "ask_human": false,
                    "target_path": target_path,
                    "operation": operation
                }))
                .unwrap_or_default()
            );
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_supervisor_shadow_eval(args: &[String]) {
    let mut samples_json = String::new();
    let mut samples_file = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--samples-json" => {
                i += 1;
                samples_json = args.get(i).cloned().unwrap_or_default();
            }
            "--samples-file" => {
                i += 1;
                samples_file = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    let raw = if !samples_file.is_empty() {
        match fs::read_to_string(&samples_file) {
            Ok(txt) => txt,
            Err(e) => {
                eprintln!(
                    "unmeasurable (zero results are never read as success): supervisor-shadow-eval failed to read --samples-file '{}': {}",
                    samples_file, e
                );
                process::exit(1);
            }
        }
    } else {
        samples_json
    };

    if raw.trim().is_empty() {
        eprintln!("indeterminate (an empty input is never read as a pass): supervisor-shadow-eval received empty samples payload");
        process::exit(1);
    }

    let samples: Vec<ShadowSample> = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "indeterminate (an empty input is never read as a pass): supervisor-shadow-eval failed to parse ShadowSample list JSON: {}",
                e
            );
            process::exit(1);
        }
    };

    match evaluate_shadow_agreement(&samples) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_consolidation_audit(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--repo-root" {
            i += 1;
            repo_root = args.get(i).cloned().unwrap_or(repo_root);
        }
        i += 1;
    }
    let rep = audit_three_layer_consolidation(Path::new(&repo_root));
    println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    process::exit(if rep.all_layers_wired { 0 } else { 1 });
}

fn cmd_diff_compute(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut contract_file: Option<PathBuf> = None;
    let mut mahoraga_queue: Option<PathBuf> = None;
    let mut tasks_file: Option<PathBuf> = None;
    let mut run_e2e_probes = false;
    let mut probe_root: Option<PathBuf> = None;
    let mut probe_cache_file: Option<PathBuf> = None;
    let mut probe_cacheable_file: Option<PathBuf> = None;
    let mut probe_cache_max_age_s: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" | "--repo" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--contract-file" => {
                i += 1;
                contract_file = args.get(i).map(PathBuf::from);
            }
            "--mahoraga-queue" => {
                i += 1;
                mahoraga_queue = args.get(i).map(PathBuf::from);
            }
            "--tasks-file" => {
                i += 1;
                tasks_file = args.get(i).map(PathBuf::from);
            }
            "--run-e2e-probes" => run_e2e_probes = true,
            "--probe-root" => {
                i += 1;
                probe_root = args.get(i).map(PathBuf::from);
            }
            "--probe-cache" => {
                i += 1;
                probe_cache_file = args.get(i).map(PathBuf::from);
            }
            "--probe-cacheable" => {
                i += 1;
                probe_cacheable_file = args.get(i).map(PathBuf::from);
            }
            "--probe-cache-max-age-s" => {
                i += 1;
                probe_cache_max_age_s = args.get(i).and_then(|s| s.parse::<u64>().ok());
            }
            _ => {}
        }
        i += 1;
    }
    // all three or none: a cache without its list (or its age) would reuse what the tick did not name
    let probe_cache = match (probe_cache_file, probe_cacheable_file, probe_cache_max_age_s) {
        (Some(cache_file), Some(cacheable_file), Some(max_age_s)) => {
            Some(ProbeCacheSpec { cache_file, cacheable_file, max_age_s })
        }
        (None, None, None) => None,
        _ => {
            eprintln!("[diff-compute] --probe-cache needs --probe-cacheable and --probe-cache-max-age-s — every probe runs");
            None
        }
    };

    if tasks_file.is_some() {
        eprintln!("[diff-compute] --tasks-file is ignored: the task ledger is not a source of work");
    }
    if let Some(p) = probe_root.as_deref() {
        if !p.is_dir() {
            // never measured somewhere else silently: an absent tree is a refusal, not the local checkout
            println!("{}", serde_json::json!({"ok": false, "error": format!("--probe-root is not a directory: {}", p.display())}));
            process::exit(1);
        }
    }
    match compute_agentic_native_diff_cached(
        Path::new(&repo_root),
        &project,
        contract_file.as_deref(),
        mahoraga_queue.as_deref(),
        run_e2e_probes,
        probe_root.as_deref(),
        probe_cache.as_ref(),
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_mahoraga_scan(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut log_files: Vec<PathBuf> = Vec::new();
    let mut queue_out: Option<PathBuf> = None;
    let mut threshold: usize = 2;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" | "--repo" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--log-file" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    log_files.push(PathBuf::from(p));
                }
            }
            "--queue-out" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    queue_out = Some(PathBuf::from(p));
                }
            }
            "--threshold" => {
                i += 1;
                threshold = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(2);
            }
            _ => {}
        }
        i += 1;
    }

    let eff_repo = resolve_project_repo_root(&project, Path::new(&repo_root));
    if log_files.is_empty() {
        ensure_project_upstream_bootstrapped(&eff_repo, &project);
        let ledger = resolve_project_data_file(
            &eff_repo,
            &project,
            "observations.jsonl",
            "observations.jsonl",
        );
        if ledger.exists() {
            log_files.push(ledger);
        }
    }

    let resolved_queue = queue_out.unwrap_or_else(|| {
        resolve_project_data_file(
            &eff_repo,
            &project,
            "mahoraga_route_queue.jsonl",
            "mahoraga_route_queue.jsonl",
        )
    });

    match mahoraga_scan_and_promote_for(&log_files, &resolved_queue, threshold, &project) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_mahoraga_verify_class(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut defect_class = String::new();
    let mut reason_code = String::new();
    let mut pos_cmd: Vec<String> = Vec::new();
    let mut neg_cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--defect-class" => {
                i += 1;
                defect_class = args.get(i).cloned().unwrap_or_default();
            }
            "--reason-code" => {
                i += 1;
                reason_code = args.get(i).cloned().unwrap_or_default();
            }
            "--positive-cmd" => {
                i += 1;
                if let Some(cmd_str) = args.get(i) {
                    pos_cmd = vec!["/bin/sh".to_string(), "-c".to_string(), cmd_str.clone()];
                }
            }
            "--negative-cmd" => {
                i += 1;
                if let Some(cmd_str) = args.get(i) {
                    neg_cmd = vec!["/bin/sh".to_string(), "-c".to_string(), cmd_str.clone()];
                }
            }
            _ => {}
        }
        i += 1;
    }

    match mahoraga_verify_class(
        &defect_class,
        &reason_code,
        &pos_cmd,
        &neg_cmd,
        Path::new(&repo_root),
    ) {
        Ok(rep) => {
            let passed = rep.passed;
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            process::exit(if passed { 0 } else { 2 });
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_gate_authorize(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut slice_id = "T-SLICE".to_string();
    let mut project = "incierge".to_string();
    let mut stage = "build".to_string();
    let mut write_files: Vec<String> = Vec::new();
    let mut blocking_flags: Vec<String> = Vec::new();
    let mut auth_ref = "D-0001".to_string();
    let mut out_file: Option<PathBuf> = None;
    let mut read_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--read-only" => {
                read_only = true;
            }
            "--slice-id" => {
                i += 1;
                slice_id = args.get(i).cloned().unwrap_or(slice_id);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--stage" => {
                i += 1;
                stage = args.get(i).cloned().unwrap_or(stage);
            }
            "--write-file" | "--write-files" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    for part in raw.split(',') {
                        let t = part.trim();
                        if !t.is_empty() {
                            write_files.push(t.to_string());
                        }
                    }
                }
            }
            "--blocking-flag" => {
                i += 1;
                if let Some(f) = args.get(i) {
                    blocking_flags.push(f.clone());
                }
            }
            "--auth-ref" => {
                i += 1;
                auth_ref = args.get(i).cloned().unwrap_or_default();
            }
            "--out-file" => {
                i += 1;
                out_file = args.get(i).map(PathBuf::from);
            }
            _ => {}
        }
        i += 1;
    }

    let engine = CapabilityEngine::new(&repo_root);
    let now = IdentityAuthority::now_epoch();
    match engine.authorize_slice_gate(
        &slice_id,
        &project,
        &stage,
        read_only,
        &write_files,
        &blocking_flags,
        &auth_ref,
        now,
    ) {
        Ok(tok) => {
            let s = serde_json::to_string(&tok).unwrap_or_default();
            if let Some(p) = out_file {
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(p, &s);
            }
            println!("{}", s);
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_slice_token_verify(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut token_json = String::new();
    let mut token_file = String::new();
    let mut target_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--token-json" => {
                i += 1;
                token_json = args.get(i).cloned().unwrap_or_default();
            }
            "--token-file" => {
                i += 1;
                token_file = args.get(i).cloned().unwrap_or_default();
            }
            "--target-path" => {
                i += 1;
                target_path = args.get(i).cloned();
            }
            _ => {}
        }
        i += 1;
    }

    let raw = if !token_file.is_empty() {
        match fs::read_to_string(&token_file) {
            Ok(txt) => txt,
            Err(e) => {
                eprintln!("Failed to read --token-file '{}': {}", token_file, e);
                process::exit(1);
            }
        }
    } else {
        token_json
    };

    let tok: SliceDispatchToken = match serde_json::from_str(raw.trim()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Failed to parse SliceDispatchToken JSON: {}", e);
            process::exit(1);
        }
    };

    let engine = CapabilityEngine::new(&repo_root);
    match engine.verify_slice_dispatch_token(&tok, target_path.as_deref()) {
        Ok(()) => {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "valid": true,
                    "token_id": tok.token_id,
                    "slice_id": tok.slice_id,
                    "stage": tok.stage,
                    "read_only": tok.read_only,
                    "write_files": tok.write_files,
                }))
                .unwrap_or_default()
            );
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_slice_dispatch(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut node_id = "auto".to_string();
    let mut auth_ref = "D-0001".to_string();
    let mut candidates_json = String::new();
    let mut candidates_file = String::new();
    let mut reconcile = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" | "--repo" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--no-reconcile" => {
                reconcile = false;
            }
            "--node" => {
                i += 1;
                node_id = args.get(i).cloned().unwrap_or(node_id);
            }
            "--auth-ref" => {
                i += 1;
                auth_ref = args.get(i).cloned().unwrap_or(auth_ref);
            }
            "--candidates-json" => {
                i += 1;
                candidates_json = args.get(i).cloned().unwrap_or_default();
            }
            "--candidates-file" => {
                i += 1;
                candidates_file = args.get(i).cloned().unwrap_or_default();
            }
            _ => {}
        }
        i += 1;
    }

    if reconcile {
        let eff_repo = resolve_project_repo_root(&project, Path::new(&repo_root));
        let t_path = resolve_project_data_file(&eff_repo, &project, "tasks.jsonl", "tasks.jsonl");
        let reconcile_guard = if t_path.is_file() {
            incierge_kernel::done_gate::try_reconcile_lock(&t_path)
        } else {
            None
        };
        if t_path.is_file() && reconcile_guard.is_none() {
            eprintln!("[slice-dispatch] done-reconcile skipped: another dispatch holds the reconcile lock");
        }
        if t_path.is_file() && eff_repo.join(".git").exists() && reconcile_guard.is_some() {
            let rec = incierge_kernel::done_gate::reconcile_for(&eff_repo, &t_path, DONE_RECONCILE_SINCE, true, 25, Some(&project));
            eprintln!("[slice-dispatch] done-reconcile {}", rec);
            let log = incierge_kernel::incierge_home().join("logs/done_reconcile.jsonl");
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log) {
                let line = json!({"ts_epoch": IdentityAuthority::now_epoch(), "project": project, "result": rec});
                let _ = writeln!(f, "{}", line);
            }
            let iss = incierge_kernel::done_gate::issue_reconcile(&eff_repo, &t_path, DONE_RECONCILE_SINCE, true, 600);
            if iss.get("skipped").is_none() {
                eprintln!("[slice-dispatch] issue-reconcile {}", iss);
                if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log) {
                    let line = json!({"ts_epoch": IdentityAuthority::now_epoch(), "project": project, "kind": "issue_reconcile", "result": iss});
                    let _ = writeln!(f, "{}", line);
                }
            }
        }
    }

    let cands: Vec<DiffCandidateItem> = if !candidates_file.is_empty() || !candidates_json.is_empty()
    {
        let raw = if !candidates_file.is_empty() {
            fs::read_to_string(&candidates_file).unwrap_or_default()
        } else {
            candidates_json
        };
        if let Ok(list) = serde_json::from_str::<Vec<DiffCandidateItem>>(&raw) {
            list
        } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            val.get("candidates")
                .and_then(|c| serde_json::from_value::<Vec<DiffCandidateItem>>(c.clone()).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        match compute_agentic_native_diff(Path::new(&repo_root), &project, None, None, false)
        {
            Ok(rep) => rep.candidates,
            Err(refusal) => {
                println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
                process::exit(1);
            }
        }
    };

    let now = IdentityAuthority::now_epoch();
    let engine = CapabilityEngine::new(&repo_root);
    let mut ledger = CapacityLedger::canonical_terrain(now);
    match ledger.plan_two_stage_slice_dispatch(&engine, &project, &node_id, &cands, &auth_ref, now)
    {
        Ok(plan) => {
            println!("{}", serde_json::to_string(&plan).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_post_merge_gate(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut slice_id = "T-SLICE".to_string();
    let mut commit_sha = String::new();
    let mut auto_revert = true;
    let mut verify_cmd: Vec<String> = Vec::new();
    let mut base_sha: Option<String> = None;
    let mut verify_kind = String::new();
    let mut base_timeout_s: Option<u64> = None;
    let mut new_tests: Vec<String> = Vec::new();
    // `--test-runner '["python", "-m", "pytest"]'` (a JSON array) — the command the new tests are run with; without
    // it the verify command's own pytest is used
    let mut test_runner: Vec<String> = Vec::new();

    let mut i = 0;
    let mut in_cmd = false;
    while i < args.len() {
        if in_cmd {
            verify_cmd.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => in_cmd = true,
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--slice-id" => {
                i += 1;
                slice_id = args.get(i).cloned().unwrap_or(slice_id);
            }
            "--commit-sha" => {
                i += 1;
                commit_sha = args.get(i).cloned().unwrap_or_default();
            }
            "--base-sha" => {
                i += 1;
                base_sha = args.get(i).cloned().filter(|s| !s.trim().is_empty());
            }
            "--verify-kind" => {
                i += 1;
                verify_kind = args.get(i).cloned().unwrap_or_default();
            }
            "--base-timeout-s" => {
                i += 1;
                base_timeout_s = args.get(i).and_then(|s| s.parse::<u64>().ok());
            }
            "--new-tests" => {
                i += 1;
                new_tests = args
                    .get(i)
                    .map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect())
                    .unwrap_or_default();
            }
            "--test-runner" => {
                i += 1;
                test_runner = args
                    .get(i)
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                    .unwrap_or_default();
            }
            "--auto-revert" => auto_revert = true,
            "--no-auto-revert" => auto_revert = false,
            _ => {}
        }
        i += 1;
    }

    let engine = CapabilityEngine::new(&repo_root);
    match engine.run_post_merge_gate_red_green(
        &slice_id, &commit_sha, &verify_cmd, auto_revert, base_sha.as_deref(), &verify_kind, base_timeout_s, &new_tests,
        &test_runner,
    ) {
        Ok(res) => {
            // 0 passed / 2 failed (head red, base green or no control) / 4 preexisting (red on the base too) /
            // 5 unmeasured (the control could not be measured) / 6 the commit's new tests are not red on the base by
            // an assertion, or not green on the head (`not_red_on_base`, `invalid_red`, `red_on_head`) / 1 refused
            let code = match res.reading.as_str() {
                "passed" => 0,
                "preexisting" => 4,
                "unmeasured" => 5,
                "not_red_on_base" | "invalid_red" | "red_on_head" => 6,
                _ => 2,
            };
            println!("{}", serde_json::to_string(&res).unwrap_or_default());
            process::exit(code);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn cmd_scout_complete(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut item_id = String::new();
    let mut write_files: Vec<String> = Vec::new();
    let mut tasks_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--item-id" | "--slice-id" => {
                i += 1;
                item_id = args
                    .get(i)
                    .cloned()
                    .unwrap_or_default()
                    .trim_end_matches("-scout")
                    .to_string();
            }
            "--write-files" | "--write-file" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    for part in raw.split(',') {
                        let t = part.trim().trim_start_matches("./");
                        if !t.is_empty() {
                            write_files.push(t.to_string());
                        }
                    }
                }
            }
            "--tasks-file" => {
                i += 1;
                tasks_file = args.get(i).map(PathBuf::from);
            }
            _ => {}
        }
        i += 1;
    }

    if item_id.is_empty() || write_files.is_empty() {
        eprintln!("scout-complete requires --item-id <ID> and non-empty --write-files <CSV>");
        process::exit(1);
    }

    let eff_repo = if tasks_file.is_none() {
        resolve_project_repo_root(&project, Path::new(&repo_root))
    } else {
        PathBuf::from(&repo_root)
    };
    let engine = CapabilityEngine::new(&eff_repo);
    if item_id.starts_with("MAHO-") && tasks_file.is_none() {
        let q_path = resolve_project_data_file(
            &eff_repo,
            &project,
            "mahoraga_route_queue.jsonl",
            "mahoraga_route_queue.jsonl",
        );
        match engine.update_mahoraga_queue_item(&q_path, &item_id, Some(&write_files), None, Some(1))
        {
            Ok(val) => {
                let mut dc_opt: Option<String> = None;
                let mut title_str = item_id.clone();
                if let Ok(raw_q) = fs::read_to_string(&q_path) {
                    for line in raw_q.lines().rev() {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                            if v.get("queue_id").and_then(|x| x.as_str()) == Some(&item_id) {
                                dc_opt = v
                                    .get("defect_class")
                                    .and_then(|x| x.as_str())
                                    .map(|s| s.to_string());
                                if let Some(msg) = v.get("sample_message").and_then(|x| x.as_str())
                                {
                                    title_str = msg.to_string();
                                }
                                break;
                            }
                        }
                    }
                }
                let unk0_reflux_path = reflux_scout_discovery_to_unk0(
                    &eff_repo,
                    &project,
                    &item_id,
                    &title_str,
                    dc_opt.as_deref(),
                    &write_files,
                )
                .ok()
                .map(|p| p.to_string_lossy().to_string());
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "ok": true,
                        "schema": "incierge.scout_complete_receipt.v1",
                        "item_id": item_id,
                        "write_files": write_files,
                        "mahoraga_updated": val,
                        "unk0_reflux_path": unk0_reflux_path,
                        "next_stage": "build"
                    }))
                    .unwrap_or_default()
                );
                process::exit(0);
            }
            Err(e) => {
                eprintln!("scout-complete (recurring-defect queue) failed: {}", e);
                process::exit(1);
            }
        }
    }

    let t_path = tasks_file.unwrap_or_else(|| {
        resolve_project_data_file(&eff_repo, &project, "tasks.jsonl", "tasks.jsonl")
    });
    let mut patch = std::collections::BTreeMap::new();
    patch.insert("write_files".to_string(), json!(write_files));
    patch.insert("files".to_string(), json!(write_files));
    patch.insert("scout_attempts".to_string(), json!(1));
    patch.insert("scout_reset_by_slice".to_string(), json!(false));
    match engine.atomic_task_upsert(
        &t_path,
        &item_id,
        None,
        None,
        None,
        None,
        None,
        None,
        patch,
    ) {
        Ok(rec) => {
            let dc = rec
                .extra
                .get("defect_class")
                .and_then(|v| v.as_str())
                .or_else(|| rec.extra.get("pattern_tag").and_then(|v| v.as_str()));
            let unk0_reflux_path = reflux_scout_discovery_to_unk0(
                &eff_repo,
                &project,
                &rec.id,
                &rec.title,
                dc,
                &write_files,
            )
            .ok()
            .map(|p| p.to_string_lossy().to_string());
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "ok": true,
                    "schema": "incierge.scout_complete_receipt.v1",
                    "item_id": rec.id,
                    "write_files": write_files,
                    "unk0_reflux_path": unk0_reflux_path,
                    "next_stage": "build"
                }))
                .unwrap_or_default()
            );
            process::exit(0);
        }
        Err(e) => {
            eprintln!("scout-complete failed: {}", e);
            process::exit(1);
        }
    }
}

fn cmd_done_verify(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut task = String::new();
    let mut ext = String::new();
    let mut sha = String::new();
    let mut sv = String::new();
    let mut av = String::new();
    let mut local_ok = false;
    let mut acc = incierge_kernel::done_gate::Acceptance::default();
    let mut close = incierge_kernel::done_gate::Close::default();
    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
        let step = if val.is_some() { 1 } else { 0 };
        let v = val.unwrap_or_default();
        match args[i].as_str() {
            "--repo-root" | "--repo" => { if !v.is_empty() { repo_root = v; } i += step; }
            "--task" => { task = v; i += step; }
            "--external-issue" => { ext = v; i += step; }
            "--commit" => { sha = v; i += step; }
            "--slice-verdict" => { sv = v; i += step; }
            "--audit-verdict" => { av = v; i += step; }
            "--local-verify-passed" => { local_ok = true; }
            "--audited-by" => { acc.audited_by = v; i += step; }
            "--builder-runner" => { acc.builder_runner = v; i += step; }
            "--audit-evidence-sha256" => { acc.evidence_sha256 = v; i += step; }
            "--kind" => { close.kind = v; i += step; }
            "--condition" => { close.condition_id = v; i += step; }
            "--observations" => { if !v.is_empty() { close.observations = Some(PathBuf::from(v)); } i += step; }
            "--project" => { close.project = v; i += step; }
            "--use-sites" => { if !v.is_empty() { close.use_sites = Some(PathBuf::from(v)); } i += step; }
            _ => {}
        }
        i += 1;
    }
    if close.project.trim().is_empty() {
        if let Some(o) = close.observations.as_deref() {
            close.project = incierge_kernel::done_gate::lane_of_ledger_path(o);
        }
    }
    if close.use_sites.is_none() {
        close.use_sites = incierge_kernel::done_gate::default_use_sites_path();
    }
    let r = incierge_kernel::done_gate::verify_done(Path::new(&repo_root), &task, &ext, &sha, &sv, &av, local_ok, &acc, &close);
    println!("{}", r);
    process::exit(if r.get("ok") == Some(&json!(true)) { 0 } else { 3 });
}

fn cmd_done_reconcile(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut tasks_file: Option<PathBuf> = None;
    let mut since = DONE_RECONCILE_SINCE.to_string();
    let mut limit: usize = 50;
    let mut apply = false;
    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
        let step = if val.is_some() { 1 } else { 0 };
        let v = val.unwrap_or_default();
        match args[i].as_str() {
            "--repo-root" | "--repo" => { if !v.is_empty() { repo_root = v; } i += step; }
            "--project" => { if !v.is_empty() { project = v; } i += step; }
            "--tasks-file" => { if !v.is_empty() { tasks_file = Some(PathBuf::from(v)); } i += step; }
            "--since" => { if !v.is_empty() { since = v; } i += step; }
            "--limit" => { limit = v.parse().unwrap_or(limit); i += step; }
            "--apply" => { apply = true; }
            _ => {}
        }
        i += 1;
    }
    let eff_repo = if tasks_file.is_none() {
        resolve_project_repo_root(&project, Path::new(&repo_root))
    } else {
        PathBuf::from(&repo_root)
    };
    let t_path = tasks_file.unwrap_or_else(|| resolve_project_data_file(&eff_repo, &project, "tasks.jsonl", "tasks.jsonl"));
    let _guard = match incierge_kernel::done_gate::try_reconcile_lock(&t_path) {
        Some(g) => g,
        None => {
            println!("{}", json!({"ok": false, "skipped": "reconcile_lock_busy"}));
            process::exit(1);
        }
    };
    let r = incierge_kernel::done_gate::reconcile_for(&eff_repo, &t_path, &since, apply, limit, Some(&project));
    println!("{}", r);
    process::exit(if r.get("ok") == Some(&json!(true)) { 0 } else { 1 });
}

fn cmd_done_backlog_route(args: &[String]) {
    let mut repo_root: Option<PathBuf> = None;
    let mut tasks_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
        let step = if val.is_some() { 1 } else { 0 };
        let v = val.unwrap_or_default();
        match args[i].as_str() {
            "--repo-root" | "--repo" => { if !v.is_empty() { repo_root = Some(PathBuf::from(v)); } i += step; }
            "--tasks-file" => { if !v.is_empty() { tasks_file = Some(PathBuf::from(v)); } i += step; }
            _ => {}
        }
        i += 1;
    }
    let t_path = match tasks_file {
        Some(p) => p,
        None => {
            eprintln!("done-backlog-route requires --tasks-file <F>");
            process::exit(1);
        }
    };
    let r = incierge_kernel::done_gate::backlog_backtest(repo_root.as_deref(), &t_path);
    println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    process::exit(if r.get("ok") == Some(&json!(true)) { 0 } else { 1 });
}

const DONE_RECONCILE_SINCE: &str = "2026-11-02T00:00:00Z";

fn cmd_issue_reconcile(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut tasks_file: Option<PathBuf> = None;
    let mut since = DONE_RECONCILE_SINCE.to_string();
    let mut apply = false;
    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
        let step = if val.is_some() { 1 } else { 0 };
        let v = val.unwrap_or_default();
        match args[i].as_str() {
            "--repo-root" | "--repo" => { if !v.is_empty() { repo_root = v; } i += step; }
            "--project" => { if !v.is_empty() { project = v; } i += step; }
            "--tasks-file" => { if !v.is_empty() { tasks_file = Some(PathBuf::from(v)); } i += step; }
            "--since" => { if !v.is_empty() { since = v; } i += step; }
            "--apply" => { apply = true; }
            _ => {}
        }
        i += 1;
    }
    let eff_repo = if tasks_file.is_none() {
        resolve_project_repo_root(&project, Path::new(&repo_root))
    } else {
        PathBuf::from(&repo_root)
    };
    let t_path = tasks_file.unwrap_or_else(|| resolve_project_data_file(&eff_repo, &project, "tasks.jsonl", "tasks.jsonl"));
    let _guard = match incierge_kernel::done_gate::try_reconcile_lock(&t_path) {
        Some(g) => g,
        None => {
            println!("{}", json!({"ok": false, "skipped": "reconcile_lock_busy"}));
            process::exit(1);
        }
    };
    let r = incierge_kernel::done_gate::issue_reconcile(&eff_repo, &t_path, &since, apply, 0);
    println!("{}", r);
    process::exit(if r.get("ok") == Some(&json!(true)) { 0 } else { 1 });
}

fn cmd_linked_issues(args: &[String]) {
    let mut tasks_file = String::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--tasks-file" {
            tasks_file = args.get(i + 1).cloned().unwrap_or_default();
            i += 1;
        }
        i += 1;
    }
    let rows = incierge_kernel::gate::read_latest_jsonl(Path::new(&tasks_file));
    let mut out = serde_json::Map::new();
    for t in &rows {
        let g = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let id = g("id");
        if id.is_empty() {
            continue;
        }
        out.insert(id.clone(), json!(incierge_kernel::done_gate::linked_issue_numbers(&id, &g("external_issue"), &g("title"))));
    }
    println!("{}", serde_json::Value::Object(out));
}

fn cmd_github_issue_sync(args: &[String]) {
    let mut repo_root = ".".to_string();
    let mut project = "incierge".to_string();
    let mut tasks_file: Option<PathBuf> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" | "--repo" => {
                i += 1;
                repo_root = args.get(i).cloned().unwrap_or(repo_root);
            }
            "--project" => {
                i += 1;
                project = args.get(i).cloned().unwrap_or(project);
            }
            "--tasks-file" => {
                i += 1;
                tasks_file = args.get(i).map(PathBuf::from);
            }
            "--force" => {
                force = true;
            }
            _ => {}
        }
        i += 1;
    }

    let eff_repo = if tasks_file.is_none() {
        resolve_project_repo_root(&project, Path::new(&repo_root))
    } else {
        PathBuf::from(&repo_root)
    };
    let t_path = tasks_file.unwrap_or_else(|| {
        resolve_project_data_file(&eff_repo, &project, "tasks.jsonl", "tasks.jsonl")
    });
    match sync_github_issues_with_tasks(&eff_repo, &project, &t_path, force) {
        Ok(res) => {
            println!("{}", serde_json::to_string(&res).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

fn bus_stdin() -> serde_json::Value {
    use std::io::Read;
    let mut raw = String::new();
    let parsed = std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| e.to_string())
        .and_then(|_| serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| e.to_string()));
    match parsed {
        Ok(v) if v.is_object() => v,
        Ok(_) => bus_unmeasurable("the input is not a JSON object"),
        Err(e) => bus_unmeasurable(&e),
    }
}

fn bus_unmeasurable(detail: &str) -> ! {
    println!("{}", json!({"ok": false, "reason": "unmeasurable_input", "detail": detail}));
    process::exit(2);
}

fn cmd_bus_validate() {
    use incierge_kernel::bus_protocol as bp;
    let input = bus_stdin();
    let Some(packet) = input.get("packet") else { bus_unmeasurable("no packet given") };
    let parent = input.get("parent").filter(|p| !p.is_null());
    let errors = bp::packet_errors(packet, parent);
    let ok = errors.is_empty();
    let event = if ok && parent.is_some() { json!(bp::reply_event(packet)) } else { serde_json::Value::Null };
    println!("{}", json!({"ok": ok, "errors": errors, "reply_event": event, "schema": bp::PACKET_SCHEMA}));
    process::exit(if ok { 0 } else { 1 });
}

fn cmd_bus_lease_check() {
    use incierge_kernel::bus_protocol as bp;
    let input = bus_stdin();
    let (Some(request), Some(active), Some(now)) =
        (input.get("request"), input.get("active"), input.get("now").and_then(|v| v.as_i64()))
    else {
        bus_unmeasurable("request, active and an integer now are required")
    };
    let verdict = bp::lease_check(request, active, now);
    let ok = verdict.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    println!("{verdict}");
    process::exit(if ok { 0 } else { 1 });
}

fn cmd_bus_thread_next() {
    use incierge_kernel::bus_protocol as bp;
    let input = bus_stdin();
    let (Some(status), Some(event)) =
        (input.get("status").and_then(|v| v.as_str()), input.get("event").and_then(|v| v.as_str()))
    else {
        bus_unmeasurable("status and event are required")
    };
    match bp::thread_next(status, event) {
        Ok(next) => {
            println!("{}", json!({"ok": true, "status": next}));
            process::exit(0);
        }
        Err(reason) => {
            println!("{}", json!({"ok": false, "reason": reason, "status": status}));
            process::exit(1);
        }
    }
}

fn cmd_self_test() {
    let now = IdentityAuthority::now_epoch();
    let ledger = CapacityLedger::canonical_terrain(now);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "kernel": "crates/incierge-kernel",
            "version": env!("CARGO_PKG_VERSION"),
            "nodes_registered": ledger.nodes.keys().collect::<Vec<_>>(),
            "runners_registered": ledger.runners.keys().collect::<Vec<_>>(),
        }))
        .unwrap_or_default()
    );
}


fn cmd_dispatch_choose(args: &[String]) {
    use incierge_kernel::dispatch_rank as dr;
    let (mut project, mut stage, mut item, mut source_engine) =
        (String::new(), "build".to_string(), String::new(), "main_outcome_diff".to_string());
    let (mut defect_class, mut decision_id, mut task_ledger) = (String::new(), String::new(), String::new());
    let (mut write_files, mut labels, mut candidates): (Vec<String>, Vec<String>, Vec<String>) = (vec![], vec![], vec![]);
    let state = incierge_kernel::incierge_home().display().to_string();
    let mut run_log = format!("{state}/logs/slice_runs.jsonl");
    let mut landing_log = format!("{state}/logs/slice_landing.jsonl");
    let mut decision_log = format!("{state}/logs/dispatch_decisions.jsonl");
    let mut pool_of: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut funding_pools = format!("{state}/config/funding_pools.json");
    let mut gemini_budget = format!("{state}/state/gemini_cloud/budget.json");
    let list = |s: &str| -> Vec<String> {
        s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
    };
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_default();
        match args[i].as_str() {
            "--project" => project = v,
            "--stage" => stage = v,
            "--item" => item = v,
            "--source-engine" => source_engine = v,
            "--defect-class" => defect_class = v,
            "--write-files" => write_files = list(&v),
            "--labels" => labels = list(&v),
            "--candidates" => candidates = list(&v),
            "--decision-id" => decision_id = v,
            "--run-log" => run_log = v,
            "--landing-log" => landing_log = v,
            "--task-ledger" => task_ledger = v,
            "--decision-log" => decision_log = v,
            "--pool-of" => {
                pool_of = list(&v)
                    .iter()
                    .filter_map(|kv| kv.split_once('=').map(|(r, p)| (r.trim().to_string(), p.trim().to_string())))
                    .collect()
            }
            "--funding-pools" => funding_pools = v,
            "--gemini-budget" => gemini_budget = v,
            other => {
                println!("{}", json!({"ok": false, "error": format!("unknown argument {other}")}));
                process::exit(2);
            }
        }
        i += 2;
    }
    if project.is_empty() || candidates.is_empty() || decision_id.is_empty() {
        println!("{}", json!({"ok": false, "error": "--project, --candidates and --decision-id are required"}));
        process::exit(2);
    }
    if task_ledger.is_empty() {
        task_ledger = format!("{state}/beads/{project}/data/tasks.jsonl");
    }
    // one normalisation of candidate ids, the same one the run ledger is counted under (effort suffix removed)
    candidates = candidates
        .iter()
        .map(|c| {
            let (r, m) = c.split_once('|').unwrap_or((c.as_str(), ""));
            dr::candidate_id(r, m)
        })
        .collect();
    let (runs, counts) = dr::load_outcomes(&project, Path::new(&run_log), Path::new(&task_ledger), Path::new(&landing_log));
    let now = IdentityAuthority::now_epoch();
    let model = dr::fit(&runs, now);
    let attempts = if item.is_empty() { 0 } else { dr::prior_attempts(&project, &item, Path::new(&run_log)) };
    let w = dr::WorkInput {
        stage,
        source_engine,
        repo: project.clone(),
        defect_class,
        labels,
        write_files,
        prior_attempts: attempts,
        judge_fails: 0,
    };
    let feats = dr::features(&w);
    let (pools, cost_per_run, pools_unreadable) = if pool_of.is_empty() {
        (Default::default(), Default::default(), vec![])
    } else {
        dr::read_pools(Path::new(&funding_pools), Path::new(&gemini_budget), Path::new(&run_log), now)
    };
    let cost = dr::cost_terms(&pools, &pool_of, &cost_per_run, &candidates, now);
    let decision = dr::choose_costed(&model, &feats, &candidates, &decision_id, &cost);
    let ranked = dr::rank(&model, &feats, &candidates);
    let out = json!({"ok": decision.is_some(), "schema": "incierge.dispatch_decision.v1", "ts_epoch": now,
                     "project": project, "item": item, "features": feats, "candidates": candidates,
                     "decision": decision, "ranked": ranked, "outcomes": counts,
                     "cost": {"pool_of": pool_of, "pools": pools, "cost_per_run": cost_per_run, "terms": cost,
                              "unreadable": pools_unreadable},
                     "model": {"order": model.order, "half_life_s": model.half_life_s}});
    if let Some(parent) = Path::new(&decision_log).parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::OpenOptions::new().create(true).append(true).open(&decision_log) {
        Ok(mut f) => {
            let _ = writeln!(f, "{}", out);
        }
        Err(e) => eprintln!("[dispatch-choose] decision log unwritable ({decision_log}): {e}"),
    }
    println!("{}", out);
}



fn cmd_host_capacity(_args: &[String]) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let report = CapacityLedger::canonical_terrain(now).host_capacity_report();
    println!("{}", serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()));
}

/// `diff-compute`: the portable desired-state diff (conditions ledger in, report out); the lane-aware
/// engine with probe caches is `loop-diff-compute`.
fn cmd_oss_diff_compute(args: &[String]) {
    let mut repo = PathBuf::from(".");
    let mut cond = PathBuf::from("docs/outcome_contracts/conditions.jsonl");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" if i + 1 < args.len() => {
                repo = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--conditions" if i + 1 < args.len() => {
                cond = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }
    match diff_compute(&repo, &cond) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        }
        Err(e) => {
            eprintln!("diff-compute error: {}", e);
            process::exit(2);
        }
    }
}

/// `mahoraga-scan`: the portable recurring-defect scan; the queue-promoting engine is `loop-mahoraga-scan`.
fn cmd_oss_mahoraga_scan(args: &[String]) {
    let mut obs = PathBuf::from("docs/observations.jsonl");
    let mut threshold = 2usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--observations" if i + 1 < args.len() => {
                obs = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--threshold" if i + 1 < args.len() => {
                threshold = args[i + 1].parse::<usize>().unwrap_or(2);
                i += 2;
            }
            _ => i += 1,
        }
    }
    match mahoraga_scan(&obs, threshold) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        }
        Err(e) => {
            eprintln!("mahoraga-scan error: {}", e);
            process::exit(2);
        }
    }
}
