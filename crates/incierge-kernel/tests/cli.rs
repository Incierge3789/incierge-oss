//! Black-box tests of the two binaries: the portable `diff-compute` / `mahoraga-scan` contract the Python bridge
//! relies on, the Tier-1 subcommands that are linked in, and the exit codes of a refused or unknown request.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn kernel(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_incierge-kernel")).args(args).output().expect("run incierge-kernel")
}

fn cap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_incierge-cap")).args(args).output().expect("run incierge-cap")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("incierge_cli_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn self_test_lists_the_tier1_nodes_and_exits_zero() {
    let out = kernel(&["self-test"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("laptop-local") && text.contains("edge-worker"), "{text}");
}

#[test]
fn diff_compute_without_a_conditions_ledger_is_unmeasurable_rc_2() {
    // negative control: a missing ledger is never read as "nothing is wrong"
    let d = scratch("noledger");
    let out = kernel(&["diff-compute", "--repo", d.to_str().unwrap(), "--conditions", d.join("none.jsonl").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing or unreadable"));
}

#[test]
fn diff_compute_reads_a_satisfied_and_an_unsatisfied_condition() {
    let d = scratch("diff");
    fs::write(d.join("present.txt"), "x").unwrap();
    let cond = d.join("conditions.jsonl");
    fs::write(
        &cond,
        concat!(
            r#"{"condition_id":"C-ok","probe_cmd":"test -f present.txt"}"#, "\n",
            r#"{"condition_id":"C-red","probe_cmd":"test -f absent.txt"}"#, "\n"
        ),
    )
    .unwrap();
    let out = kernel(&["diff-compute", "--repo", d.to_str().unwrap(), "--conditions", cond.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON report");
    assert_eq!(doc["satisfied_count"], 1, "{doc}");
    assert_eq!(doc["unmet_count"], 1, "{doc}");
    let unmet: Vec<&str> = doc["candidates"].as_array().unwrap().iter().filter_map(|c| c["condition_id"].as_str()).collect();
    assert_eq!(unmet, vec!["C-red"], "only the red condition is a candidate");
}

#[test]
fn mahoraga_scan_without_observations_is_unmeasurable_rc_2() {
    let d = scratch("maho");
    let out = kernel(&["mahoraga-scan", "--observations", d.join("none.jsonl").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn unknown_subcommands_are_refused() {
    assert_eq!(kernel(&["definitely-not-a-command"]).status.code(), Some(2));
    assert_eq!(cap(&["definitely-not-a-command"]).status.code(), Some(64));
    assert_eq!(cap(&[]).status.code(), Some(64));
}

#[test]
fn the_kernel_help_names_the_linked_tier1_subcommands() {
    let out = kernel(&["--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in ["supervisor-route", "slice-dispatch", "dispatch-choose", "done-verify", "bus-validate", "capacity-allocate"] {
        assert!(text.contains(name), "{name} missing from help: {text}");
    }
}
