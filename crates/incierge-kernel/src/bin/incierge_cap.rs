#![cfg_attr(not(unix), allow(unused_imports, dead_code))]

use incierge_kernel::identity::{IdentityAuthority, KernelPeerCreds};
use incierge_kernel::state_machine::CapabilityEngine;
use std::collections::BTreeMap;
use std::env;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: incierge-cap <issue-token|verify-uds|atomic-task-upsert> [options]");
        process::exit(64);
    }

    match args[0].as_str() {
        #[cfg(unix)]
        "issue-token" => cmd_issue_token(&args[1..]),
        #[cfg(unix)]
        "verify-uds" => cmd_verify_uds(&args[1..]),
        #[cfg(not(unix))]
        "issue-token" | "verify-uds" => {
            eprintln!("incierge-cap: {} needs Unix peer credentials and is not available on this platform", args[0]);
            process::exit(2);
        }
        "atomic-task-upsert" => cmd_atomic_task_upsert(&args[1..]),
        other => {
            eprintln!("Unknown subcommand: {}", other);
            process::exit(64);
        }
    }
}

/// The authority's signing key: `INCIERGE_IDENTITY_SECRET_KEY`, never a built-in default (a default key signs
/// tokens anyone can forge). Unset or empty is a refusal.
fn identity_secret() -> String {
    match env::var("INCIERGE_IDENTITY_SECRET_KEY") {
        Ok(s) if !s.trim().is_empty() => s,
        _ => {
            eprintln!("incierge-cap: INCIERGE_IDENTITY_SECRET_KEY is not set: refusing to sign or verify with a built-in key");
            process::exit(2);
        }
    }
}

#[cfg(unix)]
fn cmd_issue_token(args: &[String]) {
    let mut session_id = "sess-default".to_string();
    let mut sprint_id = "S174".to_string();
    let mut item_id = "T-298".to_string();
    let mut runner_cli = "agy".to_string();
    let mut uid: u32 = incierge_kernel::sys::getuid();
    let mut scopes: Vec<String> = Vec::new();
    let mut ledger_path = incierge_kernel::incierge_home().join("state/identity_ledger.jsonl").display().to_string();
    let mut approval_ref = "D-0001,D-0001,D-0001".to_string();
    let mut bind_pidversion = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--session-id" => {
                i += 1;
                session_id = args.get(i).cloned().unwrap_or_default();
            }
            "--sprint" => {
                i += 1;
                sprint_id = args.get(i).cloned().unwrap_or_default();
            }
            "--task" => {
                i += 1;
                item_id = args.get(i).cloned().unwrap_or_default();
            }
            "--runner" => {
                i += 1;
                runner_cli = args.get(i).cloned().unwrap_or_default();
            }
            "--uid" => {
                i += 1;
                uid = args
                    .get(i)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(uid);
            }
            "--scope" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    scopes.push(s.clone());
                }
            }
            "--ledger" => {
                i += 1;
                ledger_path = args.get(i).cloned().unwrap_or_default();
            }
            "--approval-ref" => {
                i += 1;
                approval_ref = args.get(i).cloned().unwrap_or_default();
            }
            "--bind-pidversion" => {
                bind_pidversion = true;
            }
            _ => {}
        }
        i += 1;
    }

    let (s1, _s2) = UnixStream::pair().expect("UnixStream::pair failed");
    let peer = KernelPeerCreds::from_unix_stream(&s1).expect("LOCAL_PEERCRED failed");
    let secret = identity_secret();
    let auth = IdentityAuthority::new(secret.as_bytes(), &ledger_path);

    match auth.issue_token(
        &session_id,
        None,
        &item_id,
        &sprint_id,
        &runner_cli,
        500_000,
        uid,
        None,
        if bind_pidversion { Some(peer.pidversion) } else { None },
        None,
        scopes,
        3600,
        &approval_ref,
    ) {
        Ok(tok) => {
            println!("{}", serde_json::to_string(&tok).unwrap_or_default());
            process::exit(0);
        }
        Err(refusal) => {
            eprintln!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    }
}

#[cfg(unix)]
fn cmd_verify_uds(args: &[String]) {
    let mut socket_path = "/tmp/incierge_verify_uds.sock".to_string();
    let mut ledger_path = incierge_kernel::incierge_home().join("state/identity_ledger.jsonl").display().to_string();
    let mut token_id = String::new();
    let mut spoof_uid: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                socket_path = args.get(i).cloned().unwrap_or_default();
            }
            "--ledger" => {
                i += 1;
                ledger_path = args.get(i).cloned().unwrap_or_default();
            }
            "--token-id" => {
                i += 1;
                token_id = args.get(i).cloned().unwrap_or_default();
            }
            "--spoof-uid" => {
                i += 1;
                spoof_uid = args.get(i).and_then(|s| s.parse::<u32>().ok());
            }
            _ => {}
        }
        i += 1;
    }

    let secret = identity_secret();
    let auth = IdentityAuthority::new(secret.as_bytes(), &ledger_path);
    let token = match auth.lookup_token(&token_id) {
        Some(t) => t,
        None => {
            let refusal = incierge_kernel::identity::ActionableRefusal::new(
                incierge_kernel::identity::RefusalCode::UnregisteredSession,
                format!("Token '{}' not found in ledger {}", token_id, ledger_path),
                "Issue a valid token first via `incierge-cap issue-token`.",
            );
            println!("{}", serde_json::to_string(&refusal).unwrap_or_default());
            process::exit(1);
        }
    };

    match auth.verify_uds_socket_roundtrip(Path::new(&socket_path), &token, spoof_uid) {
        Ok(peer) => {
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "allowed": true,
                    "ask_human": false,
                    "token_id": token.token_id,
                    "session_id": token.session_id,
                    "peer": peer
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

fn cmd_atomic_task_upsert(args: &[String]) {
    let mut tasks_file = "./docs/tasks.jsonl".to_string();
    let mut id = String::new();
    let mut sprint_id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut status: Option<String> = None;
    let mut pattern_tag: Option<String> = None;
    let mut release_version: Option<String> = None;
    let mut git_tag: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tasks-file" => {
                i += 1;
                tasks_file = args.get(i).cloned().unwrap_or_default();
            }
            "--id" => {
                i += 1;
                id = args.get(i).cloned().unwrap_or_default();
            }
            "--sprint" => {
                i += 1;
                sprint_id = args.get(i).cloned();
            }
            "--title" => {
                i += 1;
                title = args.get(i).cloned();
            }
            "--status" => {
                i += 1;
                status = args.get(i).cloned();
            }
            "--pattern-tag" => {
                i += 1;
                pattern_tag = args.get(i).cloned();
            }
            "--release-version" => {
                i += 1;
                release_version = args.get(i).cloned();
            }
            "--git-tag" => {
                i += 1;
                git_tag = args.get(i).cloned();
            }
            _ => {}
        }
        i += 1;
    }

    let engine = CapabilityEngine::new(".");
    match engine.atomic_task_upsert(
        Path::new(&tasks_file),
        &id,
        sprint_id.as_deref(),
        title.as_deref(),
        status.as_deref(),
        pattern_tag.as_deref(),
        release_version.as_deref(),
        git_tag.as_deref(),
        BTreeMap::new(),
    ) {
        Ok(rec) => {
            println!("{}", serde_json::to_string(&rec).unwrap_or_default());
            process::exit(0);
        }
        Err(err) => {
            eprintln!("Error: {}", err);
            process::exit(1);
        }
    }
}
