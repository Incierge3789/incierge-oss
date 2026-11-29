use incierge_kernel::{diff_compute, mahoraga_scan};
use std::env;
use std::path::PathBuf;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: incierge-kernel <diff-compute|mahoraga-scan> [options]");
        process::exit(2);
    }

    match args[1].as_str() {
        "diff-compute" => {
            let mut repo = PathBuf::from(".");
            let mut cond = PathBuf::from("docs/outcome_contracts/conditions.jsonl");
            let mut i = 2;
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
        "mahoraga-scan" => {
            let mut obs = PathBuf::from("docs/observations.jsonl");
            let mut threshold = 2usize;
            let mut i = 2;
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
        other => {
            eprintln!("Unknown incierge-kernel subcommand: {}", other);
            process::exit(2);
        }
    }
}
