#![forbid(unsafe_code)]

use nusatilik::cli::{parse_args, Commands};
use nusatilik::discovery::discover_store_paths;
use nusatilik::report::Verdict;
use nusatilik::{audit_single_file, scan_paths};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(3);
        }
    };

    match cli {
        Commands::Version => {
            println!("nusatilik {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Commands::Scan {
            path,
            stores,
            json,
            strict,
            show_template,
            verify_sha256,
            max_depth,
        } => {
            let mut scan_targets: Vec<PathBuf> = Vec::new();
            if let Some(p) = &path {
                if !p.exists() {
                    eprintln!("Error: path does not exist: {}", p.display());
                    return ExitCode::from(3);
                }
                scan_targets.push(p.clone());
            }
            if !stores.is_empty() {
                scan_targets.extend(discover_store_paths(&stores));
            }
            let summary = scan_paths(&scan_targets, max_depth, verify_sha256.as_deref());
            if json {
                println!("{}", summary.to_json());
            } else {
                for rep in &summary.reports {
                    println!(
                        "[{}] {} ({}, {} bytes, {:.2} ms)",
                        rep.verdict.as_str(),
                        rep.path,
                        rep.format,
                        rep.file_size,
                        rep.duration_ms
                    );
                    for f in &rep.findings {
                        println!(
                            "   - [{}] {}: {}",
                            f.severity.as_str(),
                            f.rule_id,
                            f.message
                        );
                        if let Some(ev) = &f.evidence {
                            println!("     evidence: {ev}");
                        }
                    }
                    if show_template {
                        for tpl in &rep.chat_templates {
                            println!("   --- {} ---\n{}\n   ------", tpl.key, tpl.content);
                        }
                    }
                }
                println!(
                    "\nSummary: scanned={}, pass={}, warn={}, fail={}, error={}, time={:.2} ms",
                    summary.scanned_files,
                    summary.pass_count,
                    summary.warn_count,
                    summary.fail_count,
                    summary.error_count,
                    summary.total_duration_ms
                );
                println!("Note: {}", summary.note);
            }

            if summary.error_count > 0 && summary.fail_count == 0 {
                ExitCode::from(3)
            } else if summary.fail_count > 0 {
                ExitCode::from(2)
            } else if strict && summary.warn_count > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Commands::Inspect { file, json } => {
            if !file.is_file() {
                eprintln!("Error: file does not exist: {}", file.display());
                return ExitCode::from(3);
            }
            let rep = audit_single_file(&file, None);
            if json {
                println!("{}", rep.to_json());
            } else {
                println!("File        : {}", rep.path);
                println!("Format      : {}", rep.format);
                println!("Size        : {} bytes", rep.file_size);
                if let Some(arch) = &rep.architecture {
                    println!("Architecture: {arch}");
                }
                if let Some(name) = &rep.model_name {
                    println!("Model Name  : {name}");
                }
                if let Some(tc) = rep.tensor_count {
                    println!("Tensors     : {tc}");
                }
                if let Some(eof) = rep.expected_eof {
                    println!("Expected EOF: {eof} bytes");
                }
                println!("Verdict     : {}", rep.verdict.as_str());
                for f in &rep.findings {
                    println!("  - [{}] {}: {}", f.severity.as_str(), f.rule_id, f.message);
                }
                for tpl in &rep.chat_templates {
                    println!("\n=== {} ===", tpl.key);
                    for (idx, line) in tpl.content.lines().enumerate() {
                        println!("{:>4} | {}", idx + 1, line);
                    }
                }
            }
            match rep.verdict {
                Verdict::Fail => ExitCode::from(2),
                Verdict::Error => ExitCode::from(3),
                _ => ExitCode::SUCCESS,
            }
        }
    }
}
