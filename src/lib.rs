#![forbid(unsafe_code)]

pub mod cli;
pub mod discovery;
pub mod gguf;
pub mod json_mini;
pub mod magic;
pub mod onnx;
pub mod pickle;
pub mod report;
pub mod safetensors;
pub mod sha256;
pub mod template_audit;

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use report::{FileAuditReport, Finding, ScanSummary, Severity, Verdict};
use sha256::Sha256;

pub fn compute_sha256_hex(path: &Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

fn has_gguf_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == b"GGUF"
}

pub fn is_supported_model_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "tokenizer_config.json" | "chat_template.jinja" | "chat_template.json" | "modelfile"
    ) {
        return true;
    }
    if matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("gguf" | "safetensors" | "onnx" | "pt" | "pth" | "bin" | "pkl" | "ckpt" | "modelfile")
    ) {
        return true;
    }
    // Support extensionless Ollama GGUF blobs (e.g. ~/.ollama/models/blobs/sha256-*)
    path.extension().is_none() && lower.starts_with("sha256-") && has_gguf_magic(path)
}

fn collect_files(root: &Path, depth: usize, max_depth: Option<usize>, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    if let Some(md) = max_depth {
        if depth > md {
            return;
        }
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|s| s.to_str())
                .map(|n| {
                    matches!(
                        n,
                        ".git" | ".no_exist" | "node_modules" | "site-packages" | "__pycache__"
                    )
                })
                .unwrap_or(false);
            if !skip {
                collect_files(&p, depth + 1, max_depth, out);
            }
        } else if p.is_file() && is_supported_model_file(&p) {
            out.push(p);
        }
    }
}

pub fn audit_single_file(path: &Path, verify_sha256: Option<&str>) -> FileAuditReport {
    let start = Instant::now();
    let name_lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ext_lower = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut report = if ext_lower == "gguf" || (ext_lower.is_empty() && has_gguf_magic(path)) {
        gguf::audit_gguf(path)
    } else if ext_lower == "safetensors" {
        safetensors::audit_safetensors(path)
    } else if ext_lower == "onnx" {
        onnx::audit_onnx(path)
    } else if matches!(ext_lower.as_str(), "pt" | "pth" | "bin" | "pkl" | "ckpt") {
        pickle::audit_pickle_file(path)
    } else if matches!(
        name_lower.as_str(),
        "tokenizer_config.json" | "chat_template.jinja" | "chat_template.json"
    ) {
        template_audit::audit_tokenizer_config_file(path)
    } else if name_lower == "modelfile" || ext_lower == "modelfile" {
        template_audit::audit_modelfile(path)
    } else {
        FileAuditReport {
            path: path.display().to_string(),
            format: "unsupported".to_string(),
            file_size: fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            sha256: None,
            verdict: Verdict::Error,
            duration_ms: 0.0,
            architecture: None,
            model_name: None,
            tensor_count: None,
            expected_eof: None,
            chat_templates: Vec::new(),
            findings: vec![Finding {
                rule_id: "NT-CLI-001".to_string(),
                severity: Severity::Error,
                message: "Unsupported file format for static audit".to_string(),
                evidence: None,
                offset: None,
                length: None,
            }],
        }
    };

    if let Some(expected_hex) = verify_sha256 {
        match compute_sha256_hex(path) {
            Ok(actual) => {
                let norm = expected_hex.trim().to_ascii_lowercase();
                if actual != norm {
                    report.findings.push(Finding {
                        rule_id: "NT-HASH-001".to_string(),
                        severity: Severity::Fail,
                        message: "SHA-256 mismatch against expected digest".to_string(),
                        evidence: Some(format!("expected={norm}, actual={actual}")),
                        offset: None,
                        length: None,
                    });
                }
                report.sha256 = Some(actual);
            }
            Err(e) => {
                report.findings.push(Finding {
                    rule_id: "NT-HASH-ERR".to_string(),
                    severity: Severity::Error,
                    message: format!("Failed to compute SHA-256: {e}"),
                    evidence: None,
                    offset: None,
                    length: None,
                });
            }
        }
    }

    report.verdict = FileAuditReport::compute_verdict(&report.findings);
    report.duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    report
}

pub fn scan_path(
    path: &Path,
    max_depth: Option<usize>,
    verify_sha256: Option<&str>,
) -> ScanSummary {
    scan_paths(&[path.to_path_buf()], max_depth, verify_sha256)
}

pub fn scan_paths(
    paths: &[PathBuf],
    max_depth: Option<usize>,
    verify_sha256: Option<&str>,
) -> ScanSummary {
    let start = Instant::now();
    let mut targets = Vec::new();
    for p in paths {
        collect_files(p, 0, max_depth, &mut targets);
    }
    let mut seen = std::collections::BTreeSet::new();
    targets.retain(|p| seen.insert(p.clone()));

    let mut reports = Vec::with_capacity(targets.len());
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
    let mut error_count = 0usize;

    for t in &targets {
        let rep = audit_single_file(t, verify_sha256);
        match rep.verdict {
            Verdict::Pass => pass_count += 1,
            Verdict::Warn => warn_count += 1,
            Verdict::Fail => fail_count += 1,
            Verdict::Error => error_count += 1,
        }
        reports.push(rep);
    }

    ScanSummary {
        scanned_files: reports.len(),
        pass_count,
        warn_count,
        fail_count,
        error_count,
        total_duration_ms: start.elapsed().as_secs_f64() * 1000.0,
        note: "PASS covers static binary structure and metadata only; weight-level sleeper triggers require runtime sandboxing.".to_string(),
        reports,
    }
}
