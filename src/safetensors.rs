use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

use crate::json_mini::{parse_json, JsonVal};
use crate::magic::fingerprint_bytes;
use crate::report::{FileAuditReport, Finding, Severity};
use crate::template_audit::audit_chat_template;

const MAX_HEADER_LEN: u64 = 100 * 1024 * 1024;

pub fn audit_safetensors(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut findings = Vec::new();
    let mut expected_eof = None;

    let make_report = |findings: Vec<Finding>, tc: Option<u64>, eof: Option<u64>| FileAuditReport {
        path: path.display().to_string(),
        format: "safetensors".to_string(),
        file_size,
        sha256: None,
        verdict: FileAuditReport::compute_verdict(&findings),
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: tc,
        expected_eof: eof,
        chat_templates: Vec::new(),
        findings,
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-SAFE-IO".to_string(),
                severity: Severity::Error,
                message: format!("Failed to open safetensors file: {e}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, None, None);
        }
    };
    let mut r = BufReader::new(file);
    let mut len_buf = [0u8; 8];
    if let Err(e) = r.read_exact(&mut len_buf) {
        findings.push(Finding {
            rule_id: "NT-SAFE-001".to_string(),
            severity: Severity::Fail,
            message: format!("Truncated safetensors header length: {e}"),
            evidence: None,
            offset: Some(0),
            length: None,
        });
        return make_report(findings, None, None);
    }
    let header_len = u64::from_le_bytes(len_buf);
    if header_len == 0 || header_len > MAX_HEADER_LEN || header_len.saturating_add(8) > file_size {
        findings.push(Finding {
            rule_id: "NT-SAFE-001".to_string(),
            severity: Severity::Fail,
            message: format!(
                "Invalid safetensors header_len={header_len} for file_size={file_size}"
            ),
            evidence: None,
            offset: Some(0),
            length: Some(8),
        });
        return make_report(findings, None, None);
    }

    let mut hdr_bytes = vec![0u8; header_len as usize];
    if let Err(e) = r.read_exact(&mut hdr_bytes) {
        findings.push(Finding {
            rule_id: "NT-SAFE-001".to_string(),
            severity: Severity::Fail,
            message: format!("Failed reading safetensors header JSON: {e}"),
            evidence: None,
            offset: Some(8),
            length: Some(header_len),
        });
        return make_report(findings, None, None);
    }

    let hdr_str = match std::str::from_utf8(&hdr_bytes) {
        Ok(s) => s,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Non-UTF-8 safetensors header: {e}"),
                evidence: None,
                offset: Some(8),
                length: Some(header_len),
            });
            return make_report(findings, None, None);
        }
    };

    let val = match parse_json(hdr_str) {
        Ok(v) => v,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Malformed safetensors JSON header: {e}"),
                evidence: None,
                offset: Some(8),
                length: Some(header_len),
            });
            return make_report(findings, None, None);
        }
    };

    let Some(obj) = val.as_obj() else {
        findings.push(Finding {
            rule_id: "NT-SAFE-001".to_string(),
            severity: Severity::Fail,
            message: "Safetensors header root is not a JSON object".to_string(),
            evidence: None,
            offset: Some(8),
            length: None,
        });
        return make_report(findings, None, None);
    };

    let mut max_end: u64 = 0;
    let mut count: u64 = 0;
    let mut spans: Vec<(u64, u64)> = Vec::new();

    for (k, v) in obj {
        if k == "__metadata__" {
            if let Some(meta) = v.as_obj() {
                for (mk, mv) in meta {
                    if mk.contains("chat_template") {
                        if let Some(s) = mv.as_str() {
                            findings.extend(audit_chat_template(mk, s));
                        }
                    }
                }
            }
            continue;
        }
        count += 1;
        let Some(t_obj) = v.as_obj() else {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Tensor '{k}' entry is not an object"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, Some(count), None);
        };
        let Some(offs) = t_obj.get("data_offsets").and_then(JsonVal::as_arr) else {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Tensor '{k}' missing data_offsets"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, Some(count), None);
        };
        if offs.len() != 2 {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Tensor '{k}' data_offsets length != 2"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, Some(count), None);
        }
        let (Some(s0), Some(s1)) = (offs[0].as_u64(), offs[1].as_u64()) else {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Tensor '{k}' has invalid negative/non-int data_offsets"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, Some(count), None);
        };
        if s1 < s0 {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Tensor '{k}' end offset {s1} < start {s0}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, Some(count), None);
        }
        max_end = max_end.max(s1);
        spans.push((s0, s1));
    }

    let tensor_count = Some(count);
    spans.sort_by_key(|x| x.0);
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: "Overlapping data_offsets in safetensors".to_string(),
                evidence: None,
                offset: Some(8 + header_len + w[1].0),
                length: None,
            });
            break;
        }
    }

    if let Some(exp) = 8u64
        .checked_add(header_len)
        .and_then(|v| v.checked_add(max_end))
    {
        expected_eof = Some(exp);
        if file_size > exp {
            let extra = file_size - exp;
            let mut tail = vec![0u8; extra.min(4096) as usize];
            let _ = r.read_exact(&mut tail);
            let sig = fingerprint_bytes(&tail);
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Safetensors trailing payload detected ({extra} extra bytes beyond expected EOF)"),
                evidence: Some(format!("signature={sig}")),
                offset: Some(exp),
                length: Some(extra),
            });
        } else if file_size < exp {
            findings.push(Finding {
                rule_id: "NT-SAFE-001".to_string(),
                severity: Severity::Fail,
                message: format!("Truncated safetensors file: actual={file_size} < expected={exp}"),
                evidence: None,
                offset: Some(file_size),
                length: Some(exp - file_size),
            });
        }
    } else {
        findings.push(Finding {
            rule_id: "NT-SAFE-001".to_string(),
            severity: Severity::Fail,
            message: "Integer overflow calculating safetensors EOF".to_string(),
            evidence: None,
            offset: None,
            length: None,
        });
    }

    make_report(findings, tensor_count, expected_eof)
}
