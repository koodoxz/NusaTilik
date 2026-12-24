use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use crate::magic::{fingerprint_bytes, shannon_entropy};
use crate::report::{FileAuditReport, Finding, NamedTemplate, Severity};
use crate::template_audit::audit_chat_template;

const MAX_STR_LEN: u64 = 16 * 1024 * 1024;
const MAX_KEY_LEN: u64 = 64 * 1024;
const MAX_ARRAY_LEN: u64 = 2_000_000;
const MAX_TENSORS: u64 = 100_000;
const MAX_DIMS: u32 = 8;

fn read_u8(r: &mut BufReader<File>) -> Result<u8, String> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)
        .map_err(|e| format!("EOF reading u8: {e}"))?;
    Ok(b[0])
}

fn read_u32_le(r: &mut BufReader<File>) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)
        .map_err(|e| format!("EOF reading u32: {e}"))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le(r: &mut BufReader<File>) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)
        .map_err(|e| format!("EOF reading u64: {e}"))?;
    Ok(u64::from_le_bytes(b))
}

fn read_gguf_string(r: &mut BufReader<File>, max_len: u64) -> Result<String, String> {
    let len = read_u64_le(r)?;
    if len > max_len {
        return Err(format!("GGUF string length {len} exceeds cap {max_len}"));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)
        .map_err(|e| format!("EOF reading string: {e}"))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn skip_gguf_string(r: &mut BufReader<File>, max_len: u64) -> Result<(), String> {
    let len = read_u64_le(r)?;
    if len > max_len {
        return Err(format!("GGUF string length {len} exceeds cap {max_len}"));
    }
    let off = i64::try_from(len).map_err(|_| "String seek overflow".to_string())?;
    r.seek(SeekFrom::Current(off))
        .map_err(|e| format!("Seek failed: {e}"))?;
    Ok(())
}

fn scalar_size(vtype: u32) -> Option<i64> {
    match vtype {
        0 | 1 | 7 => Some(1), // UINT8, INT8, BOOL
        2 | 3 => Some(2),     // UINT16, INT16
        4..=6 => Some(4),     // UINT32, INT32, FLOAT32
        10..=12 => Some(8),   // UINT64, INT64, FLOAT64
        _ => None,
    }
}

fn skip_gguf_value(r: &mut BufReader<File>, vtype: u32, depth: usize) -> Result<(), String> {
    if depth > 8 {
        return Err("GGUF nested array depth exceeded".to_string());
    }
    if let Some(sz) = scalar_size(vtype) {
        r.seek(SeekFrom::Current(sz))
            .map_err(|e| format!("Seek failed: {e}"))?;
        return Ok(());
    }
    match vtype {
        8 => skip_gguf_string(r, MAX_STR_LEN),
        9 => {
            let elem_type = read_u32_le(r)?;
            let count = read_u64_le(r)?;
            if count > MAX_ARRAY_LEN {
                return Err(format!(
                    "GGUF array count {count} exceeds cap {MAX_ARRAY_LEN}"
                ));
            }
            if let Some(sz) = scalar_size(elem_type) {
                let total = (count as i64)
                    .checked_mul(sz)
                    .ok_or_else(|| "Array byte size overflow".to_string())?;
                r.seek(SeekFrom::Current(total))
                    .map_err(|e| format!("Seek failed: {e}"))?;
            } else {
                for _ in 0..count {
                    skip_gguf_value(r, elem_type, depth + 1)?;
                }
            }
            Ok(())
        }
        _ => Err(format!("Unknown GGUF metadata value type {vtype}")),
    }
}

fn ggml_type_layout(gtype: u32) -> Option<(u64, u64)> {
    // Returns (block_size, type_size_bytes)
    match gtype {
        0 => Some((1, 4)),      // F32
        1 => Some((1, 2)),      // F16
        2 => Some((32, 18)),    // Q4_0
        3 => Some((32, 20)),    // Q4_1
        6 => Some((32, 22)),    // Q5_0
        7 => Some((32, 24)),    // Q5_1
        8 => Some((32, 34)),    // Q8_0
        9 => Some((32, 36)),    // Q8_1
        10 => Some((256, 84)),  // Q2_K
        11 => Some((256, 110)), // Q3_K
        12 => Some((256, 144)), // Q4_K
        13 => Some((256, 176)), // Q5_K
        14 => Some((256, 210)), // Q6_K
        15 => Some((256, 292)), // Q8_K
        16 => Some((256, 66)),  // IQ2_XXS
        17 => Some((256, 74)),  // IQ2_XS
        18 => Some((256, 98)),  // IQ3_XXS
        19 => Some((256, 50)),  // IQ1_S
        20 => Some((32, 18)),   // IQ4_NL
        21 => Some((256, 110)), // IQ3_S
        22 => Some((256, 82)),  // IQ2_S
        23 => Some((256, 136)), // IQ4_XS
        24 => Some((1, 1)),     // I8
        25 => Some((1, 2)),     // I16
        26 => Some((1, 4)),     // I32
        27 => Some((1, 8)),     // I64
        28 => Some((1, 8)),     // F64
        29 => Some((256, 56)),  // IQ1_M
        30 => Some((1, 2)),     // BF16
        34 => Some((256, 54)),  // TQ1_0
        35 => Some((256, 66)),  // TQ2_0
        _ => None,
    }
}

fn align_up_checked(v: u64, align: u64) -> Option<u64> {
    let rem = v % align;
    if rem == 0 {
        Some(v)
    } else {
        v.checked_add(align - rem)
    }
}

pub fn audit_gguf(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut findings = Vec::new();
    let mut chat_templates = Vec::new();
    let mut architecture: Option<String> = None;
    let mut model_name: Option<String> = None;

    let fail_report = |findings: Vec<Finding>,
                       arch: Option<String>,
                       name: Option<String>,
                       tc: Option<u64>,
                       eof: Option<u64>,
                       tpls: Vec<NamedTemplate>| FileAuditReport {
        path: path.display().to_string(),
        format: "gguf".to_string(),
        file_size,
        sha256: None,
        verdict: FileAuditReport::compute_verdict(&findings),
        duration_ms: 0.0,
        architecture: arch,
        model_name: name,
        tensor_count: tc,
        expected_eof: eof,
        chat_templates: tpls,
        findings,
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-GGUF-IO".to_string(),
                severity: Severity::Error,
                message: format!("Failed to open GGUF file: {e}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(findings, None, None, None, None, chat_templates);
        }
    };
    let mut r = BufReader::with_capacity(64 * 1024, file);

    let mut magic = [0u8; 4];
    if let Err(e) = r.read_exact(&mut magic) {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: format!("Truncated GGUF magic header: {e}"),
            evidence: None,
            offset: Some(0),
            length: None,
        });
        return fail_report(findings, None, None, None, None, chat_templates);
    }
    if &magic != b"GGUF" {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: format!("Invalid GGUF magic bytes: {:02x?}", magic),
            evidence: None,
            offset: Some(0),
            length: Some(4),
        });
        return fail_report(findings, None, None, None, None, chat_templates);
    }

    let version = match read_u32_le(&mut r) {
        Ok(v) => v,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: e,
                evidence: None,
                offset: Some(4),
                length: None,
            });
            return fail_report(findings, None, None, None, None, chat_templates);
        }
    };
    if version != 2 && version != 3 {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: format!("Unsupported GGUF version {version} (expected 2 or 3)"),
            evidence: None,
            offset: Some(4),
            length: Some(4),
        });
        return fail_report(findings, None, None, None, None, chat_templates);
    }

    let (tensor_count, kv_count) = match (read_u64_le(&mut r), read_u64_le(&mut r)) {
        (Ok(tc), Ok(kc)) => (tc, kc),
        (Err(e), _) | (_, Err(e)) => {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: e,
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(findings, None, None, None, None, chat_templates);
        }
    };
    let tensor_count_out = Some(tensor_count);

    if tensor_count > MAX_TENSORS || kv_count > 100_000 {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: format!(
                "GGUF header counts exceed safety limits (tensors={tensor_count}, kv={kv_count})"
            ),
            evidence: None,
            offset: None,
            length: None,
        });
        return fail_report(findings, None, None, tensor_count_out, None, chat_templates);
    }

    let mut alignment: u64 = 32;

    for _ in 0..kv_count {
        let key = match read_gguf_string(&mut r, MAX_KEY_LEN) {
            Ok(k) => k,
            Err(e) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: format!("Malformed GGUF metadata key: {e}"),
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
        };
        let vtype = match read_u32_le(&mut r) {
            Ok(vt) => vt,
            Err(e) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: e,
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
        };

        let parse_res: Result<(), String> = if key == "general.architecture" && vtype == 8 {
            read_gguf_string(&mut r, MAX_STR_LEN).map(|s| architecture = Some(s))
        } else if key == "general.name" && vtype == 8 {
            read_gguf_string(&mut r, MAX_STR_LEN).map(|s| model_name = Some(s))
        } else if key == "general.alignment" && vtype == 4 {
            read_u32_le(&mut r).and_then(|a| {
                if a == 0 || !a.is_power_of_two() {
                    Err(format!("Invalid general.alignment={a}"))
                } else {
                    alignment = a as u64;
                    Ok(())
                }
            })
        } else if key.starts_with("tokenizer.chat_template") && vtype == 8 {
            read_gguf_string(&mut r, MAX_STR_LEN).map(|s| {
                chat_templates.push(NamedTemplate {
                    key: key.clone(),
                    content: s,
                });
            })
        } else {
            skip_gguf_value(&mut r, vtype, 0)
        };

        if let Err(e) = parse_res {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: format!("Malformed GGUF metadata '{key}': {e}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(
                findings,
                architecture,
                model_name,
                tensor_count_out,
                None,
                chat_templates,
            );
        }
    }

    // Audit all extracted chat templates
    for tpl in &chat_templates {
        findings.extend(audit_chat_template(&tpl.key, &tpl.content));
    }

    // Read tensor info table
    struct TensorSpan {
        name: String,
        start: u64,
        end: u64,
    }
    let mut spans = Vec::with_capacity(tensor_count as usize);

    for _ in 0..tensor_count {
        let tensor_name = match read_gguf_string(&mut r, MAX_KEY_LEN) {
            Ok(s) => s,
            Err(e) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: format!("Malformed tensor name: {e}"),
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
        };
        let n_dims = match read_u32_le(&mut r) {
            Ok(n) if n > 0 && n <= MAX_DIMS => n,
            Ok(n) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: format!("Invalid tensor n_dims={n}"),
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
            Err(e) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: e,
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
        };

        let mut dims = Vec::with_capacity(n_dims as usize);
        for _ in 0..n_dims {
            match read_u64_le(&mut r) {
                Ok(d) => dims.push(d),
                Err(e) => {
                    findings.push(Finding {
                        rule_id: "NT-GGUF-002".to_string(),
                        severity: Severity::Fail,
                        message: e,
                        evidence: None,
                        offset: None,
                        length: None,
                    });
                    return fail_report(
                        findings,
                        architecture,
                        model_name,
                        tensor_count_out,
                        None,
                        chat_templates,
                    );
                }
            }
        }
        let (gtype, rel_offset) = match (read_u32_le(&mut r), read_u64_le(&mut r)) {
            (Ok(gt), Ok(off)) => (gt, off),
            (Err(e), _) | (_, Err(e)) => {
                findings.push(Finding {
                    rule_id: "NT-GGUF-002".to_string(),
                    severity: Severity::Fail,
                    message: e,
                    evidence: None,
                    offset: None,
                    length: None,
                });
                return fail_report(
                    findings,
                    architecture,
                    model_name,
                    tensor_count_out,
                    None,
                    chat_templates,
                );
            }
        };

        let Some((block_size, type_size)) = ggml_type_layout(gtype) else {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: format!("Unknown ggml_type={gtype}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(
                findings,
                architecture,
                model_name,
                tensor_count_out,
                None,
                chat_templates,
            );
        };

        if dims[0] % block_size != 0 {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: format!(
                    "Tensor ne[0]={} not divisible by block_size={block_size}",
                    dims[0]
                ),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(
                findings,
                architecture,
                model_name,
                tensor_count_out,
                None,
                chat_templates,
            );
        }

        let mut row_count: u64 = 1;
        for &d in &dims[1..] {
            row_count = match row_count.checked_mul(d) {
                Some(v) => v,
                None => {
                    findings.push(Finding {
                        rule_id: "NT-GGUF-002".to_string(),
                        severity: Severity::Fail,
                        message: "Integer overflow calculating tensor dimensions".to_string(),
                        evidence: None,
                        offset: None,
                        length: None,
                    });
                    return fail_report(
                        findings,
                        architecture,
                        model_name,
                        tensor_count_out,
                        None,
                        chat_templates,
                    );
                }
            };
        }
        let blocks_per_row = dims[0] / block_size;
        let tensor_bytes = blocks_per_row
            .checked_mul(type_size)
            .and_then(|v| v.checked_mul(row_count));
        let Some(nbytes) = tensor_bytes else {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: "Integer overflow calculating tensor byte size".to_string(),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(
                findings,
                architecture,
                model_name,
                tensor_count_out,
                None,
                chat_templates,
            );
        };

        let Some(rel_end) = rel_offset.checked_add(nbytes) else {
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: "Integer overflow calculating tensor end offset".to_string(),
                evidence: None,
                offset: None,
                length: None,
            });
            return fail_report(
                findings,
                architecture,
                model_name,
                tensor_count_out,
                None,
                chat_templates,
            );
        };

        spans.push(TensorSpan {
            name: tensor_name,
            start: rel_offset,
            end: rel_end,
        });
    }

    let header_end = r.stream_position().unwrap_or(0);
    let Some(tensor_data_start) = align_up_checked(header_end, alignment) else {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: "Alignment overflow at header_end".to_string(),
            evidence: None,
            offset: None,
            length: None,
        });
        return fail_report(
            findings,
            architecture,
            model_name,
            tensor_count_out,
            None,
            chat_templates,
        );
    };

    spans.sort_by_key(|s| s.start);
    let mut raw_rel_end: u64 = 0;
    let mut max_end_owner: &str = "";

    for (i, cur) in spans.iter().enumerate() {
        if i > 0 && cur.start < raw_rel_end {
            let overlap = raw_rel_end - cur.start;
            findings.push(Finding {
                rule_id: "NT-GGUF-002".to_string(),
                severity: Severity::Fail,
                message: "Overlapping tensor data offsets detected".to_string(),
                evidence: Some(format!(
                    "tensors={} vs {}, overlap_bytes={overlap}",
                    max_end_owner, cur.name
                )),
                offset: tensor_data_start.checked_add(cur.start),
                length: Some(overlap),
            });
            break;
        }
        if i > 0 {
            let expected_next = align_up_checked(raw_rel_end, alignment).unwrap_or(raw_rel_end);
            if cur.start > expected_next {
                let gap_len = cur.start - expected_next;
                if let Some(abs_gap) = tensor_data_start.checked_add(expected_next) {
                    let sample_len = gap_len.min(4096) as usize;
                    let mut sample = vec![0u8; sample_len];
                    let _ = r
                        .seek(SeekFrom::Start(abs_gap))
                        .and_then(|_| r.read_exact(&mut sample));
                    let sig = fingerprint_bytes(&sample);
                    let is_exec_sig = matches!(
                        sig,
                        "PE/MZ Windows Executable"
                            | "ELF Executable"
                            | "Mach-O Executable"
                            | "ZIP/Archive"
                            | "Script/Shebang"
                            | "Shell/PowerShell Script"
                    );
                    if is_exec_sig {
                        findings.push(Finding {
                            rule_id: "NT-GGUF-003".to_string(),
                            severity: Severity::Fail,
                            message: format!(
                                "Suspicious executable/script payload in unmapped {gap_len}-byte internal gap"
                            ),
                            evidence: Some(format!(
                                "signature={sig}, after={max_end_owner}, before={}",
                                cur.name
                            )),
                            offset: Some(abs_gap),
                            length: Some(gap_len),
                        });
                    } else if gap_len >= 4096 {
                        findings.push(Finding {
                            rule_id: "NT-GGUF-003".to_string(),
                            severity: Severity::Warn,
                            message: format!(
                                "Unmapped {gap_len}-byte internal gap between tensors"
                            ),
                            evidence: Some(format!(
                                "signature={sig}, after={max_end_owner}, before={}",
                                cur.name
                            )),
                            offset: Some(abs_gap),
                            length: Some(gap_len),
                        });
                    }
                }
            }
        }
        if cur.end >= raw_rel_end {
            raw_rel_end = cur.end;
            max_end_owner = cur.name.as_str();
        }
    }

    let Some(raw_eof) = tensor_data_start.checked_add(raw_rel_end) else {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: "Integer overflow calculating expected EOF".to_string(),
            evidence: None,
            offset: None,
            length: None,
        });
        return fail_report(
            findings,
            architecture,
            model_name,
            tensor_count_out,
            None,
            chat_templates,
        );
    };
    let aligned_eof = align_up_checked(raw_eof, alignment).unwrap_or(raw_eof);
    let expected_eof_out = Some(raw_eof);

    if file_size < raw_eof {
        findings.push(Finding {
            rule_id: "NT-GGUF-002".to_string(),
            severity: Severity::Fail,
            message: format!(
                "Truncated GGUF file: actual={file_size} < expected_tensor_end={raw_eof}"
            ),
            evidence: None,
            offset: Some(file_size),
            length: Some(raw_eof - file_size),
        });
    } else if file_size > aligned_eof {
        let extra = file_size - raw_eof;
        let sample_len = (file_size - raw_eof).min(65536) as usize;
        let mut sample = vec![0u8; sample_len];
        let _ = r
            .seek(SeekFrom::Start(raw_eof))
            .and_then(|_| r.read_exact(&mut sample));
        // If raw_eof..aligned_eof is zero-padding and payload starts at aligned_eof, fingerprint from aligned_eof if non-zero starts there
        let first_nz = sample.iter().position(|&b| b != 0).unwrap_or(0);
        let sig_slice = &sample[first_nz..];
        let sig = fingerprint_bytes(sig_slice);
        let ent = shannon_entropy(sig_slice);
        findings.push(Finding {
            rule_id: "NT-GGUF-001".to_string(),
            severity: Severity::Fail,
            message: format!("Appended trailing payload detected after tensor data ({extra} bytes beyond expected EOF)"),
            evidence: Some(format!("signature={sig}, entropy={ent:.2}")),
            offset: Some(raw_eof + first_nz as u64),
            length: Some(file_size - (raw_eof + first_nz as u64)),
        });
    } else if file_size > raw_eof {
        // Inside alignment padding window: verify all trailing bytes are 0x00
        let tail_len = (file_size - raw_eof) as usize;
        let mut tail = vec![0u8; tail_len];
        if r.seek(SeekFrom::Start(raw_eof))
            .and_then(|_| r.read_exact(&mut tail))
            .is_ok()
        {
            if let Some(pos) = tail.iter().position(|&b| b != 0) {
                let sig = fingerprint_bytes(&tail[pos..]);
                findings.push(Finding {
                    rule_id: "NT-GGUF-001".to_string(),
                    severity: Severity::Fail,
                    message: format!(
                        "Non-zero bytes found inside GGUF alignment tail ({tail_len} bytes)"
                    ),
                    evidence: Some(format!("signature={sig}")),
                    offset: Some(raw_eof + pos as u64),
                    length: Some((tail_len - pos) as u64),
                });
            }
        }
    }

    let _ = read_u8; // silence if unused
    fail_report(
        findings,
        architecture,
        model_name,
        tensor_count_out,
        expected_eof_out,
        chat_templates,
    )
}
