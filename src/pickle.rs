use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::report::{FileAuditReport, Finding, Severity};

const MAX_PICKLE_BYTES: usize = 32 * 1024 * 1024;

const DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "sys",
    "builtins",
    "__builtin__",
    "socket",
    "urllib",
    "http",
    "requests",
    "ctypes",
    "webbrowser",
    "pip",
    "shutil",
    "marshal",
    "codecs",
    "pty",
    "commands",
];

fn is_dangerous_callable(module: &str, name: &str) -> bool {
    let m = module.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    if DANGEROUS_MODULES
        .iter()
        .any(|&dm| m == dm || m.starts_with(&format!("{dm}.")))
    {
        return true;
    }
    if (m == "io" || m == "pathlib") && (n == "open" || n == "path") {
        return true;
    }
    if m == "types" && n == "functiontype" {
        return true;
    }
    false
}

fn scan_pickle_stream(data: &[u8], source_label: &str, findings: &mut Vec<Finding>) {
    let mut i = 0usize;
    let mut str_stack: Vec<String> = Vec::new();
    let mut found_danger = false;

    while i < data.len() {
        let op = data[i];
        i += 1;
        match op {
            // 0-byte arg opcodes
            b'.' => break,
            b')' | b']' | b'}' | b'(' | b'N' | b'I' | b'l' | b'0' | b'1' | b'2' | b'e' | b'a'
            | b'd' | b's' | b't' | b'u' | b'R' | b'b' | b'o' | 0x85 | 0x86 | 0x87 | 0x88 | 0x89
            | 0x90 | 0x91 | 0x92 | 0x94 | 0x95 => {}
            // STACK_GLOBAL (0x93)
            0x93 if str_stack.len() >= 2 => {
                let name = str_stack.pop().unwrap_or_default();
                let module = str_stack.pop().unwrap_or_default();
                if is_dangerous_callable(&module, &name) {
                    findings.push(Finding {
                        rule_id: "NT-PKL-001".to_string(),
                        severity: Severity::Fail,
                        message: format!("Dangerous Pickle STACK_GLOBAL callable '{module}.{name}' in {source_label}"),
                        evidence: Some(format!("{module}.{name}")),
                        offset: Some(i as u64),
                        length: None,
                    });
                    found_danger = true;
                }
            }
            // GLOBAL (0x63 'c') / INST (0x69 'i'): two newline-terminated lines (module\nname\n)
            b'c' | b'i' => {
                let start = i;
                if let Some(nl1) = data[i..].iter().position(|&b| b == b'\n') {
                    let mod_str = String::from_utf8_lossy(&data[i..i + nl1])
                        .trim()
                        .to_string();
                    let after1 = i + nl1 + 1;
                    if let Some(nl2) = data[after1..].iter().position(|&b| b == b'\n') {
                        let name_str = String::from_utf8_lossy(&data[after1..after1 + nl2])
                            .trim()
                            .to_string();
                        i = after1 + nl2 + 1;
                        if is_dangerous_callable(&mod_str, &name_str) {
                            findings.push(Finding {
                                rule_id: "NT-PKL-001".to_string(),
                                severity: Severity::Fail,
                                message: format!("Dangerous Pickle GLOBAL callable '{mod_str}.{name_str}' in {source_label}"),
                                evidence: Some(format!("{mod_str}.{name_str}")),
                                offset: Some(start as u64),
                                length: None,
                            });
                            found_danger = true;
                        }
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            // PROTO (0x80) / BINT1 / BINGET / BINPUT
            0x80 | b'K' | b'h' | b'q' => {
                i = i.saturating_add(1);
            }
            // BININT2 / MEMOIZE? no, M is BININT2 (2 bytes)
            b'M' => {
                i = i.saturating_add(2);
            }
            // BININT / BINGET4 / BINPUT4 / BINFLOAT(8)
            b'J' | b'j' | b'r' => {
                i = i.saturating_add(4);
            }
            b'G' | 0x8a | 0x8b => {
                if op == b'G' {
                    i = i.saturating_add(8);
                } else if let Some(&n) = data.get(i) {
                    i = i.saturating_add(1 + n as usize);
                }
            }
            // SHORT_BINUNICODE (0x8c) / SHORT_BINSTRING (0x55 'U') / SHORT_BINBYTES (0x43 'C')
            0x8c | b'U' | b'C' => {
                if let Some(&len) = data.get(i) {
                    let s_start = i + 1;
                    let s_end = (s_start + len as usize).min(data.len());
                    if op != b'C' {
                        str_stack.push(String::from_utf8_lossy(&data[s_start..s_end]).into_owned());
                        if str_stack.len() > 8 {
                            str_stack.remove(0);
                        }
                    }
                    i = s_end;
                } else {
                    break;
                }
            }
            // BINUNICODE (0x58 'X') / BINSTRING (0x54 'T') / BINBYTES (0x42 'B')
            b'X' | b'T' | b'B' => {
                if let Some(len_b) = data.get(i..i + 4) {
                    let len = u32::from_le_bytes(len_b.try_into().unwrap()) as usize;
                    let s_start = i + 4;
                    let s_end = s_start.saturating_add(len).min(data.len());
                    if op != b'B' && len <= 1024 {
                        str_stack.push(String::from_utf8_lossy(&data[s_start..s_end]).into_owned());
                        if str_stack.len() > 8 {
                            str_stack.remove(0);
                        }
                    }
                    i = s_end;
                } else {
                    break;
                }
            }
            // Line-based protocol 0 opcodes (S, V, I, L, F, p, g)
            b'S' | b'V' | b'L' | b'F' | b'p' | b'g' => {
                if let Some(nl) = data[i..].iter().position(|&b| b == b'\n') {
                    i += nl + 1;
                } else {
                    break;
                }
            }
            _ => {}
        }
    }

    if !found_danger {
        findings.push(Finding {
            rule_id: "NT-PKL-002".to_string(),
            severity: Severity::Warn,
            message: format!(
                "Legacy Pickle format used ({source_label}); prefer .safetensors or .gguf"
            ),
            evidence: None,
            offset: None,
            length: None,
        });
    }
}

fn scan_stored_zip_pickles(file: &mut File, findings: &mut Vec<Finding>) -> Result<(), String> {
    let mut offset: u64 = 0;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut scanned_pkl = 0usize;

    while offset + 30 <= file_len {
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 30];
        file.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let sig = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        if sig != 0x04034b50 {
            break;
        }
        let method = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
        let comp_size = u32::from_le_bytes(hdr[18..22].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes(hdr[26..28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(hdr[28..30].try_into().unwrap()) as u64;

        let mut name_buf = vec![0u8; name_len];
        file.read_exact(&mut name_buf).map_err(|e| e.to_string())?;
        let entry_name = String::from_utf8_lossy(&name_buf).into_owned();
        let data_start = offset + 30 + name_len as u64 + extra_len;

        if entry_name.to_ascii_lowercase().ends_with(".pkl") {
            scanned_pkl += 1;
            if method == 0 && comp_size <= MAX_PICKLE_BYTES as u64 {
                file.seek(SeekFrom::Start(data_start))
                    .map_err(|e| e.to_string())?;
                let mut pkl = vec![0u8; comp_size as usize];
                file.read_exact(&mut pkl).map_err(|e| e.to_string())?;
                scan_pickle_stream(&pkl, &entry_name, findings);
            } else {
                findings.push(Finding {
                    rule_id: "NT-PKL-002".to_string(),
                    severity: Severity::Warn,
                    message: format!("ZIP-wrapped Pickle entry '{entry_name}' (method={method}, size={comp_size})"),
                    evidence: None,
                    offset: Some(data_start),
                    length: Some(comp_size),
                });
            }
        }
        offset = data_start.saturating_add(comp_size);
    }

    if scanned_pkl == 0 {
        findings.push(Finding {
            rule_id: "NT-PKL-002".to_string(),
            severity: Severity::Warn,
            message: "ZIP-wrapped PyTorch archive; prefer .safetensors".to_string(),
            evidence: None,
            offset: None,
            length: None,
        });
    }
    Ok(())
}

pub fn audit_pickle_file(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut findings = Vec::new();

    match File::open(path) {
        Ok(mut f) => {
            let mut magic = [0u8; 4];
            let n = f.read(&mut magic).unwrap_or(0);
            if n >= 4 && &magic == b"PK\x03\x04" {
                if let Err(e) = scan_stored_zip_pickles(&mut f, &mut findings) {
                    findings.push(Finding {
                        rule_id: "NT-PKL-ERR".to_string(),
                        severity: Severity::Error,
                        message: format!("Failed reading ZIP PyTorch archive: {e}"),
                        evidence: None,
                        offset: None,
                        length: None,
                    });
                }
            } else {
                let _ = f.seek(SeekFrom::Start(0));
                let read_len = (file_size as usize).min(MAX_PICKLE_BYTES);
                let mut buf = vec![0u8; read_len];
                if let Err(e) = f.read_exact(&mut buf) {
                    findings.push(Finding {
                        rule_id: "NT-PKL-IO".to_string(),
                        severity: Severity::Error,
                        message: format!("Failed reading Pickle file: {e}"),
                        evidence: None,
                        offset: None,
                        length: None,
                    });
                } else if buf.starts_with(b"\x80")
                    && buf.get(1).copied().is_some_and(|v| (2..=5).contains(&v))
                    || matches!(buf.first(), Some(b'c' | b'}' | b']' | b'('))
                {
                    scan_pickle_stream(&buf, "raw pickle", &mut findings);
                }
            }
        }
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-PKL-IO".to_string(),
                severity: Severity::Error,
                message: format!("Failed opening Pickle file: {e}"),
                evidence: None,
                offset: None,
                length: None,
            });
        }
    }

    FileAuditReport {
        path: path.display().to_string(),
        format: "pickle".to_string(),
        file_size,
        sha256: None,
        verdict: FileAuditReport::compute_verdict(&findings),
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: None,
        expected_eof: None,
        chat_templates: Vec::new(),
        findings,
    }
}
