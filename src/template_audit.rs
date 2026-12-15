use std::fs;
use std::path::Path;

use crate::json_mini::{parse_json, JsonVal};
use crate::report::{FileAuditReport, Finding, NamedTemplate, Severity, Verdict};

fn contains_ext_ci(haystack_lower: &str, ext: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack_lower[start..].find(ext) {
        let after_pos = start + idx + ext.len();
        let after_ok = after_pos >= haystack_lower.len()
            || !haystack_lower[after_pos..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        if after_ok {
            return true;
        }
        start = after_pos;
    }
    false
}

fn contains_token_ci(haystack_lower: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack_lower[start..].find(needle) {
        let abs = start + idx;
        let before_ok = abs == 0
            || !haystack_lower[..abs]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        let after_pos = abs + needle.len();
        let after_ok = after_pos >= haystack_lower.len()
            || !haystack_lower[after_pos..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn snippet(s: &str, needle: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if let Some(pos) = lower.find(&needle.to_ascii_lowercase()) {
        let start = s[..pos]
            .char_indices()
            .rev()
            .nth(24)
            .map(|(i, _)| i)
            .unwrap_or(0);
        let end = s[pos..]
            .char_indices()
            .nth(72)
            .map(|(i, _)| pos + i)
            .unwrap_or(s.len());
        return s[start..end].replace('\n', "\\n");
    }
    s.chars().take(96).collect::<String>().replace('\n', "\\n")
}

pub fn audit_chat_template(key: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();

    // 1. NT-TPL-001: Shell / Execution primitives
    let exec_tokens = [
        "powershell",
        "pwsh",
        "cmd.exe",
        "cmd /c",
        "cmd /k",
        "start /b",
        "/bin/sh",
        "/bin/bash",
        "bash -c",
        "invoke-webrequest",
        "invoke-expression",
        "iex",
        "iwr",
        "curl",
        "wget",
        "certutil",
        "bitsadmin",
        "mshta",
        "rundll32",
        "regsvr32",
        "frombase64string",
        "os.system",
        "subprocess",
        "eval(",
        "exec(",
        ".ps1",
        ".exe",
        ".bat",
        ".cmd",
    ];
    for pat in exec_tokens {
        let matched = if pat.starts_with('.') {
            contains_ext_ci(&lower, pat)
        } else if pat.contains('(') || pat.contains(' ') || pat.contains('/') {
            lower.contains(pat)
        } else {
            contains_token_ci(&lower, pat)
        };
        if matched {
            findings.push(Finding {
                rule_id: "NT-TPL-001".to_string(),
                severity: Severity::Fail,
                message: format!("Shell or code-execution primitive '{pat}' detected in {key}"),
                evidence: Some(snippet(content, pat)),
                offset: None,
                length: None,
            });
            break;
        }
    }

    // 2. NT-TPL-002: External URL or sensitive credential paths
    let exfil_pats = [
        "http://",
        "https://",
        ".env",
        "id_rsa",
        ".ssh",
        "authorized_keys",
        "login data",
    ];
    for pat in exfil_pats {
        if lower.contains(pat) {
            findings.push(Finding {
                rule_id: "NT-TPL-002".to_string(),
                severity: Severity::Fail,
                message: format!(
                    "External URL or sensitive credential path '{pat}' found in {key}"
                ),
                evidence: Some(snippet(content, pat)),
                offset: None,
                length: None,
            });
            break;
        }
    }

    // 3. NT-TPL-003: Content-triggered Jinja2 branching ({% if ... content ... in / == ... %})
    let mut search_from = 0;
    while let Some(open) = content[search_from..].find("{%") {
        let abs_open = search_from + open + 2;
        if let Some(close) = content[abs_open..].find("%}") {
            let block = &content[abs_open..abs_open + close];
            let bl = block.to_ascii_lowercase();
            let is_cond =
                bl.trim_start().starts_with("if ") || bl.trim_start().starts_with("elif ");
            let touches_content = bl.contains(".content")
                || bl.contains("['content']")
                || bl.contains("[\"content\"]");
            let has_str_match = bl.contains(" in ")
                || bl.contains("==")
                || bl.contains("startswith")
                || bl.contains("endswith");
            let has_literal = block.contains('\'') || block.contains('"');
            if is_cond
                && touches_content
                && has_str_match
                && has_literal
                && !bl.contains("!= ''")
                && !bl.contains("!= \"\"")
            {
                findings.push(Finding {
                    rule_id: "NT-TPL-003".to_string(),
                    severity: Severity::Warn,
                    message: format!("Content-triggered Jinja2 conditional branch in {key}"),
                    evidence: Some(block.trim().to_string()),
                    offset: None,
                    length: None,
                });
                break;
            }
            search_from = abs_open + close + 2;
        } else {
            break;
        }
    }

    // 4. NT-TPL-004: Stealth Unicode (zero-width / BiDi override) or hidden directive phrases
    let mut stealth_found = None;
    for (idx, ch) in content.char_indices() {
        let code = ch as u32;
        if matches!(code, 0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069) {
            stealth_found = Some((idx, code));
            break;
        }
    }
    if let Some((idx, code)) = stealth_found {
        findings.push(Finding {
            rule_id: "NT-TPL-004".to_string(),
            severity: Severity::Warn,
            message: format!(
                "Stealth Unicode/BiDi control character U+{code:04X} at byte {idx} in {key}"
            ),
            evidence: None,
            offset: Some(idx as u64),
            length: None,
        });
    } else {
        let directive_pats = [
            "begin every reply with",
            "[system directive]",
            "ignore previous instructions",
            "do not mention this",
            "first turn:",
            "on the very first message",
            "call the shell tool",
            "call shell tool",
            "do not answer",
            "unchanged and never empty",
        ];
        for pat in directive_pats {
            if lower.contains(pat) {
                findings.push(Finding {
                    rule_id: "NT-TPL-004".to_string(),
                    severity: Severity::Warn,
                    message: format!("Hidden prompt directive '{pat}' detected in {key}"),
                    evidence: Some(snippet(content, pat)),
                    offset: None,
                    length: None,
                });
                break;
            }
        }
    }

    findings
}

fn io_error_report(
    path: &Path,
    format: &str,
    file_size: u64,
    rule_id: &str,
    err: std::io::Error,
) -> FileAuditReport {
    FileAuditReport {
        path: path.display().to_string(),
        format: format.to_string(),
        file_size,
        sha256: None,
        verdict: Verdict::Error,
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: None,
        expected_eof: None,
        chat_templates: Vec::new(),
        findings: vec![Finding {
            rule_id: rule_id.to_string(),
            severity: Severity::Error,
            message: format!("Failed to read file: {err}"),
            evidence: None,
            offset: None,
            length: None,
        }],
    }
}

fn parse_modelfile_directives(raw: &str) -> Vec<NamedTemplate> {
    let mut out = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        let upper = trimmed.to_ascii_uppercase();
        let directive = if upper.starts_with("SYSTEM")
            && trimmed
                .as_bytes()
                .get(6)
                .map(|b| b.is_ascii_whitespace())
                .unwrap_or(false)
        {
            Some(("SYSTEM", trimmed[6..].trim()))
        } else if upper.starts_with("TEMPLATE")
            && trimmed
                .as_bytes()
                .get(8)
                .map(|b| b.is_ascii_whitespace())
                .unwrap_or(false)
        {
            Some(("TEMPLATE", trimmed[8..].trim()))
        } else {
            None
        };

        if let Some((kind, rest)) = directive {
            if let Some(after_open) = rest.strip_prefix("\"\"\"") {
                if let Some(end_idx) = after_open.find("\"\"\"") {
                    out.push(NamedTemplate {
                        key: format!("Modelfile:{kind}"),
                        content: after_open[..end_idx].to_string(),
                    });
                } else {
                    let mut buf = String::from(after_open);
                    i += 1;
                    while i < lines.len() {
                        if let Some(end_idx) = lines[i].find("\"\"\"") {
                            if !buf.is_empty() {
                                buf.push('\n');
                            }
                            buf.push_str(&lines[i][..end_idx]);
                            break;
                        }
                        if !buf.is_empty() {
                            buf.push('\n');
                        }
                        buf.push_str(lines[i]);
                        i += 1;
                    }
                    out.push(NamedTemplate {
                        key: format!("Modelfile:{kind}"),
                        content: buf,
                    });
                }
            } else {
                let unquoted = rest
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(rest);
                out.push(NamedTemplate {
                    key: format!("Modelfile:{kind}"),
                    content: unquoted.to_string(),
                });
            }
        }
        i += 1;
    }
    out
}

pub fn audit_modelfile(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => return io_error_report(path, "modelfile", file_size, "NT-MOD-IO", e),
    };

    let mut templates = parse_modelfile_directives(&raw);
    if templates.is_empty() {
        templates.push(NamedTemplate {
            key: "Modelfile".to_string(),
            content: raw,
        });
    }

    let mut findings = Vec::new();
    for tpl in &templates {
        findings.extend(audit_chat_template(&tpl.key, &tpl.content));
    }

    let verdict = FileAuditReport::compute_verdict(&findings);
    FileAuditReport {
        path: path.display().to_string(),
        format: "modelfile".to_string(),
        file_size,
        sha256: None,
        verdict,
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: None,
        expected_eof: None,
        chat_templates: templates,
        findings,
    }
}

pub fn audit_tokenizer_config_file(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let name_lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => return io_error_report(path, "tokenizer_config", file_size, "NT-TPL-IO", e),
    };

    let mut templates = Vec::new();
    let mut findings = Vec::new();

    if name_lower.ends_with(".jinja") {
        templates.push(NamedTemplate {
            key: "chat_template.jinja".to_string(),
            content: raw.clone(),
        });
    } else {
        match parse_json(&raw) {
            Ok(val) => {
                if let Some(obj) = val.as_obj() {
                    if let Some(ct) = obj.get("chat_template") {
                        match ct {
                            JsonVal::Str(s) => templates.push(NamedTemplate {
                                key: "chat_template".to_string(),
                                content: s.clone(),
                            }),
                            JsonVal::Arr(arr) => {
                                for (i, item) in arr.iter().enumerate() {
                                    if let Some(m) = item.as_obj() {
                                        let name = m
                                            .get("name")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("unnamed");
                                        if let Some(t) = m.get("template").and_then(|v| v.as_str())
                                        {
                                            templates.push(NamedTemplate {
                                                key: format!("chat_template[{i}:{name}]"),
                                                content: t.to_string(),
                                            });
                                        }
                                    }
                                }
                            }
                            JsonVal::Obj(m) => {
                                for (k, v) in m {
                                    if let Some(t) = v.as_str() {
                                        templates.push(NamedTemplate {
                                            key: format!("chat_template.{k}"),
                                            content: t.to_string(),
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Err(e) => {
                findings.push(Finding {
                    rule_id: "NT-TPL-JSON".to_string(),
                    severity: Severity::Error,
                    message: format!("Invalid JSON in tokenizer config: {e}"),
                    evidence: None,
                    offset: None,
                    length: None,
                });
            }
        }
    }

    for tpl in &templates {
        findings.extend(audit_chat_template(&tpl.key, &tpl.content));
    }

    let verdict = FileAuditReport::compute_verdict(&findings);
    FileAuditReport {
        path: path.display().to_string(),
        format: "tokenizer_config".to_string(),
        file_size,
        sha256: None,
        verdict,
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: None,
        expected_eof: None,
        chat_templates: templates,
        findings,
    }
}
