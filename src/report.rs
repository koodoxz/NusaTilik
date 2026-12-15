use crate::json_mini::escape_json_str;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Pass,
    Warn,
    Fail,
    Error,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Pass => "PASS",
            Severity::Warn => "WARN",
            Severity::Fail => "FAIL",
            Severity::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
    Error,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Warn => "WARN",
            Verdict::Fail => "FAIL",
            Verdict::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub evidence: Option<String>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

impl Finding {
    pub fn to_json(&self) -> String {
        let mut s = format!(
            "{{\"rule_id\":{},\"severity\":{},\"message\":{}",
            escape_json_str(&self.rule_id),
            escape_json_str(self.severity.as_str()),
            escape_json_str(&self.message)
        );
        if let Some(ev) = &self.evidence {
            s.push_str(&format!(",\"evidence\":{}", escape_json_str(ev)));
        }
        if let Some(off) = self.offset {
            s.push_str(&format!(",\"offset\":{off}"));
        }
        if let Some(len) = self.length {
            s.push_str(&format!(",\"length\":{len}"));
        }
        s.push('}');
        s
    }
}

#[derive(Debug, Clone)]
pub struct NamedTemplate {
    pub key: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct FileAuditReport {
    pub path: String,
    pub format: String,
    pub file_size: u64,
    pub sha256: Option<String>,
    pub verdict: Verdict,
    pub duration_ms: f64,
    pub architecture: Option<String>,
    pub model_name: Option<String>,
    pub tensor_count: Option<u64>,
    pub expected_eof: Option<u64>,
    pub chat_templates: Vec<NamedTemplate>,
    pub findings: Vec<Finding>,
}

impl FileAuditReport {
    pub fn compute_verdict(findings: &[Finding]) -> Verdict {
        let mut v = Verdict::Pass;
        for f in findings {
            match f.severity {
                Severity::Error => return Verdict::Error,
                Severity::Fail => v = Verdict::Fail,
                Severity::Warn if v != Verdict::Fail => v = Verdict::Warn,
                _ => {}
            }
        }
        v
    }

    pub fn to_json(&self) -> String {
        let mut s = format!(
            "{{\"path\":{},\"format\":{},\"file_size\":{},\"verdict\":{},\"duration_ms\":{:.3}",
            escape_json_str(&self.path),
            escape_json_str(&self.format),
            self.file_size,
            escape_json_str(self.verdict.as_str()),
            self.duration_ms
        );
        if let Some(h) = &self.sha256 {
            s.push_str(&format!(",\"sha256\":{}", escape_json_str(h)));
        }
        if let Some(a) = &self.architecture {
            s.push_str(&format!(",\"architecture\":{}", escape_json_str(a)));
        }
        if let Some(n) = &self.model_name {
            s.push_str(&format!(",\"model_name\":{}", escape_json_str(n)));
        }
        if let Some(tc) = self.tensor_count {
            s.push_str(&format!(",\"tensor_count\":{tc}"));
        }
        if let Some(eof) = self.expected_eof {
            s.push_str(&format!(",\"expected_eof\":{eof}"));
        }
        if !self.chat_templates.is_empty() {
            let tpls: Vec<String> = self
                .chat_templates
                .iter()
                .map(|t| {
                    format!(
                        "{{\"key\":{},\"content\":{}}}",
                        escape_json_str(&t.key),
                        escape_json_str(&t.content)
                    )
                })
                .collect();
            s.push_str(&format!(",\"chat_templates\":[{}]", tpls.join(",")));
        }
        let fs: Vec<String> = self.findings.iter().map(|f| f.to_json()).collect();
        s.push_str(&format!(",\"findings\":[{}]}}", fs.join(",")));
        s
    }
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub scanned_files: usize,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub error_count: usize,
    pub total_duration_ms: f64,
    pub note: String,
    pub reports: Vec<FileAuditReport>,
}

impl ScanSummary {
    pub fn to_json(&self) -> String {
        let reps: Vec<String> = self.reports.iter().map(|r| r.to_json()).collect();
        format!(
            "{{\"scanned_files\":{},\"pass_count\":{},\"warn_count\":{},\"fail_count\":{},\"error_count\":{},\"total_duration_ms\":{:.3},\"note\":{},\"reports\":[{}]}}",
            self.scanned_files,
            self.pass_count,
            self.warn_count,
            self.fail_count,
            self.error_count,
            self.total_duration_ms,
            escape_json_str(&self.note),
            reps.join(",")
        )
    }
}
