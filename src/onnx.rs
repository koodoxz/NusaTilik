use std::fs;
use std::path::Path;

use crate::report::{FileAuditReport, Finding, Severity};

const MAX_ONNX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_NESTING_DEPTH: usize = 16;
const MAX_PROTO_FIELDS: usize = 500_000;
const MAX_STRING_BYTES: usize = 1024 * 1024;

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
    fields_seen: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8], fields_seen: usize) -> Self {
        Self {
            data,
            pos: 0,
            fields_seen,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut out: u64 = 0;
        for i in 0..10 {
            if self.pos >= self.data.len() {
                return Err("truncated varint".to_string());
            }
            let b = self.data[self.pos];
            self.pos += 1;
            if i == 9 && b > 1 {
                return Err("varint overflow".to_string());
            }
            out |= ((b & 0x7f) as u64) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(out);
            }
        }
        Err("varint exceeds 10 bytes".to_string())
    }

    fn read_tag(&mut self) -> Result<(u32, u8), String> {
        self.fields_seen = self
            .fields_seen
            .checked_add(1)
            .ok_or_else(|| "field counter overflow".to_string())?;
        if self.fields_seen > MAX_PROTO_FIELDS {
            return Err(format!("exceeded max protobuf fields ({MAX_PROTO_FIELDS})"));
        }
        let raw = self.read_varint()?;
        let field = raw >> 3;
        if field == 0 || field > (u32::MAX as u64) {
            return Err(format!("invalid protobuf field number {field}"));
        }
        Ok((field as u32, (raw & 0x07) as u8))
    }

    fn read_len_delimited(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_varint()?;
        let len_usize =
            usize::try_from(len).map_err(|_| "length-delimited size overflow".to_string())?;
        let end = self
            .pos
            .checked_add(len_usize)
            .ok_or_else(|| "length-delimited end overflow".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "truncated length-delimited field (need {len_usize} bytes, have {})",
                self.data.len() - self.pos
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_fixed(&mut self, n: usize) -> Result<(), String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "fixed field offset overflow".to_string())?;
        if end > self.data.len() {
            return Err("truncated fixed-width field".to_string());
        }
        self.pos = end;
        Ok(())
    }

    fn skip_value(&mut self, wire: u8) -> Result<(), String> {
        match wire {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => self.skip_fixed(8),
            2 => {
                let _ = self.read_len_delimited()?;
                Ok(())
            }
            5 => self.skip_fixed(4),
            _ => Err(format!("unsupported protobuf wire type {wire}")),
        }
    }
}

fn check_external_location_safety(loc: &str) -> Option<&'static str> {
    if loc.is_empty() {
        return Some("empty external_data location");
    }
    if loc.contains('\0') {
        return Some("contains NUL byte");
    }
    if loc.contains('\r') || loc.contains('\n') {
        return Some("contains control newline");
    }
    if loc.starts_with('/') || loc.starts_with('\\') {
        return Some("absolute or UNC path");
    }
    let bytes = loc.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("Windows drive-letter absolute path");
    }
    if loc.contains(':') {
        return Some("contains ':' (possible Windows ADS or URI scheme)");
    }
    for seg in loc.split(['/', '\\']) {
        if seg == ".." {
            return Some("parent directory traversal ('..')");
        }
    }
    None
}

fn audit_tensor_proto(
    data: &[u8],
    model_dir: Option<&Path>,
    fields_seen: &mut usize,
    tensor_count: &mut u64,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    *tensor_count += 1;
    let mut r = ProtoReader::new(data, *fields_seen);
    let mut name = String::new();
    let mut locations: Vec<String> = Vec::new();

    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (8, 2) => {
                let s = r.read_len_delimited()?;
                if s.len() <= MAX_STRING_BYTES {
                    name = String::from_utf8_lossy(s).to_string();
                }
            }
            (13, 2) => {
                let kv = r.read_len_delimited()?;
                let mut kr = ProtoReader::new(kv, r.fields_seen);
                let mut key = String::new();
                let mut val = String::new();
                while !kr.is_eof() {
                    let (kf, kw) = kr.read_tag()?;
                    match (kf, kw) {
                        (1, 2) => {
                            let s = kr.read_len_delimited()?;
                            if s.len() > MAX_STRING_BYTES {
                                return Err(
                                    "external_data key exceeds max string length".to_string()
                                );
                            }
                            key = String::from_utf8_lossy(s).to_string();
                        }
                        (2, 2) => {
                            let s = kr.read_len_delimited()?;
                            if s.len() > MAX_STRING_BYTES {
                                return Err(
                                    "external_data value exceeds max string length".to_string()
                                );
                            }
                            val = String::from_utf8_lossy(s).to_string();
                        }
                        _ => kr.skip_value(kw)?,
                    }
                }
                r.fields_seen = kr.fields_seen;
                if key == "location" {
                    locations.push(val);
                }
            }
            _ => r.skip_value(wire)?,
        }
    }
    *fields_seen = r.fields_seen;

    let display_name = if name.is_empty() {
        "<unnamed>"
    } else {
        name.as_str()
    };

    for loc in locations {
        if let Some(reason) = check_external_location_safety(&loc) {
            findings.push(Finding {
                rule_id: "NT-ONNX-001".to_string(),
                severity: Severity::Fail,
                message: format!("Unsafe ONNX external_data location ({reason})"),
                evidence: Some(format!("tensor={display_name}, location={loc:?}")),
                offset: None,
                length: None,
            });
            continue;
        }

        if let Some(parent) = model_dir {
            let candidate = parent.join(&loc);
            if fs::symlink_metadata(&candidate).is_ok() {
                let canon_parent = fs::canonicalize(parent);
                let canon_target = fs::canonicalize(&candidate);
                match (canon_parent, canon_target) {
                    (Ok(cp), Ok(ct)) => {
                        if !ct.starts_with(&cp) {
                            findings.push(Finding {
                                rule_id: "NT-ONNX-001".to_string(),
                                severity: Severity::Fail,
                                message: "ONNX external_data symlink/path escapes model directory"
                                    .to_string(),
                                evidence: Some(format!(
                                    "tensor={display_name}, location={loc:?}, resolved={}",
                                    ct.display()
                                )),
                                offset: None,
                                length: None,
                            });
                        }
                    }
                    _ => {
                        findings.push(Finding {
                            rule_id: "NT-ONNX-001".to_string(),
                            severity: Severity::Fail,
                            message: "ONNX external_data target failed canonicalization (possible dangling symlink escape)".to_string(),
                            evidence: Some(format!("tensor={display_name}, location={loc:?}")),
                            offset: None,
                            length: None,
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn audit_attribute_proto(
    data: &[u8],
    model_dir: Option<&Path>,
    depth: usize,
    fields_seen: &mut usize,
    tensor_count: &mut u64,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "exceeded max ONNX nesting depth ({MAX_NESTING_DEPTH})"
        ));
    }
    let mut r = ProtoReader::new(data, *fields_seen);
    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (5, 2) | (10, 2) => {
                // AttributeProto.t = 5, tensors = 10
                let sub = r.read_len_delimited()?;
                let mut inner_seen = r.fields_seen;
                audit_tensor_proto(sub, model_dir, &mut inner_seen, tensor_count, findings)?;
                r.fields_seen = inner_seen;
            }
            (8, 2) | (11, 2) => {
                // AttributeProto.g = 8, graphs = 11
                let sub = r.read_len_delimited()?;
                let mut inner_seen = r.fields_seen;
                audit_graph_proto(
                    sub,
                    model_dir,
                    depth + 1,
                    &mut inner_seen,
                    tensor_count,
                    findings,
                )?;
                r.fields_seen = inner_seen;
            }
            _ => r.skip_value(wire)?,
        }
    }
    *fields_seen = r.fields_seen;
    Ok(())
}

fn audit_node_proto(
    data: &[u8],
    model_dir: Option<&Path>,
    depth: usize,
    fields_seen: &mut usize,
    tensor_count: &mut u64,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "exceeded max ONNX nesting depth ({MAX_NESTING_DEPTH})"
        ));
    }
    let mut r = ProtoReader::new(data, *fields_seen);
    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        if field == 5 && wire == 2 {
            // NodeProto.attribute = 5
            let sub = r.read_len_delimited()?;
            let mut inner_seen = r.fields_seen;
            audit_attribute_proto(
                sub,
                model_dir,
                depth + 1,
                &mut inner_seen,
                tensor_count,
                findings,
            )?;
            r.fields_seen = inner_seen;
        } else {
            r.skip_value(wire)?;
        }
    }
    *fields_seen = r.fields_seen;
    Ok(())
}

fn audit_graph_proto(
    data: &[u8],
    model_dir: Option<&Path>,
    depth: usize,
    fields_seen: &mut usize,
    tensor_count: &mut u64,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "exceeded max ONNX nesting depth ({MAX_NESTING_DEPTH})"
        ));
    }
    let mut r = ProtoReader::new(data, *fields_seen);
    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                // GraphProto.node = 1
                let sub = r.read_len_delimited()?;
                let mut inner_seen = r.fields_seen;
                audit_node_proto(
                    sub,
                    model_dir,
                    depth + 1,
                    &mut inner_seen,
                    tensor_count,
                    findings,
                )?;
                r.fields_seen = inner_seen;
            }
            (5, 2) => {
                // GraphProto.initializer = 5
                let sub = r.read_len_delimited()?;
                let mut inner_seen = r.fields_seen;
                audit_tensor_proto(sub, model_dir, &mut inner_seen, tensor_count, findings)?;
                r.fields_seen = inner_seen;
            }
            _ => r.skip_value(wire)?,
        }
    }
    *fields_seen = r.fields_seen;
    Ok(())
}

pub fn audit_onnx(path: &Path) -> FileAuditReport {
    let file_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut findings = Vec::new();
    let mut tensor_count: u64 = 0;

    let make_report = |findings: Vec<Finding>, tc: Option<u64>| FileAuditReport {
        path: path.display().to_string(),
        format: "onnx".to_string(),
        file_size,
        sha256: None,
        verdict: FileAuditReport::compute_verdict(&findings),
        duration_ms: 0.0,
        architecture: None,
        model_name: None,
        tensor_count: tc,
        expected_eof: Some(file_size),
        chat_templates: Vec::new(),
        findings,
    };

    if file_size > MAX_ONNX_BYTES {
        findings.push(Finding {
            rule_id: "NT-ONNX-003".to_string(),
            severity: Severity::Fail,
            message: format!("ONNX file exceeds static parse cap ({file_size} > {MAX_ONNX_BYTES})"),
            evidence: None,
            offset: None,
            length: Some(file_size),
        });
        return make_report(findings, None);
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            findings.push(Finding {
                rule_id: "NT-ONNX-IO".to_string(),
                severity: Severity::Error,
                message: format!("Failed to read ONNX file: {e}"),
                evidence: None,
                offset: None,
                length: None,
            });
            return make_report(findings, None);
        }
    };

    let model_dir = path.parent();
    let mut r = ProtoReader::new(&bytes, 0);
    let parse_res: Result<(), String> = (|| {
        while !r.is_eof() {
            let (field, wire) = r.read_tag()?;
            if field == 7 && wire == 2 {
                // ModelProto.graph = 7
                let sub = r.read_len_delimited()?;
                let mut inner_seen = r.fields_seen;
                audit_graph_proto(
                    sub,
                    model_dir,
                    1,
                    &mut inner_seen,
                    &mut tensor_count,
                    &mut findings,
                )?;
                r.fields_seen = inner_seen;
            } else {
                r.skip_value(wire)?;
            }
        }
        Ok(())
    })();

    if let Err(err) = parse_res {
        findings.push(Finding {
            rule_id: "NT-ONNX-003".to_string(),
            severity: Severity::Fail,
            message: format!("Malformed or unsafe ONNX protobuf: {err}"),
            evidence: None,
            offset: Some(r.pos as u64),
            length: None,
        });
    }

    make_report(findings, Some(tensor_count))
}
