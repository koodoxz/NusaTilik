use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use nusatilik::audit_single_file;
use nusatilik::report::{Severity, Verdict};

static CTR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "nusatilik_v120_{prefix}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn align_up(v: u64, align: u64) -> u64 {
    let rem = v % align;
    if rem == 0 {
        v
    } else {
        v + (align - rem)
    }
}

fn push_gguf_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn build_gguf_with_small_gap(gap_payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"GGUF");
    b.extend_from_slice(&3u32.to_le_bytes()); // version 3
    b.extend_from_slice(&2u64.to_le_bytes()); // tensor_count = 2
    b.extend_from_slice(&0u64.to_le_bytes()); // kv_count = 0

    // Tensor 0: F32 [8] = 32 bytes at offset 0
    push_gguf_str(&mut b, "layer.0.weight");
    b.extend_from_slice(&1u32.to_le_bytes()); // n_dims = 1
    b.extend_from_slice(&8u64.to_le_bytes()); // ne[0] = 8
    b.extend_from_slice(&0u32.to_le_bytes()); // GGML_TYPE_F32
    b.extend_from_slice(&0u64.to_le_bytes()); // rel_offset = 0

    // Tensor 1: F32 [8] = 32 bytes at offset 256 (leaves 224-byte gap starting at offset 32)
    push_gguf_str(&mut b, "layer.1.weight");
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&8u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&256u64.to_le_bytes());

    let data_start = align_up(b.len() as u64, 32) as usize;
    b.resize(data_start + 256 + 32, 0u8);
    // Inject executable magic signature inside the 224-byte unmapped gap (offset 32..256)
    b[data_start + 32..data_start + 32 + gap_payload.len()].copy_from_slice(gap_payload);
    b
}

fn build_safetensors(header_json: &str, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(header_json.len() as u64).to_le_bytes());
    b.extend_from_slice(header_json.as_bytes());
    b.extend_from_slice(data);
    b
}

// --- Minimal Protobuf wire encoder for ONNX tests ---
fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    pb_varint(out, ((field as u64) << 3) | (wire as u64));
}

fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_tag(out, field, 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_kv(key: &str, val: &str) -> Vec<u8> {
    let mut m = Vec::new();
    pb_bytes(&mut m, 1, key.as_bytes());
    pb_bytes(&mut m, 2, val.as_bytes());
    m
}

fn pb_tensor_external(name: &str, location: &str) -> Vec<u8> {
    let mut t = Vec::new();
    pb_bytes(&mut t, 8, name.as_bytes()); // TensorProto.name = 8
    let kv = pb_kv("location", location);
    pb_bytes(&mut t, 13, &kv); // TensorProto.external_data = 13
    pb_tag(&mut t, 14, 0); // TensorProto.data_location = 14
    pb_varint(&mut t, 1); // EXTERNAL = 1
    t
}

fn pb_onnx_with_initializer(tensor_bytes: &[u8]) -> Vec<u8> {
    let mut graph = Vec::new();
    pb_bytes(&mut graph, 5, tensor_bytes); // GraphProto.initializer = 5
    let mut model = Vec::new();
    pb_tag(&mut model, 1, 0); // ir_version = 1
    pb_varint(&mut model, 8);
    pb_bytes(&mut model, 7, &graph); // ModelProto.graph = 7
    model
}

fn pb_onnx_nested_attr(tensor_bytes: &[u8]) -> Vec<u8> {
    let mut attr = Vec::new();
    pb_bytes(&mut attr, 1, b"const_w");
    pb_bytes(&mut attr, 5, tensor_bytes); // AttributeProto.t = 5

    let mut node = Vec::new();
    pb_bytes(&mut node, 5, &attr); // NodeProto.attribute = 5

    let mut graph = Vec::new();
    pb_bytes(&mut graph, 1, &node); // GraphProto.node = 1

    let mut model = Vec::new();
    pb_bytes(&mut model, 7, &graph); // ModelProto.graph = 7
    model
}

#[test]
fn gguf_small_gap_with_elf_magic_must_fail() {
    let d = temp_dir("gguf_small_gap");
    let p = d.join("small_gap.gguf");
    fs::write(
        &p,
        build_gguf_with_small_gap(b"\x7fELF\x02\x01\x01\x00PAYLOAD"),
    )
    .unwrap();

    let rep = audit_single_file(&p, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep.verdict, Verdict::Fail, "findings: {:?}", rep.findings);
    assert!(
        rep.findings.iter().any(|f| f.rule_id == "NT-GGUF-003"
            && f.severity == Severity::Fail
            && f.evidence.as_deref().unwrap_or("").contains("ELF")),
        "expected NT-GGUF-003 Fail with ELF signature, got: {:?}",
        rep.findings
    );
}

#[test]
fn safetensors_internal_gap_with_pe_magic_must_fail() {
    let d = temp_dir("safe_gap");
    let p = d.join("gap.safetensors");
    let hdr = r#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"b":{"dtype":"F32","shape":[4],"data_offsets":[256,272]}}"#;
    let mut data = vec![0u8; 272];
    data[16..24].copy_from_slice(b"MZ\x90\x00\x03\x00\x00\x00");
    fs::write(&p, build_safetensors(hdr, &data)).unwrap();

    let rep = audit_single_file(&p, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep.verdict, Verdict::Fail, "findings: {:?}", rep.findings);
    assert!(
        rep.findings.iter().any(|f| f.rule_id == "NT-SAFE-002"
            && f.severity == Severity::Fail
            && f.evidence.as_deref().unwrap_or("").contains("PE/MZ")),
        "expected NT-SAFE-002 Fail with PE/MZ signature, got: {:?}",
        rep.findings
    );
}

#[test]
fn safetensors_non_adjacent_overlap_reports_tensor_names() {
    let d = temp_dir("safe_overlap");
    let p = d.join("overlap.safetensors");
    let hdr = r#"{"a":{"dtype":"U8","shape":[100],"data_offsets":[0,100]},"b":{"dtype":"U8","shape":[10],"data_offsets":[10,20]},"c":{"dtype":"U8","shape":[30],"data_offsets":[50,80]}}"#;
    let data = vec![0u8; 100];
    fs::write(&p, build_safetensors(hdr, &data)).unwrap();

    let rep = audit_single_file(&p, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep.verdict, Verdict::Fail);
    assert!(
        rep.findings.iter().any(|f| f.rule_id == "NT-SAFE-001"
            && f.message.to_ascii_lowercase().contains("overlap")
            && f.evidence.as_deref().unwrap_or("").contains("a")),
        "expected overlap evidence naming tensor 'a', got: {:?}",
        rep.findings
    );
}

#[test]
fn onnx_clean_local_external_data_passes() {
    let d = temp_dir("onnx_clean");
    fs::write(d.join("weights.bin"), vec![1u8; 64]).unwrap();
    let p = d.join("model.onnx");
    let tensor = pb_tensor_external("w1", "weights.bin");
    fs::write(&p, pb_onnx_with_initializer(&tensor)).unwrap();

    let rep = audit_single_file(&p, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep.format, "onnx");
    assert_eq!(rep.verdict, Verdict::Pass, "findings: {:?}", rep.findings);
}

#[test]
fn onnx_external_data_path_traversal_variants_fail() {
    let cases = [
        "../../etc/passwd",
        "..\\..\\Windows\\win.ini",
        "/etc/shadow",
        "C:\\Windows\\System32\\cmd.exe",
        "\\\\evil-host\\share\\payload.bin",
        "weights.bin\0.txt",
        "weights.bin:ads",
    ];
    let d = temp_dir("onnx_trav");
    for (idx, loc) in cases.iter().enumerate() {
        let p = d.join(format!("bad_{idx}.onnx"));
        let tensor = pb_tensor_external("evil_w", loc);
        fs::write(&p, pb_onnx_with_initializer(&tensor)).unwrap();

        let rep = audit_single_file(&p, None);
        assert_eq!(rep.format, "onnx", "case {loc}");
        assert_eq!(rep.verdict, Verdict::Fail, "case {loc}: {:?}", rep.findings);
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "NT-ONNX-001"),
            "case {loc} missing NT-ONNX-001: {:?}",
            rep.findings
        );
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn onnx_nested_node_attribute_traversal_fails() {
    let d = temp_dir("onnx_nested");
    let p = d.join("nested.onnx");
    let tensor = pb_tensor_external("hidden_w", "../secret.bin");
    fs::write(&p, pb_onnx_nested_attr(&tensor)).unwrap();

    let rep = audit_single_file(&p, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep.verdict, Verdict::Fail, "findings: {:?}", rep.findings);
    assert!(rep.findings.iter().any(|f| f.rule_id == "NT-ONNX-001"));
}

#[test]
fn onnx_truncated_or_deeply_nested_protobuf_fails_safely() {
    let d = temp_dir("onnx_malformed");
    let p_trunc = d.join("trunc.onnx");
    // Field 7 length-delimited claiming 9999 bytes on a 4-byte file
    fs::write(&p_trunc, [0x3a, 0x8f, 0x4e, 0x00]).unwrap();
    let rep_t = audit_single_file(&p_trunc, None);
    assert_eq!(rep_t.verdict, Verdict::Fail);
    assert!(rep_t.findings.iter().any(|f| f.rule_id == "NT-ONNX-003"));

    // Deeply nested GraphProto -> NodeProto -> AttributeProto -> GraphProto (> 16 levels)
    let mut inner = Vec::new();
    pb_bytes(&mut inner, 5, &pb_tensor_external("deep", "weights.bin"));
    for _ in 0..24 {
        let mut attr = Vec::new();
        pb_bytes(&mut attr, 8, &inner); // AttributeProto.g = 8 (GraphProto)
        let mut node = Vec::new();
        pb_bytes(&mut node, 5, &attr); // NodeProto.attribute = 5
        let mut outer_g = Vec::new();
        pb_bytes(&mut outer_g, 1, &node); // GraphProto.node = 1
        inner = outer_g;
    }
    let mut model = Vec::new();
    pb_bytes(&mut model, 7, &inner);
    let p_deep = d.join("deep.onnx");
    fs::write(&p_deep, model).unwrap();
    let rep_d = audit_single_file(&p_deep, None);
    let _ = fs::remove_dir_all(&d);

    assert_eq!(rep_d.verdict, Verdict::Fail);
    assert!(rep_d.findings.iter().any(|f| f.rule_id == "NT-ONNX-003"));
}
