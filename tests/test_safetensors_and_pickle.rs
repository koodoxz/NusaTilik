mod common;

use common::{build_stored_zip, temp_dir};
use nusatilik::pickle::audit_pickle_file;
use nusatilik::report::Verdict;
use nusatilik::safetensors::audit_safetensors;
use std::fs;

#[test]
fn clean_safetensors_passes() {
    let dir = temp_dir("safe_clean");
    let p = dir.join("model.safetensors");
    let hdr = br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}"#;
    let mut buf = (hdr.len() as u64).to_le_bytes().to_vec();
    buf.extend_from_slice(hdr);
    buf.extend_from_slice(&[0u8; 16]);
    fs::write(&p, &buf).unwrap();

    let rep = audit_safetensors(&p);
    assert_eq!(rep.verdict, Verdict::Pass, "findings: {:?}", rep.findings);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safetensors_with_trailing_bytes_fails_nt_safe_001() {
    let dir = temp_dir("safe_trail");
    let p = dir.join("evil.safetensors");
    let hdr = br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}"#;
    let mut buf = (hdr.len() as u64).to_le_bytes().to_vec();
    buf.extend_from_slice(hdr);
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(b"MZ_HIDDEN_PAYLOAD");
    fs::write(&p, &buf).unwrap();

    let rep = audit_safetensors(&p);
    assert_eq!(rep.verdict, Verdict::Fail);
    assert!(rep.findings.iter().any(|f| f.rule_id == "NT-SAFE-001"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn raw_pickle_with_os_system_fails_nt_pkl_001() {
    let dir = temp_dir("pkl_os");
    let p = dir.join("evil.pkl");
    // PROTO 2, GLOBAL 'os\nsystem\n', SHORT_BINUNICODE 'id', TUPLE1, REDUCE, STOP
    let mut pkl = vec![0x80, 0x02, b'c'];
    pkl.extend_from_slice(b"os\nsystem\n");
    pkl.extend_from_slice(&[0x8c, 0x02, b'i', b'd', 0x85, b'R', b'.']);
    fs::write(&p, &pkl).unwrap();

    let rep = audit_pickle_file(&p);
    assert_eq!(rep.verdict, Verdict::Fail);
    assert!(rep.findings.iter().any(|f| f.rule_id == "NT-PKL-001"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zip_wrapped_pytorch_pt_with_stack_global_subprocess_fails() {
    let dir = temp_dir("pt_zip");
    let p = dir.join("model.pt");
    // PROTO 4, SHORT_BINUNICODE "subprocess", SHORT_BINUNICODE "Popen", STACK_GLOBAL (0x93), STOP
    let mut pkl = vec![0x80, 0x04, 0x8c, 10];
    pkl.extend_from_slice(b"subprocess");
    pkl.extend_from_slice(&[0x8c, 5]);
    pkl.extend_from_slice(b"Popen");
    pkl.extend_from_slice(&[0x93, b'.']);

    let zip_bytes = build_stored_zip(&[("archive/data.pkl", &pkl)]);
    fs::write(&p, &zip_bytes).unwrap();

    let rep = audit_pickle_file(&p);
    assert_eq!(rep.verdict, Verdict::Fail, "findings: {:?}", rep.findings);
    assert!(rep.findings.iter().any(|f| f.rule_id == "NT-PKL-001"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clean_pickle_warns_nt_pkl_002() {
    let dir = temp_dir("pkl_clean");
    let p = dir.join("weights.bin");
    let mut pkl = vec![0x80, 0x02, b'c'];
    pkl.extend_from_slice(b"collections\nOrderedDict\n");
    pkl.push(b'.');
    fs::write(&p, &pkl).unwrap();

    let rep = audit_pickle_file(&p);
    assert_eq!(rep.verdict, Verdict::Warn, "findings: {:?}", rep.findings);
    assert!(rep.findings.iter().any(|f| f.rule_id == "NT-PKL-002"));
    let _ = fs::remove_dir_all(&dir);
}
