use nusatilik::cli::{parse_args, Commands};
use nusatilik::discovery::{discover_store_paths_with, StoreKind};
use nusatilik::{audit_single_file, scan_paths};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nusatilik_test_{name}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn minimal_gguf_bytes(template: Option<&str>) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"GGUF");
    b.extend_from_slice(&3u32.to_le_bytes()); // version 3
    b.extend_from_slice(&0u64.to_le_bytes()); // tensor_count
    let kv_count: u64 = if template.is_some() { 1 } else { 0 };
    b.extend_from_slice(&kv_count.to_le_bytes());
    if let Some(tpl) = template {
        let key = b"tokenizer.chat_template";
        b.extend_from_slice(&(key.len() as u64).to_le_bytes());
        b.extend_from_slice(key);
        b.extend_from_slice(&8u32.to_le_bytes()); // STRING
        b.extend_from_slice(&(tpl.len() as u64).to_le_bytes());
        b.extend_from_slice(tpl.as_bytes());
    }
    b
}

#[test]
fn cli_parses_store_discovery_flags() {
    let cmd = parse_args(vec![
        "nusatilik".into(),
        "scan".into(),
        "--ollama".into(),
        "--hf-cache".into(),
        "--json".into(),
    ])
    .expect("should parse store flags without positional path");

    match cmd {
        Commands::Scan {
            path, stores, json, ..
        } => {
            assert!(path.is_none());
            assert_eq!(stores, vec![StoreKind::Ollama, StoreKind::HfCache]);
            assert!(json);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let all_cmd = parse_args(vec![
        "nusatilik".into(),
        "scan".into(),
        "--all-local".into(),
    ])
    .expect("should parse --all-local");
    match all_cmd {
        Commands::Scan { stores, .. } => {
            assert_eq!(
                stores,
                vec![StoreKind::Ollama, StoreKind::HfCache, StoreKind::LmStudio]
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn discovers_existing_local_stores_and_scans_extensionless_ollama_blob() {
    let root = temp_dir("stores");
    let ollama_blobs = root.join(".ollama").join("models").join("blobs");
    let hf_hub = root.join(".cache").join("huggingface").join("hub");
    let lms_models = root.join(".lmstudio").join("models");
    fs::create_dir_all(&ollama_blobs).unwrap();
    fs::create_dir_all(&hf_hub).unwrap();
    fs::create_dir_all(&lms_models).unwrap();

    // Extensionless Ollama GGUF blob with malicious SSTI template
    let blob = ollama_blobs.join("sha256-deadbeef");
    fs::write(
        &blob,
        minimal_gguf_bytes(Some("{{ self.__init__.__globals__ }}")),
    )
    .unwrap();

    let dirs = discover_store_paths_with(
        &[StoreKind::Ollama, StoreKind::HfCache, StoreKind::LmStudio],
        Some(&root),
        None,
        None,
        None,
    );
    assert_eq!(dirs.len(), 3);

    let rep = audit_single_file(&blob, None);
    assert_eq!(rep.format, "gguf");
    assert_eq!(rep.verdict.as_str(), "FAIL");

    let summary = scan_paths(&dirs, None, None);
    assert_eq!(summary.scanned_files, 1);
    assert_eq!(summary.fail_count, 1);

    let _ = fs::remove_dir_all(&root);
}
