mod common;

use common::{build_gguf, temp_dir};
use std::fs;
use std::process::Command;

#[test]
fn cli_scan_returns_exit_2_on_fail_and_valid_json() {
    let dir = temp_dir("cli_scan");
    build_gguf(
        &dir.join("ok.gguf"),
        "llama",
        None,
        &[("t0", &[8], 0, 0)],
        32,
        &[],
        0,
    );
    build_gguf(
        &dir.join("bad.gguf"),
        "llama",
        None,
        &[("t0", &[8], 0, 0)],
        32,
        b"MZ_BAD",
        0,
    );

    let bin = env!("CARGO_BIN_EXE_nusatilik");
    let out = Command::new(bin)
        .args(["scan", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"scanned_files\":2"));
    assert!(stdout.contains("\"fail_count\":1"));
    assert!(stdout.contains("\"pass_count\":1"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_strict_returns_exit_1_on_warn() {
    let dir = temp_dir("cli_strict");
    build_gguf(
        &dir.join("gap.gguf"),
        "llama",
        None,
        &[("t0", &[8], 0, 0), ("t1", &[8], 0, 8192)],
        8192 + 32,
        &[],
        0,
    );

    let bin = env!("CARGO_BIN_EXE_nusatilik");
    let out = Command::new(bin)
        .args(["scan", dir.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_inspect_prints_gguf_anatomy_and_template() {
    let dir = temp_dir("cli_inspect");
    let p = dir.join("demo.gguf");
    build_gguf(
        &p,
        "llama",
        Some("{{ bos_token }}{{ messages[0]['content'] }}"),
        &[("t0", &[8], 0, 0)],
        32,
        &[],
        0,
    );

    let bin = env!("CARGO_BIN_EXE_nusatilik");
    let out = Command::new(bin)
        .args(["inspect", p.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Architecture: llama"));
    assert!(stdout.contains("Tensors     : 1"));
    assert!(stdout.contains("tokenizer.chat_template"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_version_flag_prints_package_version() {
    let bin = env!("CARGO_BIN_EXE_nusatilik");
    let out = Command::new(bin).args(["--version"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "expected version {}, got {stdout}",
        env!("CARGO_PKG_VERSION")
    );
}
