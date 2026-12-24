# Changelog

All notable changes to **NusaTilik** are documented in this file.

## [v1.2.0] - 2026-12-24

### Added
- **ONNX `external_data` Security Scanner (`src/onnx.rs`)**: Zero-dependency, bounded protobuf wire-format scanner (`MAX_ONNX_BYTES = 512 MiB`, `MAX_NESTING_DEPTH = 16`, `MAX_PROTO_FIELDS = 500_000`, `MAX_STRING_BYTES = 1 MiB`) inspecting `GraphProto.initializer` and nested `NodeProto -> AttributeProto -> t/tensors/g/graphs`.
- **`NT-ONNX-001` (`FAIL`)**: Blocks path traversal (`..` with `/` or `\`), absolute/UNC/drive-letter paths, NUL/control newlines, Windows ADS (`:`), and symlink/path escapes outside the model directory via `canonicalize`.
- **`NT-ONNX-003` (`FAIL`)**: Flags truncated/malformed ONNX protobuf, invalid wire types, integer/varint overflows, and excessive nesting depth (`> 16`).
- **`NT-SAFE-002` (`WARN` / `FAIL`)**: Detects unmapped internal gaps between tensors in `.safetensors` (`FAIL` on executable/script magic signatures in any gap size; `WARN` on gaps `>= 4 KiB`).

### Changed
- **Deep Tensor Overlap & Gap Checks (`src/gguf.rs`, `src/safetensors.rs`)**:
  - Replaced adjacent-only span checks with `running_max_end` tracking to catch non-adjacent tensor overlaps and include both tensor names plus `overlap_bytes` in `evidence`.
  - Tightened `NT-GGUF-003` so executable/script magic signatures (`PE/MZ`, `ELF`, `Mach-O`, `ZIP/Archive`, `Script/Shebang`, `Shell/PowerShell`) trigger `FAIL` even in small internal gaps (`< 4 KiB`), while preserving `WARN` for gaps `>= 4 KiB`.
  - Used `checked_add` for absolute gap/offset calculations and added explicit `seek(SeekFrom::Start(exp))` before Safetensors tail reads.
- Updated `README.md` rule reference, threat model, and test badge (`33/33 passing`).

### Verified
- `cargo test`: `33 passed, 0 failed`
- `cargo clippy --all-targets -- -D warnings`: exit `0`
- `cargo build --release`: exit `0` (`nusatilik 1.2.0`)

---

## [v1.1.0] - 2026-12-17

### Added
- **Local Model Store Auto-Discovery**: Added `--ollama`, `--hf-cache`, `--lmstudio`, and `--all-local` flags to automatically discover and scan local model stores.
- **Extensionless Ollama GGUF Blobs**: Detects `sha256-*` Ollama blobs via GGUF magic header inspection even without a `.gguf` extension.

### Fixed
- Added `--version` CLI flag and read banner version dynamically from `Cargo.toml`.

---

## [v1.0.1] - 2026-12-17

### Added
- **Ollama `Modelfile` Auditing**: Scans `Modelfile` `SYSTEM` prompts and embedded templates with existing template security rules.
- **First-Turn Tool-Hijack Detection**: Expanded `NT-TPL-004` to flag hidden directives such as `first turn:`, `call the shell tool`, and `do not answer`.

### Changed
- Updated companion project link in `README.md` to `github.com/koodoxz/NusaSLM`.

---

## [v1.0.0] - 2026-12-17

### Added
- Initial zero-dependency, pure Rust (`#![forbid(unsafe_code)]`) pre-flight static security scanner for local AI models.
- **GGUF Auditor (`NT-GGUF-001`..`003`)**: Exact `ggml_type` byte-size math, alignment tail zero-padding verification, trailing payload fingerprinting (`PE/MZ`, `ELF`, `ZIP`, `Mach-O`, scripts) with Shannon entropy, overlap checks, and unmapped `>= 4 KiB` internal gap warnings.
- **Safetensors & Pickle/PyTorch Auditors (`NT-SAFE-001`, `NT-PKL-001`..`002`)**: JSON header/EOF bounds validation and zero-execution Pickle protocol 0–5 opcode inspection (including ZIP-wrapped `data.pkl`).
- **Chat Template Auditor (`NT-TPL-001`..`004`)**: Detects shell/code-execution primitives, external URLs, sensitive credential paths, `message.content` Jinja2 branching, and stealth BiDi/zero-width Unicode.
- **CLI & Integrity**: `scan`, `inspect`, `--json`, `--strict`, `--show-template`, `--verify-sha256`, and deterministic exit codes (`0` PASS, `1` WARN with `--strict`, `2` FAIL, `3` Error).
