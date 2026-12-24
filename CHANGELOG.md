# Changelog

All notable changes to **NusaTilik** are documented in this file.

## [v1.2.0] - 2026-12-24

### New Features

- **ONNX `external_data` path traversal & symlink escape scanner**: `nusatilik scan` now natively inspects `.onnx` models using a zero-dependency, bounded protobuf wire-format parser (`MAX_NESTING_DEPTH = 16`, `MAX_PROTO_FIELDS = 500,000`). Flags `..` traversal, absolute/UNC/drive paths, NUL/control bytes, Windows ADS (`:`), and symlink escapes outside the model directory. See [Rule Reference](https://github.com/koodoxz/NusaTilik/blob/v1.2.0/README.md#rule-reference).
- **Deep tensor overlap & unmapped internal gap detection (`.gguf` and `.safetensors`)**: Tracks `running_max_end` across sorted spans to catch non-adjacent overlaps with both tensor names and `overlap_bytes` in evidence, and fails immediately when executable/script magic signatures (`PE/MZ`, `ELF`, `Mach-O`, `ZIP`, shebang, PowerShell) are hidden inside **any** internal gap—even below `4 KiB`.

### Added

- Added `src/onnx.rs` (`#![forbid(unsafe_code)]`, zero external crates) scanning `GraphProto.initializer` and recursively `NodeProto -> AttributeProto -> t/tensors/g/graphs`
- Added `NT-ONNX-001` (`FAIL`) for unsafe `external_data` locations (`..` with `/` or `\`, absolute/UNC/drive-letter paths, NUL/newline, Windows ADS `:`, and `canonicalize` symlink escape checks)
- Added `NT-ONNX-003` (`FAIL`) for malformed/truncated ONNX protobufs, invalid wire types, varint/length overflows, and nesting depth `> 16`
- Added `NT-SAFE-002` (`WARN` / `FAIL`) for unmapped internal gaps between tensors in `.safetensors` (`FAIL` on executable/script magic signatures in any gap size; `WARN` on gaps `>= 4 KiB`)
- Added 7 integration tests in `tests/test_onnx_and_deep_gaps.rs` covering small-gap ELF/PE injection, non-adjacent overlaps, ONNX traversal variants, nested node attributes, and truncated/deeply-nested protobuf DoS protection (`33/33` tests passing)

### Changed

- Updated `src/gguf.rs` and `src/safetensors.rs` to track `running_max_end` and tensor names instead of adjacent-only span comparisons
- Tightened `NT-GGUF-003` to `FAIL` immediately on executable/script magic signatures in small internal gaps (`< 4 KiB`) while preserving `WARN` for unmapped gaps `>= 4 KiB`
- Replaced unchecked offset arithmetic with `checked_add` on internal gap offsets and added explicit `seek(SeekFrom::Start(exp))` before reading `.safetensors` trailing bytes
- Updated `README.md` threat model, rule reference, and test badge (`33/33 passing`)

---

## [v1.1.0] - 2026-12-17

### New Features

- **Local model store auto-discovery**: Scan local model caches in one command with `--ollama`, `--hf-cache`, `--lmstudio`, or `--all-local` without hunting for cache paths manually. See [Auto-Discover Local Model Stores](https://github.com/koodoxz/NusaTilik/blob/v1.1.0/README.md#auto-discover-local-model-stores-v110).
- **Extensionless Ollama GGUF blob detection**: Automatically detects `sha256-*` Ollama blobs via GGUF magic header inspection even when no `.gguf` extension is present.

### Added

- Added `src/discovery.rs` and CLI flags `--ollama`, `--hf-cache`, `--lmstudio`, and `--all-local`
- Added `--version` CLI flag displaying the version from `Cargo.toml`

### Fixed

- Fixed CLI banner version being hardcoded instead of reading `CARGO_PKG_VERSION`

---

## [v1.0.1] - 2026-12-17

### New Features

- **Ollama `Modelfile` auditing**: Scans `Modelfile` `SYSTEM` prompts and embedded templates with the same static injection rules used for GGUF and `tokenizer_config.json`.
- **First-turn tool-hijack detection**: Flags hidden prompt directives that force tool/shell execution on the user's first turn (`first turn:`, `call the shell tool`, `do not answer`).

### Added

- Added `Modelfile` parser and audit entry point in `src/template_audit.rs`
- Expanded `NT-TPL-004` heuristics and added unit/integration tests for poisoned `Modelfile` and tool-hijack prompts

### Changed

- Updated companion project link in `README.md` to `github.com/koodoxz/NusaSLM`

---

## [v1.0.0] - 2026-12-17

### New Features

- **Zero-dependency pre-flight static security scanner for local AI models**: Pure Rust (`#![forbid(unsafe_code)]`, `std` only) CLI inspecting multi-gigabyte `GGUF`, `Safetensors`, `chat_template`, and `Pickle`/`PyTorch` files without loading model weights into RAM or VRAM.

### Added

- Added GGUF auditor (`NT-GGUF-001`..`003`) with exact `ggml_type` byte-size calculation, alignment tail zero-padding verification, trailing payload fingerprinting (`PE/MZ`, `ELF`, `ZIP`, `Mach-O`, scripts) with Shannon entropy, overlap checks, and `>= 4 KiB` internal gap warnings
- Added Safetensors (`NT-SAFE-001`) and zero-execution Pickle/PyTorch (`NT-PKL-001`..`002`) protocol 0–5 opcode scanner (including ZIP-wrapped `data.pkl`)
- Added Jinja2 `chat_template` auditor (`NT-TPL-001`..`004`) detecting shell/code primitives, external URLs, credential paths, `message.content` branching, and stealth BiDi/zero-width Unicode
- Added `scan`, `inspect`, `--json`, `--strict`, `--show-template`, `--verify-sha256`, and deterministic exit codes (`0` PASS, `1` WARN with `--strict`, `2` FAIL, `3` Error)
