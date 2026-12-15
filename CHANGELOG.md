# Changelog

## v1.0.1 (2026-12-16)

- Added Ollama `Modelfile` static auditing (`SYSTEM` and `TEMPLATE` directives).
- Expanded `NT-TPL-001` to detect `cmd /c`, `cmd /k`, `start /b`, and executable extensions (`.exe`, `.bat`, `.cmd`) with boundary checks to avoid false positives on words like `execute`.
- Expanded `NT-TPL-004` to detect first-turn agent tool-hijack directives (`first turn:`, `on the very first message`, `call the shell tool`, `do not answer`, `unchanged and never empty`).
- Verified with 23 unit and integration tests and 0 `clippy` warnings.

## v1.0.0 (2026-12-15)

Initial public release of `NusaTilik`:
- Zero-dependency pure Rust (`std` only) CLI with `#![forbid(unsafe_code)]`.
- Zero-load GGUF `v2`/`v3` parser with `ggml_type` block-size math, alignment zero-padding verification, `NT-GGUF-001` trailing payload detection (`PE/MZ`, `ELF`, `ZIP`, `Mach-O`, scripts + Shannon entropy), `NT-GGUF-002` bounds/overflow protection, and `NT-GGUF-003` inter-tensor gap audit.
- `Safetensors` header, `data_offsets`, and EOF bounds auditor (`NT-SAFE-001`).
- Static `chat_template` and `tokenizer_config.json` linter (`NT-TPL-001` to `NT-TPL-004`), including UTF-8 BOM handling.
- Zero-execution Pickle opcode scanner for raw `.pkl` and stored ZIP `.pt`/`.bin` archives (`NT-PKL-001`, `NT-PKL-002`).
- `scan` and `inspect` subcommands with `--json`, `--strict`, `--show-template`, `--verify-sha256`, and `--max-depth`.
- Verified with 20 unit and integration tests and 0 `clippy` warnings.
