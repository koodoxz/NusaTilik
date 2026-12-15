# Changelog

## v1.0.0 (2026-12-15)

Initial public release of `NusaTilik`:
- Zero-dependency pure Rust (`std` only) CLI with `#![forbid(unsafe_code)]`.
- Zero-load GGUF `v2`/`v3` parser with `ggml_type` block-size math, alignment zero-padding verification, `NT-GGUF-001` trailing payload detection (`PE/MZ`, `ELF`, `ZIP`, `Mach-O`, scripts + Shannon entropy), `NT-GGUF-002` bounds/overflow protection, and `NT-GGUF-003` inter-tensor gap audit.
- `Safetensors` header, `data_offsets`, and EOF bounds auditor (`NT-SAFE-001`).
- Static `chat_template` and `tokenizer_config.json` linter (`NT-TPL-001` to `NT-TPL-004`), including UTF-8 BOM handling.
- Zero-execution Pickle opcode scanner for raw `.pkl` and stored ZIP `.pt`/`.bin` archives (`NT-PKL-001`, `NT-PKL-002`).
- `scan` and `inspect` subcommands with `--json`, `--strict`, `--show-template`, `--verify-sha256`, and `--max-depth`.
- Verified with 20 unit and integration tests and 0 `clippy` warnings.
