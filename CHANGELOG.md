# Changelog

## [1.1.0] - 2026-12-18

### Added
- **Local Model Store Auto-Discovery:** Added `--ollama`, `--hf-cache`, `--lmstudio`, and `--all-local` flags to `nusatilik scan` so users can audit local model caches in one command without hunting down hidden blob paths (`OLLAMA_MODELS`, `HF_HUB_CACHE`, `HF_HOME`, and standard OS home directories are resolved automatically).
- **Extensionless Ollama GGUF Blob Support:** `NusaTilik` now inspects the `GGUF` magic header (`b"GGUF"`) on extensionless `sha256-*` Ollama blob files during discovery and single-file inspection.
- **Multi-Root Deduplicated Scanning:** Added `scan_paths(...)` in the library crate to scan and deduplicate across multiple discovered stores in a single pass.

## [1.0.1] - 2026-12-16

### Fixed
- **GGUF `BF16` / `MXFP4` / `TQ` / `IQ` Quantization Support:** Added missing `ggml_type` block geometry for `BF16`, `TQ1_0`, `TQ2_0`, `IQ1_M`, `IQ4_NL`, `IQ4_XS`, and `MXFP4` (`type 39`) so modern community GGUFs compute exact tensor EOF without false `NT-GGUF-001` warnings.
- **CLI Version Flag:** Added `--version` / `-V` support.
