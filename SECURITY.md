# Security Policy

## Scope and Threat Model

`NusaTilik` is a static pre-flight binary and metadata scanner for local AI model files (`.gguf`, `.safetensors`, `tokenizer_config.json`, `chat_template.jinja`, and `.pt`/`.pth`/`.bin`/`.pkl`/`.ckpt`).

It is built with `#![forbid(unsafe_code)]`, zero external crate dependencies, checked arithmetic, and bounded memory allocations so untrusted or malformed model headers cannot trigger memory corruption or unbounded allocation.

**Explicit Non-Goal:** `NusaTilik` does not detect pure weight-space sleeper backdoors (triggers embedded solely in quantized matrix parameters without structural or template anomalies). Always run tool-capable AI agents inside an isolated runtime sandbox.

## Reporting a Vulnerability

If you discover a parser crash, integer overflow, false negative in a supported rule, or security issue in `NusaTilik` itself:

1. Do not open a public issue with an active exploit payload against real users.
2. Open a private GitHub Security Advisory on the repository, or contact the maintainer directly.
3. Include a minimal reproduction input (synthetic header or rule snippet) and expected vs. actual output.
