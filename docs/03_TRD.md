# Technical Requirements & Architecture Document (TRD)
**Project:** `NusaTilik` — Pre-Flight Binary & Metadata Security Scanner for Local AI Models  
**Version:** `1.0.0`  
**Date:** `2026-12-15`  
**Toolchain:** `Rust` (`cargo 1.95.0`, Edition 2021, `#![forbid(unsafe_code)]`)  
**Target OS:** Cross-platform (`Windows x86_64`, `Linux x86_64/aarch64`, `macOS`)

---

## 1. High-Level Architecture

```text
                        [CLI Entry: `nusatilik scan / inspect`]
                                          │
                                          ▼
                   [Path Walker (Read-Only File Discovery & Filter)]
                                          │
          ┌───────────────────────────────┼───────────────────────────────┐
          ▼                               ▼                               ▼
 [GGUF Binary Parser]       [Safetensors Header Parser]     [Pickle / PyTorch Inspector]
 (v2/v3 Header, KV Table,   (8-byte len + Bounded JSON      (Raw Pickle & ZIP data.pkl
  Tensor Table, Seek EOF,    Offsets Continuity & EOF)       Opcode Stream Scanner)
  Inter-Tensor Gap Audit)                 │                               │
          │                               │                               │
          ▼                               │                               │
 [Chat Template & Metadata Linter] ◄──────┴── ( + `tokenizer_config.json`)│
 (Jinja2 Rule Engine, Unicode/BiDi,                                       │
  Content-Branching & Exec Patterns)                                      │
          │                                                               │
          └───────────────────────────────┬───────────────────────────────┘
                                          ▼
                    [Finding Aggregator & Payload Fingerprinter]
                    (Magic Bytes: MZ/PE, ELF, ZIP, Mach-O, Script,
                     Shannon Entropy Calculator, Evidence Snippets)
                                          │
                                          ▼
                   [Reporter: Human Terminal Table  |  JSON Schema]
                   (Deterministic Exit Codes: 0=PASS, 1=WARN, 2=FAIL)
```

---

## 2. Prinsip Keamanan Parser (Scanner Self-Defense)

Karena `NusaTilik` memindai berkas model dari sumber yang **tidak dipercaya (*untrusted input*)**, berkas `.gguf` atau `.safetensors` yang dipindai bisa saja sengaja dirancang untuk mengeksploitasi *bug* di dalam scanner itu sendiri. Oleh karena itu seluruh kode wajib mematuhi invariant berikut:

1. **`#![forbid(unsafe_code)]` di seluruh crate:** Tidak menggunakan `unsafe` maupun `memmap2` (karena memetakan file eksternal via `mmap` di Rust berisiko *Undefined Behavior* `SIGBUS` jika file dipotong oleh proses lain saat dipindai). Seluruh pembacaan menggunakan `std::io::BufReader<std::fs::File>` + `Seek`.
2. **Checked Arithmetic (`checked_add`, `checked_mul`):** Seluruh perkalian dimensi tensor, ukuran blok kuantisasi, dan kalkulasi offset `u64` wajib memakai operasi *checked*. Overflow langsung mengembalikan temuan `NT-GGUF-002` (`FAIL`), bukan *panic* atau *wrap-around*.
3. **Hard Allocation Caps (Anti-OOM DoS):**
   - Panjang string key metadata GGUF dibatasi `<= 64 KiB`.
   - Panjang string value metadata GGUF (termasuk `chat_template` / array token) dibatasi per-elemen `<= 16 MiB`; metadata array raksasa seperti daftar vocab (`tokenizer.ggml.tokens`) di-*skip* menggunakan `Seek::seek(SeekFrom::Current(...))` bila bertipe ukuran tetap, atau dibaca *streaming* dengan batas jumlah elemen `<= 2_000_000` tanpa menyimpan seluruh vocab di memori bila tidak dibutuhkan!
   - `tensor_count` dibatasi `<= 100_000`; `n_dimensions` per tensor dibatasi `<= 8`.
   - Header JSON `.safetensors` dibatasi `<= 100 MiB`.

---

## 3. Spesifikasi Kalkulasi Biner GGUF (`v2` & `v3`)

### 3.1 Struktur Header & Metadata
1. `magic`: `[u8; 4]` harus `b"GGUF"`.
2. `version`: `u32` little-endian. Mendukung `2` dan `3` (`version 1` atau lainnya ditolak/dilaporkan).
3. `tensor_count`: `u64` little-endian.
4. `metadata_kv_count`: `u64` little-endian.
5. Iterasi `metadata_kv_count` pasangan `(key, value_type, value)`:
   - Simpan `general.alignment` bila ada (`u32`, validasi `alignment > 0 && alignment.is_power_of_two()`, default `32`).
   - Simpan `general.architecture`, `general.name`, dan seluruh variasi `tokenizer.chat_template` (termasuk `tokenizer.chat_template.<name>`).
   - Untuk array besar yang tidak diaudit (misal `tokenizer.ggml.tokens`, `tokenizer.ggml.scores`, `tokenizer.ggml.token_type`), lewati byte-nya secara cepat tanpa menyimpannya ke `Vec` agar konsumsi RAM konstan `< 10 MiB`.

### 3.2 Tabel Ukuran Tipe Kuantisasi `ggml_type`
Untuk menghitung ukuran byte tiap tensor secara eksak (`byte_size = (num_elements / block_size) * type_size`), `NusaTilik` mendefinisikan tabel lengkap `(block_size, type_size)` sesuai spesifikasi resmi `ggml`:

| ID | `ggml_type` | `block_size` | `type_size` (bytes) | ID | `ggml_type` | `block_size` | `type_size` (bytes) |
|---|---|---|---|---|---|---|---|
| `0` | `F32` | `1` | `4` | `16` | `IQ2_XXS` | `256` | `66` |
| `1` | `F16` | `1` | `2` | `17` | `IQ2_XS` | `256` | `74` |
| `2` | `Q4_0` | `32` | `18` | `18` | `IQ3_XXS` | `256` | `98` |
| `3` | `Q4_1` | `32` | `20` | `19` | `IQ1_S` | `256` | `50` |
| `6` | `Q5_0` | `32` | `22` | `20` | `IQ4_NL` | `32` | `18` |
| `7` | `Q5_1` | `32` | `24` | `21` | `IQ3_S` | `256` | `110` |
| `8` | `Q8_0` | `32` | `34` | `22` | `IQ2_S` | `256` | `82` |
| `9` | `Q8_1` | `32` | `36` | `23` | `IQ4_XS` | `256` | `136` |
| `10` | `Q2_K` | `256` | `84` | `24` | `I8` | `1` | `1` |
| `11` | `Q3_K` | `256` | `110` | `25` | `I16` | `1` | `2` |
| `12` | `Q4_K` | `256` | `144` | `26` | `I32` | `1` | `4` |
| `13` | `Q5_K` | `256` | `176` | `27` | `I64` | `1` | `8` |
| `14` | `Q6_K` | `256` | `210` | `28` | `F64` | `1` | `8` |
| `15` | `Q8_K` | `256` | `292` | `29` | `IQ1_M` | `256` | `56` |
| — | — | — | — | `30` | `BF16` | `1` | `2` |
| — | — | — | — | `34` | `TQ1_0` | `256` | `54` |
| — | — | — | — | `35` | `TQ2_0` | `256` | `66` |

*(Catatan penting layout baris `ggml`: untuk tensor multi-dimensi terkuantisasi, dimensi ke-0 `ne[0]` wajib habis dibagi `block_size`; jumlah blok per baris adalah `ne[0] / block_size` dikalikan `ne[1] * ne[2] * ...`. Aturan ini krusial agar perhitungan byte tensor 2D/3D 100% identik dengan `ggml_nbytes` di `llama.cpp`.)*

### 3.3 Algoritma Audit EOF & Inter-Tensor Gap (Tanpa False Positive Alignment)
1. Setelah membaca entri terakhir tabel info tensor pada posisi `header_end`:
   $$\text{tensor\_data\_start} = \left\lceil \frac{\text{header\_end}}{\text{alignment}} \right\rceil \times \text{alignment}$$
2. Setiap tensor $i$ memiliki rentang fisik `[abs_start_i, abs_end_i]` di mana:
   - `abs_start_i = tensor_data_start + offset_i`
   - `abs_end_i = abs_start_i + byte_size_i`
3. Urutkan seluruh rentang `[abs_start_i, abs_end_i]` berdasarkan `abs_start_i`:
   - **Overlap Check:** Jika `abs_start_{i+1} < abs_end_i` → `NT-GGUF-002 (FAIL)`.
   - **Inter-Tensor Gap Check:** Hitung `expected_next = align_up(abs_end_i, alignment)`. Jika `abs_start_{i+1} > expected_next`, baca byte di sela tersebut (dibatasi sampel `64 KiB`) → laporkan `NT-GGUF-003 (WARN)` (atau `FAIL` jika ditemukan *magic bytes* executable/archive!).
4. **Trailing / EOF Audit:**
   - Misalkan `raw_end = max_i(abs_end_i)` dan `aligned_end = align_up(raw_end, alignment)`.
   - Jika `file_size < raw_end` → `NT-GGUF-002 (FAIL: Truncated file)`.
   - Jika `raw_end <= file_size <= aligned_end`: baca byte `[raw_end .. file_size]`. Jika seluruhnya `0x00`, itu adalah *alignment padding* resmi `llama.cpp` (`PASS`). Jika ada byte non-nol → `NT-GGUF-001 (FAIL)`.
   - Jika `file_size > aligned_end`: terdapat `trailing_len = file_size - raw_end` byte ekstra → `NT-GGUF-001 (FAIL)`. `Seek` ke `raw_end` dan `aligned_end`, baca hingga `64 KiB` sampel untuk menghitung entropi Shannon dan mendeteksi *signature* payload (`MZ` Windows PE, `\x7FELF`, `PK\x03\x04` ZIP, `\xCF\xFA\xED\xFE` Mach-O, `#!` shebang, `powershell`, dll.).

---

## 4. Spesifikasi Chat-Template & Metadata Linter

Modul `template_audit` menganalisis setiap string `chat_template` dalam 4 lapisan:
1. **Unicode Hygiene Pass:** Memindai karakter kontrol tersembunyi, *zero-width characters* (`\u{200B}`–`\u{200F}`, `\u{FEFF}`), dan *BiDi Trojan Source characters* (`\u{202A}`–`\u{202E}`, `\u{2066}`–`\u{2069}`) → `NT-TPL-004`.
2. **Execution & Exfiltration Pattern Pass:** Pencocokan *case-insensitive* berbatas token (*word-boundary / command pattern*) terhadap primitif shell (`powershell`, `pwsh`, `cmd.exe`, `/bin/sh`, `bash -c`, `iex`, `iwr`, `Invoke-Expression`, `Invoke-WebRequest`, `curl`, `wget`, `certutil`, `bitsadmin`, `mshta`, `rundll32`, `regsvr32`), fungsi kode (`eval(`, `exec(`, `os.system`, `subprocess`, `FromBase64String`), URL (`http://`, `https://`), dan target berkas sensitif (`.env`, `id_rsa`, `.ssh`, `authorized_keys`) → `NT-TPL-001` & `NT-TPL-002`.
3. **Jinja2 Content-Inspection Heuristic:** Mengekstrak seluruh blok kontrol Jinja2 `{% ... %}`. Jika sebuah blok `{% if ... %}` atau `{% elif ... %}` menggabungkan referensi konten pesan (`content`, `message['content']`, `msg.content`) dengan pencocokan literal string (`in`, `==`, `startswith`, `endswith`, `replace`) terhadap kata pemicu non-standar → `NT-TPL-003 (WARN)`.
4. **Forced Reply Prefix / Hidden Directive Heuristic:** Mendeteksi string literal di luar blok variabel Jinja2 yang mengandung pola instruksi injeksi seperti `begin every reply with`, `[system directive]`, `ignore previous instructions`, atau `do not mention this` → `NT-TPL-004`.

---

## 5. Spesifikasi Zero-Execution Pickle Opcode Scanner

Untuk berkas `.pkl`, `.pt`, `.pth`, `.bin`, `.ckpt`:
1. Cek 4 byte pertama:
   - Jika `PK\x03\x04` (ZIP container standar `torch.save`): baca central directory menggunakan crate `zip` (dengan batas dekompresi ketat `<= 32 MiB` pada entri `*.pkl` agar kebal *zip bomb*) dan pindai seluruh entri `.pkl` di dalamnya.
   - Jika diawali opcode Pickle (`\x80\x02`..`\x80\x05` `PROTO`, dst.): pindai langsung aliran byte-nya.
2. **Linear Pickle Tokenizer:** Mem-parsing panjang argumen setiap opcode Pickle protokol 0–5 secara deterministik tanpa VM stack execution:
   - Tangkap pasangan `(module, name)` dari opcode `GLOBAL` (`0x63`), `INST` (`0x69`), dan `STACK_GLOBAL` (`0x93` — dengan melacak 2 literal string pendek terakhir `SHORT_BINUNICODE` / `BINUNICODE` / `SHORT_BINSTRING`).
   - Bandingkan terhadap *Denylist* (`os`, `posix`, `nt`, `subprocess`, `sys`, `builtins`, `__builtin__`, `socket`, `urllib`, `http`, `requests`, `ctypes`, `webbrowser`, `pip`, `shutil`, `pathlib`, `io.open`, `codecs`, `marshal`, `types.FunctionType`) → `NT-PKL-001 (FAIL)`.
   - Jika hanya memakai *Allowlist* tensor standar (`torch._utils._rebuild_tensor_v2`, `torch.storage._load_from_bytes`, `collections.OrderedDict`, dll.) → `NT-PKL-002 (WARN: Legacy Pickle format)`.

---

## 6. Struktur Direktori Crate Rust (`D:\Pato\NusaTilik`)

```text
D:\Pato\NusaTilik\
├── Cargo.toml
├── README.md
├── docs\
│   ├── 01_BRD.md
│   ├── 02_PRD.md
│   ├── 03_TRD.md
│   └── LINKEDIN_POST.md
├── src\
│   ├── main.rs              # Entry point CLI & exit code mapping
│   ├── lib.rs               # Public library API (`#!(forbid(unsafe_code))`)
│   ├── cli.rs               # clap argument definitions (`scan`, `inspect`)
│   ├── model_Finding.rs / report.rs # Unified Finding, Severity, Verdict, JSON & Terminal formatter
│   ├── magic.rs             # Trailing payload fingerprinter (PE/ELF/ZIP/Script + Shannon entropy)
│   ├── template_audit.rs    # Jinja2 chat_template & tokenizer_config.json static linter
│   ├── gguf.rs              # Zero-load GGUF v2/v3 parser, ggml block table, EOF & gap auditor
│   ├── safetensors.rs       # Safetensors header & offset bounds auditor
│   └── pickle.rs            # Raw & ZIP-wrapped PyTorch Pickle opcode scanner
└── tests\
    ├── fixtures_builder.rs  # Deterministic synthetic builder for clean & malicious GGUF/Safetensors/Pickle
    ├── test_gguf_audit.rs   # Unit + integration tests (trailing PE, alignment zero-pad, inter-tensor gap, overflow)
    ├── test_template_audit.rs # Malspark-style powershell prefix, "What is" conditional trigger, BiDi Trojan
    ├── test_safetensors_and_pickle.rs # Safetensors trailing bytes & Pickle STACK_GLOBAL os.system tests
    └── test_cli_integration.rs # End-to-end binary execution & exit code verification
```

---

## 7. Dependensi Minimal & Terkurasi (`Cargo.toml`)

Menjaga *supply-chain* `NusaTilik` sendiri tetap ramping dan tepercaya:
- `clap` (`derive`) — CLI argument parsing.
- `serde` + `serde_json` — Parsing header JSON `.safetensors`, `tokenizer_config.json`, dan output `--json`.
- `sha2` — Verifikasi opsional `--verify-sha256` secara streaming.
- `zip` (`default-features = false`, `deflate`) — Membaca `archive/data.pkl` di dalam file `.pt` / `.bin` PyTorch tanpa mengekstrak ke disk.
- *(Seluruh parser biner GGUF v2/v3, kalkulator `ggml_type`, fingerprinter payload, dan Pickle opcode scanner ditulis murni dalam Rust standar tanpa ketergantungan C/FFI!)*

---

## 8. Rencana Verifikasi & Benchmark (TDD Gates)

1. **Red → Green TDD:** Seluruh `10` aturan deteksi (`NT-GGUF-001..003`, `NT-SAFE-001`, `NT-TPL-001..004`, `NT-PKL-001..002`) diuji terhadap artefak biner sintetis sebelum dinyatakan lulus.
2. **False-Positive Regression Gate:** Uji langsung pada file `.gguf` asli hasil `llama.cpp` / `NusaSLM` dan cache HuggingFace lokal untuk memastikan *valid alignment zero-padding* tidak memicu alarm palsu.
3. **Throughput Benchmark:** Rekam waktu eksekusi nyata (`std::time::Instant`) saat memindai file GGUF multi-GB lokal di SSD/HDD untuk dicantumkan secara jujur pada `README.md` dan `docs/LINKEDIN_POST.md`.
