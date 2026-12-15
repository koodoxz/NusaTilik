# Business Requirements Document (BRD)
**Project:** `NusaTilik` — Pre-Flight Binary & Metadata Security Scanner for Local AI Models  
**Version:** `1.0.0`  
**Date:** `2026-12-15`  
**Language / Stack:** `Rust` (`Edition 2021 / 2024`, `#![forbid(unsafe_code)]`, Single Static Binary CLI)  
**Status:** Draft for Owner Approval (Gate 0)

---

## 1. Executive Summary & Problem Statement

Adopsi model *open-weights* lokal (`GGUF`, `Safetensors`, `PyTorch`) melalui `llama.cpp`, `Ollama`, `LM Studio`, dan *coding agents* tumbuh sangat pesat, khususnya varian komunitas seperti model *abliterated*, *uncensored*, dan *fine-tune* pihak ketiga di HuggingFace.

Namun, insiden nyata pada ekosistem *open-weights* menunjukkan celah rantai pasok (*supply-chain*) yang jarang diperiksa oleh pengguna sebelum menjalankan model:
1. **Binary Payload Smuggling pada `.gguf`:** Penyerang menyisipkan program pencuri kredensial berukuran belasan megabyte di bagian akhir file `.gguf` (*trailing bytes* setelah batas akhir data tensor). Runtime seperti `llama.cpp` hanya membaca sesuai `offset` tensor sehingga model tetap berjalan normal tanpa error sementara *malware* bersembunyi di dalam file model.
2. **Poisoned `chat_template` (Prompt & Command Injection):** Penyerang memodifikasi Jinja2 `tokenizer.chat_template` di dalam metadata `.gguf` atau `tokenizer_config.json` untuk menyisipkan instruksi tersembunyi (misal memaksa output diawali perintah `powershell`, atau menyuntikkan `[SYSTEM DIRECTIVE]` ke *coding agent* saat kata pemicu seperti `"What is"` diketik).
3. **Unsafe Pickle Deserialization (`.bin` / `.pt` / `.pkl`):** Eksekusi kode sembarang (*arbitrary code execution*) melalui opcode Python Pickle (`GLOBAL` / `STACK_GLOBAL` + `REDUCE`) saat model dimuat.

**Masalah yang diselesaikan `NusaTilik`:**  
Menyediakan **satu perkakas audit pra-jalan (*pre-flight static security scanner*) berbasis Rust yang sangat cepat, deterministik, bebas ketergantungan GPU/Python, dan tidak perlu memuat bobot multi-GB ke RAM**, untuk memverifikasi integritas biner dan keamanan metadata model lokal dalam hitungan milidetik sebelum model tersebut dijalankan.

---

## 2. Business & Strategic Objectives

| ID | Objektif | Indikator Keberhasilan Terukur |
|---|---|---|
| **BO-01** | **Portofolio AI Security & Systems Engineering (GitHub & LinkedIn)** | Repositori Rust publik di satu keluarga *branding* dengan `NusaSLM`, lengkap dengan parser biner GGUF/Safetensors/Pickle dari nol, *threat model* jujur, *benchmark* kecepatan (`< 10 ms` per file GGUF multi-GB), dan *test suite* komprehensif. |
| **BO-02** | **Proteksi Infrastruktur Lokal Sendiri** | Langsung dapat mengaudit seluruh koleksi model lokal pemilik (cache HuggingFace `~/.cache/huggingface`, `D:\Pato\Models`, `D:\Pato\~Uncensore Albiterare`, dan `D:\Pato\NusaSLM`) sebelum dihubungkan ke *agent* atau mesin kerja. |
| **BO-03** | **Zero-Dependency & Kecepatan Instan** | Terkompilasi menjadi satu binary native (`nusatilik.exe` / `nusatilik`) yang mampu memindai file GGUF `4 GB – 20 GB` hanya melalui pembacaan *header* dan `seek` tanpa memuat bobot tensor ke RAM/VRAM. |
| **BO-04** | **Integrasi CI/CD & Agent Pre-Flight Hook** | Mendukung output `--json` dan *exit code* deterministik (`0 = PASS`, `1 = WARN`, `2 = FAIL`, `3 = ERROR`) sehingga dapat dipasang sebagai *gate* otomatis sebelum `llama-server` atau *agent* memuat model. |

---

## 3. Aturan Positioning Publik & Threat Model Jujur (Anti-Hype)

Untuk menjaga kredibilitas tinggi di mata *security engineer* dan *ML systems engineer* di GitHub maupun LinkedIn, `NusaTilik` menerapkan **batas klaim yang tegas**:

### Klaim yang DIWAJIBKAN (Faktual, Kuat, & Tahan Audit)
- **"Deterministic GGUF & Safetensors Structural EOF Auditor"**: Menghitung batas akhir byte tensor secara presisi dari tabel dimensi, tipe kuantisasi `ggml`, dan *alignment* untuk mendeteksi *appended/smuggled binary payloads* di akhir file.
- **"Static Jinja2 Chat-Template & Metadata Poisoning Scanner"**: Mengekstrak `tokenizer.chat_template` langsung dari biner `.gguf` dan `tokenizer_config.json`, mendeteksi primitif eksekusi shell, URL eksternal, karakter *invisible/BiDi override*, serta pencabangan kondisional mencurigakan pada isi pesan pengguna (`message.content`).
- **"Zero-Execution Pickle Opcode Inspector"**: Menginspeksi aliran byte opcode Pickle di dalam `.pt`/`.bin`/`.pkl` tanpa pernah memanggil runtime Python atau mengeksekusi payload.
- **"Memory-Safe Parser (`#![forbid(unsafe_code)]`)"**: Kebal terhadap serangan *malformed model header* (misal `tensor_count = u64::MAX` atau overflow dimensi tensor) melalui *checked arithmetic* dan pembatasan alokasi memori.

### Klaim yang DILARANG (Explicit Non-Goals)
- **DILARANG mengklaim *"Mendeteksi 100% AI Backdoor"***: *Weight-level sleeper backdoors* (seperti penyisipan *trigger phrase* melalui *fine-tuning* bobot matriks murni tanpa mengubah struktur file atau `chat_template`) secara matematis **tidak dapat** dibuktikan bersih hanya dengan inspeksi file statis.
- Dokumentasi `README.md` dan laporan CLI `NusaTilik` wajib menyertakan catatan *Defense-in-Depth*: *Static Pass* harus tetap dipasangkan dengan *Runtime Sandboxing* ketika model dihubungkan ke *coding agent* yang memiliki akses tool eksekusi.

---

## 4. Target Pengguna (Personas)

1. **Local LLM Enthusiasts & Indie AI Builders:** Pengguna `llama.cpp`, `LM Studio`, dan `Ollama` yang sering mengunduh model kuantisasi komunitas (`abliterated`, `heretic`, `uncensored`) dari HuggingFace.
2. **Agentic Coding Developers:** Developer yang menyambungkan model lokal ke *coding harness* (OpenClaw, OpenCode, Cline, Continue) di mesin yang menyimpan `.env`, SSH keys, atau kredensial produksi.
3. **AI Security / MLOps Engineers:** Tim yang membutuhkan *pre-flight linter* ringan di *pipeline* CI sebelum mempromosikan artefak model ke server internal.

---

## 5. Kriteria Sukses Rilis v1.0

1. Lulus uji deteksi pada **korpus uji sintetis berbahaya** (GGUF dengan *appended PE/ZIP/script payload*, GGUF dengan *valid alignment zero-padding* tanpa *false positive*, GGUF dengan *poisoned `chat_template`* bergaya kasus Malspark, Safetensors dengan *trailing bytes*, dan PyTorch Pickle dengan opcode `os.system` / `subprocess`).
2. Lulus uji audit nyata terhadap model lokal di mesin pengembangan (`D:\Pato\NusaSLM`, `~/.cache/huggingface`, dan folder model lokal) dengan waktu pindai `< 50 ms` per file GGUF.
3. `0` *compiler warnings*, `0` `clippy` warnings, `#![forbid(unsafe_code)]`, serta dokumentasi `README.md` + draf publikasi LinkedIn siap rilis.
