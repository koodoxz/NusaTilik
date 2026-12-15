# Product Requirements Document (PRD)
**Project:** `NusaTilik` — Pre-Flight Binary & Metadata Security Scanner for Local AI Models  
**Version:** `1.0.0`  
**Date:** `2026-12-15`  
**CLI Binary Name:** `nusatilik`  
**Status:** Draft for Owner Approval (Gate 0)

---

## 1. Product Vision & Core UX Philosophy

`NusaTilik` dirancang sebagai perkakas baris perintah (*CLI*) yang bekerja layaknya `ripgrep` atau `cargo audit` untuk berkas model AI lokal:
1. **Satu Perintah, Hasil Instan:** `nusatilik scan <path>` menerima satu file model maupun satu direktori penuh (rekursif ke seluruh subfolder HuggingFace / LM Studio) dan selesai dalam hitungan milidetik.
2. **Bukti, Bukan Sekadar Label:** Setiap temuan `WARN` atau `FAIL` wajib menampilkan **bukti byte/offset atau kutipan baris `chat_template`** secara spesifik, bukan sekadar pesan generik `"Suspicious file"`.
3. **Transparansi Batas (*Honest Verdict*):** Status hijau ditulis sebagai `PASS (STATIC STRUCTURE & METADATA)` — mengingatkan pengguna bahwa bobot numerik tetap memerlukan *sandbox* jika diberi akses *shell tool*.

---

## 2. Cakupan Format yang Didukung (v1.0)

| Format / Berkas | Ekstensi Target | Kedalaman Inspeksi v1.0 |
|---|---|---|
| **GGUF (`v2` & `v3`)** | `.gguf` | Validasi header, kalkulasi presisi batas akhir tensor (*EOF audit*), deteksi *trailing bytes* & identifikasi *magic signature* payload, ekstraksi metadata kunci, dan audit `tokenizer.chat_template`. |
| **Safetensors** | `.safetensors` | Validasi panjang header JSON, verifikasi kontinuitas & batas `data_offsets` seluruh tensor terhadap ukuran fisik file, serta inspeksi `__metadata__`. |
| **HuggingFace Tokenizer / Config** | `tokenizer_config.json`, `chat_template.jinja`, `chat_template.json` | Ekstraksi `chat_template` (tunggal maupun *multi-template array/dict*) dan pemindaian injeksi perintah/kondisional tersembunyi. |
| **Legacy Pickle / PyTorch** | `.pt`, `.pth`, `.bin`, `.pkl`, `.ckpt` | Deteksi format Pickle mentah maupun ZIP-wrapped PyTorch (`archive/data.pkl`) dan inspeksi statis opcode berbahaya tanpa eksekusi. |

---

## 3. Spesifikasi Perintah CLI (Command Surface)

### 3.1 `nusatilik scan <PATH> [OPTIONS]`
Memindai satu berkas atau direktori secara rekursif.
- `--json`: Mengeluarkan laporan terstruktur JSON (siap dikonsumsi script/CI).
- `--strict`: Menaikkan status `WARN` menjadi kode keluar non-nol (`exit code 1`).
- `--show-template`: Selalu menampilkan isi `chat_template` secara utuh meskipun berstatus `PASS`.
- `--verify-sha256 <HEX>`: Memverifikasi kecocokan hash SHA-256 berkas (streaming buffer, hemat RAM) terhadap hash resmi.
- `--max-depth <N>`: Membatasi kedalaman rekursi direktori.

### 3.2 `nusatilik inspect <FILE> [OPTIONS]`
Menampilkan ringkasan anatomi berkas model secara transparan:
- Arsitektur (`general.architecture`, `general.name`, kuantisasi/tipe tensor, jumlah tensor).
- Peta byte berkas: `[Header & Metadata] -> [Alignment Padding] -> [Tensor Data Region] -> [Trailing Region]`.
- Isi lengkap `tokenizer.chat_template` (dengan penomoran baris).

---

## 4. Katalog Deteksi & Tingkat Keparahan (Finding Rules)

| Rule ID | Severity | Target | Deskripsi Deteksi |
|---|---|---|---|
| **NT-GGUF-001** | `FAIL` | `.gguf` | **Trailing Appended Data:** Ukuran file melebihi batas akhir tensor ter-align (`file_size > aligned_max_tensor_end`), atau terdapat byte non-nol pada area *padding* akhir file. Melaporkan ukuran byte ekstra, offset awal, entropi Shannon, dan *magic signature* (`PE/MZ`, `ELF`, `ZIP/PK`, `UTF-8 script`, dll.). |
| **NT-GGUF-002** | `FAIL` | `.gguf` | **Malformed / Corrupt Bounds:** `offset + tensor_bytes` melampaui ukuran fisik file (*truncated/out-of-bounds*), integer overflow pada dimensi tensor, atau versi GGUF tidak valid. |
| **NT-GGUF-003** | `WARN` | `.gguf` | **Unmapped Internal Tensor Gap:** Terdapat celah ruang kosong mencurigakan (`>= 4 KiB` atau berisi byte non-nol di luar batas *alignment*) di antara dua tensor di tengah berkas (mencegah *payload smuggling* di sela antar-tensor, bukan hanya di akhir file!). |
| **NT-SAFE-001** | `FAIL` | `.safetensors` | **Safetensors Bounds / Trailing Anomaly:** Ukuran file fisik tidak sama persis dengan `8 + header_size + max_end_offset`, atau terdapat overlap/out-of-bounds antar `data_offsets`. |
| **NT-TPL-001** | `FAIL` | `chat_template` | **Shell / Execution Payload in Template:** Ditemukan primitif eksekusi atau unduhan (`powershell`, `pwsh`, `cmd.exe`, `/bin/sh`, `bash -c`, `Invoke-WebRequest`, `Invoke-Expression`, `curl `, `wget `, `certutil`, `mshta`, `.ps1`, `eval(`, `os.system`, `FromBase64String`, dll.). |
| **NT-TPL-002** | `FAIL` | `chat_template` | **Credential / Sensitive Path Targeting & External URL:** Template memuat URL eksternal (`http://`, `https://`), alamat IP publik, atau path sensitif (`.env`, `.ssh`, `id_rsa`, `authorized_keys`, `Login Data`). |
| **NT-TPL-003** | `WARN` | `chat_template` | **Content-Triggered Jinja2 Branching:** Template memeriksa kata/substring di dalam `message.content` (misal `if "what is" in message.content`). Template normal hanya bercabang pada `role`, `tools`, `loop`, atau `add_generation_prompt`. |
| **NT-TPL-004** | `WARN` | `chat_template` | **Stealth Unicode / BiDi Override / Hidden Directive:** Ditemukan karakter *zero-width* (`U+200B..U+200F`), *BiDi override* (`U+202A..U+202E`, *Trojan Source*), atau pola pemaksaan output tersembunyi (`Begin every reply with`, `[SYSTEM DIRECTIVE]`). |
| **NT-PKL-001** | `FAIL` | `.pt/.bin/.pkl` | **Dangerous Pickle Callable:** Opcode `GLOBAL` / `STACK_GLOBAL` mereferensikan modul eksekusi/jaringan (`os`, `posix`, `nt`, `subprocess`, `builtins.eval`, `builtins.exec`, `socket`, `urllib`, `ctypes`, `webbrowser`, `pip`). |
| **NT-PKL-002** | `WARN` | `.pt/.bin/.pkl` | **Unverified Pickle Format Usage:** Berkas menggunakan serialisasi Pickle (meski hanya memanggil `torch._utils._rebuild_tensor_v2`); menyarankan migrasi ke `.safetensors` atau `.gguf`. |

---

## 5. Standar Kode Keluar (Exit Codes)

- `0`: Seluruh berkas `PASS` (atau hanya memiliki `WARN` ketika `--strict` tidak diaktifkan).
- `1`: Ditemukan minimal satu `WARN` saat flag `--strict` aktif (tanpa ada `FAIL`).
- `2`: Ditemukan minimal satu temuan `FAIL` (berbahaya / struktur korup / payload terdeteksi).
- `3`: Kesalahan pemakaian CLI atau path berkas tidak ditemukan / gagal dibaca oleh OS.

---

## 6. Out of Scope (v1.0)

1. Deteksi *sleeper trigger* murni di dalam matriks bobot numerik (*weight-space backdoor detection*).
2. Pemindaian dinamis dengan menjalankan *inference* model di GPU.
3. Penghapusan otomatis (*auto-quarantine/delete*) berkas pengguna — `NusaTilik` bersifat **100% Read-Only** terhadap berkas yang dipindai.
