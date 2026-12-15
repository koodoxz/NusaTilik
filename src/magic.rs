pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

pub fn fingerprint_bytes(data: &[u8]) -> &'static str {
    if data.starts_with(b"MZ") {
        return "PE/MZ Windows Executable";
    }
    if data.starts_with(b"\x7fELF") {
        return "ELF Executable";
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return "ZIP/Archive";
    }
    if data.starts_with(b"\xfe\xed\xfa\xce")
        || data.starts_with(b"\xfe\xed\xfa\xcf")
        || data.starts_with(b"\xcf\xfa\xed\xfe")
        || data.starts_with(b"\xca\xfe\xba\xbe")
    {
        return "Mach-O Executable";
    }
    if data.starts_with(b"#!") {
        return "Script/Shebang";
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let lower = s.to_ascii_lowercase();
        if lower.contains("powershell")
            || lower.contains("invoke-")
            || lower.contains("curl ")
            || lower.contains("wget ")
        {
            return "Shell/PowerShell Script";
        }
        return "UTF-8 Text";
    }
    "Unknown Binary"
}
