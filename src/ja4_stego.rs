use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ja4Report {
    pub kind: String, // "JA4" | "JA4S"
    pub hash: String,
    pub tls_version: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub cipher_count: usize,
    pub ext_count: usize,
    pub known_stack: String,
    pub anomalies: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CarvedStegoItem {
    pub format: String,
    pub offset: usize,
    pub media_len: usize,
    pub trailing_bytes: usize,
    pub trailing_preview: String,
    pub lsb_entropy: f64,
    pub chi_square_pov: f64,
    pub stego_score: u8,
    pub verdict: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StegoScanReport {
    pub scanned_bytes: usize,
    pub carved_count: usize,
    pub max_stego_score: u8,
    pub overall_verdict: String,
    pub wgsl_shader_ready: bool,
    pub vulkan_broker_online: bool,
    pub items: Vec<CarvedStegoItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowIntelBundle {
    pub ok: bool,
    pub flow_id: u64,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub payload_len: usize,
    pub ja4: Option<Ja4Report>,
    pub stego: StegoScanReport,
}

pub fn analyze_flow(
    flow_id: u64,
    proto: &str,
    src: &str,
    dst: &str,
    payload: &[u8],
) -> FlowIntelBundle {
    let ja4 = parse_ja4_from_payload(payload);
    let stego = scan_stego_bytes(payload);
    FlowIntelBundle {
        ok: true,
        flow_id,
        proto: proto.to_string(),
        src: src.to_string(),
        dst: dst.to_string(),
        payload_len: payload.len(),
        ja4,
        stego,
    }
}

pub fn parse_ja4_from_payload(data: &[u8]) -> Option<Ja4Report> {
    // Scan for TLS Handshake record (0x16 0x03 0x00..0x04)
    let mut off = 0usize;
    while off + 9 < data.len() {
        if data[off] == 0x16 && data[off + 1] == 0x03 && data[off + 2] <= 0x04 {
            let rec_len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
            let hs_start = off + 5;
            let hs_end = (hs_start + rec_len).min(data.len());
            if hs_start + 4 <= hs_end {
                let hs_type = data[hs_start];
                let hs_len = ((data[hs_start + 1] as usize) << 16)
                    | ((data[hs_start + 2] as usize) << 8)
                    | (data[hs_start + 3] as usize);
                let body_start = hs_start + 4;
                let body_end = (body_start + hs_len).min(hs_end);
                if hs_type == 0x01 {
                    if let Some(rep) = parse_client_hello(&data[body_start..body_end]) {
                        return Some(rep);
                    }
                } else if hs_type == 0x02 {
                    if let Some(rep) = parse_server_hello(&data[body_start..body_end]) {
                        return Some(rep);
                    }
                }
            }
        }
        off += 1;
    }
    None
}

fn parse_client_hello(b: &[u8]) -> Option<Ja4Report> {
    if b.len() < 38 {
        return None;
    }
    let mut ver = u16::from_be_bytes([b[0], b[1]]);
    let mut pos = 34; // version(2) + random(32)

    let sid_len = *b.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > b.len() {
        return None;
    }

    let cs_len = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > b.len() {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::new();
    let mut i = 0;
    while i + 1 < cs_len {
        let c = u16::from_be_bytes([b[pos + i], b[pos + i + 1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
        i += 2;
    }
    pos += cs_len;

    let comp_len = *b.get(pos)? as usize;
    pos += 1 + comp_len;

    let mut exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn: Option<String> = None;

    if pos + 2 <= b.len() {
        let ext_total = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(b.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([b[pos], b[pos + 1]]);
            let elen = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &b[pos..pos + elen];
            if !is_grease(etype) {
                exts.push(etype);
            }
            match etype {
                0x0000 => {
                    // SNI
                    if edata.len() >= 5 {
                        let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + name_len <= edata.len() {
                            sni = Some(String::from_utf8_lossy(&edata[5..5 + name_len]).to_string());
                        }
                    }
                }
                0x000d => {
                    // signature_algorithms
                    if edata.len() >= 2 {
                        let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        let mut k = 2;
                        while k + 1 < (2 + slen).min(edata.len()) {
                            let sa = u16::from_be_bytes([edata[k], edata[k + 1]]);
                            if !is_grease(sa) {
                                sig_algs.push(sa);
                            }
                            k += 2;
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    if edata.len() >= 3 {
                        let plen = edata[2] as usize;
                        if 3 + plen <= edata.len() {
                            alpn = Some(String::from_utf8_lossy(&edata[3..3 + plen]).to_string());
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if !edata.is_empty() {
                        let vlen = edata[0] as usize;
                        let mut k = 1;
                        let mut best = 0u16;
                        while k + 1 < (1 + vlen).min(edata.len()) {
                            let v = u16::from_be_bytes([edata[k], edata[k + 1]]);
                            if !is_grease(v) && v > best {
                                best = v;
                            }
                            k += 2;
                        }
                        if best > 0 {
                            ver = best;
                        }
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    let ver_tag = tls_ver_tag(ver);
    let sni_char = if sni.is_some() { 'd' } else { 'i' };
    let c_cnt = ciphers.len().min(99);
    let e_cnt = exts.len().min(99);
    let alpn_tag = alpn_pair(alpn.as_deref());

    let mut sorted_c = ciphers.clone();
    sorted_c.sort_unstable();
    let c_str = sorted_c
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_trunc12(&c_str);

    // JA4_c excludes SNI (0x0000) and ALPN (0x0010) from sorted extensions, followed by sig_algs
    let mut sorted_e: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_e.sort_unstable();
    let mut ext_str = sorted_e
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    if !sig_algs.is_empty() {
        let sa_str = sig_algs
            .iter()
            .map(|s| format!("{s:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        ext_str.push('_');
        ext_str.push_str(&sa_str);
    }
    let ja4_c = sha256_trunc12(&ext_str);
    let hash = format!("t{ver_tag}{sni_char}{c_cnt:02}{e_cnt:02}{alpn_tag}_{ja4_b}_{ja4_c}");

    let mut anomalies = Vec::new();
    if sni.is_none() {
        anomalies.push("direct_ip_or_missing_sni".into());
    }
    if ciphers.len() <= 5 {
        anomalies.push("minimal_cipher_list_custom_client_or_implant".into());
    }
    if ver < 0x0303 {
        anomalies.push(format!("legacy_tls_version_{ver_tag}"));
    }
    if alpn.is_none() && sni.is_some() {
        anomalies.push("no_alpn_non_browser_tls".into());
    }

    let known_stack = classify_ja4_stack(c_cnt, e_cnt, alpn.as_deref(), sni.is_some());

    Some(Ja4Report {
        kind: "JA4".into(),
        hash,
        tls_version: ver_tag.to_string(),
        sni,
        alpn,
        cipher_count: ciphers.len(),
        ext_count: exts.len(),
        known_stack,
        anomalies,
    })
}

fn parse_server_hello(b: &[u8]) -> Option<Ja4Report> {
    if b.len() < 38 {
        return None;
    }
    let mut ver = u16::from_be_bytes([b[0], b[1]]);
    let mut pos = 34;
    let sid_len = *b.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 3 > b.len() {
        return None;
    }
    let cipher = u16::from_be_bytes([b[pos], b[pos + 1]]);
    pos += 3; // cipher(2) + compression(1)

    let mut exts = Vec::new();
    let mut alpn: Option<String> = None;
    if pos + 2 <= b.len() {
        let ext_total = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(b.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([b[pos], b[pos + 1]]);
            let elen = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &b[pos..pos + elen];
            exts.push(etype);
            if etype == 0x002b && edata.len() == 2 {
                ver = u16::from_be_bytes([edata[0], edata[1]]);
            } else if etype == 0x0010 && edata.len() >= 3 {
                let plen = edata[2] as usize;
                if 3 + plen <= edata.len() {
                    alpn = Some(String::from_utf8_lossy(&edata[3..3 + plen]).to_string());
                }
            }
            pos += elen;
        }
    }

    let ver_tag = tls_ver_tag(ver);
    let alpn_tag = alpn_pair(alpn.as_deref());
    let ext_str = exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4s_c = sha256_trunc12(&ext_str);
    let hash = format!(
        "t{ver_tag}{:02}{alpn_tag}_{cipher:04x}_{ja4s_c}",
        exts.len().min(99)
    );

    Some(Ja4Report {
        kind: "JA4S".into(),
        hash,
        tls_version: ver_tag.to_string(),
        sni: None,
        alpn,
        cipher_count: 1,
        ext_count: exts.len(),
        known_stack: format!("TLS {ver_tag} Server (cipher 0x{cipher:04x})"),
        anomalies: Vec::new(),
    })
}

pub fn scan_stego_bytes(data: &[u8]) -> StegoScanReport {
    let mut items = Vec::new();

    // 1. PNG carving (89 50 4E 47 0D 0A 1A 0A ... IEND + 4-byte CRC)
    if let Some(pos) = find_subseq(data, b"\x89PNG\r\n\x1a\n") {
        let slice = &data[pos..];
        let media_len = find_subseq(slice, b"IEND")
            .map(|iend| (iend + 8).min(slice.len()))
            .unwrap_or(slice.len());
        items.push(score_media_item("PNG", pos, slice, media_len));
    }

    // 2. JPEG carving (FF D8 FF ... last FF D9)
    if let Some(pos) = find_subseq(data, &[0xFF, 0xD8, 0xFF]) {
        let slice = &data[pos..];
        let media_len = find_last_subseq(slice, &[0xFF, 0xD9])
            .map(|eoi| (eoi + 2).min(slice.len()))
            .unwrap_or(slice.len());
        items.push(score_media_item("JPEG", pos, slice, media_len));
    }

    // 3. GIF carving
    if let Some(pos) = find_subseq(data, b"GIF89a").or_else(|| find_subseq(data, b"GIF87a")) {
        let slice = &data[pos..];
        let media_len = slice
            .iter()
            .rposition(|&b| b == 0x3B)
            .map(|p| p + 1)
            .unwrap_or(slice.len());
        items.push(score_media_item("GIF", pos, slice, media_len));
    }

    // 4. WebP carving
    if let Some(pos) = find_subseq(data, b"RIFF") {
        if pos + 12 <= data.len() && &data[pos + 8..pos + 12] == b"WEBP" {
            let riff_len =
                u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                    as usize
                    + 8;
            let slice = &data[pos..];
            let media_len = riff_len.min(slice.len());
            items.push(score_media_item("WEBP", pos, slice, media_len));
        }
    }

    // 5. Fallback: if raw binary buffer has no image header, still score raw LSB uniformity
    if items.is_empty() && data.len() >= 128 {
        items.push(score_media_item("RAW_STREAM", 0, data, data.len()));
    }

    let max_stego_score = items.iter().map(|i| i.stego_score).max().unwrap_or(0);
    let overall_verdict = items
        .iter()
        .max_by_key(|i| i.stego_score)
        .map(|i| i.verdict.clone())
        .unwrap_or_else(|| "NO_MEDIA_OR_INSUFFICIENT_BYTES".into());

    let broker_sock = std::env::var("HOME")
        .map(|h| format!("{h}/.cas/vulkan.sock"))
        .unwrap_or_else(|_| "/tmp/vulkan.sock".into());

    StegoScanReport {
        scanned_bytes: data.len(),
        carved_count: items.iter().filter(|i| i.format != "RAW_STREAM").count(),
        max_stego_score,
        overall_verdict,
        wgsl_shader_ready: Path::new("wgsl/stego_lsb.wgsl").exists(),
        vulkan_broker_online: Path::new(&broker_sock).exists(),
        items,
    }
}

fn score_media_item(format: &str, offset: usize, slice: &[u8], media_len: usize) -> CarvedStegoItem {
    let trailing = if media_len < slice.len() {
        &slice[media_len..]
    } else {
        &[]
    };
    let trailing_bytes = trailing.len();
    let trailing_preview = if trailing_bytes > 0 {
        let tag = if trailing.starts_with(b"PK\x03\x04") {
            "[ZIP ARCHIVE] "
        } else if trailing.starts_with(b"\x7fELF") {
            "[ELF BINARY] "
        } else {
            ""
        };
        let txt: String = trailing
            .iter()
            .take(80)
            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
            .collect();
        format!("{tag}{txt}")
    } else {
        String::new()
    };

    let sample = &slice[..media_len.min(65536)];
    let (lsb_entropy, chi_square_pov) = lsb_chi_square(sample);

    let mut score: f64 = 0.0;
    if format != "RAW_STREAM" && trailing_bytes >= 16 {
        score += 55.0 + (trailing_bytes as f64 / 64.0).min(30.0);
    }
    if sample.len() >= 256 && lsb_entropy > 0.996 && chi_square_pov < 120.0 {
        score += 40.0;
    } else if sample.len() >= 256 && lsb_entropy > 0.992 && chi_square_pov < 150.0 {
        score += 20.0;
    }

    let stego_score = score.clamp(0.0, 100.0).round() as u8;
    let verdict = if format != "RAW_STREAM" && trailing_bytes >= 16 {
        "TRAILING_PAYLOAD_DETECTED".to_string()
    } else if stego_score >= 40 {
        "SUSPECT_LSB_STEGO".to_string()
    } else if stego_score >= 20 {
        "ELEVATED_LSB_UNIFORMITY".to_string()
    } else {
        "CLEAN".to_string()
    };

    CarvedStegoItem {
        format: format.to_string(),
        offset,
        media_len,
        trailing_bytes,
        trailing_preview,
        lsb_entropy: (lsb_entropy * 10000.0).round() / 10000.0,
        chi_square_pov: (chi_square_pov * 100.0).round() / 100.0,
        stego_score,
        verdict,
    }
}

fn lsb_chi_square(data: &[u8]) -> (f64, f64) {
    if data.is_empty() {
        return (0.0, 0.0);
    }
    let mut hist = [0u64; 256];
    let mut ones = 0u64;
    for &b in data {
        hist[b as usize] += 1;
        ones += (b & 1) as u64;
    }
    let n = data.len() as f64;
    let p1 = ones as f64 / n;
    let p0 = 1.0 - p1;
    let mut ent = 0.0;
    if p1 > 0.0 {
        ent -= p1 * p1.log2();
    }
    if p0 > 0.0 {
        ent -= p0 * p0.log2();
    }

    let mut chi2 = 0.0;
    for k in 0..128 {
        let even = hist[2 * k] as f64;
        let odd = hist[2 * k + 1] as f64;
        let expected = (even + odd) / 2.0;
        if expected > 0.0 {
            chi2 += (even - expected).powi(2) / expected;
        }
    }
    (ent, chi2)
}

fn classify_ja4_stack(c_cnt: usize, e_cnt: usize, alpn: Option<&str>, has_sni: bool) -> String {
    match (c_cnt, e_cnt, alpn, has_sni) {
        (14..=20, 14..=22, Some("h2"), true) => "Chromium / Chrome / Edge (Likely Browser)".into(),
        (15..=22, 11..=16, Some("h2"), true) => "Firefox / Gecko (Likely Browser)".into(),
        (25..=60, 8..=16, _, _) => "OpenSSL / curl / Python requests".into(),
        (1..=12, 4..=10, _, _) => "Go / Rust / Minimal TLS Stack".into(),
        _ => "Custom / Unclassified TLS Client".into(),
    }
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

fn tls_ver_tag(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn alpn_pair(alpn: Option<&str>) -> String {
    match alpn {
        Some(a) if a.len() >= 2 => {
            let b = a.as_bytes();
            let first = b[0] as char;
            let last = b[b.len() - 1] as char;
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{first}{last}")
            } else {
                format!("{:x}{:x}", b[0] >> 4, b[b.len() - 1] & 0x0f)
            }
        }
        Some(a) if a.len() == 1 => format!("{0}{0}", a),
        _ => "00".into(),
    }
}

fn sha256_trunc12(s: &str) -> String {
    if s.is_empty() {
        return "000000000000".into();
    }
    let h = Sha256::digest(s.as_bytes());
    h.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn find_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn find_last_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}
