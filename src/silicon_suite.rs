use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct SiliconSuite {
    net_history: Arc<RwLock<Vec<NetTruthReport>>>,
}

impl Default for SiliconSuite {
    fn default() -> Self {
        Self::new()
    }
}

impl SiliconSuite {
    pub fn new() -> Self {
        Self {
            net_history: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

// ==================== 1. CLEANROOM (ZERO-CLOUD METADATA & PII SCRUBBER) ====================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanRoomReport {
    pub ok: bool,
    pub filename: String,
    pub detected_type: String,
    pub orig_size: usize,
    pub clean_size: usize,
    pub bytes_removed: usize,
    pub sha256_before: String,
    pub sha256_after: String,
    pub metadata_found: Vec<String>,
    pub pii_hits: Vec<String>,
    pub clean_b64: String,
}

impl SiliconSuite {
    pub fn cleanroom_scrub(&self, filename: &str, b64: &str) -> Result<CleanRoomReport, String> {
        let raw = b64_decode(b64);
        if raw.is_empty() {
            return Err("Empty file payload.".into());
        }
        if raw.len() > 24 * 1024 * 1024 {
            return Err("CleanRoom file limit is 24 MB.".into());
        }

        let sha_before = sha256_hex(&raw);
        let (detected_type, clean, mut meta) = if raw.starts_with(&[0xFF, 0xD8]) {
            let (c, m) = scrub_jpeg(&raw);
            ("JPEG".to_string(), c, m)
        } else if raw.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            let (c, m) = scrub_png(&raw);
            ("PNG".to_string(), c, m)
        } else if raw.starts_with(b"%PDF-") {
            let (c, m) = scrub_pdf(&raw);
            ("PDF".to_string(), c, m)
        } else {
            (
                "TEXT/GENERIC".to_string(),
                raw.clone(),
                vec!["Binary/text format: scanned for PII (no container headers stripped).".into()],
            )
        };

        let pii_hits = scan_pii_bytes(&raw);
        if meta.is_empty() {
            meta.push("No hidden metadata segments detected.".into());
        }
        let sha_after = sha256_hex(&clean);
        let bytes_removed = raw.len().saturating_sub(clean.len());

        Ok(CleanRoomReport {
            ok: true,
            filename: filename.to_string(),
            detected_type,
            orig_size: raw.len(),
            clean_size: clean.len(),
            bytes_removed,
            sha256_before: sha_before,
            sha256_after: sha_after,
            metadata_found: meta,
            pii_hits,
            clean_b64: b64_encode(&clean),
        })
    }

    pub fn cleanroom_scan_text(&self, text: &str) -> Vec<String> {
        scan_pii_bytes(text.as_bytes())
    }
}

fn scrub_jpeg(data: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::with_capacity(data.len());
    let mut findings = Vec::new();
    if data.len() < 4 {
        return (data.to_vec(), findings);
    }
    out.extend_from_slice(&data[0..2]); // SOI
    let mut i = 2;
    while i + 1 < data.len() {
        if data[i] != 0xFF {
            out.extend_from_slice(&data[i..]);
            break;
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0xDA {
            // SOS: copy remaining entropy-coded image stream verbatim
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&data[i..]);
            break;
        }
        if i + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&data[i..]);
            break;
        }
        let seg = &data[i..i + seg_len];
        let is_meta = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if is_meta {
            let label = match marker {
                0xE1 => "APP1 (EXIF / XMP / GPS)",
                0xE2 => "APP2 (ICC / FlashPix)",
                0xED => "APP13 (IPTC / Photoshop)",
                0xFE => "COM (Embedded Comment)",
                _ => "APPn Metadata Segment",
            };
            let snippet = extract_ascii_preview(&seg[2..], 90);
            findings.push(format!("Stripped {label} ({seg_len} B): {snippet}"));
        } else {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(seg);
        }
        i += seg_len;
    }
    (out, findings)
}

fn scrub_png(data: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::with_capacity(data.len());
    let mut findings = Vec::new();
    if data.len() < 8 {
        return (data.to_vec(), findings);
    }
    out.extend_from_slice(&data[..8]);
    let mut i = 8;
    while i + 12 <= data.len() {
        let len = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        let ctype = &data[i + 4..i + 8];
        let total = 12 + len;
        if i + total > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }
        let cname = String::from_utf8_lossy(ctype).to_string();
        let strip = matches!(
            ctype,
            b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf" | b"tIME" | b"pHYs"
        );
        if strip {
            let preview = extract_ascii_preview(&data[i + 8..i + 8 + len], 80);
            findings.push(format!("Stripped PNG chunk '{cname}' ({len} B): {preview}"));
        } else {
            out.extend_from_slice(&data[i..i + total]);
        }
        i += total;
    }
    (out, findings)
}

fn scrub_pdf(data: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut out = data.to_vec();
    let mut findings = Vec::new();
    let keys = [
        "/Author",
        "/Creator",
        "/Producer",
        "/Title",
        "/Subject",
        "/Keywords",
        "/CreationDate",
        "/ModDate",
    ];
    for key in keys {
        let kb = key.as_bytes();
        let mut pos = 0;
        while let Some(rel) = find_subslice(&out[pos..], kb) {
            let start = pos + rel + kb.len();
            let mut j = start;
            while j < out.len() && out[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < out.len() && out[j] == b'(' {
                let mut k = j + 1;
                while k < out.len() && out[k] != b')' {
                    if out[k] == b'\\' && k + 1 < out.len() {
                        k += 2;
                    } else {
                        k += 1;
                    }
                }
                if k < out.len() {
                    let val = String::from_utf8_lossy(&out[j + 1..k]).to_string();
                    if !val.trim().is_empty() {
                        findings.push(format!("Wiped PDF {key}: {}", val.chars().take(60).collect::<String>()));
                        for b in &mut out[j + 1..k] {
                            *b = b' ';
                        }
                    }
                    pos = k + 1;
                    continue;
                }
            }
            pos = start;
        }
    }
    // Overwrite XMP XML packet in-place with spaces to keep PDF xref offsets intact
    if let Some(xs) = find_subslice(&out, b"<x:xmpmeta") {
        if let Some(xe_rel) = find_subslice(&out[xs..], b"</x:xmpmeta>") {
            let xe = xs + xe_rel + 12;
            findings.push(format!("Wiped embedded XMP XML block ({} B)", xe - xs));
            for b in &mut out[xs..xe] {
                *b = b' ';
            }
        }
    }
    (out, findings)
}

fn scan_pii_bytes(data: &[u8]) -> Vec<String> {
    let s = String::from_utf8_lossy(data);
    let mut hits = Vec::new();
    for tok in s.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')')) {
        if hits.len() >= 25 {
            break;
        }
        let t = tok.trim();
        if t.len() < 6 {
            continue;
        }
        // Email
        if let Some((l, r)) = t.split_once('@') {
            if !l.is_empty() && r.contains('.') && !r.starts_with('.') && !r.ends_with('.') && t.len() < 80 {
                hits.push(format!("EMAIL: {t}"));
                continue;
            }
        }
        // SSN pattern NNN-NN-NNNN
        let b = t.as_bytes();
        if b.len() == 11
            && b[3] == b'-'
            && b[6] == b'-'
            && b.iter().enumerate().all(|(idx, ch)| idx == 3 || idx == 6 || ch.is_ascii_digit())
        {
            hits.push(format!("SSN: ***-**-{}", &t[7..]));
            continue;
        }
        // Credit card (13-19 digits passing Luhn)
        let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
        if (13..=19).contains(&digits.len()) && t.chars().all(|c| c.is_ascii_digit() || c == '-') && luhn_ok(&digits) {
            hits.push(format!("CARD (Luhn): ****-{}", &digits[digits.len() - 4..]));
            continue;
        }
        // US Phone pattern
        if digits.len() == 10 && t.contains('-') && t.chars().all(|c| c.is_ascii_digit() || c == '-') {
            hits.push(format!("PHONE: {t}"));
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut dbl = false;
    for ch in digits.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else { return false };
        if dbl {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        dbl = !dbl;
    }
    sum % 10 == 0
}

// ==================== 2. NETTRUTH (ISP BUFFERBLOAT, THROTTLING & DNS HIJACK) ====================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetTruthReport {
    pub ok: bool,
    pub ts: u64,
    pub vpn_active: bool,
    pub unloaded_ms: f64,
    pub loaded_ms: f64,
    pub bloat_delta_ms: f64,
    pub jitter_ms: f64,
    pub bufferbloat_grade: String,
    pub download_mbps: f64,
    pub dns_hijack_detected: bool,
    pub dns_audit_note: String,
    pub vpn_delta_note: String,
}

impl SiliconSuite {
    pub async fn nettruth_audit(&self) -> NetTruthReport {
        let vpn_active = Command::new("wg")
            .arg("show")
            .output()
            .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false);

        // 1. Unloaded RTT baseline (5 TCP handshakes to 1.1.1.1:443)
        let unloaded_samples = tokio::task::spawn_blocking(|| measure_tcp_rtt("1.1.1.1:443", 5))
            .await
            .unwrap_or_default();
        let unloaded_ms = avg_f64(&unloaded_samples);

        // 2. Concurrent download load + loaded RTT probe
        let dl_task = tokio::spawn(async { measure_download_mbps().await });
        tokio::time::sleep(Duration::from_millis(250)).await;
        let loaded_samples = tokio::task::spawn_blocking(|| measure_tcp_rtt("1.1.1.1:443", 6))
            .await
            .unwrap_or_default();
        let download_mbps = dl_task.await.unwrap_or(0.0);

        let loaded_ms = avg_f64(&loaded_samples);
        let bloat_delta_ms = (loaded_ms - unloaded_ms).max(0.0);
        let jitter_ms = stddev_f64(&loaded_samples);

        let bufferbloat_grade = if unloaded_samples.is_empty() {
            "OFFLINE".into()
        } else if bloat_delta_ms < 5.0 {
            "A+".into()
        } else if bloat_delta_ms < 30.0 {
            "A".into()
        } else if bloat_delta_ms < 60.0 {
            "B".into()
        } else if bloat_delta_ms < 200.0 {
            "C".into()
        } else if bloat_delta_ms < 400.0 {
            "D".into()
        } else {
            "F".into()
        };

        // 3. DNS NXDOMAIN hijack check
        let (dns_hijack_detected, dns_audit_note) = tokio::task::spawn_blocking(check_dns_hijack)
            .await
            .unwrap_or((false, "DNS probe failed".into()));

        // 4. Compare against previous opposite-mode (Bare ISP vs WireGuard) run if available
        let mut vpn_delta_note = if vpn_active {
            "Run once with WireGuard OFF to compare bare-ISP vs VPN throttling.".into()
        } else {
            "Run once with WireGuard ON to catch content/ISP throttling.".into()
        };
        {
            let hist = self.net_history.read().unwrap();
            if let Some(prev) = hist.iter().rev().find(|r| r.vpn_active != vpn_active && r.download_mbps > 0.1) {
                let diff_pct = ((download_mbps - prev.download_mbps) / prev.download_mbps) * 100.0;
                vpn_delta_note = format!(
                    "{} ({:.1} Mbps) vs previous {} ({:.1} Mbps) -> {:+.1}% delta",
                    if vpn_active { "VPN" } else { "Bare ISP" },
                    download_mbps,
                    if prev.vpn_active { "VPN" } else { "Bare ISP" },
                    prev.download_mbps,
                    diff_pct
                );
            }
        }

        let rep = NetTruthReport {
            ok: true,
            ts: now_s(),
            vpn_active,
            unloaded_ms: round2(unloaded_ms),
            loaded_ms: round2(loaded_ms),
            bloat_delta_ms: round2(bloat_delta_ms),
            jitter_ms: round2(jitter_ms),
            bufferbloat_grade,
            download_mbps: round2(download_mbps),
            dns_hijack_detected,
            dns_audit_note,
            vpn_delta_note,
        };
        let mut h = self.net_history.write().unwrap();
        if h.len() >= 10 {
            h.remove(0);
        }
        h.push(rep.clone());
        rep
    }

    pub fn nettruth_history(&self) -> Vec<NetTruthReport> {
        self.net_history.read().unwrap().clone()
    }
}

fn measure_tcp_rtt(addr: &str, count: usize) -> Vec<f64> {
    let mut out = Vec::with_capacity(count);
    let Ok(mut addrs) = addr.to_socket_addrs() else { return out };
    let Some(sock) = addrs.next() else { return out };
    for _ in 0..count {
        let t0 = Instant::now();
        if TcpStream::connect_timeout(&sock, Duration::from_secs(2)).is_ok() {
            out.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    out
}

async fn measure_download_mbps() -> f64 {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let t0 = Instant::now();
    let Ok(resp) = client.get("https://speed.cloudflare.com/__down?bytes=8000000").send().await else {
        return 0.0;
    };
    let Ok(bytes) = resp.bytes().await else { return 0.0 };
    let secs = t0.elapsed().as_secs_f64().max(0.05);
    (bytes.len() as f64 * 8.0) / (secs * 1_000_000.0)
}

fn check_dns_hijack() -> (bool, String) {
    let probe = format!("caprun-nx-{}.invalid:80", now_s());
    match probe.to_socket_addrs() {
        Ok(mut it) => {
            if let Some(ip) = it.next() {
                (true, format!("ISP DNS HIJACK DETECTED: nonexistent .invalid resolved to {}", ip.ip()))
            } else {
                (false, "Clean NXDOMAIN (no DNS hijacking detected).".into())
            }
        }
        Err(_) => (false, "Clean NXDOMAIN (resolver properly rejected nonexistent domain).".into()),
    }
}

// ==================== 3. PIXELSIEVE (EXACT & PERCEPTUAL DEDUPLICATOR) ====================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DupGroup {
    pub kind: String, // "exact" | "near-image"
    pub signature: String,
    pub keep_path: String,
    pub dup_paths: Vec<String>,
    pub reclaim_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PixelSieveReport {
    pub ok: bool,
    pub root: String,
    pub files_scanned: usize,
    pub exact_groups: usize,
    pub near_groups: usize,
    pub total_reclaim_bytes: u64,
    pub elapsed_ms: u64,
    pub groups: Vec<DupGroup>,
}

impl SiliconSuite {
    pub fn pixelsieve_scan(&self, root_input: &str) -> Result<PixelSieveReport, String> {
        let root = resolve_user_dir(root_input, "Pictures")?;
        let t0 = Instant::now();
        let mut files = Vec::new();
        collect_files(&root, 5, 4000, &mut files);

        let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
        let mut img_buckets: HashMap<String, Vec<(PathBuf, u64)>> = HashMap::new();

        for p in &files {
            let Ok(meta) = fs::metadata(p) else { continue };
            let sz = meta.len();
            if sz == 0 {
                continue;
            }
            by_size.entry(sz).or_default().push(p.clone());

            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "webp" | "bmp") && sz <= 25 * 1024 * 1024 {
                if let Ok(bytes) = fs::read(p) {
                    let sig = fast_perceptual_sig(&bytes);
                    img_buckets.entry(sig).or_default().push((p.clone(), sz));
                }
            }
        }

        let mut groups = Vec::new();
        let mut exact_seen = std::collections::HashSet::new();
        let mut total_reclaim = 0u64;
        let mut exact_groups = 0usize;

        for (sz, paths) in by_size {
            if paths.len() < 2 {
                continue;
            }
            let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for p in paths {
                if let Ok(bytes) = fs::read(&p) {
                    by_hash.entry(sha256_hex(&bytes)).or_default().push(p);
                }
            }
            for (h, mut g) in by_hash {
                if g.len() < 2 {
                    continue;
                }
                g.sort();
                let keep = g[0].to_string_lossy().to_string();
                let dups: Vec<String> = g[1..].iter().map(|x| x.to_string_lossy().to_string()).collect();
                for x in &g {
                    exact_seen.insert(x.clone());
                }
                let rec = sz * (dups.len() as u64);
                total_reclaim += rec;
                exact_groups += 1;
                groups.push(DupGroup {
                    kind: "exact".into(),
                    signature: h[..12].to_string(),
                    keep_path: keep,
                    dup_paths: dups,
                    reclaim_bytes: rec,
                });
            }
        }

        let mut near_groups = 0usize;
        for (sig, mut items) in img_buckets {
            items.retain(|(p, _)| !exact_seen.contains(p));
            if items.len() < 2 {
                continue;
            }
            items.sort_by(|a, b| b.1.cmp(&a.1)); // Keep highest-resolution/largest file
            let keep = items[0].0.to_string_lossy().to_string();
            let dups: Vec<String> = items[1..].iter().map(|(p, _)| p.to_string_lossy().to_string()).collect();
            let rec: u64 = items[1..].iter().map(|(_, s)| *s).sum();
            total_reclaim += rec;
            near_groups += 1;
            groups.push(DupGroup {
                kind: "near-image".into(),
                signature: sig,
                keep_path: keep,
                dup_paths: dups,
                reclaim_bytes: rec,
            });
        }

        groups.sort_by(|a, b| b.reclaim_bytes.cmp(&a.reclaim_bytes));
        groups.truncate(60);

        Ok(PixelSieveReport {
            ok: true,
            root: root.to_string_lossy().to_string(),
            files_scanned: files.len(),
            exact_groups,
            near_groups,
            total_reclaim_bytes: total_reclaim,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            groups,
        })
    }

    pub fn pixelsieve_trash(&self, paths: &[String]) -> Result<String, String> {
        let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));
        let trash = home.join(".local/share/Trash/files");
        let _ = fs::create_dir_all(&trash);
        let mut moved = 0usize;
        for raw in paths {
            let p = PathBuf::from(raw);
            if !p.starts_with(&home) || !p.is_file() {
                continue;
            }
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("dup");
            let dst = trash.join(format!("{}_{}", now_s(), fname));
            if fs::rename(&p, &dst).is_ok() {
                moved += 1;
            }
        }
        Ok(format!("Moved {moved} duplicate file(s) safely to ~/.local/share/Trash/files."))
    }
}

fn fast_perceptual_sig(bytes: &[u8]) -> String {
    // 16-bin normalized byte-distribution + coarse stride signature (captures near-identical images quickly)
    let mut bins = [0u64; 16];
    let step = (bytes.len() / 2048).max(1);
    let mut total = 0u64;
    for &b in bytes.iter().step_by(step) {
        bins[(b >> 4) as usize] += 1;
        total += 1;
    }
    let avg = (total / 16).max(1);
    let mut mask = 0u16;
    for (i, &c) in bins.iter().enumerate() {
        if c >= avg {
            mask |= 1 << i;
        }
    }
    let bucket_sz = bytes.len() / (64 * 1024);
    format!("p{mask:04x}_b{bucket_sz}")
}

// ==================== 4. VAULTAUDIT (PASSWORD STRESS-TEST & LOCAL SECRET SCANNER) ====================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordAuditResult {
    pub ok: bool,
    pub length: usize,
    pub entropy_bits: f64,
    pub grade: String,
    pub gpu_crack_estimate: String,
    pub warnings: Vec<String>,
    pub hibp_pwned_count: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretHit {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub preview: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretScanReport {
    pub ok: bool,
    pub root: String,
    pub files_scanned: usize,
    pub hits: Vec<SecretHit>,
    pub elapsed_ms: u64,
}

impl SiliconSuite {
    pub async fn vaultaudit_password(&self, pw: &str, check_hibp: bool) -> PasswordAuditResult {
        let len = pw.chars().count();
        let has_low = pw.chars().any(|c| c.is_ascii_lowercase());
        let has_up = pw.chars().any(|c| c.is_ascii_uppercase());
        let has_dig = pw.chars().any(|c| c.is_ascii_digit());
        let has_sym = pw.chars().any(|c| !c.is_ascii_alphanumeric());

        let mut pool = 0.0f64;
        if has_low { pool += 26.0; }
        if has_up { pool += 26.0; }
        if has_dig { pool += 10.0; }
        if has_sym { pool += 33.0; }
        let mut entropy = if pool > 0.0 { (len as f64) * pool.log2() } else { 0.0 };

        let mut warnings = Vec::new();
        let low = pw.to_ascii_lowercase();
        for weak in ["password", "qwerty", "123456", "admin", "letmein", "welcome", "dragon"] {
            if low.contains(weak) {
                warnings.push(format!("Contains common dictionary/walk token '{weak}'"));
                entropy = (entropy - 24.0).max(4.0);
            }
        }
        if len < 12 {
            warnings.push("Shorter than 12 characters (vulnerable to fast GPU mask sweeps).".into());
        }
        if !has_sym {
            warnings.push("No symbols detected.".into());
        }

        // Assume 10^10 guesses/sec fast hash GPU rig
        let secs = 2.0f64.powf(entropy.min(120.0)) / 10_000_000_000.0;
        let gpu_crack_estimate = format_duration_human(secs);
        let grade = if entropy < 40.0 {
            "CRITICAL"
        } else if entropy < 58.0 {
            "WEAK"
        } else if entropy < 76.0 {
            "MODERATE"
        } else if entropy < 95.0 {
            "STRONG"
        } else {
            "FORTRESS"
        }
        .to_string();

        let mut hibp_pwned_count = None;
        if check_hibp && !pw.is_empty() {
            let h = sha1_hex(pw.as_bytes()).to_ascii_uppercase();
            let (prefix, suffix) = (&h[..5], &h[5..]);
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());
            if let Ok(resp) = client
                .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
                .header("Add-Padding", "true")
                .send()
                .await
            {
                if let Ok(body) = resp.text().await {
                    let mut count = 0u64;
                    for line in body.lines() {
                        if let Some((suf, cnt)) = line.split_once(':') {
                            if suf.trim().eq_ignore_ascii_case(suffix) {
                                count = cnt.trim().parse().unwrap_or(0);
                                break;
                            }
                        }
                    }
                    if count > 0 {
                        warnings.push(format!("BREACHED: Found {count} times in known leak corpora (checked via 5-char k-anonymity)."));
                    }
                    hibp_pwned_count = Some(count);
                }
            }
        }

        PasswordAuditResult {
            ok: true,
            length: len,
            entropy_bits: round2(entropy),
            grade,
            gpu_crack_estimate,
            warnings,
            hibp_pwned_count,
        }
    }

    pub fn vaultaudit_scan_secrets(&self, root_input: &str) -> Result<SecretScanReport, String> {
        let root = resolve_user_dir(root_input, "caprun")?;
        let t0 = Instant::now();
        let mut files = Vec::new();
        collect_files(&root, 5, 3000, &mut files);

        let mut hits = Vec::new();
        let mut scanned = 0usize;
        for p in &files {
            if hits.len() >= 100 {
                break;
            }
            let Ok(meta) = fs::metadata(p) else { continue };
            if meta.len() == 0 || meta.len() > 1024 * 1024 {
                continue;
            }
            let Ok(txt) = fs::read_to_string(p) else { continue };
            scanned += 1;
            for (idx, line) in txt.lines().enumerate() {
                if hits.len() >= 100 {
                    break;
                }
                let kind = if line.contains("AKIA") && line.len() >= 20 {
                    Some("AWS Access Key")
                } else if line.contains("ghp_") || line.contains("github_pat_") {
                    Some("GitHub Token")
                } else if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
                    Some("PEM Private Key")
                } else if line.contains("sk_live_") || line.contains("sk-proj-") {
                    Some("Live API Secret")
                } else if (line.contains("API_KEY=") || line.contains("SECRET_KEY=") || line.contains("PASSWORD="))
                    && !line.trim_start().starts_with('#')
                {
                    Some("Hardcoded Env Secret")
                } else {
                    None
                };
                if let Some(k) = kind {
                    hits.push(SecretHit {
                        file: p.to_string_lossy().to_string(),
                        line: idx + 1,
                        kind: k.into(),
                        preview: mask_secret_line(line),
                    });
                }
            }
        }

        Ok(SecretScanReport {
            ok: true,
            root: root.to_string_lossy().to_string(),
            files_scanned: scanned,
            hits,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }
}

// ==================== PURE-RUST HELPERS (ZERO NEW CRATES) ====================

fn resolve_user_dir(input: &str, default_sub: &str) -> Result<PathBuf, String> {
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));
    let trimmed = input.trim();
    let p = if trimmed.is_empty() {
        home.join(default_sub)
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if !p.is_dir() {
        return Err(format!("Directory not found: {}", p.display()));
    }
    Ok(p)
}

fn collect_files(dir: &Path, depth: u8, limit: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 || out.len() >= limit {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        let p = ent.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(name, ".git" | "target" | "node_modules" | ".cache" | ".venv") {
            continue;
        }
        if p.is_dir() {
            collect_files(&p, depth - 1, limit, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn mask_secret_line(line: &str) -> String {
    let t = line.trim();
    if t.len() <= 14 {
        return "********".into();
    }
    format!("{}...{}", &t[..8], &t[t.len() - 4..])
}

fn format_duration_human(secs: f64) -> String {
    if secs < 1.0 {
        "Instant (< 1 sec)".into()
    } else if secs < 60.0 {
        format!("{secs:.1} sec")
    } else if secs < 3600.0 {
        format!("{:.1} min", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1} hours", secs / 3600.0)
    } else if secs < 31_536_000.0 {
        format!("{:.1} days", secs / 86400.0)
    } else if secs < 31_536_000.0 * 1_000_000.0 {
        format!("{:.1} years", secs / 31_536_000.0)
    } else {
        "Centuries+ (1M+ years)".into()
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn extract_ascii_preview(data: &[u8], max_len: usize) -> String {
    let s: String = data
        .iter()
        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { ' ' })
        .collect();
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "(binary metadata)".into()
    } else {
        collapsed.chars().take(max_len).collect()
    }
}

fn avg_f64(v: &[f64]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 }
}

fn stddev_f64(v: &[f64]) -> f64 {
    if v.len() < 2 { return 0.0; }
    let m = avg_f64(v);
    (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64).sqrt()
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn sha256_hex(msg: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    ];
    let mut d = msg.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    d.push(0x80);
    while (d.len() % 64) != 56 { d.push(0); }
    d.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in d.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut dd, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = dd.wrapping_add(t1);
            dd = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, dd, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn sha1_hex(msg: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut d = msg.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    d.push(0x80);
    while (d.len() % 64) != 56 { d.push(0); }
    d.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in d.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]);
        }
        for i in 16..80 {
            w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut dd, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & dd), 0x5A827999u32),
                20..=39 => (b ^ c ^ dd, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & dd) | (c & dd), 0x8F1BBCDCu32),
                _ => (b ^ c ^ dd, 0xCA62C1D6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = dd; dd = c; c = b.rotate_left(30); b = a; a = t;
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, dd, e]) {
            *slot = slot.wrapping_add(val);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}
