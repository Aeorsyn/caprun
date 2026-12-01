use crate::store::TelemetryStore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const BUILTIN_YARA_RULES: &str = r#"
rule ReverseShell_Bash_DevTcp {
    meta:
        severity = "CRITICAL"
        description = "Interactive bash /dev/tcp or /dev/udp reverse shell"
    strings:
        $a = "/dev/tcp/" nocase
        $b = "/dev/udp/" nocase
        $c = "bash -i >&" nocase
        $d = "mkfifo /tmp/" nocase
    condition:
        any of them
}

rule PowerShell_Encoded_Exec {
    meta:
        severity = "HIGH"
        description = "Obfuscated PowerShell encoded command or download cradle"
    strings:
        $a = "-encodedcommand" nocase
        $b = " -enc " nocase
        $c = "Invoke-Expression" nocase
        $d = "DownloadString(" nocase
    condition:
        any of them
}

rule CobaltStrike_Or_Metasploit_Indicators {
    meta:
        severity = "CRITICAL"
        description = "Known Cobalt Strike / Metasploit staging or reflective loader strings"
    strings:
        $a = "ReflectiveLoader"
        $b = "beacon.dll" nocase
        $c = "metsrv.dll" nocase
        $d = "stdapi_"
    condition:
        any of them
}

rule PrivateKey_Or_Cred_Exfil {
    meta:
        severity = "HIGH"
        description = "Private cryptographic key or cloud credential material in payload"
    strings:
        $a = "-----BEGIN RSA PRIVATE KEY-----"
        $b = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $c = "-----BEGIN EC PRIVATE KEY-----"
        $d = "AKIA"
    condition:
        any of them
}

rule ELF_Binary_In_Stream {
    meta:
        severity = "MEDIUM"
        description = "Raw ELF executable header detected in payload or response"
    strings:
        $elf = { 7F 45 4C 46 ?? ?? 01 }
    condition:
        any of them
}

rule PE_Executable_In_Stream {
    meta:
        severity = "MEDIUM"
        description = "Windows PE/MZ executable stub detected in payload or response"
    strings:
        $mz = { 4D 5A 90 00 03 00 00 00 }
        $dos = "This program cannot be run in DOS mode"
    condition:
        all of them
}

rule CryptoMiner_Stratum {
    meta:
        severity = "HIGH"
        description = "Cryptocurrency mining stratum protocol handshake"
    strings:
        $a = "mining.subscribe" nocase
        $b = "mining.authorize" nocase
        $c = "stratum+tcp://" nocase
        $d = "xmrig" nocase
    condition:
        any of them
}

rule WebShell_PHP_Eval {
    meta:
        severity = "CRITICAL"
        description = "PHP/ASP web shell command execution primitive"
    strings:
        $a = "eval($_POST" nocase
        $b = "system($_GET" nocase
        $c = "shell_exec($_" nocase
        $d = "passthru($_" nocase
    condition:
        any of them
}

rule Curl_Pipe_Shell_Dropper {
    meta:
        severity = "HIGH"
        description = "Remote script piped directly into sh/bash"
    strings:
        $a = "| sh" nocase
        $b = "| bash" nocase
        $c = "|sudo sh" nocase
    condition:
        any of them
}

rule Suspicious_Obfuscated_JS {
    meta:
        severity = "MEDIUM"
        description = "High-signal JavaScript eval/fromCharCode/atob deobfuscation chain"
    strings:
        $a = "eval(atob(" nocase
        $b = "Function(atob(" nocase
        $c = "String.fromCharCode(" nocase
    condition:
        any of them
}
"#;

#[derive(Clone, Debug)]
enum YaraPattern {
    Text { needle: Vec<u8>, nocase: bool },
    Hex(Vec<Option<u8>>),
}

#[derive(Clone, Debug)]
struct YaraRule {
    name: String,
    severity: String,
    description: String,
    require_all: bool,
    patterns: Vec<(String, YaraPattern)>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleInfo {
    pub name: String,
    pub severity: String,
    pub description: String,
    pub condition: String,
    pub pattern_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DetectAlert {
    pub ts: u64,
    pub kind: String, // "YARA" | "JA4" | "BEACON"
    pub severity: String,
    pub source: String,
    pub target: String,
    pub rule_or_sig: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Ja4Sighting {
    pub ts: u64,
    pub ja4: String,
    pub dest: String,
    pub port: u16,
    pub sni: String,
    pub tls_ver: String,
    pub alpn: String,
    pub classification: String,
    pub severity: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct BeaconFinding {
    pub dest: String,
    pub port: u16,
    pub count: usize,
    pub avg_interval_s: f64,
    pub jitter_cv_pct: f64,
    pub last_ts: u64,
}

#[derive(Clone)]
pub struct DetectEngine {
    rules_dir: PathBuf,
    rules: Arc<RwLock<Vec<YaraRule>>>,
    alerts: Arc<RwLock<Vec<DetectAlert>>>,
    ja4_log: Arc<RwLock<Vec<Ja4Sighting>>>,
    flow_times: Arc<RwLock<HashMap<String, Vec<u64>>>>,
    store: TelemetryStore,
    soar: Option<crate::soar::SoarEngine>,
}

impl DetectEngine {
    pub fn new(store: TelemetryStore) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let rules_dir = PathBuf::from(home).join(".local/share/caprun/rules");
        let _ = fs::create_dir_all(&rules_dir);

        let eng = Self {
            rules_dir,
            rules: Arc::new(RwLock::new(Vec::new())),
            alerts: Arc::new(RwLock::new(Vec::new())),
            ja4_log: Arc::new(RwLock::new(Vec::new())),
            flow_times: Arc::new(RwLock::new(HashMap::new())),
            store,
            soar: None,
        };
        eng.reload_rules();
        eng
    }

    pub fn with_soar(mut self, soar: crate::soar::SoarEngine) -> Self {
        self.soar = Some(soar);
        self
    }

    pub fn reload_rules(&self) -> usize {
        let mut parsed = parse_yara_text(BUILTIN_YARA_RULES);
        if let Ok(rd) = fs::read_dir(&self.rules_dir) {
            for e in rd.flatten() {
                let p = e.path();
                let ext = p
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext == "yar" || ext == "yara" {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        parsed.extend(parse_yara_text(&txt));
                    }
                }
            }
        }
        let count = parsed.len();
        *self.rules.write().unwrap() = parsed;
        count
    }

    pub fn add_custom_rule(&self, rule_text: &str) -> Result<usize, String> {
        let test_parsed = parse_yara_text(rule_text);
        if test_parsed.is_empty() {
            return Err("No valid YARA rule found. Check rule syntax (rule Name { strings: $a = \"...\" condition: any of them }).".into());
        }
        let custom_path = self.rules_dir.join("custom.yar");
        let existing = fs::read_to_string(&custom_path).unwrap_or_default();
        let combined = format!("{}\n\n{}\n", existing.trim_end(), rule_text.trim());
        fs::write(&custom_path, combined).map_err(|e| format!("Failed saving custom.yar: {e}"))?;
        Ok(self.reload_rules())
    }

    pub fn clear_alerts(&self) {
        self.alerts.write().unwrap().clear();
        self.ja4_log.write().unwrap().clear();
    }

    fn push_alert(&self, kind: &str, severity: &str, source: &str, target: &str, rule_or_sig: &str, detail: &str) {
        let ev = DetectAlert {
            ts: now_s(),
            kind: kind.to_string(),
            severity: severity.to_string(),
            source: source.to_string(),
            target: target.to_string(),
            rule_or_sig: rule_or_sig.to_string(),
            detail: detail.to_string(),
        };
        {
            let mut list = self.alerts.write().unwrap();
            if list.len() >= 300 {
                list.remove(0);
            }
            list.push(ev);
        }
        self.store.record(
            "DETECT",
            severity,
            kind,
            source,
            target,
            0,
            rule_or_sig,
            detail,
        );
        if let Some(ref sr) = self.soar {
            sr.evaluate_alert(kind, severity, source, target, rule_or_sig, detail);
        }
    }

    // ==================== YARA-SYNTAX BYTE SCANNER ====================

    pub fn scan_bytes(&self, source: &str, target: &str, data: &[u8]) -> Vec<DetectAlert> {
        if data.is_empty() {
            return Vec::new();
        }
        let rules = self.rules.read().unwrap().clone();
        let mut hits = Vec::new();
        let slice = if data.len() > 2 * 1024 * 1024 {
            &data[..2 * 1024 * 1024]
        } else {
            data
        };
        let lower_cache: Vec<u8> = slice.iter().map(|b| b.to_ascii_lowercase()).collect();

        for rule in &rules {
            if rule.patterns.is_empty() {
                continue;
            }
            let mut matched_ids = Vec::new();
            for (pid, pat) in &rule.patterns {
                let matched = match pat {
                    YaraPattern::Text { needle, nocase } => {
                        if *nocase {
                            find_subslice(&lower_cache, needle)
                        } else {
                            find_subslice(slice, needle)
                        }
                    }
                    YaraPattern::Hex(seq) => find_hex_pattern(slice, seq),
                };
                if matched {
                    matched_ids.push(pid.as_str());
                    if !rule.require_all {
                        break;
                    }
                }
            }
            let triggered = if rule.require_all {
                matched_ids.len() == rule.patterns.len()
            } else {
                !matched_ids.is_empty()
            };
            if triggered {
                let detail = format!("{} (matched: {})", rule.description, matched_ids.join(", "));
                self.push_alert("YARA", &rule.severity, source, target, &rule.name, &detail);
                hits.push(DetectAlert {
                    ts: now_s(),
                    kind: "YARA".into(),
                    severity: rule.severity.clone(),
                    source: source.into(),
                    target: target.into(),
                    rule_or_sig: rule.name.clone(),
                    detail,
                });
            }
        }
        hits
    }

    // ==================== JA4 TLS CLIENTHELLO FINGERPRINTING ====================

    pub fn inspect_client_hello(&self, dest: &str, port: u16, data: &[u8]) -> Option<Ja4Sighting> {
        let parsed = parse_ja4_client_hello(data)?;
        let (classification, severity) = classify_ja4(&parsed.ja4, &parsed.sni, &parsed.tls_ver);

        let sighting = Ja4Sighting {
            ts: now_s(),
            ja4: parsed.ja4.clone(),
            dest: dest.to_string(),
            port,
            sni: parsed.sni.clone(),
            tls_ver: parsed.tls_ver.clone(),
            alpn: parsed.alpn.clone(),
            classification: classification.to_string(),
            severity: severity.to_string(),
        };

        {
            let mut log = self.ja4_log.write().unwrap();
            if log.len() >= 250 {
                log.remove(0);
            }
            log.push(sighting.clone());
        }

        if severity == "HIGH" || severity == "CRITICAL" || severity == "WARN" {
            self.push_alert(
                "JA4",
                severity,
                "TLS-HELLO",
                &format!("{dest}:{port}"),
                &parsed.ja4,
                &format!("{} (SNI={}, TLS {})", classification, parsed.sni, parsed.tls_ver),
            );
        } else {
            self.store.record(
                "DETECT",
                "INFO",
                "JA4",
                "sandbox-guest",
                dest,
                port,
                &parsed.ja4,
                &format!("{} (SNI={}, ALPN={})", classification, parsed.sni, parsed.alpn),
            );
        }

        Some(sighting)
    }

    // ==================== C2 BEACONING / JITTER DETECTOR ====================

    pub fn record_flow_beacon(&self, dest: &str, port: u16) {
        if dest.is_empty() || dest == "127.0.0.1" || dest == "10.255.255.1" || dest.eq_ignore_ascii_case("caprun.local") {
            return;
        }
        let key = format!("{dest}:{port}");
        let now = now_s();
        let mut map = self.flow_times.write().unwrap();
        let times = map.entry(key).or_default();
        times.push(now);
        if times.len() > 30 {
            times.remove(0);
        }
        if times.len() >= 5 {
            if let Some((avg, cv)) = calc_beacon_stats(times) {
                if avg >= 2.0 && avg <= 300.0 && cv <= 18.0 && times.len() % 5 == 0 {
                    drop(map);
                    self.push_alert(
                        "BEACON",
                        "HIGH",
                        "WISP-FLOW",
                        &format!("{dest}:{port}"),
                        "PERIODIC-C2",
                        &format!("Periodic callback detected: avg={avg:.1}s jitter_cv={cv:.1}%"),
                    );
                }
            }
        }
    }

    pub fn active_beacons(&self) -> Vec<BeaconFinding> {
        let map = self.flow_times.read().unwrap();
        let mut out = Vec::new();
        for (k, times) in map.iter() {
            if times.len() < 4 {
                continue;
            }
            if let Some((avg, cv)) = calc_beacon_stats(times) {
                if avg >= 1.0 && cv <= 35.0 {
                    let (dest, port_s) = k.rsplit_once(':').unwrap_or((k, "0"));
                    out.push(BeaconFinding {
                        dest: dest.to_string(),
                        port: port_s.parse().unwrap_or(0),
                        count: times.len(),
                        avg_interval_s: (avg * 10.0).round() / 10.0,
                        jitter_cv_pct: (cv * 10.0).round() / 10.0,
                        last_ts: *times.last().unwrap_or(&0),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.jitter_cv_pct.partial_cmp(&b.jitter_cv_pct).unwrap_or(std::cmp::Ordering::Equal));
        out
    }

    pub fn summary(&self) -> serde_json::Value {
        let rules: Vec<RuleInfo> = self
            .rules
            .read()
            .unwrap()
            .iter()
            .map(|r| RuleInfo {
                name: r.name.clone(),
                severity: r.severity.clone(),
                description: r.description.clone(),
                condition: if r.require_all { "all of them".into() } else { "any of them".into() },
                pattern_count: r.patterns.len(),
            })
            .collect();
        let alerts: Vec<DetectAlert> = self.alerts.read().unwrap().iter().rev().take(120).cloned().collect();
        let ja4: Vec<Ja4Sighting> = self.ja4_log.read().unwrap().iter().rev().take(100).cloned().collect();
        let beacons = self.active_beacons();

        serde_json::json!({
            "ok": true,
            "rules_dir": self.rules_dir.to_string_lossy(),
            "rule_count": rules.len(),
            "alert_count": alerts.len(),
            "ja4_count": ja4.len(),
            "beacon_count": beacons.len(),
            "rules": rules,
            "alerts": alerts,
            "ja4": ja4,
            "beacons": beacons,
        })
    }
}

// ==================== JA4 PARSER (FOXIO SPEC) ====================

struct ParsedJa4 {
    ja4: String,
    sni: String,
    tls_ver: String,
    alpn: String,
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn tls_ver_str(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn parse_ja4_client_hello(data: &[u8]) -> Option<ParsedJa4> {
    if data.len() < 48 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
        return None;
    }
    let mut off = 9usize; // skip 5B record header + 4B handshake header
    if off + 34 > data.len() {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([data[off], data[off + 1]]);
    off += 34; // legacy_version (2) + random (32)

    if off >= data.len() {
        return None;
    }
    let sid_len = data[off] as usize;
    off += 1 + sid_len;
    if off + 2 > data.len() {
        return None;
    }

    let cs_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
    off += 2;
    if off + cs_len > data.len() {
        return None;
    }

    let mut ciphers: Vec<u16> = Vec::new();
    let mut i = 0;
    while i + 1 < cs_len {
        let c = u16::from_be_bytes([data[off + i], data[off + i + 1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
        i += 2;
    }
    off += cs_len;

    if off >= data.len() {
        return None;
    }
    let comp_len = data[off] as usize;
    off += 1 + comp_len;

    let mut ext_all_count: usize = 0;
    let mut ext_for_hash: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut sni = String::new();
    let mut alpn = String::new();
    let mut max_ver = legacy_ver;

    if off + 2 <= data.len() {
        let exts_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        let end = (off + exts_len).min(data.len());
        while off + 4 <= end {
            let etype = u16::from_be_bytes([data[off], data[off + 1]]);
            let elen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            off += 4;
            if off + elen > end {
                break;
            }
            let edata = &data[off..off + elen];
            off += elen;

            if is_grease(etype) {
                continue;
            }
            ext_all_count += 1;
            if etype != 0x0000 && etype != 0x0010 {
                ext_for_hash.push(etype);
            }

            match etype {
                0x0000 => {
                    // SNI
                    if edata.len() >= 5 && edata[2] == 0x00 {
                        let slen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + slen <= edata.len() {
                            sni = String::from_utf8_lossy(&edata[5..5 + slen]).to_string();
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    if edata.len() >= 3 {
                        let plen = edata[2] as usize;
                        if 3 + plen <= edata.len() {
                            alpn = String::from_utf8_lossy(&edata[3..3 + plen]).to_string();
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if edata.len() >= 3 {
                        let vlen = edata[0] as usize;
                        let mut k = 1;
                        while k + 1 <= vlen.min(edata.len() - 1) {
                            let v = u16::from_be_bytes([edata[k], edata[k + 1]]);
                            if !is_grease(v) && v > max_ver && v <= 0x0304 {
                                max_ver = v;
                            }
                            k += 2;
                        }
                    }
                }
                0x000d => {
                    // signature_algorithms (kept in wire order per JA4 spec)
                    if edata.len() >= 4 {
                        let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        let mut k = 2;
                        while k + 1 < (2 + slen).min(edata.len()) {
                            sig_algs.push(u16::from_be_bytes([edata[k], edata[k + 1]]));
                            k += 2;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let ver = tls_ver_str(max_ver);
    let sni_flag = if sni.is_empty() { 'i' } else { 'd' };
    let c_cnt = ciphers.len().min(99);
    let e_cnt = ext_all_count.min(99);
    let alpn_2 = if alpn.is_empty() {
        "00".to_string()
    } else {
        let bytes = alpn.as_bytes();
        let first = bytes[0] as char;
        let last = bytes[bytes.len() - 1] as char;
        if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
            format!("{first}{last}")
        } else {
            "99".to_string()
        }
    };

    let part_a = format!("t{ver}{sni_flag}{c_cnt:02}{e_cnt:02}{alpn_2}");

    ciphers.sort_unstable();
    let part_b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let s = ciphers.iter().map(|c| format!("{c:04x}")).collect::<Vec<_>>().join(",");
        sha256_12(s.as_bytes())
    };

    ext_for_hash.sort_unstable();
    let part_c = if ext_for_hash.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let ex = ext_for_hash.iter().map(|e| format!("{e:04x}")).collect::<Vec<_>>().join(",");
        let sa = sig_algs.iter().map(|a| format!("{a:04x}")).collect::<Vec<_>>().join(",");
        let combined = if sa.is_empty() { ex } else { format!("{ex}_{sa}") };
        sha256_12(combined.as_bytes())
    };

    Some(ParsedJa4 {
        ja4: format!("{part_a}_{part_b}_{part_c}"),
        sni: if sni.is_empty() { "(raw-ip)".into() } else { sni },
        tls_ver: format!("1.{}", ver.trim_start_matches('1')),
        alpn: if alpn.is_empty() { "-".into() } else { alpn },
    })
}

fn classify_ja4(ja4: &str, sni: &str, tls_ver: &str) -> (&'static str, &'static str) {
    // Known offensive / implant / non-browser profiles + heuristics
    match ja4 {
        "t13d190900_9dc949149365_97f8aa674fd9" => ("Sliver C2 / Go TLS Implant", "CRITICAL"),
        "t12d190800_d83cc789557e_16bbda4055b2" => ("Cobalt Strike / WinINet Beacon", "CRITICAL"),
        "t13d1516h2_8daaf6152771_e5627efa2ab1" => ("Chromium / Chrome Browser", "INFO"),
        "t13d1715h2_5b57614c22b0_5c2c66f702b0" => ("Firefox / Tor Browser", "INFO"),
        "t13d1516h2_8daaf6152771_02713d6af862" => ("curl / OpenSSL CLI", "INFO"),
        _ => {
            if sni == "(raw-ip)" {
                ("Direct-IP TLS (No SNI — possible C2)", "WARN")
            } else if tls_ver == "1.0" || tls_ver == "1.1" || ja4.starts_with("ts3") {
                ("Legacy/Deprecated TLS Handshake", "WARN")
            } else if ja4.contains("00_") {
                ("Non-Browser / Scripted TLS Client (No ALPN)", "INFO")
            } else {
                ("Standard TLS Client", "INFO")
            }
        }
    }
}

// ==================== YARA-SYNTAX PARSER & MATCHERS ====================

fn parse_yara_text(src: &str) -> Vec<YaraRule> {
    let mut rules = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = src[pos..].find("rule ") {
        let start = pos + rel + 5;
        let Some(brace_open_rel) = src[start..].find('{') else { break };
        let name = src[start..start + brace_open_rel].trim().split_whitespace().next().unwrap_or("").to_string();
        let body_start = start + brace_open_rel + 1;

        // Match closing brace while allowing { hex } inside strings
        let mut depth = 1i32;
        let mut idx = body_start;
        let bytes = src.as_bytes();
        while idx < bytes.len() && depth > 0 {
            if bytes[idx] == b'{' {
                depth += 1;
            } else if bytes[idx] == b'}' {
                depth -= 1;
            }
            idx += 1;
        }
        if depth != 0 || name.is_empty() {
            break;
        }
        let body = &src[body_start..idx - 1];
        pos = idx;

        let mut severity = "MEDIUM".to_string();
        let mut description = format!("Matched YARA rule {name}");
        let mut require_all = false;
        let mut patterns = Vec::new();
        let mut section = "";

        for raw_line in body.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if line.starts_with("meta:") {
                section = "meta";
                continue;
            } else if line.starts_with("strings:") {
                section = "strings";
                continue;
            } else if line.starts_with("condition:") {
                section = "condition";
                let rest = line.trim_start_matches("condition:").trim().to_ascii_lowercase();
                if rest.contains("all of") {
                    require_all = true;
                }
                continue;
            }

            match section {
                "meta" => {
                    if let Some((k, v)) = line.split_once('=') {
                        let k = k.trim().to_ascii_lowercase();
                        let v = v.trim().trim_matches('"').to_string();
                        if k == "severity" && !v.is_empty() {
                            severity = v.to_ascii_uppercase();
                        } else if k == "description" && !v.is_empty() {
                            description = v;
                        }
                    }
                }
                "strings" => {
                    if line.starts_with('$') {
                        if let Some((id, rhs)) = line.split_once('=') {
                            let pid = id.trim().to_string();
                            let rhs = rhs.trim();
                            if rhs.starts_with('"') {
                                if let Some(end_q) = rhs[1..].rfind('"') {
                                    let lit = &rhs[1..1 + end_q];
                                    let mods = rhs[2 + end_q..].to_ascii_lowercase();
                                    let nocase = mods.contains("nocase");
                                    let needle = if nocase {
                                        lit.to_ascii_lowercase().into_bytes()
                                    } else {
                                        lit.as_bytes().to_vec()
                                    };
                                    if !needle.is_empty() {
                                        patterns.push((pid, YaraPattern::Text { needle, nocase }));
                                    }
                                }
                            } else if rhs.starts_with('{') && rhs.ends_with('}') {
                                let inner = &rhs[1..rhs.len() - 1];
                                let mut seq = Vec::new();
                                for tok in inner.split_whitespace() {
                                    if tok == "??" || tok == "?" {
                                        seq.push(None);
                                    } else if let Ok(b) = u8::from_str_radix(tok, 16) {
                                        seq.push(Some(b));
                                    }
                                }
                                if !seq.is_empty() {
                                    patterns.push((pid, YaraPattern::Hex(seq)));
                                }
                            }
                        }
                    }
                }
                "condition" => {
                    if line.to_ascii_lowercase().contains("all of") {
                        require_all = true;
                    }
                }
                _ => {}
            }
        }

        if !patterns.is_empty() {
            rules.push(YaraRule {
                name,
                severity,
                description,
                require_all,
                patterns,
            });
        }
    }
    rules
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn find_hex_pattern(haystack: &[u8], pat: &[Option<u8>]) -> bool {
    if pat.is_empty() || pat.len() > haystack.len() {
        return false;
    }
    haystack.windows(pat.len()).any(|w| {
        w.iter()
            .zip(pat.iter())
            .all(|(b, p)| p.map(|x| x == *b).unwrap_or(true))
    })
}

fn calc_beacon_stats(times: &[u64]) -> Option<(f64, f64)> {
    if times.len() < 4 {
        return None;
    }
    let deltas: Vec<f64> = times
        .windows(2)
        .filter_map(|w| if w[1] > w[0] { Some((w[1] - w[0]) as f64) } else { None })
        .collect();
    if deltas.len() < 3 {
        return None;
    }
    let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let var = deltas.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / deltas.len() as f64;
    let cv_pct = (var.sqrt() / mean) * 100.0;
    Some((mean, cv_pct))
}

fn sha256_12(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(12);
    for b in &out[..6] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
