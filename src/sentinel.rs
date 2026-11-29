use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

// ---------- 1. AGENTGATE (LOCAL AI AGENT & MCP FIREWALL) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentProcessInfo {
    pub pid: u32,
    pub comm: String,
    pub agent_tag: String,
    pub state: String, // "RUNNING" | "FROZEN"
    pub exe: String,
    pub cmdline: String,
    pub open_sockets: usize,
    pub remote_endpoints: Vec<String>,
    pub secret_alerts: Vec<String>,
    pub risk_score: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentGateReport {
    pub ok: bool,
    pub agents_found: usize,
    pub frozen_count: usize,
    pub secret_leak_alerts: Vec<String>,
    pub agents: Vec<AgentProcessInfo>,
}

// ---------- 2. LAN ACR MIRAGE (SMART TV & IOT SHIELD) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanDeviceInfo {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub vendor: String,
    pub device_class: String,
    pub acr_hits: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanAcrReport {
    pub ok: bool,
    pub devices_found: usize,
    pub acr_alerts: Vec<String>,
    pub devices: Vec<LanDeviceInfo>,
    pub sinkhole_hosts: String,
    pub dnsmasq_rules: String,
}

// ---------- 3. PHISHLENS (ZERO-HOUR LINK DETONATION) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PhishEvidence {
    pub url: String,
    pub host: String,
    pub fetched_via: String,
    pub domain_entropy: f64,
    pub status_line: String,
    pub redirect_chain: Vec<String>,
    pub title: String,
    pub has_password_field: bool,
    pub form_count: usize,
    pub external_form_action: bool,
    pub obfuscated_js_hits: Vec<String>,
    pub heuristic_flags: Vec<String>,
    pub heuristic_score: u8,
    pub verdict: String,
    pub html_snippet: String,
    pub llm_verdict: Option<String>,
}

// ---------- 4. VOCALPRISM (DEEPFAKE VOICE & SCAM DETECTOR) ----------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VocalPrismReport {
    pub ok: bool,
    pub wgsl_shader_ready: bool,
    pub vulkan_broker_online: bool,
    pub audio_analyzed: bool,
    pub sample_rate: u32,
    pub duration_sec: f64,
    pub rms_cv: f64,
    pub zcr_cv: f64,
    pub high_band_ratio: f64,
    pub silence_ratio: f64,
    pub synthetic_voice_score: u8,
    pub scam_script_score: u8,
    pub combined_risk: u8,
    pub verdict: String,
    pub flags: Vec<String>,
    pub llm_triage: Option<String>,
}

#[derive(Clone, Default)]
pub struct SentinelEngine;

impl SentinelEngine {
    pub fn new() -> Self {
        Self
    }

    // ==================== AGENTGATE ====================

    pub fn scan_agents(
        &self,
        flows: &[(u64, String, String, u16, String, u16, u64, Vec<u8>)],
    ) -> AgentGateReport {
        let inode_map = build_proc_socket_map();
        let mut agents = Vec::new();
        let mut global_secret_alerts = Vec::new();

        // Scan Spiderweb flow payloads for accidental token/key leaks
        let mut port_secret_hits: HashMap<u16, Vec<String>> = HashMap::new();
        for (_fid, _proto, src_ip, src_port, dst_ip, dst_port, _pkts, payload) in flows {
            let hits = detect_secret_patterns(payload);
            if !hits.is_empty() {
                for h in hits {
                    let msg = format!("{src_ip}:{src_port} -> {dst_ip}:{dst_port} [{h}]");
                    global_secret_alerts.push(msg.clone());
                    port_secret_hits.entry(*src_port).or_default().push(h.clone());
                    port_secret_hits.entry(*dst_port).or_default().push(h);
                }
            }
        }

        if let Ok(entries) = fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if pid == std::process::id() {
                    continue;
                }
                let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                    .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                    .unwrap_or_default();
                let exe = fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();

                let Some(tag) = classify_ai_agent(&comm, &cmdline, &exe) else {
                    continue;
                };

                let state = read_proc_state(pid);
                let mut open_sockets = 0usize;
                let mut remotes = Vec::new();
                let mut secret_alerts = Vec::new();
                let mut seen_rem = HashSet::new();

                if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
                    for fd in fds.flatten() {
                        if let Ok(link) = fs::read_link(fd.path()) {
                            let s = link.to_string_lossy();
                            if let Some(ino_s) =
                                s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']'))
                            {
                                open_sockets += 1;
                                if let Ok(ino) = ino_s.parse::<u64>() {
                                    if let Some((lport, remote)) = inode_map.get(&ino) {
                                        if seen_rem.insert(remote.clone()) {
                                            remotes.push(remote.clone());
                                        }
                                        if let Some(sh) = port_secret_hits.get(lport) {
                                            for item in sh {
                                                if !secret_alerts.contains(item) {
                                                    secret_alerts.push(item.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let mut risk: u8 = 10;
                if !remotes.is_empty() {
                    risk = risk.saturating_add(20);
                }
                if remotes.iter().any(|r| !r.starts_with("127.") && !r.starts_with("0.0.0.0")) {
                    risk = risk.saturating_add(20);
                }
                if !secret_alerts.is_empty() {
                    risk = risk.saturating_add(50);
                }
                if exe.starts_with("/tmp/") || exe.contains("(deleted)") {
                    risk = risk.saturating_add(35);
                }

                agents.push(AgentProcessInfo {
                    pid,
                    comm,
                    agent_tag: tag,
                    state,
                    exe,
                    cmdline: cmdline.chars().take(180).collect(),
                    open_sockets,
                    remote_endpoints: remotes.into_iter().take(8).collect(),
                    secret_alerts,
                    risk_score: risk.min(100),
                });
            }
        }

        agents.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| a.pid.cmp(&b.pid)));
        let frozen_count = agents.iter().filter(|a| a.state == "FROZEN").count();

        AgentGateReport {
            ok: true,
            agents_found: agents.len(),
            frozen_count,
            secret_leak_alerts: global_secret_alerts.into_iter().take(20).collect(),
            agents,
        }
    }

    pub fn signal_agent_pid(&self, pid: u32, freeze: bool) -> Result<String, String> {
        if pid <= 1 || pid == std::process::id() {
            return Err("Refused to signal PID 1 or caprun itself".into());
        }
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return Err(format!("PID {pid} no longer exists"));
        }
        let sig = if freeze { "-STOP" } else { "-CONT" };
        let st = Command::new("kill")
            .args([sig, &pid.to_string()])
            .status()
            .map_err(|e| format!("kill failed: {e}"))?;
        if st.success() {
            Ok(format!(
                "Sent SIG{} to PID {pid}",
                if freeze { "STOP (FROZEN)" } else { "CONT (RESUMED)" }
            ))
        } else {
            Err(format!("Failed sending {sig} to PID {pid} (check permissions)"))
        }
    }

    // ==================== LAN ACR MIRAGE ====================

    pub fn scan_lan_acr(
        &self,
        flows: &[(u64, String, String, u16, String, u16, u64, Vec<u8>)],
        decoy_ip: &str,
    ) -> LanAcrReport {
        const ACR_DOMAINS: &[&str] = &[
            "samba.tv",
            "inscape.tv",
            "tvinteractive.tv",
            "lgsmartad.com",
            "lgtvsdp.com",
            "samsungcloudsolution.com",
            "samsungacr.com",
            "acr0.samsungcloudplatform.com",
            "logs.roku.com",
            "cooper.logs.roku.com",
            "scribe.logs.roku.com",
            "alphonso.tv",
            "analytics.vizio.com",
            "hisense.com",
            "vidaahub.com",
            "tuyaus.com",
            "tuyaeu.com",
            "smartclip.net",
            "doubleclick.net",
        ];

        let mut acr_by_ip: HashMap<String, Vec<String>> = HashMap::new();
        let mut acr_alerts = Vec::new();
        let mut seen_domains = HashSet::new();

        for (_fid, _proto, src_ip, _sp, dst_ip, dst_port, _pkts, payload) in flows {
            let txt = String::from_utf8_lossy(payload).to_ascii_lowercase();
            for &dom in ACR_DOMAINS {
                if txt.contains(dom) {
                    let msg = format!("{src_ip} -> {dst_ip}:{dst_port} matched ACR/telemetry '{dom}'");
                    acr_alerts.push(msg);
                    acr_by_ip.entry(src_ip.clone()).or_default().push(dom.to_string());
                    seen_domains.insert(dom.to_string());
                }
            }
        }

        let mut devices = Vec::new();
        if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
            for line in arp.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 6 {
                    continue;
                }
                let ip = cols[0].to_string();
                let mac = cols[3].to_ascii_uppercase();
                let iface = cols[5].to_string();
                if mac == "00:00:00:00:00:00" {
                    continue;
                }
                let (vendor, device_class) = classify_mac_vendor(&mac);
                let hits = acr_by_ip.remove(&ip).unwrap_or_default();
                devices.push(LanDeviceInfo {
                    ip,
                    mac,
                    iface,
                    vendor: vendor.to_string(),
                    device_class: device_class.to_string(),
                    acr_hits: hits,
                });
            }
        }

        let target_ip = if decoy_ip.trim().is_empty() {
            "127.0.0.1"
        } else {
            decoy_ip.trim()
        };

        let mut all_sink: Vec<&str> = ACR_DOMAINS.to_vec();
        all_sink.sort_unstable();
        let sinkhole_hosts = all_sink
            .iter()
            .map(|d| format!("{target_ip} {d}"))
            .collect::<Vec<_>>()
            .join("\n");
        let dnsmasq_rules = all_sink
            .iter()
            .map(|d| format!("address=/{d}/{target_ip}"))
            .collect::<Vec<_>>()
            .join("\n");

        LanAcrReport {
            ok: true,
            devices_found: devices.len(),
            acr_alerts: acr_alerts.into_iter().take(25).collect(),
            devices,
            sinkhole_hosts,
            dnsmasq_rules,
        }
    }

    // ==================== PHISHLENS ====================

    pub fn detonate_link(&self, raw_url: &str, via_tor: bool) -> Result<PhishEvidence, String> {
        let u = raw_url.trim();
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err("URL must start with http:// or https://".into());
        }
        if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("URL contains invalid whitespace or control characters".into());
        }

        let host = extract_host(u);
        let domain_entropy = shannon_entropy(host.as_bytes());
        let mut flags = Vec::new();
        let mut score: u8 = 0;

        if host.contains("xn--") {
            flags.push("punycode_idn_homograph_risk".into());
            score = score.saturating_add(30);
        }
        if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
            flags.push("raw_ip_url_host".into());
            score = score.saturating_add(25);
        }
        if domain_entropy > 3.7 && host.len() > 14 {
            flags.push(format!("high_dga_domain_entropy:{domain_entropy:.2}"));
            score = score.saturating_add(20);
        }
        if host.matches('.').count() >= 3 || host.matches('-').count() >= 3 {
            flags.push("excessive_subdomains_or_hyphens".into());
            score = score.saturating_add(15);
        }
        for bad_tld in [".zip", ".mov", ".top", ".xyz", ".tk", ".gq", ".ml", ".cf", ".click", ".loan"] {
            if host.ends_with(bad_tld) {
                flags.push(format!("high_abuse_tld:{bad_tld}"));
                score = score.saturating_add(15);
                break;
            }
        }
        for lure in [
            "login", "verify", "secure", "account", "update", "wallet", "banking", "paypal",
            "microsoft", "apple", "amazon", "chase", "wellsfargo", "dhl", "usps", "irs",
        ] {
            if host.contains(lure)
                && !host.ends_with(&format!("{lure}.com"))
                && !host.ends_with(&format!("{lure}.gov"))
            {
                flags.push(format!("brand_or_auth_lure_in_host:{lure}"));
                score = score.saturating_add(20);
                break;
            }
        }

        let tor_alive = TcpStream::connect_timeout(
            &"127.0.0.1:9151".parse::<SocketAddr>().unwrap(),
            Duration::from_millis(250),
        )
        .is_ok();

        let mut args: Vec<String> = vec![
            "-sS".into(),
            "-L".into(),
            "--max-redirs".into(),
            "5".into(),
            "--max-time".into(),
            "15".into(),
            "--max-filesize".into(),
            "262144".into(),
            "-A".into(),
            "Mozilla/5.0 (X11; Linux x86_64) caprun-PhishLens/1.0".into(),
            "-i".into(),
        ];

        let fetched_via = if via_tor && tor_alive {
            args.push("--socks5-hostname".into());
            args.push("127.0.0.1:9150".into());
            "tor_socks5h_9150".to_string()
        } else if via_tor {
            flags.push("tor_offline_fell_back_to_direct".into());
            "direct_fallback".to_string()
        } else {
            "direct".to_string()
        };
        args.push("--".into());
        args.push(u.to_string());

        let out = Command::new("curl")
            .args(&args)
            .output()
            .map_err(|e| format!("curl detonation failed: {e}"))?;

        let raw = String::from_utf8_lossy(&out.stdout).to_string();
        let (headers, body) = raw
            .rsplit_once("\r\n\r\n")
            .or_else(|| raw.rsplit_once("\n\n"))
            .unwrap_or(("", raw.as_str()));

        let status_line = headers
            .lines()
            .find(|l| l.starts_with("HTTP/"))
            .unwrap_or("HTTP (no response)")
            .to_string();

        let redirect_chain: Vec<String> = raw
            .lines()
            .filter_map(|l| {
                let low = l.to_ascii_lowercase();
                if low.starts_with("location:") {
                    Some(l[9..].trim().to_string())
                } else {
                    None
                }
            })
            .collect();

        if redirect_chain.len() >= 2 {
            flags.push(format!("multi_hop_redirect_chain:{}", redirect_chain.len()));
            score = score.saturating_add(10);
        }

        let low_body = body.to_ascii_lowercase();
        let title = extract_html_title(body);
        let form_count = low_body.matches("<form").count();
        let has_password_field =
            low_body.contains("type=\"password\"") || low_body.contains("type='password'") || low_body.contains("type=password");
        let external_form_action = low_body.contains("<form")
            && (low_body.contains("action=\"http://") || low_body.contains("action=\"https://"))
            && !low_body.contains(&format!("action=\"https://{host}"));

        if has_password_field {
            flags.push("credential_password_input_detected".into());
            score = score.saturating_add(20);
        }
        if external_form_action {
            flags.push("form_posts_to_external_domain".into());
            score = score.saturating_add(25);
        }

        let mut obfuscated_js_hits = Vec::new();
        for pat in ["eval(", "atob(", "fromcharcode", "document.write(", "window.location.replace"] {
            if low_body.contains(pat) {
                obfuscated_js_hits.push(pat.to_string());
            }
        }
        if obfuscated_js_hits.len() >= 2 {
            flags.push("obfuscated_js_redirection_or_eval".into());
            score = score.saturating_add(15);
        }

        let verdict = if score >= 65 {
            "LIKELY_PHISHING".to_string()
        } else if score >= 35 {
            "SUSPICIOUS_REVIEW".to_string()
        } else {
            "LOW_RISK".to_string()
        };

        Ok(PhishEvidence {
            url: u.to_string(),
            host,
            fetched_via,
            domain_entropy: (domain_entropy * 100.0).round() / 100.0,
            status_line,
            redirect_chain,
            title,
            has_password_field,
            form_count,
            external_form_action,
            obfuscated_js_hits,
            heuristic_flags: flags,
            heuristic_score: score.min(100),
            verdict,
            html_snippet: body.chars().take(1200).collect(),
            llm_verdict: None,
        })
    }

    // ==================== VOCALPRISM ====================

    pub fn analyze_vocal(&self, wav_bytes: Option<&[u8]>, transcript: &str) -> VocalPrismReport {
        let mut flags = Vec::new();
        let mut audio_analyzed = false;
        let mut sample_rate = 0u32;
        let mut duration_sec = 0.0f64;
        let mut rms_cv = 0.0f64;
        let mut zcr_cv = 0.0f64;
        let mut high_band_ratio = 0.0f64;
        let mut silence_ratio = 0.0f64;
        let mut synth_score = 0u8;

        if let Some(bytes) = wav_bytes.filter(|b| b.len() >= 44) {
            if let Some((sr, samples)) = decode_wav_pcm16(bytes) {
                if samples.len() >= 512 {
                    audio_analyzed = true;
                    sample_rate = sr;
                    duration_sec = ((samples.len() as f64 / sr.max(1) as f64) * 100.0).round() / 100.0;

                    let frame_len = 256usize;
                    let mut rms_vals = Vec::new();
                    let mut zcr_vals = Vec::new();
                    let mut diff_ratios = Vec::new();
                    let mut silent_frames = 0usize;

                    for chunk in samples.chunks_exact(frame_len) {
                        let mut sum_sq = 0.0f64;
                        let mut zcr = 0usize;
                        let mut diff_sq = 0.0f64;
                        for i in 0..chunk.len() {
                            let s = chunk[i] as f64;
                            sum_sq += s * s;
                            if i > 0 {
                                let p = chunk[i - 1] as f64;
                                if (s >= 0.0 && p < 0.0) || (s < 0.0 && p >= 0.0) {
                                    zcr += 1;
                                }
                                let d = s - p;
                                diff_sq += d * d;
                            }
                        }
                        let rms = (sum_sq / frame_len as f64).sqrt();
                        if rms < 0.008 {
                            silent_frames += 1;
                        } else {
                            rms_vals.push(rms);
                            zcr_vals.push(zcr as f64 / frame_len as f64);
                            let diff_rms = (diff_sq / frame_len as f64).sqrt();
                            diff_ratios.push((diff_rms / rms.max(1e-6)).min(2.0));
                        }
                    }

                    let total_frames = (samples.len() / frame_len).max(1);
                    silence_ratio = ((silent_frames as f64 / total_frames as f64) * 1000.0).round() / 1000.0;
                    rms_cv = (coeff_variation(&rms_vals) * 1000.0).round() / 1000.0;
                    zcr_cv = (coeff_variation(&zcr_vals) * 1000.0).round() / 1000.0;
                    high_band_ratio = if diff_ratios.is_empty() {
                        0.0
                    } else {
                        ((diff_ratios.iter().sum::<f64>() / diff_ratios.len() as f64) * 1000.0).round()
                            / 1000.0
                    };

                    // Vocoder / TTS artifacts: overly uniform frame loudness, low ZCR jitter, sharp HF rolloff, digital zero-floor silence
                    if rms_vals.len() >= 10 {
                        if rms_cv > 0.0 && rms_cv < 0.30 {
                            flags.push(format!("unnaturally_uniform_loudness_cv:{rms_cv}"));
                            synth_score = synth_score.saturating_add(30);
                        }
                        if zcr_cv > 0.0 && zcr_cv < 0.35 {
                            flags.push(format!("flat_pitch_zcr_variance:{zcr_cv}"));
                            synth_score = synth_score.saturating_add(25);
                        }
                        if high_band_ratio < 0.22 {
                            flags.push(format!("vocoder_high_freq_rolloff:{high_band_ratio}"));
                            synth_score = synth_score.saturating_add(25);
                        }
                        if silence_ratio > 0.45 {
                            flags.push(format!("gated_digital_silence_floor:{silence_ratio}"));
                            synth_score = synth_score.saturating_add(15);
                        }
                    }
                }
            } else {
                flags.push("unsupported_audio_format_expected_16bit_pcm_wav".into());
            }
        }

        // Social-engineering scam script heuristics
        let t_low = transcript.to_ascii_lowercase();
        let mut scam_score = 0u8;
        let scam_rules: &[(&str, &str, u8)] = &[
            ("gift card", "payment_lure_gift_card", 35),
            ("wire transfer", "payment_lure_wire_transfer", 30),
            ("bitcoin", "payment_lure_crypto_atm", 30),
            ("crypto", "payment_lure_crypto", 25),
            ("zelle", "payment_lure_instant_transfer", 20),
            ("don't tell", "secrecy_isolation_tactic", 30),
            ("do not tell", "secrecy_isolation_tactic", 30),
            ("keep this between us", "secrecy_isolation_tactic", 30),
            ("urgent", "artificial_urgency", 15),
            ("immediately", "artificial_urgency", 15),
            ("arrest", "authority_coercion_arrest", 30),
            ("warrant", "authority_coercion_warrant", 30),
            ("social security", "pii_harvest_ssn", 30),
            ("verification code", "otp_account_takeover", 35),
            ("one-time code", "otp_account_takeover", 35),
            ("6-digit code", "otp_account_takeover", 35),
            ("anydesk", "remote_access_trojan_anydesk", 40),
            ("teamviewer", "remote_access_trojan_teamviewer", 40),
            ("jail", "emergency_family_scam", 25),
            ("bail", "emergency_family_scam", 25),
        ];

        for (needle, label, weight) in scam_rules {
            if t_low.contains(needle) {
                flags.push((*label).to_string());
                scam_score = scam_score.saturating_add(*weight);
            }
        }
        scam_score = scam_score.min(100);
        synth_score = synth_score.min(100);

        let combined_risk = synth_score.max(scam_score).max(
            ((synth_score as u16 + scam_score as u16) * 6 / 10).min(100) as u8,
        );

        let verdict = if combined_risk >= 65 {
            "HIGH_RISK_DEEPFAKE_OR_SCAM".to_string()
        } else if combined_risk >= 35 {
            "SUSPICIOUS_VERIFY_CALLER".to_string()
        } else {
            "LOW_RISK".to_string()
        };

        let broker_sock = std::env::var("HOME")
            .map(|h| format!("{h}/.cas/vulkan.sock"))
            .unwrap_or_else(|_| "/tmp/vulkan.sock".into());

        VocalPrismReport {
            ok: true,
            wgsl_shader_ready: Path::new("wgsl/vocal_fft.wgsl").exists(),
            vulkan_broker_online: Path::new(&broker_sock).exists(),
            audio_analyzed,
            sample_rate,
            duration_sec,
            rms_cv,
            zcr_cv,
            high_band_ratio,
            silence_ratio,
            synthetic_voice_score: synth_score,
            scam_script_score: scam_score,
            combined_risk,
            verdict,
            flags,
            llm_triage: None,
        }
    }
}

// ==================== INTERNAL HELPERS ====================

fn classify_ai_agent(comm: &str, cmd: &str, exe: &str) -> Option<String> {
    let c = comm.to_ascii_lowercase();
    let full = format!("{c} {} {}", cmd.to_ascii_lowercase(), exe.to_ascii_lowercase());
    let markers: &[(&str, &str)] = &[
        ("claude", "Claude Code / Agent"),
        ("codex", "Codex CLI Agent"),
        ("copilot", "Copilot Agent"),
        ("cursor", "Cursor AI"),
        ("windsurf", "Windsurf AI"),
        ("aider", "Aider Coding Agent"),
        ("openclaw", "OpenClaw Agent"),
        ("ollama", "Ollama Local LLM"),
        ("llama-server", "llama.cpp Server"),
        ("mcp-server", "MCP Server"),
        ("modelcontextprotocol", "MCP Server"),
        ("langchain", "LangChain Agent"),
        ("autogen", "AutoGen Agent"),
        ("crewai", "CrewAI Agent"),
        ("openai", "OpenAI SDK Worker"),
        ("anthropic", "Anthropic SDK Worker"),
    ];
    for (pat, label) in markers {
        if full.contains(pat) {
            return Some((*label).to_string());
        }
    }
    if (c == "node" || c == "python3" || c == "python" || c == "uvx" || c == "npx")
        && (full.contains(" mcp") || full.contains("/mcp") || full.contains("agent"))
    {
        return Some("Local MCP / AI Script".into());
    }
    None
}

fn read_proc_state(pid: u32) -> String {
    if let Ok(st) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(rp) = st.rfind(')') {
            if let Some(ch) = st[rp + 2..].chars().next() {
                if ch == 'T' || ch == 't' {
                    return "FROZEN".into();
                }
            }
        }
    }
    "RUNNING".into()
}

fn build_proc_socket_map() -> HashMap<u64, (u16, String)> {
    let mut map = HashMap::new();
    for tbl in ["/proc/net/tcp", "/proc/net/udp"] {
        if let Ok(txt) = fs::read_to_string(tbl) {
            for line in txt.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    continue;
                }
                let Ok(ino) = cols[9].parse::<u64>() else { continue };
                if ino == 0 {
                    continue;
                }
                let lport = cols[1]
                    .split(':')
                    .nth(1)
                    .and_then(|h| u16::from_str_radix(h, 16).ok())
                    .unwrap_or(0);
                let remote = decode_hex_ipv4_port(cols[2]);
                map.insert(ino, (lport, remote));
            }
        }
    }
    map
}

fn decode_hex_ipv4_port(hex: &str) -> String {
    let Some((ip_h, port_h)) = hex.split_once(':') else {
        return hex.to_string();
    };
    let port = u16::from_str_radix(port_h, 16).unwrap_or(0);
    if ip_h.len() == 8 {
        if let Ok(v) = u32::from_str_radix(ip_h, 16) {
            let b = v.to_le_bytes();
            return format!("{}.{}.{}.{}:{port}", b[0], b[1], b[2], b[3]);
        }
    }
    format!("{ip_h}:{port}")
}

fn detect_secret_patterns(payload: &[u8]) -> Vec<String> {
    if payload.is_empty() {
        return Vec::new();
    }
    let s = String::from_utf8_lossy(&payload[..payload.len().min(8192)]);
    let mut hits = Vec::new();
    let checks: &[(&str, &str)] = &[
        ("sk-ant-", "Anthropic_API_Key"),
        ("sk-proj-", "OpenAI_API_Key"),
        ("ghp_", "GitHub_PAT"),
        ("github_pat_", "GitHub_FineGrained_PAT"),
        ("AKIA", "AWS_Access_Key"),
        ("BEGIN OPENSSH PRIVATE KEY", "SSH_Private_Key"),
        ("BEGIN RSA PRIVATE KEY", "RSA_Private_Key"),
        ("xoxb-", "Slack_Bot_Token"),
        ("AIzaSy", "Google_API_Key"),
    ];
    for (needle, tag) in checks {
        if s.contains(needle) {
            hits.push((*tag).to_string());
        }
    }
    hits
}

fn classify_mac_vendor(mac: &str) -> (&'static str, &'static str) {
    let p = &mac[..mac.len().min(8)];
    match p {
        "00:1A:8A" | "38:01:95" | "50:85:69" | "78:BD:BC" | "CC:6E:A4" | "F4:7B:5E" => {
            ("Samsung", "Smart TV / Mobile")
        }
        "00:E0:91" | "14:C9:13" | "3C:CD:93" | "78:5D:C8" | "A8:23:FE" | "C8:08:E9" => {
            ("LG Electronics", "Smart TV / Appliance")
        }
        "A4:8D:3B" | "D8:5B:2A" | "E8:AB:FA" => ("Vizio", "Smart TV (ACR)"),
        "00:0D:4B" | "B0:A7:37" | "C8:3A:6B" | "D8:31:34" => ("Roku", "Streaming / TV"),
        "00:13:EF" | "24:41:8C" | "68:3E:34" => ("Hisense", "Smart TV (VIDAA/GoogleTV)"),
        "00:1D:BA" | "30:52:CB" | "AC:9B:0A" => ("Sony", "Smart TV / Console"),
        "44:65:0D" | "68:54:FD" | "FC:65:DE" => ("Amazon", "FireTV / Echo IoT"),
        "24:6F:28" | "30:AE:A4" | "7C:DF:A1" => ("Espressif", "Wi-Fi IoT Sensor"),
        "10:D5:61" | "50:8A:06" | "D8:F1:5B" => ("Tuya", "Smart Home IoT"),
        "3C:28:6D" | "54:60:09" | "F4:F5:D8" => ("Google", "Pixel / Cast / Nest"),
        _ => ("LAN Device", "Host / IoT"),
    }
}

fn extract_host(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_ascii_lowercase()
}

fn extract_html_title(html: &str) -> String {
    let low = html.to_ascii_lowercase();
    if let Some(s) = low.find("<title") {
        if let Some(gt) = low[s..].find('>') {
            let start = s + gt + 1;
            if let Some(end) = low[start..].find("</title>") {
                return html[start..start + end].trim().chars().take(120).collect();
            }
        }
    }
    String::new()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    ent
}

fn decode_wav_pcm16(bytes: &[u8]) -> Option<(u32, Vec<f32>)> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    let mut sample_rate = 16000u32;
    let mut channels = 1u16;
    let mut bits_per_sample = 16u16;

    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let sz = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let data_start = pos + 8;
        let data_end = (data_start + sz).min(bytes.len());

        if id == b"fmt " && data_end - data_start >= 16 {
            let audio_fmt = u16::from_le_bytes([bytes[data_start], bytes[data_start + 1]]);
            if audio_fmt != 1 {
                return None; // PCM only
            }
            channels = u16::from_le_bytes([bytes[data_start + 2], bytes[data_start + 3]]).max(1);
            sample_rate = u32::from_le_bytes([
                bytes[data_start + 4],
                bytes[data_start + 5],
                bytes[data_start + 6],
                bytes[data_start + 7],
            ]);
            bits_per_sample = u16::from_le_bytes([bytes[data_start + 14], bytes[data_start + 15]]);
        } else if id == b"data" && bits_per_sample == 16 {
            let stride = (channels as usize) * 2;
            let mut out = Vec::with_capacity((data_end - data_start) / stride.max(2));
            let mut i = data_start;
            while i + 1 < data_end {
                let s = i16::from_le_bytes([bytes[i], bytes[i + 1]]) as f32 / 32768.0;
                out.push(s);
                i += stride.max(2);
                if out.len() >= 480_000 {
                    break;
                }
            }
            return Some((sample_rate, out));
        }

        pos = data_start + sz + (sz & 1);
    }
    None
}

fn coeff_variation(vals: &[f64]) -> f64 {
    if vals.len() < 2 {
        return 0.0;
    }
    let m = vals.iter().sum::<f64>() / vals.len() as f64;
    if m.abs() < 1e-9 {
        return 0.0;
    }
    let var = vals.iter().map(|v| (v - m).powi(2)).sum::<f64>() / vals.len() as f64;
    var.sqrt() / m
}
