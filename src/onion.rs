use qrcode::{render::svg, QrCode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SOCKS_PORT: u16 = 9150;
const CTRL_PORT: u16 = 9151;
const DNS_PORT: u16 = 9153;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CircuitHop {
    pub fingerprint: String,
    pub nickname: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionCircuit {
    pub id: String,
    pub status: String,
    pub purpose: String,
    pub hops: Vec<CircuitHop>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionStatus {
    pub ok: bool,
    pub tor_installed: bool,
    pub running: bool,
    pub socks_addr: String,
    pub control_addr: String,
    pub dns_addr: String,
    pub exit_nodes: String,
    pub strict_nodes: bool,
    pub bootstrap: String,
    pub circuits: Vec<OnionCircuit>,
    pub browser_cmd: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionFetchResult {
    pub ok: bool,
    pub url: String,
    pub status_line: String,
    pub headers: String,
    pub body_preview: String,
    pub byte_len: usize,
    pub trap_score: u8,
    pub verdict: String,
    pub traps: Vec<String>,
}

#[derive(Clone)]
pub struct OnionRouter {
    base_dir: PathBuf,
    data_dir: PathBuf,
    torrc_path: PathBuf,
    pid_path: PathBuf,
    log_path: PathBuf,
    exit_nodes: Arc<RwLock<String>>,
    strict_nodes: Arc<RwLock<bool>>,
    hs_enabled: Arc<RwLock<bool>>,
    hs_auth: Arc<RwLock<bool>>,
    recent_traps: Arc<RwLock<VecDeque<OnionThreatEvent>>>,
    auto_rotate: Arc<RwLock<bool>>,
    last_auto_rotate: Arc<RwLock<u64>>,
}

impl Default for OnionRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl OnionRouter {
    pub fn new() -> Self {
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"));
        let base_dir = home.join(".config").join("caprun").join("onion");
        let data_dir = base_dir.join("data");
        let _ = fs::create_dir_all(&data_dir);
        let _ = fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));

        Self {
            torrc_path: base_dir.join("torrc"),
            pid_path: base_dir.join("tor.pid"),
            log_path: base_dir.join("tor.log"),
            base_dir: base_dir.clone(),
            data_dir,
            exit_nodes: Arc::new(RwLock::new(String::new())),
            strict_nodes: Arc::new(RwLock::new(true)),
            hs_enabled: Arc::new(RwLock::new(base_dir.join("opsdeck_hs").join("hostname").exists())),
            hs_auth: Arc::new(RwLock::new(base_dir.join("opsdeck_hs").join("authorized_clients").join("caprun_mobile.auth").exists())),
            recent_traps: Arc::new(RwLock::new(VecDeque::new())),
            auto_rotate: Arc::new(RwLock::new(false)),
            last_auto_rotate: Arc::new(RwLock::new(0)),
        }
    }

    pub fn start(&self, exit_spec: Option<&str>, strict: Option<bool>) -> Result<OnionStatus, String> {
        if !bin_exists("tor") {
            return Err("`tor` binary not found. Install with: sudo apt-get install -y tor".into());
        }
        if let Some(spec) = exit_spec {
            *self.exit_nodes.write().unwrap() = normalize_exit_spec(spec);
        }
        if let Some(st) = strict {
            *self.strict_nodes.write().unwrap() = st;
        }
        self.write_torrc()?;

        if self.is_control_alive() {
            let _ = self.apply_exit_live();
            return Ok(self.status());
        }

        let out = Command::new("tor")
            .args([
                "-f",
                &self.torrc_path.to_string_lossy(),
                "--RunAsDaemon",
                "1",
            ])
            .output()
            .map_err(|e| format!("Failed to start tor: {e}"))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Err(format!("tor startup failed: {err} {stdout}"));
        }

        // Wait briefly for ControlPort cookie to appear
        for _ in 0..15 {
            if self.is_control_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        Ok(self.status())
    }

    pub fn stop(&self) -> Result<OnionStatus, String> {
        if self.is_control_alive() {
            let _ = self.control_cmd("SIGNAL SHUTDOWN");
            std::thread::sleep(Duration::from_millis(300));
        }
        if let Ok(pid_str) = fs::read_to_string(&self.pid_path) {
            if let Ok(pid) = pid_str.trim().parse::<u32>() {
                let _ = Command::new("kill").arg(pid.to_string()).status();
            }
        }
        let _ = fs::remove_file(&self.pid_path);
        Ok(self.status())
    }

    pub fn set_exit(&self, raw_spec: &str, strict: bool) -> Result<OnionStatus, String> {
        let norm = normalize_exit_spec(raw_spec);
        *self.exit_nodes.write().unwrap() = norm;
        *self.strict_nodes.write().unwrap() = strict;
        self.write_torrc()?;

        if self.is_control_alive() {
            self.apply_exit_live()?;
        }
        Ok(self.status())
    }

    pub fn new_identity(&self) -> Result<String, String> {
        if !self.is_control_alive() {
            return Err("Onion router is not running".into());
        }
        self.control_cmd("SIGNAL NEWNYM")?;
        Ok("New 3-hop circuit identity requested (SIGNAL NEWNYM).".into())
    }

    pub fn check_exit_ip(&self) -> Result<serde_json::Value, String> {
        if !self.is_control_alive() {
            return Err("Start the Onion Router first before checking Tor exit IP".into());
        }
        let out = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "14",
                "--socks5-hostname",
                &format!("127.0.0.1:{SOCKS_PORT}"),
                "https://check.torproject.org/api/ip",
            ])
            .output()
            .map_err(|e| format!("curl failed: {e}"))?;

        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let txt = String::from_utf8_lossy(&out.stdout);
        serde_json::from_str(&txt).map_err(|_| format!("Unexpected Tor check response: {txt}"))
    }

    pub fn fetch_onion(&self, url: &str) -> Result<OnionFetchResult, String> {
        if !self.is_control_alive() {
            return Err("Start the Onion Router first to browse .onion addresses".into());
        }
        let u = url.trim();
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err("URL must begin with http:// or https://".into());
        }
        if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("URL contains invalid whitespace or control characters".into());
        }

        let out = Command::new("curl")
            .args([
                "-sS",
                "-L",
                "--max-time",
                "25",
                "--max-filesize",
                "262144",
                "--socks5-hostname",
                &format!("127.0.0.1:{SOCKS_PORT}"),
                "-i",
                "--",
                u,
            ])
            .output()
            .map_err(|e| format!("curl execution failed: {e}"))?;

        if !out.status.success() && out.stdout.is_empty() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }

        let raw = String::from_utf8_lossy(&out.stdout);
        let (headers, body) = raw
            .split_once("\r\n\r\n")
            .or_else(|| raw.split_once("\n\n"))
            .unwrap_or(("", raw.as_ref()));

        let status_line = headers.lines().next().unwrap_or("HTTP (no status line)").to_string();
        let preview: String = body.chars().take(4000).collect();

        let (trap_score, verdict, traps) = scan_onion_page_traps(u, headers, body);
        if !traps.is_empty() {
            let mut q = self.recent_traps.write().unwrap();
            for t in &traps {
                if q.len() >= 40 {
                    q.pop_front();
                }
                q.push_back(OnionThreatEvent {
                    ts: now_s(),
                    severity: if trap_score >= 60 { "CRITICAL".into() } else { "HIGH".into() },
                    category: "PAGE_TRAP".into(),
                    detail: format!("{u} -> {t}"),
                });
            }
        }

        Ok(OnionFetchResult {
            ok: true,
            url: u.to_string(),
            status_line,
            headers: headers.to_string(),
            body_preview: preview,
            byte_len: body.len(),
            trap_score,
            verdict,
            traps,
        })
    }

    pub fn status(&self) -> OnionStatus {
        let tor_installed = bin_exists("tor");
        let running = self.is_control_alive();
        let exit_nodes = self.exit_nodes.read().unwrap().clone();
        let strict_nodes = *self.strict_nodes.read().unwrap();

        let mut bootstrap = if running {
            "Connecting...".to_string()
        } else {
            "Stopped".to_string()
        };
        let mut circuits = Vec::new();

        if running {
            if let Ok(lines) = self.control_cmd("GETINFO status/bootstrap-phase") {
                if let Some(l) = lines.iter().find(|s| s.contains("PROGRESS=")) {
                    bootstrap = l
                        .trim_start_matches("250-status/bootstrap-phase=")
                        .to_string();
                }
            }
            if let Ok(lines) = self.control_cmd("GETINFO circuit-status") {
                circuits = parse_circuits(&lines);
            }
        }

        OnionStatus {
            ok: true,
            tor_installed,
            running,
            socks_addr: format!("127.0.0.1:{SOCKS_PORT}"),
            control_addr: format!("127.0.0.1:{CTRL_PORT}"),
            dns_addr: format!("127.0.0.1:{DNS_PORT}"),
            exit_nodes,
            strict_nodes,
            bootstrap,
            circuits,
            browser_cmd: format!(
                "chromium --user-data-dir=/tmp/caprun-onion-browser --incognito --proxy-server=\"socks5://127.0.0.1:{SOCKS_PORT}\" --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\" --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic --disable-background-networking"
            ),
        }
    }

    fn write_torrc(&self) -> Result<(), String> {
        let exit = self.exit_nodes.read().unwrap().clone();
        let strict = *self.strict_nodes.read().unwrap();
        let _ = fs::create_dir_all(&self.base_dir);
        let _ = fs::create_dir_all(&self.data_dir);

        let mut cfg = format!(
            "SocksPort 127.0.0.1:{SOCKS_PORT}\n\
             ControlPort 127.0.0.1:{CTRL_PORT}\n\
             DNSPort 127.0.0.1:{DNS_PORT}\n\
             CookieAuthentication 1\n\
             DataDirectory {}\n\
             PidFile {}\n\
             Log notice file {}\n",
            self.data_dir.display(),
            self.pid_path.display(),
            self.log_path.display()
        );
        if !exit.is_empty() {
            cfg.push_str(&format!("ExitNodes {exit}\n"));
            cfg.push_str(&format!("StrictNodes {}\n", if strict { 1 } else { 0 }));
        }
        if *self.hs_enabled.read().unwrap() {
            let hs_dir = self.base_dir.join("opsdeck_hs");
            let _ = fs::create_dir_all(&hs_dir);
            let _ = fs::set_permissions(&hs_dir, fs::Permissions::from_mode(0o700));
            cfg.push_str(&format!(
                "HiddenServiceDir {}\nHiddenServiceVersion 3\nHiddenServicePort 80 127.0.0.1:8095\n",
                hs_dir.display()
            ));
        }
        fs::write(&self.torrc_path, cfg).map_err(|e| format!("Failed writing torrc: {e}"))?;
        let _ = fs::set_permissions(&self.torrc_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    fn apply_exit_live(&self) -> Result<(), String> {
        let exit = self.exit_nodes.read().unwrap().clone();
        let strict = *self.strict_nodes.read().unwrap();
        if exit.is_empty() {
            self.control_cmd("RESETCONF ExitNodes StrictNodes")?;
        } else {
            let cmd = format!(
                "SETCONF ExitNodes=\"{exit}\" StrictNodes={}",
                if strict { 1 } else { 0 }
            );
            self.control_cmd(&cmd)?;
        }
        let _ = self.control_cmd("SIGNAL NEWNYM");
        Ok(())
    }

    fn is_control_alive(&self) -> bool {
        let addr: SocketAddr = format!("127.0.0.1:{CTRL_PORT}").parse().unwrap();
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    fn control_cmd(&self, cmd: &str) -> Result<Vec<String>, String> {
        let addr: SocketAddr = format!("127.0.0.1:{CTRL_PORT}").parse().unwrap();
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map_err(|e| format!("ControlPort connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let mut writer = stream
            .try_clone()
            .map_err(|e| format!("Socket clone failed: {e}"))?;
        let mut reader = BufReader::new(stream);

        let cookie_path = self.data_dir.join("control_auth_cookie");
        let cookie_bytes = fs::read(&cookie_path)
            .map_err(|e| format!("Missing Tor auth cookie ({}): {e}", cookie_path.display()))?;
        let cookie_hex: String = cookie_bytes.iter().map(|b| format!("{b:02x}")).collect();

        write!(writer, "AUTHENTICATE {cookie_hex}\r\n").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let mut auth_resp = String::new();
        reader.read_line(&mut auth_resp).map_err(|e| e.to_string())?;
        if !auth_resp.starts_with("250") {
            return Err(format!("Tor ControlPort auth rejected: {}", auth_resp.trim()));
        }

        write!(writer, "{cmd}\r\n").map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        let mut in_data = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
            if in_data {
                if trimmed == "." {
                    in_data = false;
                } else {
                    out.push(trimmed);
                }
                continue;
            }
            if trimmed.starts_with("250+") {
                in_data = true;
                out.push(trimmed);
            } else if trimmed.starts_with("250-") {
                out.push(trimmed);
            } else if trimmed.starts_with("250 ") || trimmed == "250" {
                out.push(trimmed);
                break;
            } else if trimmed.starts_with('4') || trimmed.starts_with('5') {
                return Err(trimmed);
            }
        }

        let _ = write!(writer, "QUIT\r\n");
        Ok(out)
    }
}

fn normalize_exit_spec(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("auto") || t.eq_ignore_ascii_case("any") {
        return String::new();
    }
    let mut parts = Vec::new();
    for item in t.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()) {
            parts.push(format!("{{{}}}", s.to_ascii_lowercase()));
        } else {
            parts.push(s.to_string());
        }
    }
    parts.join(",")
}

fn parse_circuits(lines: &[String]) -> Vec<OnionCircuit> {
    let mut out = Vec::new();
    for l in lines {
        let cols: Vec<&str> = l.split_whitespace().collect();
        if cols.len() < 3 || cols[1] != "BUILT" {
            continue;
        }
        let hops: Vec<CircuitHop> = cols[2]
            .split(',')
            .filter(|h| !h.is_empty())
            .map(|h| {
                let (fp, nick) = h
                    .split_once('~')
                    .or_else(|| h.split_once('='))
                    .unwrap_or((h, "relay"));
                CircuitHop {
                    fingerprint: fp.trim_start_matches('$').chars().take(10).collect(),
                    nickname: nick.to_string(),
                }
            })
            .collect();
        if hops.is_empty() {
            continue;
        }
        let purpose = cols
            .iter()
            .find_map(|c| c.strip_prefix("PURPOSE="))
            .unwrap_or("GENERAL")
            .to_string();
        out.push(OnionCircuit {
            id: cols[0].to_string(),
            status: cols[1].to_string(),
            purpose,
            hops,
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

fn bin_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExitRelayInfo {
    pub nickname: String,
    pub fingerprint: String,
    pub ip: String,
    pub country: String,
    pub country_name: String,
    pub as_name: String,
    pub bandwidth_mbps: f64,
    pub consensus_weight: u64,
    pub flags: Vec<String>,
}

impl OnionRouter {
    /// Queries Tor Project Onionoo for live running Exit relays filtered by country,
    /// IP/nickname/ASN substring, and minimum observed bandwidth (Mbps).
    pub fn search_exit_relays(
        &self,
        country: &str,
        query: &str,
        min_mbps: f64,
        limit: usize,
        via_tor: bool,
    ) -> Result<(String, Vec<ExitRelayInfo>), String> {
        let mut url = String::from(
            "https://onionoo.torproject.org/details?type=relay&running=true&flag=Exit&order=-consensus_weight&limit=150&fields=nickname,fingerprint,or_addresses,exit_addresses,country,country_name,observed_bandwidth,consensus_weight,flags,as_name",
        );

        let cc = country.trim().to_ascii_lowercase();
        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
            url.push_str("&country=");
            url.push_str(&cc);
        }

        let q = query.trim();
        if !q.is_empty() {
            url.push_str("&search=");
            url.push_str(&url_encode_q(q));
        }

        let mut args: Vec<String> = vec!["-sS".into(), "--max-time".into(), "15".into()];
        let source = if via_tor {
            if !self.is_control_alive() {
                return Err("Onion Router is stopped. Start it first or uncheck 'Via Tor'.".into());
            }
            args.push("--socks5-hostname".into());
            args.push(format!("127.0.0.1:{SOCKS_PORT}"));
            "onionoo_via_tor".to_string()
        } else {
            "onionoo_direct".to_string()
        };
        args.push(url);

        let out = Command::new("curl")
            .args(&args)
            .output()
            .map_err(|e| format!("curl failed querying Onionoo: {e}"))?;

        if !out.status.success() {
            return Err(format!(
                "Onionoo query failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("Invalid Onionoo JSON response: {e}"))?;

        let arr = parsed["relays"]
            .as_array()
            .ok_or_else(|| "Onionoo response missing 'relays' array".to_string())?;

        let q_low = q.to_ascii_lowercase();
        let mut relays: Vec<ExitRelayInfo> = Vec::new();

        for item in arr {
            let nickname = item["nickname"].as_str().unwrap_or("unnamed").to_string();
            let fingerprint = item["fingerprint"].as_str().unwrap_or("").to_string();
            if fingerprint.is_empty() {
                continue;
            }

            let exit_ips: Vec<String> = item["exit_addresses"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let or_addrs: Vec<String> = item["or_addresses"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();

            let ip = exit_ips
                .first()
                .cloned()
                .or_else(|| {
                    or_addrs
                        .iter()
                        .find(|a| !a.starts_with('['))
                        .and_then(|a| a.split(':').next())
                        .map(String::from)
                })
                .or_else(|| {
                    or_addrs
                        .first()
                        .map(|a| a.trim_start_matches('[').split(']').next().unwrap_or(a).to_string())
                })
                .unwrap_or_else(|| "unknown".into());

            let obs_bps = item["observed_bandwidth"].as_u64().unwrap_or(0);
            let bandwidth_mbps = ((obs_bps as f64 * 8.0) / 1_000_000.0 * 10.0).round() / 10.0;
            if bandwidth_mbps < min_mbps {
                continue;
            }

            let country_code = item["country"].as_str().unwrap_or("??").to_ascii_uppercase();
            let country_name = item["country_name"].as_str().unwrap_or("").to_string();
            let as_name = item["as_name"].as_str().unwrap_or("").to_string();
            let consensus_weight = item["consensus_weight"].as_u64().unwrap_or(0);
            let flags: Vec<String> = item["flags"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();

            if !q_low.is_empty() {
                let hay = format!(
                    "{nickname} {fingerprint} {ip} {} {} {as_name} {country_name}",
                    exit_ips.join(" "),
                    or_addrs.join(" ")
                )
                .to_ascii_lowercase();
                if !hay.contains(&q_low) {
                    continue;
                }
            }

            relays.push(ExitRelayInfo {
                nickname,
                fingerprint,
                ip,
                country: country_code,
                country_name,
                as_name,
                bandwidth_mbps,
                consensus_weight,
                flags,
            });
        }

        relays.sort_by(|a, b| {
            b.bandwidth_mbps
                .partial_cmp(&a.bandwidth_mbps)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.consensus_weight.cmp(&a.consensus_weight))
        });
        relays.truncate(limit.clamp(1, 100));

        Ok((source, relays))
    }
}

fn url_encode_q(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b':' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionServiceStatus {
    pub ok: bool,
    pub enabled: bool,
    pub running: bool,
    pub onion_host: Option<String>,
    pub onion_url: Option<String>,
    pub client_auth_enabled: bool,
    pub tor_browser_key: Option<String>,
    pub auth_private_line: Option<String>,
    pub svg_qr: Option<String>,
    pub note: String,
}

impl OnionRouter {
    pub fn hidden_service_status(&self) -> OnionServiceStatus {
        let hs_dir = self.base_dir.join("opsdeck_hs");
        let enabled = *self.hs_enabled.read().unwrap();
        let auth_file = hs_dir.join("authorized_clients").join("caprun_mobile.auth");
        let client_auth_enabled = auth_file.exists();
        let onion_host = fs::read_to_string(hs_dir.join("hostname"))
            .ok()
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty());
        let onion_url = onion_host.as_ref().map(|h| format!("http://{h}"));
        let priv_key = fs::read_to_string(self.base_dir.join("opsdeck_hs_client.key"))
            .ok()
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty());

        let auth_private_line = match (&onion_host, &priv_key, client_auth_enabled) {
            (Some(host), Some(pk), true) => {
                let stem = host.trim_end_matches(".onion");
                Some(format!("{stem}:descriptor:x25519:{pk}"))
            }
            _ => None,
        };
        let svg_qr = onion_url.as_deref().and_then(render_onion_qr_svg);
        let running = self.is_control_alive();

        let note = if !enabled {
            "Remote OpsDeck Onion Service is disabled.".into()
        } else if !running {
            "Configured; start Onion Router to publish descriptor.".into()
        } else if onion_host.is_some() {
            if client_auth_enabled {
                "Published over Tor v3 with x25519 client authorization. Enter Tor Browser key on phone/remote client.".into()
            } else {
                "Published over Tor v3 (unauthenticated). Enable x25519 Client Auth for private access.".into()
            }
        } else {
            "Waiting for Tor to publish v3 hostname...".into()
        };

        OnionServiceStatus {
            ok: true,
            enabled,
            running,
            onion_host,
            onion_url,
            client_auth_enabled,
            tor_browser_key: if client_auth_enabled { priv_key } else { None },
            auth_private_line,
            svg_qr,
            note,
        }
    }

    pub fn enable_hidden_service(
        &self,
        require_auth: bool,
        rotate_key: bool,
    ) -> Result<OnionServiceStatus, String> {
        let hs_dir = self.base_dir.join("opsdeck_hs");
        let auth_dir = hs_dir.join("authorized_clients");
        let auth_file = auth_dir.join("caprun_mobile.auth");
        let key_file = self.base_dir.join("opsdeck_hs_client.key");

        fs::create_dir_all(&hs_dir).map_err(|e| format!("mkdir opsdeck_hs failed: {e}"))?;
        let _ = fs::set_permissions(&hs_dir, fs::Permissions::from_mode(0o700));

        if require_auth {
            fs::create_dir_all(&auth_dir).map_err(|e| format!("mkdir authorized_clients failed: {e}"))?;
            let _ = fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700));
            if rotate_key || !auth_file.exists() || !key_file.exists() {
                let (priv_b32, pub_b32) = generate_tor_v3_x25519_b32()?;
                fs::write(&auth_file, format!("descriptor:x25519:{pub_b32}\n"))
                    .map_err(|e| format!("write auth file failed: {e}"))?;
                let _ = fs::set_permissions(&auth_file, fs::Permissions::from_mode(0o600));
                fs::write(&key_file, format!("{priv_b32}\n"))
                    .map_err(|e| format!("write client key failed: {e}"))?;
                let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
            }
        } else if auth_file.exists() {
            let _ = fs::remove_file(&auth_file);
        }

        *self.hs_enabled.write().unwrap() = true;
        *self.hs_auth.write().unwrap() = require_auth;
        self.write_torrc()?;

        if self.is_control_alive() {
            self.control_cmd("SIGNAL RELOAD")?;
        } else {
            self.start(None, None)?;
        }

        for _ in 0..20 {
            if hs_dir.join("hostname").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        Ok(self.hidden_service_status())
    }

    pub fn disable_hidden_service(&self) -> Result<OnionServiceStatus, String> {
        *self.hs_enabled.write().unwrap() = false;
        self.write_torrc()?;
        if self.is_control_alive() {
            let _ = self.control_cmd("SIGNAL RELOAD");
        }
        Ok(self.hidden_service_status())
    }
}

fn generate_tor_v3_x25519_b32() -> Result<(String, String), String> {
    let priv_out = Command::new("openssl")
        .args(["genpkey", "-algorithm", "X25519", "-outform", "DER"])
        .output()
        .map_err(|e| format!("openssl X25519 keygen failed: {e}"))?;
    if !priv_out.status.success() || priv_out.stdout.len() < 32 {
        return Err(format!(
            "openssl genpkey error: {}",
            String::from_utf8_lossy(&priv_out.stderr).trim()
        ));
    }
    let priv_der = priv_out.stdout;
    let raw_priv = &priv_der[priv_der.len() - 32..];

    let mut child = Command::new("openssl")
        .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("openssl pubkey spawn failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&priv_der);
    }
    let pub_out = child
        .wait_with_output()
        .map_err(|e| format!("openssl pubkey wait failed: {e}"))?;
    if !pub_out.status.success() || pub_out.stdout.len() < 32 {
        return Err(format!(
            "openssl pubkey error: {}",
            String::from_utf8_lossy(&pub_out.stderr).trim()
        ));
    }
    let raw_pub = &pub_out.stdout[pub_out.stdout.len() - 32..];

    Ok((base32_nopad(raw_priv), base32_nopad(raw_pub)))
}

fn base32_nopad(data: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHA[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHA[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn render_onion_qr_svg(data: &str) -> Option<String> {
    let code = QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(190, 190)
            .dark_color(svg::Color("#0f172a"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

// ==================== ONION COUNTER-SURVEILLANCE & TARGETING RADAR ====================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionThreatEvent {
    pub ts: u64,
    pub severity: String, // "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    pub category: String, // "PING_ICMP" | "PORT_PROBE" | "WEBRTC_STUN_LEAK" | "DNS_LEAK" | "TOR_LOG_ALERT" | "CIRCUIT_ANOMALY" | "PROXY_PROBE" | "PAGE_TRAP"
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnionRadarReport {
    pub ok: bool,
    pub onion_running: bool,
    pub threat_level: String, // "CLEAR" | "ELEVATED" | "TARGETED"
    pub threat_score: u8,
    pub active_circuits: usize,
    pub ping_probe_count: usize,
    pub leak_count: usize,
    pub tor_log_alerts: usize,
    pub page_trap_count: usize,
    pub auto_rotate: bool,
    pub events: Vec<OnionThreatEvent>,
}

impl OnionRouter {
    pub fn clear_radar(&self) {
        self.recent_traps.write().unwrap().clear();
    }

    pub fn evade_now(&self, release_pinned_exit: bool) -> Result<String, String> {
        if !self.is_control_alive() {
            return Err("Onion Router is stopped — start it first to rotate circuits.".into());
        }
        if release_pinned_exit {
            *self.exit_nodes.write().unwrap() = String::new();
            let _ = self.write_torrc();
            let _ = self.control_cmd("RESETCONF ExitNodes StrictNodes");
        }
        self.control_cmd("SIGNAL NEWNYM")?;
        Ok(if release_pinned_exit {
            "EVADE executed: burned all active circuits (SIGNAL NEWNYM) and released pinned exit node.".into()
        } else {
            "EVADE executed: burned all active circuits and requested fresh 3-hop paths (SIGNAL NEWNYM).".into()
        })
    }

    pub fn threat_radar(
        &self,
        flows: &[(u64, String, String, u16, String, u16, u64, Vec<u8>)],
    ) -> OnionRadarReport {
        let running = self.is_control_alive();
        let mut events: Vec<OnionThreatEvent> = Vec::new();
        let mut score: u8 = 0;
        let mut ping_probe_count = 0usize;
        let mut leak_count = 0usize;
        let mut tor_log_alerts = 0usize;
        let ts = now_s();

        // 1. Wire inspection: ICMP pings, port-probe bursts, WebRTC STUN leaks, non-Tor DNS leaks
        let mut ports_by_src: HashMap<String, HashSet<u16>> = HashMap::new();
        let mut stun_seen = HashSet::new();
        let mut dns_seen = HashSet::new();
        let mut icmp_seen = HashSet::new();

        for (_fid, proto, src_ip, _sp, dst_ip, dst_port, pkts, _payload) in flows {
            let p_up = proto.to_ascii_uppercase();

            // Inbound or wire ICMP ping activity
            if p_up == "ICMP" || p_up == "ICMPV6" {
                let key = format!("{src_ip}->{dst_ip}");
                if icmp_seen.insert(key.clone()) {
                    ping_probe_count += 1;
                    score = score.saturating_add(25);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "HIGH".into(),
                        category: "PING_ICMP".into(),
                        detail: format!("Active ICMP ping detected on wire: {src_ip} -> {dst_ip} ({pkts} pkts)"),
                    });
                }
            }

            // Track distinct destination ports per remote source to spot active port scans
            if !src_ip.starts_with("127.") && *dst_port > 0 {
                ports_by_src.entry(src_ip.clone()).or_default().insert(*dst_port);
            }

            if running {
                // WebRTC STUN/TURN UDP unmasking check (3478, 3479, 5349, 19302, 19305)
                if matches!(*dst_port, 3478 | 3479 | 5349 | 19302 | 19305)
                    && !dst_ip.starts_with("127.")
                {
                    let key = format!("{dst_ip}:{dst_port}");
                    if stun_seen.insert(key.clone()) {
                        leak_count += 1;
                        score = score.saturating_add(45);
                        events.push(OnionThreatEvent {
                            ts,
                            severity: "CRITICAL".into(),
                            category: "WEBRTC_STUN_LEAK".into(),
                            detail: format!("WebRTC STUN/TURN leak outside Tor (:9150) -> {dst_ip}:{dst_port} (can unmask real IP)"),
                        });
                    }
                }

                // Plaintext clearnet DNS leak bypassing Tor DNSPort (:9153)
                if *dst_port == 53 && !dst_ip.starts_with("127.") {
                    if dns_seen.insert(dst_ip.clone()) {
                        leak_count += 1;
                        score = score.saturating_add(25);
                        events.push(OnionThreatEvent {
                            ts,
                            severity: "HIGH".into(),
                            category: "DNS_LEAK".into(),
                            detail: format!("Clearnet DNS (:53) left wlo1 to {dst_ip} while Onion Router is active"),
                        });
                    }
                }
            }
        }

        for (src, ports) in ports_by_src {
            if ports.len() >= 6 {
                ping_probe_count += 1;
                score = score.saturating_add(35);
                events.push(OnionThreatEvent {
                    ts,
                    severity: "HIGH".into(),
                    category: "PORT_PROBE".into(),
                    detail: format!("Host {src} touched {} distinct ports on your wire (active scan/probe)", ports.len()),
                });
            }
        }

        // 2. Tor daemon log forensic audit (path bias, BadExit, HTTP/non-SOCKS localhost probes, TLS/DPI errors)
        if let Ok(log_txt) = fs::read_to_string(&self.log_path) {
            let lines: Vec<&str> = log_txt.lines().collect();
            let start = lines.len().saturating_sub(140);
            let mut seen_cats = HashSet::new();
            for ln in &lines[start..] {
                let low = ln.to_ascii_lowercase();
                if low.contains("path bias") && seen_cats.insert("path_bias") {
                    tor_log_alerts += 1;
                    score = score.saturating_add(45);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "CRITICAL".into(),
                        category: "TOR_LOG_ALERT".into(),
                        detail: format!("Tor Path-Bias warning (possible circuit correlation/attack): {}", trim_log(ln)),
                    });
                } else if low.contains("badexit") && seen_cats.insert("badexit") {
                    tor_log_alerts += 1;
                    score = score.saturating_add(40);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "CRITICAL".into(),
                        category: "TOR_LOG_ALERT".into(),
                        detail: format!("BadExit relay alert in tor.log: {}", trim_log(ln)),
                    });
                } else if (low.contains("as an http proxy") || low.contains("invalid socks") || low.contains("non-socks"))
                    && seen_cats.insert("proxy_probe")
                {
                    tor_log_alerts += 1;
                    score = score.saturating_add(30);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "HIGH".into(),
                        category: "PROXY_PROBE".into(),
                        detail: format!("Localhost :9150 probed by non-SOCKS/HTTP script or misconfigured app: {}", trim_log(ln)),
                    });
                } else if low.contains("clock skew") && seen_cats.insert("clock_skew") {
                    tor_log_alerts += 1;
                    score = score.saturating_add(25);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "HIGH".into(),
                        category: "TOR_LOG_ALERT".into(),
                        detail: format!("Clock-skew / timestamp tampering alert: {}", trim_log(ln)),
                    });
                } else if (low.contains("tls error") || low.contains("ssl handshake") || low.contains("guard") && low.contains("failing"))
                    && seen_cats.insert("dpi_guard")
                {
                    tor_log_alerts += 1;
                    score = score.saturating_add(20);
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "MEDIUM".into(),
                        category: "TOR_LOG_ALERT".into(),
                        detail: format!("Guard / TLS disruption (possible ISP DPI inspection or throttling): {}", trim_log(ln)),
                    });
                }
            }
        }

        // 3. Circuit integrity check via ControlPort
        let mut active_circuits = 0usize;
        if running {
            if let Ok(lines) = self.control_cmd("GETINFO circuit-status") {
                let circuits = parse_circuits(&lines);
                active_circuits = circuits.len();
                for c in &circuits {
                    if c.purpose == "GENERAL" && c.hops.len() < 3 {
                        score = score.saturating_add(35);
                        events.push(OnionThreatEvent {
                            ts,
                            severity: "HIGH".into(),
                            category: "CIRCUIT_ANOMALY".into(),
                            detail: format!("Circuit #{} built with only {} hop(s) instead of 3", c.id, c.hops.len()),
                        });
                    }
                    let fps: HashSet<&str> = c.hops.iter().map(|h| h.fingerprint.as_str()).collect();
                    if fps.len() != c.hops.len() {
                        score = score.saturating_add(40);
                        events.push(OnionThreatEvent {
                            ts,
                            severity: "CRITICAL".into(),
                            category: "CIRCUIT_ANOMALY".into(),
                            detail: format!("Circuit #{} reused a relay fingerprint in the same path", c.id),
                        });
                    }
                }
            }
        }

        // 4. Localhost port-probe & Hidden Service burst check (/proc/net/tcp)
        let (socks_conns, ctrl_conns, hs_conns) = count_local_port_conns();
        if ctrl_conns >= 3 {
            ping_probe_count += 1;
            score = score.saturating_add(35);
            events.push(OnionThreatEvent {
                ts,
                severity: "HIGH".into(),
                category: "PROXY_PROBE".into(),
                detail: format!("Unusual concurrent sockets ({ctrl_conns}) targeting Tor ControlPort :9151"),
            });
        }
        if socks_conns >= 35 {
            score = score.saturating_add(20);
            events.push(OnionThreatEvent {
                ts,
                severity: "MEDIUM".into(),
                category: "PROXY_PROBE".into(),
                detail: format!("High SOCKS5 (:9150) connection burst ({socks_conns} active sockets)"),
            });
        }
        if *self.hs_enabled.read().unwrap() && hs_conns >= 25 {
            ping_probe_count += 1;
            score = score.saturating_add(30);
            events.push(OnionThreatEvent {
                ts,
                severity: "HIGH".into(),
                category: "PORT_PROBE".into(),
                detail: format!("Inbound traffic surge ({hs_conns} sockets) on OpsDeck :8095 while .onion v3 service is live"),
            });
        }

        // 5. Merge recent .onion / web page targeting traps
        let trapped: Vec<OnionThreatEvent> = self.recent_traps.read().unwrap().iter().cloned().collect();
        let page_trap_count = trapped.len();
        if page_trap_count > 0 {
            score = score.saturating_add((page_trap_count as u8 * 20).min(55));
            events.extend(trapped);
        }

        let threat_score = score.min(100);
        let threat_level = if threat_score >= 55 {
            "TARGETED".to_string()
        } else if threat_score >= 20 {
            "ELEVATED".to_string()
        } else {
            "CLEAR".to_string()
        };

        let auto_rot = *self.auto_rotate.read().unwrap();
        if auto_rot && running && threat_score >= 55 {
            let mut last = self.last_auto_rotate.write().unwrap();
            if ts.saturating_sub(*last) >= 30 {
                *last = ts;
                if self.control_cmd("SIGNAL NEWNYM").is_ok() {
                    events.push(OnionThreatEvent {
                        ts,
                        severity: "INFO".into(),
                        category: "AUTO_ROTATE".into(),
                        detail: "Auto-rotated Tor circuits (SIGNAL NEWNYM) after high-severity leak/health alert.".into(),
                    });
                }
            }
        }

        OnionRadarReport {
            auto_rotate: auto_rot,
            ok: true,
            onion_running: running,
            threat_level,
            threat_score,
            active_circuits,
            ping_probe_count,
            leak_count,
            tor_log_alerts,
            page_trap_count,
            events,
        }
    }
}

fn scan_onion_page_traps(url: &str, headers: &str, body: &str) -> (u8, String, Vec<String>) {
    let is_onion = url.to_ascii_lowercase().contains(".onion");
    let low_h = headers.to_ascii_lowercase();
    let low_b = body.to_ascii_lowercase();
    let mut traps = Vec::new();
    let mut score: u8 = 0;

    // 1. Clearnet canary / deanonymization asset embedded inside a .onion page
    if is_onion {
        if low_b.contains("src=\"http://")
            || low_b.contains("src=\"https://")
            || low_b.contains("href=\"https://")
        {
            if !low_b.contains(".onion\"") {
                traps.push("CLEARNET_CANARY: .onion page embeds external clearnet resource (unmasking/tracking risk)".into());
                score = score.saturating_add(50);
            }
        }
        if low_h.contains("location: http") && !low_h.contains(".onion") {
            traps.push("CLEARNET_REDIRECT: .onion server redirects out to clearnet URL".into());
            score = score.saturating_add(45);
        }
    }

    // 2. WebRTC STUN/ICE IP-unmasking script
    if low_b.contains("rtcpeerconnection") || low_b.contains("stun:") || low_b.contains("turn:") {
        traps.push("WEBRTC_IP_PROBE: Page contains RTCPeerConnection / STUN IP-discovery code".into());
        score = score.saturating_add(45);
    }

    // 3. Browser localhost port-scanning script (probes 127.0.0.1 / Tor ports)
    if low_b.contains("127.0.0.1:9150")
        || low_b.contains("127.0.0.1:9050")
        || low_b.contains("127.0.0.1:9151")
        || low_b.contains("localhost:9150")
        || (low_b.contains("ws://127.0.0.1") || low_b.contains("http://127.0.0.1"))
    {
        traps.push("LOCALHOST_PORT_SCAN: Script actively probes local Tor/loopback ports".into());
        score = score.saturating_add(45);
    }

    // 4. Active fingerprinting (Canvas, AudioContext, WebGL renderer)
    let mut fp_hits = Vec::new();
    for (pat, name) in [
        ("todataurl(", "Canvas"),
        ("getimagedata(", "CanvasPixels"),
        ("audiocontext", "AudioFingerprint"),
        ("webgl_debug_renderer_info", "WebGL_GPU"),
        ("navigator.hardwareconcurrency", "CPU_Cores"),
    ] {
        if low_b.contains(pat) {
            fp_hits.push(name);
        }
    }
    if fp_hits.len() >= 2 {
        traps.push(format!("ACTIVE_FINGERPRINTING: Script profiles browser via {}", fp_hits.join("+")));
        score = score.saturating_add(30);
    }

    // 5. ETag / Set-Cookie tracking beacons on .onion
    if is_onion && (low_h.contains("set-cookie:") && low_h.contains("etag:")) {
        traps.push("TRACKING_HEADERS: .onion response sets persistent Cookie + ETag correlation tokens".into());
        score = score.saturating_add(15);
    }

    let final_score = score.min(100);
    let verdict = if final_score >= 55 {
        "TARGETING_TRAP_DETECTED".into()
    } else if final_score >= 20 {
        "TRACKING_OR_FINGERPRINTING".into()
    } else {
        "CLEAN_PAGE".into()
    };
    (final_score, verdict, traps)
}

fn count_local_port_conns() -> (usize, usize, usize) {
    let mut socks = 0usize;
    let mut ctrl = 0usize;
    let mut hs = 0usize;
    if let Ok(txt) = fs::read_to_string("/proc/net/tcp") {
        for line in txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 || cols[3] != "01" {
                continue; // ESTABLISHED only
            }
            if let Some(hex_p) = cols[1].split(':').nth(1) {
                if let Ok(port) = u16::from_str_radix(hex_p, 16) {
                    if port == SOCKS_PORT {
                        socks += 1;
                    } else if port == CTRL_PORT {
                        ctrl += 1;
                    } else if port == 8095 {
                        hs += 1;
                    }
                }
            }
        }
    }
    (socks, ctrl, hs)
}

fn trim_log(s: &str) -> String {
    s.trim().chars().take(150).collect()
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl OnionRouter {
    pub fn set_auto_rotate(&self, enabled: bool) -> bool {
        *self.auto_rotate.write().unwrap() = enabled;
        enabled
    }

    /// Launches a local isolated browser profile pre-locked to 127.0.0.1:9150
    /// with WebRTC non-proxied UDP and QUIC/HTTP3 disabled.
    pub fn launch_hardened_browser(&self, start_url: &str) -> Result<String, String> {
        if !self.is_control_alive() {
            return Err("Start the Onion Router first so 127.0.0.1:9150 is listening.".into());
        }
        let target = {
            let u = start_url.trim();
            if u.starts_with("http://") || u.starts_with("https://") {
                u.to_string()
            } else {
                "https://check.torproject.org".to_string()
            }
        };

        for bin in ["chromium", "chromium-browser", "google-chrome", "brave-browser"] {
            if bin_exists(bin) {
                Command::new(bin)
                    .args([
                        "--user-data-dir=/tmp/caprun-onion-browser",
                        "--incognito",
                        &format!("--proxy-server=socks5://127.0.0.1:{SOCKS_PORT}"),
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                        "--disable-quic",
                        "--disable-background-networking",
                        &target,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("Failed launching {bin}: {e}"))?;
                return Ok(format!("Launched isolated {bin} locked to socks5h://127.0.0.1:{SOCKS_PORT} -> {target}"));
            }
        }

        if bin_exists("firefox") {
            let prof = PathBuf::from("/tmp/caprun-onion-ff");
            let _ = fs::create_dir_all(&prof);
            let prefs = format!(
                "user_pref(\"network.proxy.type\", 1);\n\
                 user_pref(\"network.proxy.socks\", \"127.0.0.1\");\n\
                 user_pref(\"network.proxy.socks_port\", {SOCKS_PORT});\n\
                 user_pref(\"network.proxy.socks_version\", 5);\n\
                 user_pref(\"network.proxy.socks_remote_dns\", true);\n\
                 user_pref(\"media.peerconnection.enabled\", false);\n\
                 user_pref(\"network.http.http3.enabled\", false);\n"
            );
            let _ = fs::write(prof.join("user.js"), prefs);
            Command::new("firefox")
                .args(["--profile", &prof.to_string_lossy(), "--no-remote", "--private-window", &target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("Failed launching firefox: {e}"))?;
            return Ok(format!("Launched isolated Firefox locked to socks5h://127.0.0.1:{SOCKS_PORT} -> {target}"));
        }

        Err("No supported browser found (checked chromium, google-chrome, brave-browser, firefox).".into())
    }
}
