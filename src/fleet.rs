use crate::detect::DetectEngine;
use crate::soar::SoarEngine;
use crate::store::TelemetryStore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentNode {
    pub node_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub ip: String,
    pub uptime_s: u64,
    pub load_1m: f64,
    pub mem_used_pct: f64,
    pub open_conns: usize,
    pub first_seen_ts: u64,
    pub last_seen_ts: u64,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentTask {
    pub task_id: String,
    pub node_id: String,
    pub command: String, // "PING" | "SNAPSHOT" | "SCAN_FILE"
    pub arg: String,
    pub queued_ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskResult {
    pub ts: u64,
    pub task_id: String,
    pub node_id: String,
    pub command: String,
    pub ok: bool,
    pub output: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FleetFlow {
    pub ts: u64,
    pub node_id: String,
    pub hostname: String,
    pub proto: String,
    pub dest_ip: String,
    pub dest_port: u16,
    pub state: String,
    pub verdict: String, // "OK" | "SOAR-IOC"
}

#[derive(Clone, Debug, Deserialize)]
pub struct HeartbeatReq {
    pub node_id: String,
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub load_1m: f64,
    #[serde(default)]
    pub mem_used_pct: f64,
    #[serde(default)]
    pub open_conns: usize,
    #[serde(default)]
    pub version: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IngestFlowItem {
    pub dest_ip: String,
    pub dest_port: u16,
    #[serde(default = "default_tcp")]
    pub proto: String,
    #[serde(default = "default_estab")]
    pub state: String,
}
fn default_tcp() -> String { "TCP".into() }
fn default_estab() -> String { "ESTABLISHED".into() }

#[derive(Clone, Debug, Deserialize)]
pub struct IngestReq {
    pub node_id: String,
    pub hostname: String,
    #[serde(default)]
    pub flows: Vec<IngestFlowItem>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TaskResultReq {
    pub task_id: String,
    pub node_id: String,
    pub command: String,
    pub ok: bool,
    pub output: String,
    #[serde(default)]
    pub scan_payload: String,
}

#[derive(Clone)]
pub struct FleetEngine {
    dir: PathBuf,
    nodes_path: PathBuf,
    nodes: Arc<RwLock<HashMap<String, AgentNode>>>,
    queues: Arc<RwLock<HashMap<String, Vec<AgentTask>>>>,
    results: Arc<RwLock<Vec<TaskResult>>>,
    flows: Arc<RwLock<Vec<FleetFlow>>>,
    store: TelemetryStore,
    soar: SoarEngine,
    detect: DetectEngine,
}

impl FleetEngine {
    pub fn open_default(store: TelemetryStore, soar: SoarEngine, detect: DetectEngine) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let dir = PathBuf::from(home).join(".local/share/caprun/fleet");
        let _ = fs::create_dir_all(&dir);
        let nodes_path = dir.join("nodes.json");

        let mut map = HashMap::new();
        if let Ok(raw) = fs::read_to_string(&nodes_path) {
            if let Ok(list) = serde_json::from_str::<Vec<AgentNode>>(&raw) {
                for n in list {
                    map.insert(n.node_id.clone(), n);
                }
            }
        }

        Self {
            dir,
            nodes_path,
            nodes: Arc::new(RwLock::new(map)),
            queues: Arc::new(RwLock::new(HashMap::new())),
            results: Arc::new(RwLock::new(Vec::new())),
            flows: Arc::new(RwLock::new(Vec::new())),
            store,
            soar,
            detect,
        }
    }

    fn save_nodes(&self) {
        let list: Vec<AgentNode> = self.nodes.read().unwrap().values().cloned().collect();
        if let Ok(raw) = serde_json::to_string_pretty(&list) {
            let _ = fs::write(&self.nodes_path, raw);
        }
    }

    pub fn handle_heartbeat(&self, req: HeartbeatReq) -> Vec<AgentTask> {
        let now = now_s();
        let is_new = {
            let mut map = self.nodes.write().unwrap();
            let existed = map.contains_key(&req.node_id);
            let first_seen = map
                .get(&req.node_id)
                .map(|n| n.first_seen_ts)
                .unwrap_or(now);
            map.insert(
                req.node_id.clone(),
                AgentNode {
                    node_id: req.node_id.clone(),
                    hostname: req.hostname.clone(),
                    os: req.os.clone(),
                    arch: req.arch.clone(),
                    ip: req.ip.clone(),
                    uptime_s: req.uptime_s,
                    load_1m: (req.load_1m * 100.0).round() / 100.0,
                    mem_used_pct: (req.mem_used_pct * 10.0).round() / 10.0,
                    open_conns: req.open_conns,
                    first_seen_ts: first_seen,
                    last_seen_ts: now,
                    version: if req.version.is_empty() { "0.1.0".into() } else { req.version },
                },
            );
            !existed
        };

        if is_new {
            self.save_nodes();
            self.store.record(
                "FLEET",
                "INFO",
                "AGENT",
                &req.node_id,
                &req.ip,
                0,
                "ENROLL",
                &format!("Remote sensor '{}' ({}/{}) joined fleet", req.hostname, req.os, req.arch),
            );
        }

        // Drain pending tasks queued for this sensor
        let mut q = self.queues.write().unwrap();
        q.remove(&req.node_id).unwrap_or_default()
    }

    pub fn handle_ingest(&self, req: IngestReq) -> (usize, usize) {
        let now = now_s();
        let mut ioc_hits = 0usize;
        let count = req.flows.len();

        let mut flist = self.flows.write().unwrap();
        for f in req.flows {
            let hit = self.soar.check_and_block(&f.dest_ip, "FLEET");
            let verdict = if let Some(ref reason) = hit {
                ioc_hits += 1;
                self.store.record(
                    "FLEET",
                    "HIGH",
                    &f.proto,
                    &req.hostname,
                    &f.dest_ip,
                    f.dest_port,
                    "SOAR-IOC",
                    reason,
                );
                "SOAR-IOC"
            } else {
                "OK"
            };

            if flist.len() >= 300 {
                flist.remove(0);
            }
            flist.push(FleetFlow {
                ts: now,
                node_id: req.node_id.clone(),
                hostname: req.hostname.clone(),
                proto: f.proto,
                dest_ip: f.dest_ip,
                dest_port: f.dest_port,
                state: f.state,
                verdict: verdict.into(),
            });
        }
        (count, ioc_hits)
    }

    pub fn queue_task(&self, node_id: &str, command: &str, arg: &str) -> Result<AgentTask, String> {
        if !self.nodes.read().unwrap().contains_key(node_id) {
            return Err(format!("Unknown fleet node '{node_id}'"));
        }
        let cmd = command.trim().to_ascii_uppercase();
        if !matches!(cmd.as_str(), "PING" | "SNAPSHOT" | "SCAN_FILE") {
            return Err("Allowed commands: PING, SNAPSHOT, SCAN_FILE".into());
        }
        let task = AgentTask {
            task_id: format!("tsk_{}", now_ms() % 1_000_000),
            node_id: node_id.to_string(),
            command: cmd.clone(),
            arg: arg.trim().to_string(),
            queued_ts: now_s(),
        };
        self.queues
            .write()
            .unwrap()
            .entry(node_id.to_string())
            .or_default()
            .push(task.clone());
        self.store.record(
            "FLEET",
            "INFO",
            "TASK",
            "opsdeck",
            node_id,
            0,
            &cmd,
            &format!("Queued remote task {} ({})", task.task_id, task.arg),
        );
        Ok(task)
    }

    pub fn handle_task_result(&self, req: TaskResultReq) {
        let mut final_output = req.output.clone();

        // If remote sensor returned file contents for SCAN_FILE, run Master's YARA engine on it
        if req.command == "SCAN_FILE" && !req.scan_payload.is_empty() {
            let hits = self.detect.scan_bytes(
                &format!("FLEET:{}", req.node_id),
                &req.task_id,
                req.scan_payload.as_bytes(),
            );
            if hits.is_empty() {
                final_output.push_str(" | Master YARA: CLEAN (0 hits)");
            } else {
                let names: Vec<String> = hits
                    .iter()
                    .map(|h| format!("[{}] {}", h.severity, h.rule_or_sig))
                    .collect();
                final_output.push_str(&format!(" | Master YARA HITS: {}", names.join(", ")));
            }
        }

        let res = TaskResult {
            ts: now_s(),
            task_id: req.task_id.clone(),
            node_id: req.node_id.clone(),
            command: req.command.clone(),
            ok: req.ok,
            output: final_output.clone(),
        };
        {
            let mut list = self.results.write().unwrap();
            if list.len() >= 150 {
                list.remove(0);
            }
            list.push(res);
        }
        self.store.record(
            "FLEET",
            if req.ok { "INFO" } else { "WARN" },
            "RESULT",
            &req.node_id,
            &req.task_id,
            0,
            &req.command,
            &final_output.chars().take(240).collect::<String>(),
        );
    }

    pub fn remove_node(&self, node_id: &str) -> bool {
        let removed = self.nodes.write().unwrap().remove(node_id).is_some();
        if removed {
            self.queues.write().unwrap().remove(node_id);
            self.save_nodes();
            self.store.record("FLEET", "INFO", "AGENT", "operator", node_id, 0, "REMOVE", "Removed sensor from fleet");
        }
        removed
    }

    pub fn summary(&self) -> serde_json::Value {
        let now = now_s();
        let mut online = 0usize;
        let mut nodes_out: Vec<serde_json::Value> = self
            .nodes
            .read()
            .unwrap()
            .values()
            .map(|n| {
                let age = now.saturating_sub(n.last_seen_ts);
                let status = if age <= 20 {
                    online += 1;
                    "ONLINE"
                } else if age <= 90 {
                    "STALE"
                } else {
                    "OFFLINE"
                };
                serde_json::json!({
                    "node_id": n.node_id,
                    "hostname": n.hostname,
                    "os": n.os,
                    "arch": n.arch,
                    "ip": n.ip,
                    "uptime_s": n.uptime_s,
                    "load_1m": n.load_1m,
                    "mem_used_pct": n.mem_used_pct,
                    "open_conns": n.open_conns,
                    "last_seen_ts": n.last_seen_ts,
                    "age_s": age,
                    "status": status,
                    "version": n.version,
                })
            })
            .collect();
        nodes_out.sort_by(|a, b| b["last_seen_ts"].as_u64().cmp(&a["last_seen_ts"].as_u64()));

        let flows: Vec<FleetFlow> = self.flows.read().unwrap().iter().rev().take(100).cloned().collect();
        let results: Vec<TaskResult> = self.results.read().unwrap().iter().rev().take(60).cloned().collect();

        serde_json::json!({
            "ok": true,
            "dir": self.dir.to_string_lossy(),
            "node_count": nodes_out.len(),
            "online_count": online,
            "flow_count": flows.len(),
            "nodes": nodes_out,
            "flows": flows,
            "results": results,
        })
    }
}

// ==================== HEADLESS `caprun agent` SENSOR RUNTIME ====================

pub async fn run_agent_cli() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().collect();
    let mut master = String::from("http://127.0.0.1:8095");
    let mut token = std::env::var("CAPRUN_TOKEN").unwrap_or_default();
    let mut node_name = read_hostname();
    let mut interval_s: u64 = 5;
    let mut insecure = false;

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--master" | "-m" if i + 1 < args.len() => {
                master = args[i + 1].trim_end_matches('/').to_string();
                i += 2;
            }
            "--token" | "-t" if i + 1 < args.len() => {
                token = args[i + 1].clone();
                i += 2;
            }
            "--name" | "-n" if i + 1 < args.len() => {
                node_name = args[i + 1].clone();
                i += 2;
            }
            "--interval" | "-i" if i + 1 < args.len() => {
                interval_s = args[i + 1].parse().unwrap_or(5).clamp(2, 120);
                i += 2;
            }
            "--insecure" | "-k" => {
                insecure = true;
                i += 1;
            }
            "--help" | "-h" => {
                eprintln!("Usage: caprun agent --master <http(s)://IP:PORT> [--token <TOKEN>] [--name <NODE>] [--interval <SEC>] [--insecure]");
                return;
            }
            _ => i += 1,
        }
    }

    let node_id = format!("{}-{}", node_name, std::env::consts::ARCH);
    let ip = detect_agent_ip().unwrap_or_else(|| "127.0.0.1".into());
    eprintln!(
        "[caprun-agent] Starting headless sensor '{}' ({}) -> {} (interval={}s, insecure_tls={})",
        node_id, ip, master, interval_s, insecure
    );

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(insecure)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .build()
        .expect("reqwest client");

    let mut seen_flows: HashSet<(String, u16)> = HashSet::new();

    loop {
        let (uptime_s, load_1m, mem_used_pct) = read_host_vitals();
        let active_conns = read_proc_net_tcp_established();

        // 1. Send Heartbeat & pull queued tasks
        let hb_body = serde_json::json!({
            "node_id": node_id,
            "hostname": node_name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "ip": ip,
            "uptime_s": uptime_s,
            "load_1m": load_1m,
            "mem_used_pct": mem_used_pct,
            "open_conns": active_conns.len(),
            "version": env!("CARGO_PKG_VERSION"),
        });

        let mut req = client.post(format!("{master}/api/fleet/heartbeat")).json(&hb_body);
        if !token.is_empty() {
            req = req.header("X-Caprun-Token", &token);
        }

        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if let Some(tasks) = v.get("tasks").and_then(|t| t.as_array()) {
                        for t in tasks {
                            let tid = t["task_id"].as_str().unwrap_or("").to_string();
                            let cmd = t["command"].as_str().unwrap_or("").to_string();
                            let arg = t["arg"].as_str().unwrap_or("").to_string();
                            let (ok, output, scan_payload) = execute_local_task(&cmd, &arg, &active_conns);

                            let res_body = serde_json::json!({
                                "task_id": tid,
                                "node_id": node_id,
                                "command": cmd,
                                "ok": ok,
                                "output": output,
                                "scan_payload": scan_payload,
                            });
                            let mut rreq = client.post(format!("{master}/api/fleet/result")).json(&res_body);
                            if !token.is_empty() {
                                rreq = rreq.header("X-Caprun-Token", &token);
                            }
                            let _ = rreq.send().await;
                        }
                    }
                }
            }
            Ok(resp) => eprintln!("[caprun-agent] Heartbeat HTTP {}", resp.status()),
            Err(e) => eprintln!("[caprun-agent] Master unreachable ({master}): {e}"),
        }

        // 2. Stream newly observed outbound TCP flows
        let mut fresh = Vec::new();
        for (dip, dport) in &active_conns {
            if seen_flows.insert((dip.clone(), *dport)) {
                fresh.push(serde_json::json!({
                    "dest_ip": dip,
                    "dest_port": dport,
                    "proto": "TCP",
                    "state": "ESTABLISHED",
                }));
            }
        }
        if seen_flows.len() > 4000 {
            seen_flows.clear();
        }
        if !fresh.is_empty() {
            let ing_body = serde_json::json!({
                "node_id": node_id,
                "hostname": node_name,
                "flows": fresh,
            });
            let mut ireq = client.post(format!("{master}/api/fleet/ingest")).json(&ing_body);
            if !token.is_empty() {
                ireq = ireq.header("X-Caprun-Token", &token);
            }
            let _ = ireq.send().await;
        }

        tokio::time::sleep(Duration::from_secs(interval_s)).await;
    }
}

fn execute_local_task(cmd: &str, arg: &str, conns: &[(String, u16)]) -> (bool, String, String) {
    match cmd {
        "PING" => (true, format!("PONG from {} at ts={}", read_hostname(), now_s()), String::new()),
        "SNAPSHOT" => {
            let sample: Vec<String> = conns.iter().take(25).map(|(ip, p)| format!("{ip}:{p}")).collect();
            (
                true,
                format!("{} established outbound sockets: {}", conns.len(), sample.join(", ")),
                String::new(),
            )
        }
        "SCAN_FILE" => {
            let path = arg.trim();
            if path.is_empty() {
                return (false, "No file path provided for SCAN_FILE".into(), String::new());
            }
            match fs::read(path) {
                Ok(bytes) => {
                    let take = bytes.len().min(256 * 1024);
                    let payload = String::from_utf8_lossy(&bytes[..take]).to_string();
                    (true, format!("Read {} bytes from {}", bytes.len(), path), payload)
                }
                Err(e) => (false, format!("Cannot read {path}: {e}"), String::new()),
            }
        }
        _ => (false, format!("Unsupported task command: {cmd}"), String::new()),
    }
}

fn read_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linux-sensor".into())
}

fn read_host_vitals() -> (u64, f64, f64) {
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0);
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);

    let mut total_kb = 0f64;
    let mut avail_kb = 0f64;
    if let Ok(mem) = fs::read_to_string("/proc/meminfo") {
        for line in mem.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
            }
        }
    }
    let mem_pct = if total_kb > 0.0 {
        ((total_kb - avail_kb) / total_kb) * 100.0
    } else {
        0.0
    };
    (uptime, load, mem_pct)
}

fn read_proc_net_tcp_established() -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let Ok(txt) = fs::read_to_string("/proc/net/tcp") else { return out };
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "01" {
            // 01 = TCP_ESTABLISHED
            continue;
        }
        if let Some((ip_hex, port_hex)) = cols[2].split_once(':') {
            if let (Ok(ip_u32), Ok(port)) = (u32::from_str_radix(ip_hex, 16), u16::from_str_radix(port_hex, 16)) {
                let ip = Ipv4Addr::from(ip_u32.to_be());
                if !ip.is_loopback() && !ip.is_unspecified() {
                    out.push((ip.to_string(), port));
                }
            }
        }
    }
    out
}

fn detect_agent_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}
