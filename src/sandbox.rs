use axum::body::Body;
use axum::extract::ws::{Message, WebSocket};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

#[derive(Clone, Debug, Serialize)]
pub struct WispEvent {
    pub ts: u64,
    pub stream_id: u32,
    pub proto: String,
    pub dest: String,
    pub port: u16,
    pub action: String,
    pub note: String,
}

#[derive(Clone)]
pub struct SandboxEngine {
    wisp_mode: Arc<RwLock<String>>, // "live" | "tor" | "sinkhole" | "airgap"
    events: Arc<RwLock<Vec<WispEvent>>>,
    active_streams: Arc<AtomicUsize>,
    store: Option<crate::store::TelemetryStore>,
    detect: Option<crate::detect::DetectEngine>,
    soar: Option<crate::soar::SoarEngine>,
}

impl Default for SandboxEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize)]
pub struct SandboxStatus {
    pub ok: bool,
    pub ready: bool,
    pub dir: String,
    pub bundle_mb: f64,
    pub wisp_mode: String,
    pub active_streams: usize,
}

impl SandboxEngine {
    pub fn new() -> Self {
        Self {
            wisp_mode: Arc::new(RwLock::new("live".into())),
            events: Arc::new(RwLock::new(Vec::new())),
            active_streams: Arc::new(AtomicUsize::new(0)),
            store: None,
            detect: None,
            soar: None,
        }
    }

    pub fn with_store(mut self, store: crate::store::TelemetryStore) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_detect(mut self, detect: crate::detect::DetectEngine) -> Self {
        self.detect = Some(detect);
        self
    }

    pub fn with_soar(mut self, soar: crate::soar::SoarEngine) -> Self {
        self.soar = Some(soar);
        self
    }

    pub fn get_mode(&self) -> String {
        self.wisp_mode.read().unwrap().clone()
    }

    pub fn set_mode(&self, mode: &str) -> String {
        let m = match mode.to_ascii_lowercase().as_str() {
            "tor" => "tor",
            "sinkhole" => "sinkhole",
            "airgap" => "airgap",
            _ => "live",
        };
        *self.wisp_mode.write().unwrap() = m.to_string();
        m.to_string()
    }

    pub fn record_event(&self, stream_id: u32, proto: &str, dest: &str, port: u16, action: &str, note: &str) {
        let mut ev = self.events.write().unwrap();
        if ev.len() >= 250 {
            ev.remove(0);
        }
        ev.push(WispEvent {
            ts: now_s(),
            stream_id,
            proto: proto.to_string(),
            dest: dest.to_string(),
            port,
            action: action.to_string(),
            note: note.to_string(),
        });
        if let Some(ref st) = self.store {
            let sev = match action {
                "SINKHOLE" | "AIRGAP" | "TOR-BLOCK" | "ERR" => "WARN",
                _ => "INFO",
            };
            st.record("WISP", sev, proto, "sandbox-guest", dest, port, action, note);
        }
    }

    pub fn telemetry_snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "mode": self.get_mode(),
            "active_streams": self.active_streams.load(Ordering::Relaxed),
            "events": self.events.read().unwrap().clone(),
        })
    }

    pub fn clear_telemetry(&self) {
        self.events.write().unwrap().clear();
    }

    // ==================== LOCAL VULKAN LLM FORENSIC VERDICT ====================

    pub async fn analyze_telemetry(&self, llm_url: Option<&str>) -> Result<String, String> {
        let events = self.events.read().unwrap().clone();
        if events.is_empty() {
            return Ok("No guest network events captured yet. Run a command or script inside SandboxOS first.".into());
        }

        let summary: String = events
            .iter()
            .rev()
            .take(80)
            .map(|e| format!("{} {} {}:{} ({})", e.action, e.proto, e.dest, e.port, e.note))
            .collect::<Vec<_>>()
            .join("\n");

        let base = llm_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| std::env::var("CAPRUN_LLM_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:8080".into());

        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;

        let body = serde_json::json!({
            "model": "local",
            "stream": false,
            "temperature": 0.1,
            "max_tokens": 420,
            "chat_template_kwargs": { "enable_thinking": false },
            "messages": [
                {
                    "role": "system",
                    "content": "You are caprun's offline malware & network forensics analyst. Given Wisp socket logs from a sandboxed Linux guest, output a crisp 4-part verdict: 1) Risk Level (LOW/MEDIUM/HIGH), 2) Destinations & Protocols Seen, 3) Suspicious/C2/Exfil Indicators, 4) Recommended Action (Keep Live / Sinkhole / Tor / Nuke). Be concise and technical."
                },
                {
                    "role": "user",
                    "content": format!("Current Wisp policy: {}\nRecent SandboxOS socket log (newest first):\n{}", self.get_mode().to_uppercase(), summary)
                }
            ]
        });

        let url = format!("{}/v1/chat/completions", base.trim_end_matches('/'));
        let resp = client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Local LLM unreachable at {base}: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("Local LLM HTTP {}", resp.status()));
        }

        let v: serde_json::Value = resp.json().await.map_err(|e| format!("Invalid LLM JSON: {e}"))?;
        let raw = v["choices"][0]["message"]["content"].as_str().unwrap_or("").trim();
        let cleaned = raw.rfind("</think>").map(|i| raw[i + 8..].trim()).unwrap_or(raw);
        if cleaned.is_empty() {
            return Err("Local LLM returned an empty verdict.".into());
        }
        Ok(cleaned.to_string())
    }

    pub fn resolve_dir(&self) -> PathBuf {
        if let Ok(env_dir) = std::env::var("CAPRUN_SANDBOX_DIR") {
            let p = PathBuf::from(env_dir);
            if p.join("index.html").is_file() {
                return p;
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                let bundled = parent.join("unkernel_dist");
                if bundled.join("index.html").is_file() {
                    return bundled;
                }
            }
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home).join(".local/share/caprun/unkernel")
    }

    pub fn status(&self) -> SandboxStatus {
        let dir = self.resolve_dir();
        let ready = dir.join("index.html").is_file();
        let bytes = if ready { dir_size(&dir, 4) } else { 0 };
        SandboxStatus {
            ok: true,
            ready,
            dir: dir.to_string_lossy().to_string(),
            bundle_mb: ((bytes as f64 / 1_048_576.0) * 100.0).round() / 100.0,
            wisp_mode: self.get_mode(),
            active_streams: self.active_streams.load(Ordering::Relaxed),
        }
    }

    // ==================== NATIVE WISP v1 TURBO + TOR + SILICON BRIDGE ====================

    pub async fn handle_wisp_socket(self, mut ws: WebSocket) {
        if self.get_mode() == "airgap" {
            self.record_event(0, "WISP", "guest", 0, "AIRGAP", "Rejected Wisp session (Air-Gap active)");
            let _ = ws.send(Message::Close(None)).await;
            return;
        }

        // Wisp v1 turbo handshake: CONTINUE (0x03), stream_id=0, initial window=256
        let init_pkt = make_continue_pkt(0, 256);
        if ws.send(Message::Binary(init_pkt.into())).await.is_err() {
            return;
        }
        self.record_event(0, "WISP", "guest", 0, "SESSION", "Wisp v1 Turbo tunnel online (64KB/256w)");

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let mut streams: HashMap<u32, (mpsc::Sender<Vec<u8>>, u32)> = HashMap::new();
        let mut stream_meta: HashMap<u32, (String, u16, bool)> = HashMap::new();

        loop {
            tokio::select! {
                Some(frame) = out_rx.recv() => {
                    if ws.send(Message::Binary(frame.into())).await.is_err() {
                        break;
                    }
                }
                incoming = ws.recv() => {
                    let Some(Ok(msg)) = incoming else { break };
                    match msg {
                        Message::Binary(raw) => {
                            let data: &[u8] = raw.as_ref();
                            if data.len() < 5 {
                                continue;
                            }
                            let ptype = data[0];
                            let sid = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                            let payload = &data[5..];

                            match ptype {
                                0x01 => {
                                    // CONNECT: [stream_type:1][port:2 LE][hostname:utf8]
                                    if payload.len() < 4 {
                                        let _ = out_tx.try_send(make_close_pkt(sid, 0x01));
                                        continue;
                                    }
                                    let stype = payload[0];
                                    let port = u16::from_le_bytes([payload[1], payload[2]]);
                                    let host = String::from_utf8_lossy(&payload[3..]).trim().to_string();
                                    let proto = if stype == 0x02 { "UDP" } else { "TCP" };
                                    let mode = self.get_mode();

                                    if mode == "airgap" {
                                        self.record_event(sid, proto, &host, port, "AIRGAP", "Blocked by Air-Gap");
                                        let _ = out_tx.try_send(make_close_pkt(sid, 0x43));
                                        continue;
                                    }

                                    // caprun.local / 10.255.255.1 Host Silicon Bridge (LLM :8080 & OpsDeck :8095)
                                    let is_silicon = host.eq_ignore_ascii_case("caprun.local") || host == "10.255.255.1";
                                    if is_silicon && stype != 0x02 {
                                        let target_port = if port == 80 { 8095 } else { port };
                                        let label = if target_port == 8080 { "Host Vulkan llama-server" } else { "Host caprun Silicon API" };
                                        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                                        streams.insert(sid, (in_tx, 0));
                                        self.record_event(sid, "TCP", &host, target_port, "SILICON", label);

                                        let eng = self.clone();
                                        let otx = out_tx.clone();
                                        tokio::spawn(async move {
                                            eng.active_streams.fetch_add(1, Ordering::Relaxed);
                                            run_tcp_stream(eng.clone(), sid, "127.0.0.1".into(), target_port, false, in_rx, otx).await;
                                            eng.active_streams.fetch_sub(1, Ordering::Relaxed);
                                        });
                                        continue;
                                    }

                                    if let Some(ref sr) = self.soar {
                                        if let Some(ioc_hit) = sr.check_and_block(&host, "WISP") {
                                            self.record_event(sid, proto, &host, port, "SOAR-BLOCK", &ioc_hit);
                                            let _ = out_tx.try_send(make_close_pkt(sid, 0x43));
                                            continue;
                                        }
                                    }

                                    if mode == "sinkhole" {
                                        self.record_event(sid, proto, &host, port, "SINKHOLE", "Captured & dropped by caprun");
                                        let _ = out_tx.try_send(make_close_pkt(sid, 0x43));
                                        continue;
                                    }

                                    let use_tor = mode == "tor";
                                    if use_tor && stype == 0x02 {
                                        self.record_event(sid, "UDP", &host, port, "TOR-BLOCK", "UDP blocked in Tor mode (no leaks)");
                                        let _ = out_tx.try_send(make_close_pkt(sid, 0x43));
                                        continue;
                                    }

                                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                                    streams.insert(sid, (in_tx, 0));
                                    stream_meta.insert(sid, (host.clone(), port, false));
                                    if let Some(ref det) = self.detect {
                                        det.record_flow_beacon(&host, port);
                                    }
                                    let tag = if use_tor { "TOR" } else { "ALLOW" };
                                    let note = if use_tor { "Dialing via Tor SOCKS5" } else { "Direct host socket" };
                                    self.record_event(sid, proto, &host, port, tag, note);

                                    let eng = self.clone();
                                    let otx = out_tx.clone();
                                    tokio::spawn(async move {
                                        eng.active_streams.fetch_add(1, Ordering::Relaxed);
                                        if stype == 0x02 {
                                            run_udp_stream(eng.clone(), sid, host, port, in_rx, otx).await;
                                        } else {
                                            run_tcp_stream(eng.clone(), sid, host, port, use_tor, in_rx, otx).await;
                                        }
                                        eng.active_streams.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                                0x02 => {
                                    // DATA
                                    if let Some((h, p, inspected)) = stream_meta.get_mut(&sid) {
                                        if !*inspected {
                                            *inspected = true;
                                            if let Some(ref det) = self.detect {
                                                let _ = det.inspect_client_hello(h, *p, payload);
                                                let _ = det.scan_bytes("WISP", h, payload);
                                            }
                                        }
                                    }
                                    if let Some((tx, count)) = streams.get_mut(&sid) {
                                        if tx.try_send(payload.to_vec()).is_ok() {
                                            *count += 1;
                                            if *count >= 64 {
                                                *count = 0;
                                                let _ = out_tx.try_send(make_continue_pkt(sid, 256));
                                            }
                                        }
                                    }
                                }
                                0x04 => {
                                    // CLOSE
                                    stream_meta.remove(&sid);
                                    if streams.remove(&sid).is_some() {
                                        self.record_event(sid, "WISP", "-", 0, "CLOSE", "Closed by guest");
                                    }
                                }
                                _ => {}
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }
        streams.clear();
        self.record_event(0, "WISP", "guest", 0, "CLOSE", "Wisp session ended");
    }

    // ==================== STATIC + HTTP RANGE SERVER + ZERO-FORK HUD ====================

    pub fn serve(&self, rel_path: &str, range_hdr: Option<&str>) -> Response {
        let root = self.resolve_dir();
        let rel = rel_path.trim_start_matches('/');
        let target = if rel.is_empty() { "index.html" } else { rel };

        let mut clean = PathBuf::new();
        for c in Path::new(target).components() {
            match c {
                Component::Normal(p) => clean.push(p),
                _ => return plain_status(StatusCode::FORBIDDEN, "Invalid sandbox path"),
            }
        }
        let mut full = root.join(&clean);
        if full.is_dir() {
            full = full.join("index.html");
        }
        if !full.is_file() {
            return plain_status(StatusCode::NOT_FOUND, "Sandbox asset not found");
        }

        let mime = mime_for(&full);
        let Ok(mut f) = File::open(&full) else {
            return plain_status(StatusCode::INTERNAL_SERVER_ERROR, "Read error");
        };
        let Ok(meta) = f.metadata() else {
            return plain_status(StatusCode::INTERNAL_SERVER_ERROR, "Metadata error");
        };
        let total = meta.len();

        if let Some(rh) = range_hdr {
            if let Some((start, end)) = parse_range(rh, total) {
                let len = end - start + 1;
                if f.seek(SeekFrom::Start(start)).is_ok() {
                    let mut buf = vec![0u8; len as usize];
                    if f.read_exact(&mut buf).is_ok() {
                        let mut resp = Response::new(Body::from(buf));
                        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                        add_isolation_headers(resp.headers_mut(), mime);
                        resp.headers_mut().insert(
                            header::CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")).unwrap(),
                        );
                        resp.headers_mut().insert(
                            header::CONTENT_LENGTH,
                            HeaderValue::from_str(&len.to_string()).unwrap(),
                        );
                        return resp;
                    }
                }
                return plain_status(StatusCode::RANGE_NOT_SATISFIABLE, "Invalid range");
            }
        }

        let mut buf = Vec::with_capacity(total as usize);
        if f.read_to_end(&mut buf).is_err() {
            return plain_status(StatusCode::INTERNAL_SERVER_ERROR, "Failed to read asset");
        }

        // Zero-fork caprun HUD watermark injection on index.html
        if target == "index.html" {
            if let Ok(mut html) = String::from_utf8(buf.clone()) {
                let hud = r#"<div style="position:fixed;right:10px;bottom:8px;z-index:999999;pointer-events:none;font:600 10px/1 monospace;letter-spacing:.08em;color:#c084fc;background:rgba(5,8,17,.78);border:1px solid rgba(168,85,247,.45);padding:4px 8px;border-radius:999px;backdrop-filter:blur(4px)">CAPRUN // SANDBOXOS</div>"#;
                if let Some(idx) = html.rfind("</body>") {
                    html.insert_str(idx, hud);
                    buf = html.into_bytes();
                }
            }
        }

        let mut resp = Response::new(Body::from(buf));
        *resp.status_mut() = StatusCode::OK;
        add_isolation_headers(resp.headers_mut(), mime);
        resp
    }
}

async fn connect_tor_socks5(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut candidates = Vec::new();
    if let Ok(custom) = std::env::var("CAPRUN_TOR_SOCKS") {
        candidates.push(custom);
    }
    candidates.push("127.0.0.1:9150".into());
    candidates.push("127.0.0.1:9050".into());

    let mut stream = None;
    for addr in &candidates {
        if let Ok(s) = TcpStream::connect(addr).await {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or_else(|| "Tor SOCKS5 not running on :9150 or :9050".to_string())?;

    // RFC 1928 Greeting: VER=5, NMETHODS=1, NO-AUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await.map_err(|e| e.to_string())?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await.map_err(|e| e.to_string())?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err("Tor SOCKS5 auth handshake rejected".into());
    }

    // RFC 1928 CONNECT request
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Err("Hostname too long for SOCKS5".into());
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("Tor SOCKS5 connect failed (code 0x{:02x})", hdr[1]));
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            l[0] as usize + 2
        }
        _ => 0,
    };
    if skip > 0 {
        let mut sink = vec![0u8; skip];
        s.read_exact(&mut sink).await.map_err(|e| e.to_string())?;
    }
    Ok(s)
}

async fn run_tcp_stream(
    eng: SandboxEngine,
    sid: u32,
    host: String,
    port: u16,
    use_tor: bool,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
) {
    let stream_res = if use_tor {
        connect_tor_socks5(&host, port).await
    } else {
        TcpStream::connect((host.as_str(), port)).await.map_err(|e| e.to_string())
    };
    let Ok(stream) = stream_res else {
        let msg = stream_res.err().unwrap_or_else(|| "Connect failed".into());
        eng.record_event(sid, "TCP", &host, port, "ERR", &msg);
        let _ = out_tx.send(make_close_pkt(sid, 0x41)).await;
        return;
    };
    let _ = stream.set_nodelay(true);

    let (mut rd, mut wr) = stream.into_split();
    let writer = tokio::spawn(async move {
        while let Some(chunk) = in_rx.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // 64 KB turbo buffer
    let mut buf = vec![0u8; 65536];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out_tx.send(make_data_pkt(sid, &buf[..n])).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    writer.abort();
    let _ = out_tx.send(make_close_pkt(sid, 0x02)).await;
}

async fn run_udp_stream(
    eng: SandboxEngine,
    sid: u32,
    host: String,
    port: u16,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        let _ = out_tx.send(make_close_pkt(sid, 0x41)).await;
        return;
    };
    if sock.connect((host.as_str(), port)).await.is_err() {
        eng.record_event(sid, "UDP", &host, port, "ERR", "UDP connect failed");
        let _ = out_tx.send(make_close_pkt(sid, 0x41)).await;
        return;
    }
    let sock = Arc::new(sock);
    let s_wr = sock.clone();
    let writer = tokio::spawn(async move {
        while let Some(chunk) = in_rx.recv().await {
            if s_wr.send(&chunk).await.is_err() {
                break;
            }
        }
    });

    let mut buf = vec![0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(45), sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if out_tx.send(make_data_pkt(sid, &buf[..n])).await.is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    writer.abort();
    let _ = out_tx.send(make_close_pkt(sid, 0x02)).await;
}

fn make_continue_pkt(sid: u32, buf_remaining: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(9);
    v.push(0x03);
    v.extend_from_slice(&sid.to_le_bytes());
    v.extend_from_slice(&buf_remaining.to_le_bytes());
    v
}

fn make_data_pkt(sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.push(0x02);
    v.extend_from_slice(&sid.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

fn make_close_pkt(sid: u32, reason: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(6);
    v.push(0x04);
    v.extend_from_slice(&sid.to_le_bytes());
    v.push(reason);
    v
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn add_isolation_headers(h: &mut axum::http::HeaderMap, mime: &'static str) {
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert("Cross-Origin-Opener-Policy", HeaderValue::from_static("same-origin"));
    h.insert("Cross-Origin-Embedder-Policy", HeaderValue::from_static("require-corp"));
    h.insert("Cross-Origin-Resource-Policy", HeaderValue::from_static("same-origin"));
}

fn plain_status(code: StatusCode, msg: &'static str) -> Response {
    let mut r = Response::new(Body::from(msg));
    *r.status_mut() = code;
    r
}

fn parse_range(hdr: &str, total: u64) -> Option<(u64, u64)> {
    let spec = hdr.strip_prefix("bytes=")?.split(',').next()?.trim();
    let (a, b) = spec.split_once('-')?;
    if total == 0 {
        return None;
    }
    let start = if a.is_empty() {
        let suffix: u64 = b.parse().ok()?;
        total.saturating_sub(suffix)
    } else {
        a.parse().ok()?
    };
    let end = if b.is_empty() {
        total - 1
    } else {
        b.parse::<u64>().ok()?.min(total - 1)
    };
    if start <= end && end < total {
        Some((start, end))
    } else {
        None
    }
}

fn mime_for(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn dir_size(p: &Path, depth: u8) -> u64 {
    if depth == 0 {
        return 0;
    }
    let Ok(rd) = fs::read_dir(p) else { return 0 };
    rd.flatten()
        .map(|e| {
            let path = e.path();
            if path.is_dir() {
                dir_size(&path, depth - 1)
            } else {
                e.metadata().map(|m| m.len()).unwrap_or(0)
            }
        })
        .sum()
}
