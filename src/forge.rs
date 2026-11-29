use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForgeCartridge {
    pub id: String,
    pub title: String,
    pub kind: String, // "seed" | "llm" | "saved"
    pub prompt: String,
    pub html: String,
    pub size_bytes: usize,
    pub created_ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForgeCartridgeMeta {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub prompt: String,
    pub size_bytes: usize,
    pub created_ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub from: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanDropItem {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: usize,
    pub ts: u64,
    #[serde(skip_serializing)]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LlmRuntimeInfo {
    pub ready: bool,
    pub backend: String,  // "llama-server" | "ollama" | "offline"
    pub endpoint: String,
    pub model: String,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForgeStatus {
    pub llm: LlmRuntimeInfo,
    pub ok: bool,
    pub smtp_configured: bool,
    pub smtp_host: String,
    pub smtp_user: String,
    pub adb_available: bool,
    pub adb_devices: Vec<String>,
    pub saved_cartridges: Vec<ForgeCartridgeMeta>,
    pub lan_drops: Vec<LanDropItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RtcRoom {
    pub room: String,
    pub offer_sdp: Option<String>,
    pub answer_sdp: Option<String>,
    pub caller_ice: Vec<String>,
    pub callee_ice: Vec<String>,
    pub updated_ts: u64,
}

#[derive(Clone)]
pub struct ForgeEngine {
    floppy_dir: PathBuf,
    smtp_path: PathBuf,
    drops: Arc<RwLock<VecDeque<LanDropItem>>>,
    next_drop_id: Arc<RwLock<u64>>,
    rtc_rooms: Arc<RwLock<HashMap<String, RtcRoom>>>,
    llm_info: Arc<RwLock<LlmRuntimeInfo>>,
    llm_child: Arc<std::sync::Mutex<Option<std::process::Child>>>,
}

impl Default for ForgeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ForgeEngine {
    pub fn new() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let base = PathBuf::from(home).join(".config").join("caprun");
        let floppy_dir = base.join("floppy");
        let smtp_path = base.join("forge_smtp.json");
        let _ = fs::create_dir_all(&floppy_dir);
        let engine = Self {
            floppy_dir,
            smtp_path,
            drops: Arc::new(RwLock::new(VecDeque::new())),
            next_drop_id: Arc::new(RwLock::new(1)),
            rtc_rooms: Arc::new(RwLock::new(HashMap::new())),
            llm_info: Arc::new(RwLock::new(LlmRuntimeInfo {
                ready: false,
                backend: "checking".into(),
                endpoint: "http://127.0.0.1:8080".into(),
                model: String::new(),
                note: "Probing local LLM backend...".into(),
            })),
            llm_child: Arc::new(std::sync::Mutex::new(None)),
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let eng = engine.clone();
            handle.spawn(async move {
                let _ = eng.ensure_llm_ready("http://127.0.0.1:8080").await;
            });
        }
        engine
    }

    pub fn status(&self) -> ForgeStatus {
        let smtp = self.load_smtp();
        let (adb_available, adb_devices) = detect_adb_devices();
        ForgeStatus {
            llm: self.llm_info.read().unwrap().clone(),
            ok: true,
            smtp_configured: !smtp.host.is_empty() && !smtp.user.is_empty() && !smtp.pass.is_empty(),
            smtp_host: smtp.host,
            smtp_user: smtp.user,
            adb_available,
            adb_devices,
            saved_cartridges: self.list_saved(),
            lan_drops: self.drops.read().unwrap().iter().cloned().collect(),
        }
    }

    pub fn save_smtp(&self, cfg: SmtpConfig) -> Result<(), String> {
        if let Some(parent) = self.smtp_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = serde_json::to_string_pretty(&cfg)
            .map_err(|e| format!("Serialize SMTP config failed: {e}"))?;
        fs::write(&self.smtp_path, body).map_err(|e| format!("Write SMTP config failed: {e}"))?;
        let _ = fs::set_permissions(&self.smtp_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    fn load_smtp(&self) -> SmtpConfig {
        fs::read_to_string(&self.smtp_path)
            .ok()
            .and_then(|s| serde_json::from_str::<SmtpConfig>(&s).ok())
            .unwrap_or_default()
    }

    pub fn list_saved(&self) -> Vec<ForgeCartridgeMeta> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.floppy_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        if let Ok(c) = serde_json::from_str::<ForgeCartridge>(&txt) {
                            out.push(ForgeCartridgeMeta {
                                id: c.id,
                                title: c.title,
                                kind: "saved".into(),
                                prompt: c.prompt,
                                size_bytes: c.size_bytes,
                                created_ts: c.created_ts,
                            });
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| b.created_ts.cmp(&a.created_ts));
        out
    }

    pub fn load_saved(&self, id: &str) -> Result<ForgeCartridge, String> {
        let clean = sanitize_id(id);
        let path = self.floppy_dir.join(format!("{clean}.json"));
        let txt = fs::read_to_string(&path).map_err(|e| format!("Cartridge not found: {e}"))?;
        serde_json::from_str(&txt).map_err(|e| format!("Corrupt cartridge JSON: {e}"))
    }

    pub fn pin_cartridge(&self, title: &str, prompt: &str, html: &str) -> Result<ForgeCartridgeMeta, String> {
        let _ = fs::create_dir_all(&self.floppy_dir);
        let ts = now_s();
        let slug = sanitize_id(title);
        let id = if slug.is_empty() {
            format!("app_{ts}")
        } else {
            format!("{slug}_{}", ts % 10000)
        };
        let cart = ForgeCartridge {
            id: id.clone(),
            title: title.trim().chars().take(60).collect(),
            kind: "saved".into(),
            prompt: prompt.chars().take(300).collect(),
            size_bytes: html.len(),
            html: html.to_string(),
            created_ts: ts,
        };
        let path = self.floppy_dir.join(format!("{id}.json"));
        let txt = serde_json::to_string(&cart).map_err(|e| format!("Serialize failed: {e}"))?;
        fs::write(&path, txt).map_err(|e| format!("Save failed: {e}"))?;
        Ok(ForgeCartridgeMeta {
            id: cart.id,
            title: cart.title,
            kind: cart.kind,
            prompt: cart.prompt,
            size_bytes: cart.size_bytes,
            created_ts: cart.created_ts,
        })
    }

    pub fn delete_saved(&self, id: &str) -> Result<(), String> {
        let clean = sanitize_id(id);
        let path = self.floppy_dir.join(format!("{clean}.json"));
        if path.exists() {
            fs::remove_file(&path).map_err(|e| format!("Delete failed: {e}"))?;
        }
        Ok(())
    }

    // ==================== MATERIALIZE (INSTANT SEED OR LIVE LLM) ====================

    pub async fn materialize(
        &self,
        prompt: &str,
        force_llm: bool,
        _http: &reqwest::Client,
        llm_url: &str,
    ) -> Result<ForgeCartridge, String> {
        let p = prompt.trim();
        if p.is_empty() {
            return Err("Describe what you need (e.g. 'send an email', 'text 810-555-0199', 'subnet calculator').".into());
        }

        if !force_llm {
            if let Some(seed) = match_seed_cartridge(p) {
                return Ok(seed);
            }
        }

        let html = self.synthesize_llm_app(p, llm_url).await?;
        let title = infer_title(p);
        Ok(ForgeCartridge {
            id: format!("llm_{}", now_s()),
            title,
            kind: "llm".into(),
            prompt: p.chars().take(300).collect(),
            size_bytes: html.len(),
            html,
            created_ts: now_s(),
        })
    }

    // ==================== REAL HOST BRIDGES ====================

    pub fn send_email(
        &self,
        to: &str,
        subject: &str,
        body: &str,
        attach_name: Option<&str>,
        attach_b64: Option<&str>,
    ) -> Result<String, String> {
        let to_clean = to.trim();
        if !to_clean.contains('@') || to_clean.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("Invalid recipient email address.".into());
        }
        let cfg = self.load_smtp();
        if cfg.host.is_empty() || cfg.user.is_empty() || cfg.pass.is_empty() {
            return Err("SMTP not configured yet. Open 'Bridge Settings' in MegaFloppy to enter your SMTP host & app password (or use the mailto: button).".into());
        }
        let from = if cfg.from.trim().is_empty() {
            cfg.user.trim().to_string()
        } else {
            cfg.from.trim().to_string()
        };
        let port = if cfg.port == 0 { 465 } else { cfg.port };
        let proto = if port == 465 { "smtps" } else { "smtp" };
        let url = format!("{proto}://{}:{port}", cfg.host.trim());

        let boundary = format!("caprun_mime_{}", now_s());
        let mut mime = format!(
            "From: {from}\r\nTo: {to_clean}\r\nSubject: {}\r\nMIME-Version: 1.0\r\n",
            subject.replace(['\r', '\n'], " ")
        );
        if let (Some(fname), Some(b64)) = (
            attach_name.filter(|s| !s.trim().is_empty()),
            attach_b64.filter(|s| !s.trim().is_empty()),
        ) {
            let safe_name: String = fname
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect();
            mime.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n\
                 --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n\
                 --{boundary}\r\nContent-Type: application/octet-stream; name=\"{safe_name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\
                 Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\r\n{}\r\n\
                 --{boundary}--\r\n",
                b64.trim()
            ));
        } else {
            mime.push_str(&format!(
                "Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
            ));
        }

        let tmp = std::env::temp_dir().join(format!("caprun_mail_{}.eml", now_s()));
        fs::write(&tmp, mime.as_bytes()).map_err(|e| format!("Failed writing temp MIME: {e}"))?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));

        let mut args = vec![
            "-sS".to_string(),
            "--max-time".to_string(),
            "20".to_string(),
            "--url".to_string(),
            url,
            "--mail-from".to_string(),
            from,
            "--mail-rcpt".to_string(),
            to_clean.to_string(),
            "--user".to_string(),
            format!("{}:{}", cfg.user.trim(), cfg.pass),
            "--upload-file".to_string(),
            tmp.to_string_lossy().to_string(),
        ];
        if port != 465 {
            args.push("--ssl-reqd".to_string());
        }

        let out = Command::new("curl")
            .args(&args)
            .output()
            .map_err(|e| format!("curl SMTP launch failed: {e}"))?;
        let _ = fs::remove_file(&tmp);

        if out.status.success() {
            Ok(format!("Email delivered to {to_clean} via {}:{}", cfg.host, port))
        } else {
            Err(format!(
                "SMTP error: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    pub fn adb_phone_action(&self, action: &str, number: &str, text: Option<&str>) -> Result<String, String> {
        let clean_num: String = number
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if clean_num.len() < 3 {
            return Err("Enter a valid phone number (digits/+).".into());
        }
        let (avail, devs) = detect_adb_devices();
        if !avail {
            return Err("adb is not installed on this host (use the native Call/SMS button on your phone).".into());
        }
        if devs.is_empty() {
            return Err("No Android device attached to adb (plug in USB or run 'adb connect <phone_ip>:<port>').".into());
        }

        let status = match action {
            "dial" => Command::new("adb")
                .args([
                    "shell",
                    "am",
                    "start",
                    "-a",
                    "android.intent.action.DIAL",
                    "-d",
                    &format!("tel:{clean_num}"),
                ])
                .output(),
            "sms" => {
                let body = text.unwrap_or("").replace('\'', "");
                Command::new("adb")
                    .args([
                        "shell",
                        "am",
                        "start",
                        "-a",
                        "android.intent.action.SENDTO",
                        "-d",
                        &format!("smsto:{clean_num}"),
                        "--es",
                        "sms_body",
                        &body,
                    ])
                    .output()
            }
            _ => return Err("Unsupported action (expected 'dial' or 'sms').".into()),
        }
        .map_err(|e| format!("adb invocation failed: {e}"))?;

        if status.status.success() {
            Ok(format!(
                "Triggered Android {action} intent for {clean_num} on device {}",
                devs[0]
            ))
        } else {
            Err(format!(
                "adb error: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            ))
        }
    }

    pub fn add_lan_drop(&self, name: &str, mime: &str, bytes: Vec<u8>) -> Result<LanDropItem, String> {
        if bytes.is_empty() {
            return Err("Empty file payload.".into());
        }
        if bytes.len() > 16 * 1024 * 1024 {
            return Err("LAN Drop limit is 16 MB per ephemeral file.".into());
        }
        let id = {
            let mut g = self.next_drop_id.write().unwrap();
            let v = *g;
            *g += 1;
            format!("drop_{v}")
        };
        let safe_name: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
            .take(80)
            .collect();
        let item = LanDropItem {
            id,
            name: if safe_name.is_empty() { "file.bin".into() } else { safe_name },
            mime: if mime.is_empty() {
                "application/octet-stream".into()
            } else {
                mime.to_string()
            },
            size: bytes.len(),
            ts: now_s(),
            bytes,
        };
        let mut q = self.drops.write().unwrap();
        if q.len() >= 12 {
            q.pop_front();
        }
        q.push_back(item.clone());
        Ok(item)
    }

    pub fn get_lan_drop(&self, id: &str) -> Option<LanDropItem> {
        self.drops.read().unwrap().iter().find(|x| x.id == id).cloned()
    }

    pub fn clear_lan_drops(&self) {
        self.drops.write().unwrap().clear();
    }

    pub fn rtc_signal(&self, room: &str, role: &str, kind: &str, payload: &str) -> Result<RtcRoom, String> {
        let key = sanitize_id(if room.trim().is_empty() { "home" } else { room });
        let mut map = self.rtc_rooms.write().unwrap();
        let ts = now_s();

        if kind == "reset" {
            map.remove(&key);
            return Ok(RtcRoom { room: key, updated_ts: ts, ..Default::default() });
        }

        let entry = map.entry(key.clone()).or_insert_with(|| RtcRoom {
            room: key.clone(),
            updated_ts: ts,
            ..Default::default()
        });
        entry.updated_ts = ts;

        match kind {
            "offer" => {
                entry.offer_sdp = Some(payload.to_string());
                entry.answer_sdp = None;
                entry.caller_ice.clear();
                entry.callee_ice.clear();
            }
            "answer" => {
                entry.answer_sdp = Some(payload.to_string());
            }
            "ice" => {
                if role == "caller" {
                    if entry.caller_ice.len() < 64 {
                        entry.caller_ice.push(payload.to_string());
                    }
                } else if entry.callee_ice.len() < 64 {
                    entry.callee_ice.push(payload.to_string());
                }
            }
            _ => return Err(format!("Unsupported RTC signal kind: {kind}")),
        }
        Ok(entry.clone())
    }

    pub fn rtc_poll(&self, room: &str) -> RtcRoom {
        let key = sanitize_id(if room.trim().is_empty() { "home" } else { room });
        self.rtc_rooms
            .read()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or(RtcRoom { room: key, ..Default::default() })
    }
}

// ==================== PREDICTIVE SEED CARTRIDGES ====================

fn match_seed_cartridge(prompt: &str) -> Option<ForgeCartridge> {
    let low = prompt.to_ascii_lowercase();
    let ts = now_s();

    // 0. WebRTC P2P LAN Voice Call trigger
    if low.contains("voice")
        || low.contains("webrtc")
        || low.contains("intercom")
        || low.contains("walkie")
        || low.contains("lan call")
        || low.contains("wifi call")
    {
        let html = build_voice_cartridge();
        return Some(ForgeCartridge {
            id: format!("seed_voice_{ts}"),
            title: "Zero-Cloud LAN Voice Call".into(),
            kind: "seed".into(),
            prompt: prompt.to_string(),
            size_bytes: html.len(),
            html,
            created_ts: ts,
        });
    }

    // 1. Email client trigger
    if low.contains("email") || low.contains("mail ") || low.starts_with("mail") || extract_email(prompt).is_some() {
        let prefill_to = extract_email(prompt).unwrap_or_default();
        let html = build_email_cartridge(&prefill_to);
        return Some(ForgeCartridge {
            id: format!("seed_email_{ts}"),
            title: "Ephemeral Email Client".into(),
            kind: "seed".into(),
            prompt: prompt.to_string(),
            size_bytes: html.len(),
            html,
            created_ts: ts,
        });
    }

    // 2. Call / Text / SMS / Dialer trigger
    if low.contains("call")
        || low.contains("text ")
        || low.starts_with("text")
        || low.contains("sms")
        || low.contains("phone")
        || low.contains("dial")
        || extract_phone(prompt).is_some()
    {
        let prefill_num = extract_phone(prompt).unwrap_or_default();
        let html = build_comms_cartridge(&prefill_num);
        return Some(ForgeCartridge {
            id: format!("seed_comms_{ts}"),
            title: "Instant Dialer & SMS".into(),
            kind: "seed".into(),
            prompt: prompt.to_string(),
            size_bytes: html.len(),
            html,
            created_ts: ts,
        });
    }

    // 3. LAN File Drop trigger
    if low.contains("file drop")
        || low.contains("send file")
        || low.contains("share file")
        || low.contains("transfer")
        || low.contains("airdrop")
        || low.contains("drop file")
    {
        let html = build_landrop_cartridge();
        return Some(ForgeCartridge {
            id: format!("seed_drop_{ts}"),
            title: "Zero-Cloud LAN File Drop".into(),
            kind: "seed".into(),
            prompt: prompt.to_string(),
            size_bytes: html.len(),
            html,
            created_ts: ts,
        });
    }

    // 4. JSON / CSV pasted data workbench
    if (prompt.starts_with('{') && prompt.ends_with('}'))
        || (prompt.starts_with('[') && prompt.ends_with(']'))
        || low.contains("json viewer")
        || low.contains("csv viewer")
    {
        let html = build_data_cartridge(prompt);
        return Some(ForgeCartridge {
            id: format!("seed_data_{ts}"),
            title: "Instant JSON / CSV Workbench".into(),
            kind: "seed".into(),
            prompt: prompt.chars().take(120).collect(),
            size_bytes: html.len(),
            html,
            created_ts: ts,
        });
    }

    None
}

impl ForgeEngine {
    fn local_http_client(timeout_secs: u64) -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    pub async fn ensure_llm_ready(&self, preferred_url: &str) -> Result<LlmRuntimeInfo, String> {
        let base = preferred_url.trim_end_matches('/').to_string();
        let client = Self::local_http_client(4);

        // 1. Check preferred llama-server (:8080)
        if let Some(model) = probe_openai_backend(&client, &base).await {
            let info = LlmRuntimeInfo {
                ready: true,
                backend: "llama-server".into(),
                endpoint: base,
                model,
                note: "Connected to local llama-server".into(),
            };
            *self.llm_info.write().unwrap() = info.clone();
            return Ok(info);
        }

        // 2. Fallback: check if Ollama (:11434) is already running
        let ollama = "http://127.0.0.1:11434";
        if let Some(model) = probe_openai_backend(&client, ollama).await {
            let info = LlmRuntimeInfo {
                ready: true,
                backend: "ollama".into(),
                endpoint: ollama.into(),
                model,
                note: "Auto-connected to local Ollama (:11434)".into(),
            };
            *self.llm_info.write().unwrap() = info.clone();
            return Ok(info);
        }

        // 3. Auto-discover llama-server + real .gguf model (>50 MB, ignoring ggml-vocab-*) and spawn
        let bin = find_llama_server_bin();
        let model_path = find_gguf_model();

        let (Some(bin_path), Some(gguf_path)) = (bin, model_path) else {
            let msg = format!(
                "No running local LLM found on {base} or :11434. Set CAPRUN_MODEL=/path/to/model.gguf (or place a .gguf in ~/models or ~/ai-vault/models) so caprun can auto-start llama-server."
            );
            let info = LlmRuntimeInfo {
                ready: false,
                backend: "offline".into(),
                endpoint: base,
                model: String::new(),
                note: msg.clone(),
            };
            *self.llm_info.write().unwrap() = info;
            return Err(msg);
        };

        let mut spawned_now = false;
        {
            let mut guard = self.llm_child.lock().unwrap();
            let already_alive = guard
                .as_mut()
                .map(|c| c.try_wait().ok().flatten().is_none())
                .unwrap_or(false);
            if !already_alive {
                let log = fs::File::create("/tmp/caprun_llama.log").ok();
                let mut cmd = Command::new(&bin_path);
                cmd.args([
                    "-m",
                    &gguf_path.to_string_lossy(),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8080",
                    "-c",
                    "4096",
                    "-ngl",
                    "99",
                ])
                .stdin(Stdio::null());
                if let Some(f) = log {
                    if let Ok(f2) = f.try_clone() {
                        cmd.stdout(Stdio::from(f));
                        cmd.stderr(Stdio::from(f2));
                    }
                } else {
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                }
                match cmd.spawn() {
                    Ok(child) => {
                        *guard = Some(child);
                        spawned_now = true;
                    }
                    Err(e) => {
                        let msg = format!("Failed auto-starting {}: {e}", bin_path.display());
                        *self.llm_info.write().unwrap() = LlmRuntimeInfo {
                            ready: false,
                            backend: "offline".into(),
                            endpoint: base,
                            model: String::new(),
                            note: msg.clone(),
                        };
                        return Err(msg);
                    }
                }
            }
        }

        // Wait up to 25 seconds for newly spawned llama-server to finish loading weights
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Some(model) = probe_openai_backend(&client, &base).await {
                let info = LlmRuntimeInfo {
                    ready: true,
                    backend: "llama-server".into(),
                    endpoint: base,
                    model,
                    note: if spawned_now {
                        format!("Auto-started llama-server ({})", gguf_path.file_name().unwrap_or_default().to_string_lossy())
                    } else {
                        "Connected to local llama-server".into()
                    },
                };
                *self.llm_info.write().unwrap() = info.clone();
                return Ok(info);
            }
        }

        let msg = format!(
            "Auto-started {} with {} but :8080 did not become healthy in 25s (check /tmp/caprun_llama.log).",
            bin_path.display(),
            gguf_path.display()
        );
        *self.llm_info.write().unwrap() = LlmRuntimeInfo {
            ready: false,
            backend: "offline".into(),
            endpoint: base,
            model: String::new(),
            note: msg.clone(),
        };
        Err(msg)
    }

    async fn synthesize_llm_app(&self, prompt: &str, llm_url: &str) -> Result<String, String> {
        let sys = "You are AppForge. Output ONLY one ultra-compact self-contained HTML5 file (<!doctype html>...) with inline CSS and JS. No markdown fences or prose. Target under 850 tokens: short CSS/JS names, dark theme (#050811 bg, #38bdf8 accents, #e2e8f0 text), mobile-friendly, 100% functional offline using Canvas/SVG when graphical.";
        let mut last_err = String::new();

        for attempt in 0..2 {
            let info = self.ensure_llm_ready(llm_url).await?;
            let client = Self::local_http_client(300);
            let body = serde_json::json!({
                "model": if info.model.is_empty() { "local" } else { info.model.as_str() },
                "stream": true,
                "temperature": 0.2,
                "max_tokens": 2000,
                "chat_template_kwargs": { "enable_thinking": false },
                "messages": [
                    { "role": "system", "content": sys },
                    { "role": "user", "content": format!("Build a compact, functional single-file app for: {prompt}") }
                ]
            });

            let url = format!("{}/v1/chat/completions", info.endpoint.trim_end_matches('/'));
            let mut resp = match client.post(&url).json(&body).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("LLM request failed ({}): {e}", info.endpoint);
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        continue;
                    }
                    return Err(last_err);
                }
            };

            let st = resp.status();
            if !st.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("LLM HTTP {st}: {}", txt.chars().take(240).collect::<String>()));
            }

            let mut raw_buf = String::new();
            let mut streamed = String::new();
            let mut line_buf = String::new();

            while let Some(chunk) = resp.chunk().await.map_err(|e| format!("LLM stream interrupted: {e}"))? {
                let piece = String::from_utf8_lossy(&chunk);
                raw_buf.push_str(&piece);
                line_buf.push_str(&piece);
                while let Some(nl) = line_buf.find('\n') {
                    let line = line_buf[..nl].trim().to_string();
                    line_buf.drain(..=nl);
                    if let Some(d) = line.strip_prefix("data:").map(str::trim) {
                        if d.is_empty() || d == "[DONE]" { continue; }
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(d) {
                            if let Some(tok) = v["choices"][0]["delta"]["content"].as_str() {
                                streamed.push_str(tok);
                            }
                        }
                    }
                }
            }

            let raw = if !streamed.trim().is_empty() {
                streamed
            } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw_buf) {
                v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string()
            } else {
                String::new()
            };

            let raw = raw.trim();
            if raw.is_empty() { return Err("Local LLM returned empty output.".into()); }
            let no_think = raw.rfind("</think>").map(|i| raw[i + 8..].trim()).unwrap_or(raw);
            let cleaned = no_think.trim_start_matches("```html").trim_start_matches("```").trim_end_matches("```").trim();
            if cleaned.to_ascii_lowercase().contains("<html") || cleaned.to_ascii_lowercase().contains("<!doctype") {
                return Ok(cleaned.to_string());
            }
            return Ok(format!("<!doctype html><html><head><meta charset=utf-8><style>body{{background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}}</style></head><body>{cleaned}</body></html>"));
        }
        Err(last_err)
    }
}

async fn probe_openai_backend(client: &reqwest::Client, base: &str) -> Option<String> {
    let models_url = format!("{}/v1/models", base.trim_end_matches('/'));
    if let Ok(resp) = client.get(&models_url).send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(id) = v["data"][0]["id"].as_str() {
                    return Some(id.to_string());
                }
            }
            return Some("local".to_string());
        }
    }
    let health_url = format!("{}/health", base.trim_end_matches('/'));
    if let Ok(resp) = client.get(&health_url).send().await {
        if resp.status().is_success() {
            return Some("local".to_string());
        }
    }
    None
}

fn find_llama_server_bin() -> Option<PathBuf> {
    if let Ok(env_bin) = std::env::var("CAPRUN_LLAMA_BIN") {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(out) = Command::new("which").arg("llama-server").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    for rel in [
        ".local/bin/llama-server",
        "tools/llama.cpp/build/bin/llama-server",
        "llama.cpp/build/bin/llama-server",
    ] {
        let p = PathBuf::from(&home).join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_gguf_model() -> Option<PathBuf> {
    if let Ok(env_m) = std::env::var("CAPRUN_MODEL") {
        let p = PathBuf::from(env_m.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let roots = [
        PathBuf::from(&home).join("models"),
        PathBuf::from(&home).join("ai-vault").join("models"),
        PathBuf::from(&home).join(".cache").join("llama.cpp"),
        PathBuf::from(&home).join(".cache").join("huggingface"),
        PathBuf::from(&home).join("Downloads"),
        PathBuf::from(&home).join("tools").join("llama.cpp").join("models"),
    ];
    let mut best: Option<(u64, PathBuf)> = None;
    for root in roots {
        scan_gguf_dir(&root, 4, &mut best);
    }
    best.map(|(_, p)| p)
}

fn scan_gguf_dir(dir: &std::path::Path, depth: u8, best: &mut Option<(u64, PathBuf)>) {
    if depth == 0 || !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let path = ent.path();
        if path.is_dir() {
            scan_gguf_dir(&path, depth - 1, best);
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !name.ends_with(".gguf") || name.starts_with("ggml-vocab-") {
            continue;
        }
        if let Ok(meta) = ent.metadata() {
            let sz = meta.len();
            // Skip tiny tokenizer/vocab files (< 50 MB)
            if sz >= 50 * 1024 * 1024 {
                if best.as_ref().map(|(b, _)| sz > *b).unwrap_or(true) {
                    *best = Some((sz, path));
                }
            }
        }
    }
}

fn build_email_cartridge(prefill_to: &str) -> String {
    let to_esc = html_escape(prefill_to);
    format!(
        r##"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}}
.card{{background:#0b1222;border:1px solid #1e3a5f;border-radius:8px;padding:14px;max-width:680px;margin:0 auto}}
h3{{margin:0 0 10px;color:#38bdf8;font-size:14px}}
label{{display:block;font-size:11px;color:#94a3b8;margin:8px 0 3px}}
input,textarea{{width:100%;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:8px;font-family:monospace;font-size:12px}}
.row{{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}}
button{{background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:5px;padding:8px 12px;font-family:monospace;font-size:12px;cursor:pointer}}
button.sec{{background:#1e293b;color:#cbd5e1;border-color:#334155}}
#out{{margin-top:10px;font-size:11px;color:#34d399;white-space:pre-wrap}}
</style></head><body>
<div class=card>
  <h3>EPHEMERAL EMAIL COMPOSER (ZERO-BYTE CARTRIDGE)</h3>
  <label>To</label><input id=to value="{to_esc}" placeholder="recipient@example.com">
  <label>Subject</label><input id=sub placeholder="Subject line">
  <label>Message</label><textarea id=msg rows=6 placeholder="Type your message..."></textarea>
  <label>Optional Attachment (sent via SMTP bridge)</label><input id=att type=file>
  <div class=row>
    <button onclick="sendSmtp()">Send via caprun SMTP Bridge</button>
    <button class=sec onclick="openMailto()">Open Device Mail App (mailto:)</button>
  </div>
  <div id=out>Ready. Configure SMTP once in MegaFloppy Bridge Settings, or use mailto: instantly.</div>
</div>
<script>
let reqId=1, pending={{}};
window.addEventListener('message', e=>{{
  const m=e.data;
  if(m && m.type==='caprun_bridge_res' && pending[m.id]){{ pending[m.id](m); delete pending[m.id]; }}
}});
function bridgeCall(action, payload){{
  return new Promise(res=>{{
    const id=reqId++; pending[id]=res;
    parent.postMessage({{type:'caprun_bridge_req', id, action, payload}}, '*');
  }});
}}
async function sendSmtp(){{
  out.style.color='#fbbf24'; out.textContent='Encoding & sending via caprun SMTP bridge...';
  let attach_name=null, attach_b64=null;
  if(att.files && att.files[0]){{
    const f=att.files[0]; attach_name=f.name;
    const bytes=new Uint8Array(await f.arrayBuffer());
    let bin=''; for(let i=0;i<bytes.length;i++) bin+=String.fromCharCode(bytes[i]);
    attach_b64=btoa(bin);
  }}
  const res=await bridgeCall('smtp_send', {{to:to.value, subject:sub.value, body:msg.value, attach_name, attach_b64}});
  out.style.color=res.ok?'#34d399':'#f87171';
  out.textContent=res.ok ? (res.message||'Sent!') : ('Error: '+(res.error||'failed'));
}}
function openMailto(){{
  const u='mailto:'+encodeURIComponent(to.value)+'?subject='+encodeURIComponent(sub.value)+'&body='+encodeURIComponent(msg.value);
  window.open(u, '_blank');
  out.style.color='#38bdf8'; out.textContent='Handed off to device mail client.';
}}
</script></body></html>"##
    )
}

fn build_comms_cartridge(prefill_num: &str) -> String {
    let num_esc = html_escape(prefill_num);
    format!(
        r##"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}}
.card{{background:#0b1222;border:1px solid #1e3a5f;border-radius:8px;padding:14px;max-width:480px;margin:0 auto}}
h3{{margin:0 0 10px;color:#38bdf8;font-size:14px}}
input,textarea{{width:100%;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:9px;font-family:monospace;font-size:14px;margin-bottom:8px}}
.pad{{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-bottom:10px}}
.pad button{{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:12px;font-size:16px;font-family:monospace;cursor:pointer}}
.row{{display:flex;gap:6px;flex-wrap:wrap}}
.act{{flex:1;background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:5px;padding:9px;font-family:monospace;font-size:12px;cursor:pointer;text-align:center;text-decoration:none}}
.adb{{flex:1;background:#065f46;color:#ecfdf5;border:1px solid #10b981;border-radius:5px;padding:9px;font-family:monospace;font-size:12px;cursor:pointer}}
#out{{margin-top:10px;font-size:11px;color:#94a3b8}}
</style></head><body>
<div class=card>
  <h3>INSTANT DIALER &amp; SMS CARTRIDGE</h3>
  <input id=num value="{num_esc}" placeholder="+1 810-555-0199">
  <div class=pad>
    <button onclick="add('1')">1</button><button onclick="add('2')">2</button><button onclick="add('3')">3</button>
    <button onclick="add('4')">4</button><button onclick="add('5')">5</button><button onclick="add('6')">6</button>
    <button onclick="add('7')">7</button><button onclick="add('8')">8</button><button onclick="add('9')">9</button>
    <button onclick="add('*')">*</button><button onclick="add('0')">0</button><button onclick="bk()">&#9003;</button>
  </div>
  <textarea id=sms rows=3 placeholder="Optional SMS message..."></textarea>
  <div class=row>
    <a class=act id=telLink href="tel:{num_esc}">Call (This Device)</a>
    <a class=act id=smsLink href="sms:{num_esc}">Text (This Device)</a>
  </div>
  <div class=row style="margin-top:6px">
    <button class=adb onclick="adbDo('dial')">Dial via ADB Phone</button>
    <button class=adb onclick="adbDo('sms')">SMS via ADB Phone</button>
  </div>
  <div id=out>On your phone: tap Call/Text directly. On your laptop: use ADB Phone bridge.</div>
</div>
<script>
let reqId=1, pending={{}};
window.addEventListener('message', e=>{{
  const m=e.data;
  if(m && m.type==='caprun_bridge_res' && pending[m.id]){{ pending[m.id](m); delete pending[m.id]; }}
}});
function syncLinks(){{
  const n=num.value.replace(/[^0-9+]/g,'');
  telLink.href='tel:'+n;
  smsLink.href='sms:'+n+(sms.value?('?body='+encodeURIComponent(sms.value)):'');
}}
num.oninput=syncLinks; sms.oninput=syncLinks; syncLinks();
function add(c){{ num.value+=c; syncLinks(); }}
function bk(){{ num.value=num.value.slice(0,-1); syncLinks(); }}
function bridgeCall(action, payload){{
  return new Promise(res=>{{
    const id=reqId++; pending[id]=res;
    parent.postMessage({{type:'caprun_bridge_req', id, action, payload}}, '*');
  }});
}}
async function adbDo(action){{
  out.style.color='#fbbf24'; out.textContent='Sending intent to ADB handset...';
  const res=await bridgeCall('adb_phone', {{action, number:num.value, text:sms.value}});
  out.style.color=res.ok?'#34d399':'#f87171';
  out.textContent=res.ok ? res.message : ('Error: '+(res.error||'failed'));
}}
</script></body></html>"##
    )
}

fn build_landrop_cartridge() -> String {
    r##"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}
.card{background:#0b1222;border:1px solid #1e3a5f;border-radius:8px;padding:14px;max-width:680px;margin:0 auto}
h3{margin:0 0 8px;color:#38bdf8;font-size:14px}
.drop{border:2px dashed #38bdf8;border-radius:8px;padding:18px;text-align:center;cursor:pointer;display:block;color:#bae6fd;margin-bottom:12px}
.item{display:flex;justify-content:space-between;align-items:center;border-top:1px solid #1e293b;padding:7px 0;font-size:12px}
button,a.dl{background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:5px;padding:5px 10px;font-family:monospace;font-size:11px;text-decoration:none;cursor:pointer}
button.warn{background:#7f1d1d;border-color:#ef4444;color:#fecaca}
#out{font-size:11px;color:#94a3b8;margin-bottom:8px}
</style></head><body>
<div class=card>
  <h3>ZERO-CLOUD LAN FILE DROP (RAM-ONLY BRIDGE)</h3>
  <label class=drop>Tap or drop any file (up to 16 MB) to beam between your Envy &amp; Phone
    <input id=f type=file style="display:none" onchange="uploadFile(this)">
  </label>
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
    <div id=out>Loading active LAN drops...</div>
    <div style="display:flex;gap:5px">
      <button onclick="refreshDrops()">Refresh</button>
      <button class=warn onclick="clearDrops()">Wipe RAM</button>
    </div>
  </div>
  <div id=list></div>
</div>
<script>
let reqId=1, pending={};
window.addEventListener('message', e=>{
  const m=e.data;
  if(m && m.type==='caprun_bridge_res' && pending[m.id]){ pending[m.id](m); delete pending[m.id]; }
});
function bridgeCall(action, payload){
  return new Promise(res=>{
    const id=reqId++; pending[id]=res;
    parent.postMessage({type:'caprun_bridge_req', id, action, payload}, '*');
  });
}
async function uploadFile(inp){
  const file=inp.files[0]; if(!file) return;
  out.textContent=`Uploading ${file.name} (${file.size} bytes) to caprun RAM...`;
  const bytes=new Uint8Array(await file.arrayBuffer());
  let bin=''; for(let i=0;i<bytes.length;i++) bin+=String.fromCharCode(bytes[i]);
  const res=await bridgeCall('lan_drop_upload', {name:file.name, mime:file.type||'application/octet-stream', b64:btoa(bin)});
  out.textContent=res.ok ? `Beamed ${file.name} — ready on all LAN devices.` : ('Error: '+res.error);
  inp.value='';
  refreshDrops();
}
async function refreshDrops(){
  const res=await bridgeCall('lan_drop_list', {});
  const items=(res.drops||[]);
  out.textContent=`${items.length} file(s) staged in RAM.`;
  list.innerHTML=items.length ? items.slice().reverse().map(x=>`
    <div class=item>
      <div><b>${x.name}</b> <span style="color:#94a3b8">(${(x.size/1024).toFixed(1)} KB)</span></div>
      <button onclick="dlDrop('${x.id}','${x.name}')">Download</button>
    </div>`).join('') : '<div style="color:#64748b;font-size:11px">No files staged yet.</div>';
}
async function dlDrop(id, name){
  await bridgeCall('lan_drop_download', {id, name});
}
async function clearDrops(){
  await bridgeCall('lan_drop_clear', {});
  refreshDrops();
}
refreshDrops();
</script></body></html>"##
        .to_string()
}

fn build_data_cartridge(raw: &str) -> String {
    let esc = html_escape(raw);
    format!(
        r##"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}}
textarea{{width:100%;height:140px;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:8px;font-family:monospace;font-size:12px}}
button{{background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:5px;padding:6px 10px;font-family:monospace;font-size:11px;cursor:pointer;margin:6px 4px 10px 0}}
pre{{background:#0b1222;border:1px solid #1e3a5f;border-radius:6px;padding:10px;overflow:auto;max-height:360px;font-size:11px;color:#34d399}}
</style></head><body>
<textarea id=src>{esc}</textarea>
<div><button onclick="fmt()">Pretty JSON</button><button onclick="min()">Minify</button><button onclick="stats()">Key Stats</button></div>
<pre id=out></pre>
<script>
function fmt(){{ try{{ out.textContent=JSON.stringify(JSON.parse(src.value),null,2); }}catch(e){{ out.textContent='Parse error: '+e.message; }} }}
function min(){{ try{{ out.textContent=JSON.stringify(JSON.parse(src.value)); }}catch(e){{ out.textContent='Parse error: '+e.message; }} }}
function stats(){{ try{{ const o=JSON.parse(src.value); out.textContent=Array.isArray(o)?`Array length: ${{o.length}}\nFirst item keys: ${{Object.keys(o[0]||{{}}).join(', ')}}`:`Object keys (${{Object.keys(o).length}}): ${{Object.keys(o).join(', ')}}`; }}catch(e){{ out.textContent='Parse error: '+e.message; }} }}
fmt();
</script></body></html>"##
    )
}

// ==================== HELPERS ====================

fn detect_adb_devices() -> (bool, Vec<String>) {
    let Ok(out) = Command::new("adb")
        .arg("devices")
        .stdin(Stdio::null())
        .output()
    else {
        return (false, Vec::new());
    };
    let devs = String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let id = it.next()?;
            let st = it.next()?;
            if st == "device" {
                Some(id.to_string())
            } else {
                None
            }
        })
        .collect();
    (true, devs)
}

fn extract_email(s: &str) -> Option<String> {
    for tok in s.split_whitespace() {
        let t = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '<' | '>' | '"' | '\''));
        if let Some((l, r)) = t.split_once('@') {
            if !l.is_empty() && r.contains('.') && !r.starts_with('.') && !r.ends_with('.') {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn extract_phone(s: &str) -> Option<String> {
    for tok in s.split_whitespace() {
        let digits: String = tok.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 7 && digits.len() <= 15 {
            let clean: String = tok
                .chars()
                .filter(|c| c.is_ascii_digit() || matches!(c, '+' | '-'))
                .collect();
            return Some(clean);
        }
    }
    None
}

fn infer_title(prompt: &str) -> String {
    let words: Vec<&str> = prompt.split_whitespace().take(6).collect();
    let t = words.join(" ");
    if t.is_empty() {
        "Ephemeral Micro-App".into()
    } else {
        t.chars().take(48).collect()
    }
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(36)
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_voice_cartridge() -> String {
    r##"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;background:#050811;color:#e2e8f0;font-family:monospace;padding:14px}
.card{background:#0b1222;border:1px solid #1e3a5f;border-radius:8px;padding:14px;max-width:540px;margin:0 auto}
h3{margin:0 0 6px;color:#38bdf8;font-size:14px}
.sub{font-size:11px;color:#94a3b8;margin-bottom:12px}
label{display:block;font-size:11px;color:#cbd5e1;margin-bottom:4px}
input{width:100%;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:9px;font-family:monospace;font-size:13px;margin-bottom:10px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}
button{flex:1;min-width:120px;background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:6px;padding:10px;font-family:monospace;font-size:12px;font-weight:bold;cursor:pointer}
button.join{background:#065f46;border-color:#10b981;color:#ecfdf5}
button.mute{background:#1e293b;border-color:#475569;color:#e2e8f0}
button.hang{background:#7f1d1d;border-color:#ef4444;color:#fecaca}
.pill{background:#020617;border:1px solid #1e293b;border-radius:6px;padding:10px;margin-top:10px;font-size:11px;line-height:1.5}
.hint{margin-top:10px;padding:8px;border-radius:6px;background:#0f172a;border:1px solid #334155;font-size:10px;color:#94a3b8}
</style></head><body>
<div class=card>
  <h3>ZERO-CLOUD LAN VOICE CALL (WEBRTC P2P)</h3>
  <div class=sub>Direct Wi-Fi audio between HP Envy &amp; Phone • iceServers: [] (zero STUN / zero cloud)</div>
  <label for=room>Room Code (must match on both devices)</label>
  <input id=room value="home" placeholder="home">
  <div class=row>
    <button onclick="callDo('rtc_start')">1. Start Call (Caller)</button>
    <button class=join onclick="callDo('rtc_join')">2. Answer / Join</button>
  </div>
  <div class=row>
    <button class=mute id=muteBtn onclick="toggleMute()">Mute Mic</button>
    <button class=hang onclick="callDo('rtc_hangup')">Hang Up</button>
  </div>
  <div class=pill id=stat>Status: idle — tap Start Call on one device, then Answer / Join on the other.</div>
  <div class=hint>
    <b>Phone Mic Note (HTTP LAN):</b> Mobile Chrome blocks mic access on plain HTTP LAN IPs unless whitelisted once.<br>
    Open <code>chrome://flags/#unsafely-treat-insecure-origin-as-secure</code> on your phone, add <code>http://10.0.0.92:8095</code>, enable, and relaunch Chrome.
  </div>
</div>
<script>
let reqId=1, pending={}, muted=false;
window.addEventListener('message', e=>{
  const m=e.data;
  if(m && m.type==='caprun_bridge_res' && pending[m.id]){ pending[m.id](m); delete pending[m.id]; }
});
function bridgeCall(action, payload){
  return new Promise(res=>{
    const id=reqId++; pending[id]=res;
    parent.postMessage({type:'caprun_bridge_req', id, action, payload}, '*');
  });
}
async function callDo(action){
  stat.style.color='#fbbf24';
  stat.textContent='Signaling over LAN...';
  const r = await bridgeCall(action, {room: room.value.trim() || 'home'});
  if(!r.ok){
    stat.style.color='#f87171';
    stat.textContent='Error: ' + (r.error || 'failed');
  } else {
    renderState(r);
  }
}
async function toggleMute(){
  muted = !muted;
  const r = await bridgeCall('rtc_mute', {muted});
  if(r.ok){
    muteBtn.textContent = r.muted ? 'Unmute Mic' : 'Mute Mic';
    renderState(r);
  }
}
function renderState(s){
  const st = s.state || 'idle';
  stat.style.color = st==='connected' ? '#34d399' : (st==='failed' ? '#f87171' : '#38bdf8');
  stat.textContent = `State: ${st.toUpperCase()} | Role: ${s.role||'-'} | Room: ${s.room||room.value} | ICE: ${s.ice||'-'} | Mic: ${s.muted?'MUTED':'LIVE'}\n${s.note||''}`;
}
async function pollState(){
  const r = await bridgeCall('rtc_state', {});
  if(r && r.ok && r.state && r.state !== 'idle') renderState(r);
}
setInterval(pollState, 1200);
pollState();
</script></body></html>"##
        .to_string()
}
