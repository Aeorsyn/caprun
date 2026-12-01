use crate::sandbox::SandboxEngine;
use crate::store::TelemetryStore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IocEntry {
    pub indicator: String, // normalized lowercase domain or IP
    pub kind: String,      // "IP" | "DOMAIN"
    pub feed: String,
    pub added_ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Playbook {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub trigger_kind: String, // "YARA" | "JA4" | "BEACON" | "IOC" | "ANY"
    pub min_severity: String, // "INFO" | "WARN" | "MEDIUM" | "HIGH" | "CRITICAL"
    pub action: String,       // "SINKHOLE_SANDBOX" | "AIRGAP_SANDBOX" | "BLOCK_IOC" | "WEBHOOK" | "LOG_INCIDENT"
    pub hits: u64,
    pub last_triggered_ts: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlaybookExecution {
    pub ts: u64,
    pub playbook_id: String,
    pub playbook_name: String,
    pub trigger: String,
    pub target: String,
    pub action: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SoarStateFile {
    webhook_url: String,
    playbooks: Vec<Playbook>,
    iocs: Vec<IocEntry>,
}

#[derive(Clone)]
pub struct SoarEngine {
    dir: PathBuf,
    state_path: PathBuf,
    iocs: Arc<RwLock<HashMap<String, IocEntry>>>,
    playbooks: Arc<RwLock<Vec<Playbook>>>,
    executions: Arc<RwLock<Vec<PlaybookExecution>>>,
    webhook_url: Arc<RwLock<String>>,
    sandbox: Arc<RwLock<Option<SandboxEngine>>>,
    store: TelemetryStore,
}

impl SoarEngine {
    pub fn open_default(store: TelemetryStore) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let dir = PathBuf::from(home).join(".local/share/caprun/soar");
        let _ = fs::create_dir_all(&dir);
        let state_path = dir.join("state.json");

        let mut webhook_url = String::new();
        let mut playbooks = default_playbooks();
        let mut ioc_map: HashMap<String, IocEntry> = HashMap::new();

        if let Ok(raw) = fs::read_to_string(&state_path) {
            if let Ok(sf) = serde_json::from_str::<SoarStateFile>(&raw) {
                webhook_url = sf.webhook_url;
                if !sf.playbooks.is_empty() {
                    playbooks = sf.playbooks;
                }
                for entry in sf.iocs {
                    ioc_map.insert(entry.indicator.clone(), entry);
                }
            }
        }

        let eng = Self {
            dir,
            state_path,
            iocs: Arc::new(RwLock::new(ioc_map)),
            playbooks: Arc::new(RwLock::new(playbooks)),
            executions: Arc::new(RwLock::new(Vec::new())),
            webhook_url: Arc::new(RwLock::new(webhook_url)),
            sandbox: Arc::new(RwLock::new(None)),
            store,
        };
        let _ = eng.save_state();
        eng
    }

    pub fn attach_sandbox(&self, sb: SandboxEngine) {
        *self.sandbox.write().unwrap() = Some(sb);
    }

    fn save_state(&self) -> Result<(), String> {
        let iocs: Vec<IocEntry> = self
            .iocs
            .read()
            .unwrap()
            .values()
            .take(15000)
            .cloned()
            .collect();
        let sf = SoarStateFile {
            webhook_url: self.webhook_url.read().unwrap().clone(),
            playbooks: self.playbooks.read().unwrap().clone(),
            iocs,
        };
        let raw = serde_json::to_string(&sf).map_err(|e| e.to_string())?;
        fs::write(&self.state_path, raw).map_err(|e| e.to_string())
    }

    // ==================== LIVE IOC CHECKING ====================

    pub fn check_and_block(&self, host: &str, surface: &str) -> Option<String> {
        let norm = normalize_indicator(host)?;
        if norm == "127.0.0.1" || norm == "localhost" || norm == "10.255.255.1" || norm == "caprun.local" {
            return None;
        }
        let hit = {
            let map = self.iocs.read().unwrap();
            map.get(&norm).cloned().or_else(|| {
                // Check parent domain match (e.g. sub.evil.com -> evil.com)
                let mut cur = norm.as_str();
                while let Some((_, rest)) = cur.split_once('.') {
                    if let Some(e) = map.get(rest) {
                        return Some(e.clone());
                    }
                    cur = rest;
                }
                None
            })
        }?;

        let detail = format!("Matched IOC '{}' from feed '{}'", hit.indicator, hit.feed);
        self.store.record(
            "SOAR",
            "HIGH",
            surface,
            "threat-intel",
            &norm,
            0,
            "SOAR-BLOCK",
            &detail,
        );
        self.evaluate_alert("IOC", "HIGH", surface, &norm, &hit.feed, &detail);
        Some(detail)
    }

    pub fn add_ioc(&self, raw: &str, feed: &str) -> Result<IocEntry, String> {
        let ind = normalize_indicator(raw)
            .ok_or_else(|| "Invalid IP or domain indicator.".to_string())?;
        let kind = if ind.parse::<std::net::IpAddr>().is_ok() {
            "IP"
        } else {
            "DOMAIN"
        };
        let entry = IocEntry {
            indicator: ind.clone(),
            kind: kind.into(),
            feed: if feed.trim().is_empty() { "manual".into() } else { feed.trim().into() },
            added_ts: now_s(),
        };
        self.iocs.write().unwrap().insert(ind.clone(), entry.clone());
        let _ = self.save_state();
        self.store.record(
            "SOAR",
            "INFO",
            "IOC",
            "operator",
            &ind,
            0,
            "IOC-ADD",
            &format!("Added {kind} IOC from {}", entry.feed),
        );
        Ok(entry)
    }

    pub fn remove_ioc(&self, raw: &str) -> bool {
        let Some(ind) = normalize_indicator(raw) else { return false };
        let removed = self.iocs.write().unwrap().remove(&ind).is_some();
        if removed {
            let _ = self.save_state();
            self.store.record("SOAR", "INFO", "IOC", "operator", &ind, 0, "IOC-DEL", "Removed IOC");
        }
        removed
    }

    // ==================== FEED & STIX 2.1 SYNC ====================

    pub async fn sync_feed(
        &self,
        preset: &str,
        custom_url: &str,
        stix_or_text: &str,
    ) -> Result<(String, usize, usize), String> {
        let (feed_name, body) = if !stix_or_text.trim().is_empty() {
            let name = if preset.trim().is_empty() { "stix-paste" } else { preset.trim() };
            (name.to_string(), stix_or_text.to_string())
        } else {
            let (name, url) = match preset.trim().to_ascii_lowercase().as_str() {
                "feodo" => (
                    "abuse.ch-feodo".to_string(),
                    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt".to_string(),
                ),
                "urlhaus" => (
                    "abuse.ch-urlhaus".to_string(),
                    "https://urlhaus.abuse.ch/downloads/text_online/".to_string(),
                ),
                _ => {
                    let u = custom_url.trim();
                    if !u.starts_with("http://") && !u.starts_with("https://") {
                        return Err("Select a preset (feodo/urlhaus), enter an http(s) feed URL, or paste STIX 2.1 JSON.".into());
                    }
                    ("custom-feed".to_string(), u.to_string())
                }
            };

            let client = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(25))
                .user_agent("caprun-soar/1.0")
                .build()
                .map_err(|e| format!("HTTP client error: {e}"))?;

            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("Feed fetch failed ({url}): {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Feed HTTP {}", resp.status()));
            }
            let text = resp.text().await.map_err(|e| format!("Feed read error: {e}"))?;
            (name, text)
        };

        let extracted = extract_indicators(&body);
        if extracted.is_empty() {
            return Err("No valid IP, domain, or STIX 2.1 indicators found in feed.".into());
        }

        let mut added = 0usize;
        let now = now_s();
        {
            let mut map = self.iocs.write().unwrap();
            for ind in extracted.into_iter().take(5000) {
                if !map.contains_key(&ind) {
                    let kind = if ind.parse::<std::net::IpAddr>().is_ok() { "IP" } else { "DOMAIN" };
                    map.insert(
                        ind.clone(),
                        IocEntry {
                            indicator: ind,
                            kind: kind.into(),
                            feed: feed_name.clone(),
                            added_ts: now,
                        },
                    );
                    added += 1;
                }
            }
        }
        let total = self.iocs.read().unwrap().len();
        let _ = self.save_state();
        self.store.record(
            "SOAR",
            "INFO",
            "FEED",
            "threat-intel",
            &feed_name,
            0,
            "SYNC",
            &format!("Synced +{added} new IOCs (total={total})"),
        );
        Ok((feed_name, added, total))
    }

    // ==================== AUTONOMOUS PLAYBOOK EVALUATION ====================

    pub fn evaluate_alert(
        &self,
        kind: &str,
        severity: &str,
        source: &str,
        target: &str,
        rule_or_sig: &str,
        detail: &str,
    ) {
        let sev_rank = severity_rank(severity);
        let mut to_run: Vec<(String, String, String)> = Vec::new();
        let now = now_s();

        {
            let mut pbs = self.playbooks.write().unwrap();
            for pb in pbs.iter_mut() {
                if !pb.enabled {
                    continue;
                }
                let kind_match = pb.trigger_kind == "ANY"
                    || pb.trigger_kind.eq_ignore_ascii_case(kind);
                if kind_match && sev_rank >= severity_rank(&pb.min_severity) {
                    pb.hits += 1;
                    pb.last_triggered_ts = now;
                    to_run.push((pb.id.clone(), pb.name.clone(), pb.action.clone()));
                }
            }
        }

        if to_run.is_empty() {
            return;
        }

        let trigger_label = format!("[{severity}] {kind}:{rule_or_sig}");
        for (pb_id, pb_name, action) in to_run {
            let outcome = self.execute_action(&action, target, &trigger_label, source, detail);
            let exec = PlaybookExecution {
                ts: now,
                playbook_id: pb_id.clone(),
                playbook_name: pb_name.clone(),
                trigger: trigger_label.clone(),
                target: target.to_string(),
                action: action.clone(),
                outcome: outcome.clone(),
            };
            {
                let mut log = self.executions.write().unwrap();
                if log.len() >= 200 {
                    log.remove(0);
                }
                log.push(exec);
            }
            self.store.record(
                "SOAR",
                "WARN",
                "PLAYBOOK",
                &pb_id,
                target,
                0,
                &action,
                &format!("{pb_name} -> {outcome} ({trigger_label})"),
            );
        }
        let _ = self.save_state();
    }

    fn execute_action(
        &self,
        action: &str,
        target: &str,
        trigger: &str,
        source: &str,
        detail: &str,
    ) -> String {
        match action {
            "SINKHOLE_SANDBOX" => {
                if let Some(ref sb) = *self.sandbox.read().unwrap() {
                    let prev = sb.get_mode();
                    sb.set_mode("sinkhole");
                    format!("Switched SandboxOS Wisp mode {prev} -> SINKHOLE")
                } else {
                    "SandboxOS handle not attached".into()
                }
            }
            "AIRGAP_SANDBOX" => {
                if let Some(ref sb) = *self.sandbox.read().unwrap() {
                    let prev = sb.get_mode();
                    sb.set_mode("airgap");
                    format!("Switched SandboxOS Wisp mode {prev} -> AIR-GAP")
                } else {
                    "SandboxOS handle not attached".into()
                }
            }
            "BLOCK_IOC" => {
                let host = target.split(':').next().unwrap_or(target);
                match self.add_ioc(host, "soar-auto") {
                    Ok(e) => format!("Added {} to live SOAR blocklist", e.indicator),
                    Err(_) => format!("Skipped non-host target '{target}'"),
                }
            }
            "WEBHOOK" => {
                let url = self.webhook_url.read().unwrap().clone();
                if url.trim().is_empty() {
                    "No webhook URL configured".into()
                } else {
                    let payload = serde_json::json!({
                        "event": "caprun.soar.alert",
                        "ts": now_s(),
                        "trigger": trigger,
                        "source": source,
                        "target": target,
                        "detail": detail,
                    });
                    tokio::spawn(async move {
                        if let Ok(c) = reqwest::Client::builder()
                            .connect_timeout(Duration::from_secs(5))
                            .timeout(Duration::from_secs(10))
                            .build()
                        {
                            let _ = c.post(&url).json(&payload).send().await;
                        }
                    });
                    "Dispatched async JSON webhook".into()
                }
            }
            _ => "Recorded SOAR incident in Vault".into(),
        }
    }

    pub fn toggle_playbook(&self, id: &str, enabled: bool) -> Result<bool, String> {
        let mut pbs = self.playbooks.write().unwrap();
        let Some(pb) = pbs.iter_mut().find(|p| p.id == id) else {
            return Err(format!("Playbook '{id}' not found"));
        };
        pb.enabled = enabled;
        drop(pbs);
        let _ = self.save_state();
        Ok(enabled)
    }

    pub fn add_playbook(
        &self,
        name: &str,
        trigger_kind: &str,
        min_severity: &str,
        action: &str,
    ) -> Result<Playbook, String> {
        if name.trim().is_empty() {
            return Err("Playbook name is required.".into());
        }
        let pb = Playbook {
            id: format!("pb_{}", now_s() % 100000),
            name: name.trim().to_string(),
            enabled: true,
            trigger_kind: trigger_kind.trim().to_ascii_uppercase(),
            min_severity: min_severity.trim().to_ascii_uppercase(),
            action: action.trim().to_ascii_uppercase(),
            hits: 0,
            last_triggered_ts: 0,
        };
        self.playbooks.write().unwrap().push(pb.clone());
        let _ = self.save_state();
        Ok(pb)
    }

    pub fn set_webhook(&self, url: &str) -> Result<String, String> {
        let clean = url.trim().to_string();
        if !clean.is_empty() && !clean.starts_with("http://") && !clean.starts_with("https://") {
            return Err("Webhook URL must start with http:// or https://".into());
        }
        *self.webhook_url.write().unwrap() = clean.clone();
        let _ = self.save_state();
        Ok(clean)
    }

    pub fn summary(&self) -> serde_json::Value {
        let ioc_list: Vec<IocEntry> = {
            let map = self.iocs.read().unwrap();
            let mut v: Vec<IocEntry> = map.values().cloned().collect();
            v.sort_by(|a, b| b.added_ts.cmp(&a.added_ts));
            v.truncate(120);
            v
        };
        let ioc_count = self.iocs.read().unwrap().len();
        let playbooks = self.playbooks.read().unwrap().clone();
        let executions: Vec<PlaybookExecution> = self
            .executions
            .read()
            .unwrap()
            .iter()
            .rev()
            .take(80)
            .cloned()
            .collect();
        let webhook_url = self.webhook_url.read().unwrap().clone();

        serde_json::json!({
            "ok": true,
            "dir": self.dir.to_string_lossy(),
            "ioc_count": ioc_count,
            "playbook_count": playbooks.len(),
            "execution_count": executions.len(),
            "webhook_url": webhook_url,
            "playbooks": playbooks,
            "iocs": ioc_list,
            "executions": executions,
        })
    }
}

fn default_playbooks() -> Vec<Playbook> {
    vec![
        Playbook {
            id: "pb_crit_sinkhole".into(),
            name: "Contain CRITICAL YARA/JA4 -> Sinkhole SandboxOS".into(),
            enabled: true,
            trigger_kind: "YARA".into(),
            min_severity: "CRITICAL".into(),
            action: "SINKHOLE_SANDBOX".into(),
            hits: 0,
            last_triggered_ts: 0,
        },
        Playbook {
            id: "pb_beacon_block".into(),
            name: "C2 Beacon Detected -> Auto-Block IOC".into(),
            enabled: true,
            trigger_kind: "BEACON".into(),
            min_severity: "HIGH".into(),
            action: "BLOCK_IOC".into(),
            hits: 0,
            last_triggered_ts: 0,
        },
        Playbook {
            id: "pb_ioc_webhook".into(),
            name: "Threat Feed IOC Hit -> Fire Webhook".into(),
            enabled: true,
            trigger_kind: "IOC".into(),
            min_severity: "HIGH".into(),
            action: "WEBHOOK".into(),
            hits: 0,
            last_triggered_ts: 0,
        },
    ]
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => 5,
        "HIGH" => 4,
        "MEDIUM" => 3,
        "WARN" => 2,
        _ => 1,
    }
}

fn normalize_indicator(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        if !s.contains(']') {
            s = host.to_string();
        }
    }
    s = s.trim_matches('.').trim_matches('"').trim_matches('\'').to_string();
    if s.len() < 3 || s.len() > 253 || s.contains(char::is_whitespace) {
        return None;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Some(s);
    }
    if s.contains('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        return Some(s);
    }
    None
}

fn extract_indicators(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = body.trim();

    // 1. STIX 2.1 JSON bundle parser
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(objs) = v.get("objects").and_then(|o| o.as_array()) {
                for obj in objs {
                    if let Some(pat) = obj.get("pattern").and_then(|p| p.as_str()) {
                        // Extract single-quoted values inside STIX patterns like [domain-name:value = 'evil.com']
                        let mut rest = pat;
                        while let Some(i) = rest.find('\'') {
                            rest = &rest[i + 1..];
                            if let Some(j) = rest.find('\'') {
                                let candidate = &rest[..j];
                                if let Some(ind) = normalize_indicator(candidate) {
                                    out.push(ind);
                                }
                                rest = &rest[j + 1..];
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    // 2. Plaintext / CSV / URLhaus / Feodo line-by-line parser
    for line in body.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let token = l.split(',').next().unwrap_or(l).trim();
        if let Some(ind) = normalize_indicator(token) {
            out.push(ind);
        }
    }
    out
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
