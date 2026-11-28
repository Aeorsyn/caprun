use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirageHit {
    pub id: u64,
    pub ts: u64,
    pub peer_addr: String,
    pub persona: String,
    pub bytes_rx: usize,
    pub duration_ms: u64,
    pub probe_preview: String,
    pub decoy_reply: String,
    pub llm_generated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirageStatus {
    pub ok: bool,
    pub running: bool,
    pub bind_addr: String,
    pub persona: String,
    pub tarpit_ms: u64,
    pub use_llm: bool,
    pub total_hits: u64,
    pub hits: Vec<MirageHit>,
}

#[derive(Clone)]
pub struct MirageEngine {
    running: Arc<RwLock<bool>>,
    bind_addr: Arc<RwLock<String>>,
    persona: Arc<RwLock<String>>,
    tarpit_ms: Arc<RwLock<u64>>,
    use_llm: Arc<RwLock<bool>>,
    hits: Arc<RwLock<VecDeque<MirageHit>>>,
    total_hits: Arc<RwLock<u64>>,
    next_id: Arc<RwLock<u64>>,
    shutdown_tx: Arc<RwLock<Option<watch::Sender<bool>>>>,
}

impl Default for MirageEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MirageEngine {
    pub fn new() -> Self {
        Self {
            running: Arc::new(RwLock::new(false)),
            bind_addr: Arc::new(RwLock::new("0.0.0.0:2222".into())),
            persona: Arc::new(RwLock::new("http_env".into())),
            tarpit_ms: Arc::new(RwLock::new(250)),
            use_llm: Arc::new(RwLock::new(true)),
            hits: Arc::new(RwLock::new(VecDeque::new())),
            total_hits: Arc::new(RwLock::new(0)),
            next_id: Arc::new(RwLock::new(1)),
            shutdown_tx: Arc::new(RwLock::new(None)),
        }
    }

    pub fn status(&self) -> MirageStatus {
        MirageStatus {
            ok: true,
            running: *self.running.read().unwrap(),
            bind_addr: self.bind_addr.read().unwrap().clone(),
            persona: self.persona.read().unwrap().clone(),
            tarpit_ms: *self.tarpit_ms.read().unwrap(),
            use_llm: *self.use_llm.read().unwrap(),
            total_hits: *self.total_hits.read().unwrap(),
            hits: self.hits.read().unwrap().iter().cloned().collect(),
        }
    }

    pub fn clear_hits(&self) {
        self.hits.write().unwrap().clear();
    }

    pub fn stop(&self) -> MirageStatus {
        if let Some(tx) = self.shutdown_tx.write().unwrap().take() {
            let _ = tx.send(true);
        }
        *self.running.write().unwrap() = false;
        self.status()
    }

    pub async fn start(
        &self,
        bind_addr: String,
        persona: String,
        tarpit_ms: u64,
        use_llm: bool,
        http: reqwest::Client,
        llm_url: String,
    ) -> Result<MirageStatus, String> {
        let _ = self.stop();
        let addr = if bind_addr.trim().is_empty() {
            "0.0.0.0:2222".to_string()
        } else {
            bind_addr.trim().to_string()
        };
        let pers = match persona.trim() {
            "ssh" | "http_env" | "redis" | "raw" => persona.trim().to_string(),
            _ => "http_env".to_string(),
        };
        let delay = tarpit_ms.clamp(20, 2000);

        let listener = TcpListener::bind(&addr)
            .await
            .map_err(|e| format!("Mirage bind failed on {addr}: {e}"))?;

        let (tx, mut rx) = watch::channel(false);
        *self.shutdown_tx.write().unwrap() = Some(tx);
        *self.running.write().unwrap() = true;
        *self.bind_addr.write().unwrap() = addr.clone();
        *self.persona.write().unwrap() = pers.clone();
        *self.tarpit_ms.write().unwrap() = delay;
        *self.use_llm.write().unwrap() = use_llm;

        let hits = self.hits.clone();
        let total_hits = self.total_hits.clone();
        let next_id = self.next_id.clone();
        let running = self.running.clone();
        let sem = Arc::new(Semaphore::new(64));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, peer)) = accepted else { break };
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let pers_c = pers.clone();
                        let http_c = http.clone();
                        let llm_c = llm_url.clone();
                        let hits_c = hits.clone();
                        let total_c = total_hits.clone();
                        let nid_c = next_id.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let t0 = Instant::now();

                            if pers_c == "ssh" {
                                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n").await;
                            } else if pers_c == "raw" {
                                let _ = stream.write_all(b"220 prod-edge-04.internal ESMTP Postfix\r\n").await;
                            }

                            let mut buf = vec![0u8; 4096];
                            let n = match tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf)).await {
                                Ok(Ok(n)) => n,
                                _ => 0,
                            };
                            let probe = String::from_utf8_lossy(&buf[..n]).to_string();
                            let (reply, llm_used) =
                                synthesize_decoy(&pers_c, &probe, use_llm, &http_c, &llm_c).await;

                            let mut chunks_sent = 0u64;
                            for chunk in reply.as_bytes().chunks(24) {
                                if stream.write_all(chunk).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                                chunks_sent += 1;
                                if chunks_sent * delay < 6000 {
                                    tokio::time::sleep(Duration::from_millis(delay)).await;
                                }
                            }
                            let _ = stream.shutdown().await;

                            let id = {
                                let mut g = nid_c.write().unwrap();
                                let v = *g;
                                *g += 1;
                                v
                            };
                            *total_c.write().unwrap() += 1;

                            let hit = MirageHit {
                                id,
                                ts: now_epoch_s(),
                                peer_addr: peer.to_string(),
                                persona: pers_c,
                                bytes_rx: n,
                                duration_ms: t0.elapsed().as_millis() as u64,
                                probe_preview: probe.chars().take(320).collect(),
                                decoy_reply: reply.chars().take(320).collect(),
                                llm_generated: llm_used,
                            };
                            let mut q = hits_c.write().unwrap();
                            if q.len() >= 150 {
                                q.pop_front();
                            }
                            q.push_back(hit);
                        });
                    }
                }
            }
            *running.write().unwrap() = false;
        });

        Ok(self.status())
    }
}

async fn synthesize_decoy(
    persona: &str,
    probe: &str,
    use_llm: bool,
    http: &reqwest::Client,
    llm_url: &str,
) -> (String, bool) {
    if use_llm && !probe.trim().is_empty() {
        let sys = match persona {
            "http_env" => "You are Mirage, a defensive honeypot HTTP server. Reply with a convincing raw HTTP/1.1 200 OK response (including Content-Type and fake non-working decoy credentials/JSON) under 90 tokens. Never include real secrets.",
            "redis" => "You are Mirage, a defensive honeypot Redis server. Reply with realistic Redis RESP wire protocol lines under 60 tokens.",
            "ssh" => "You are Mirage, a defensive SSH tarpit. Output 2-3 realistic fake OpenSSH pre-auth banner or key-exchange delay lines under 50 tokens.",
            _ => "You are Mirage, a defensive network honeypot. Output a short believable service protocol response under 60 tokens.",
        };
        let body = serde_json::json!({
            "model": "local",
            "temperature": 0.4,
            "max_tokens": 110,
            "messages": [
                { "role": "system", "content": sys },
                { "role": "user", "content": format!("Incoming probe:\n{}", probe.chars().take(400).collect::<String>()) }
            ]
        });
        let url = format!("{}/v1/chat/completions", llm_url.trim_end_matches('/'));
        if let Ok(resp) = http
            .post(url)
            .timeout(Duration::from_secs(4))
            .json(&body)
            .send()
            .await
        {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(txt) = v["choices"][0]["message"]["content"].as_str() {
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        return (format!("{trimmed}\r\n"), true);
                    }
                }
            }
        }
    }

    let fallback = match persona {
        "ssh" => "Protocol mismatch: negotiating kex curve25519-sha256...\r\nWaiting for client DH init...\r\n".to_string(),
        "redis" => "-NOAUTH Authentication required.\r\n+PONG\r\n".to_string(),
        "http_env" => "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAPP_ENV=staging\nDB_HOST=10.244.0.19\nAPI_TOKEN=mirage_canary_9f2c71a0e4b8\n".to_string(),
        _ => "250-prod-edge-04.internal\r\n250-PIPELINING\r\n421 4.4.2 Connection tarpitted\r\n".to_string(),
    };
    (fallback, false)
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
