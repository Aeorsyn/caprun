use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_PCAP_ARCHIVE_BYTES: u64 = 500 * 1024 * 1024; // 500 MB rolling cap

#[derive(Clone, Debug)]
struct NewEvent {
    ts: u64,
    source: String,
    severity: String,
    proto: String,
    src: String,
    dest: String,
    port: u16,
    action: String,
    detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VaultEvent {
    pub id: i64,
    pub ts: u64,
    pub source: String,
    pub severity: String,
    pub proto: String,
    pub src: String,
    pub dest: String,
    pub port: u16,
    pub action: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PcapEntry {
    pub filename: String,
    pub path: String,
    pub bytes: u64,
    pub modified_ts: u64,
    pub sha256: String,
}

#[derive(Clone)]
pub struct TelemetryStore {
    db_path: PathBuf,
    pcap_dir: PathBuf,
    tx: mpsc::Sender<NewEvent>,
    read_conn: Arc<Mutex<Connection>>,
}

impl TelemetryStore {
    pub fn open_default() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let base = PathBuf::from(&home).join(".local/share/caprun");
        let vault_dir = base.join("vault");
        let pcap_dir = base.join("pcaps");
        let _ = fs::create_dir_all(&vault_dir);
        let _ = fs::create_dir_all(&pcap_dir);

        let db_path = vault_dir.join("telemetry.db");
        let write_conn = Connection::open(&db_path)
            .unwrap_or_else(|_| Connection::open_in_memory().expect("in-memory sqlite"));
        init_schema(&write_conn);

        let read_conn = Connection::open(&db_path)
            .unwrap_or_else(|_| Connection::open_in_memory().expect("in-memory sqlite"));
        let _ = read_conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=4000;");

        let (tx, rx) = mpsc::channel::<NewEvent>();

        // Dedicated non-blocking WAL writer thread
        std::thread::spawn(move || {
            let mut prev_hash: String = write_conn
                .query_row(
                    "SELECT hash FROM events ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| "GENESIS".to_string());

            while let Ok(ev) = rx.recv() {
                let hash = compute_event_hash(
                    &prev_hash,
                    ev.ts,
                    &ev.source,
                    &ev.severity,
                    &ev.proto,
                    &ev.src,
                    &ev.dest,
                    ev.port,
                    &ev.action,
                    &ev.detail,
                );
                let res = write_conn.execute(
                    "INSERT INTO events (ts, source, severity, proto, src, dest, port, action, detail, prev_hash, hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        ev.ts as i64,
                        ev.source,
                        ev.severity,
                        ev.proto,
                        ev.src,
                        ev.dest,
                        ev.port as i64,
                        ev.action,
                        ev.detail,
                        prev_hash,
                        hash
                    ],
                );
                if res.is_ok() {
                    prev_hash = hash;
                }
            }
        });

        let store = Self {
            db_path,
            pcap_dir,
            tx,
            read_conn: Arc::new(Mutex::new(read_conn)),
        };
        store.record(
            "OPSDECK",
            "INFO",
            "SYSTEM",
            "host",
            "vault",
            0,
            "BOOT",
            "Persistent SQLite WAL telemetry vault online",
        );
        store
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        source: &str,
        severity: &str,
        proto: &str,
        src: &str,
        dest: &str,
        port: u16,
        action: &str,
        detail: &str,
    ) {
        let _ = self.tx.send(NewEvent {
            ts: now_s(),
            source: source.to_string(),
            severity: severity.to_string(),
            proto: proto.to_string(),
            src: src.to_string(),
            dest: dest.to_string(),
            port,
            action: action.to_string(),
            detail: detail.to_string(),
        });
    }

    pub fn search(
        &self,
        query: &str,
        source: &str,
        action: &str,
        limit: usize,
    ) -> Vec<VaultEvent> {
        let Ok(conn) = self.read_conn.lock() else {
            return Vec::new();
        };
        let lim = limit.clamp(1, 500) as i64;
        let q_like = format!("%{}%", query.trim());
        let src_f = source.trim().to_ascii_uppercase();
        let act_f = action.trim().to_ascii_uppercase();

        let sql = "SELECT id, ts, source, severity, proto, src, dest, port, action, detail, prev_hash, hash
                   FROM events
                   WHERE (?1 = '%%' OR dest LIKE ?1 OR detail LIKE ?1 OR src LIKE ?1 OR proto LIKE ?1 OR CAST(port AS TEXT) LIKE ?1)
                     AND (?2 = '' OR ?2 = 'ALL' OR UPPER(source) = ?2)
                     AND (?3 = '' OR ?3 = 'ALL' OR UPPER(action) = ?3)
                   ORDER BY id DESC
                   LIMIT ?4";

        let Ok(mut stmt) = conn.prepare(sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![q_like, src_f, act_f, lim], |r| {
            Ok(VaultEvent {
                id: r.get(0)?,
                ts: r.get::<_, i64>(1)? as u64,
                source: r.get(2)?,
                severity: r.get(3)?,
                proto: r.get(4)?,
                src: r.get(5)?,
                dest: r.get(6)?,
                port: r.get::<_, i64>(7)? as u16,
                action: r.get(8)?,
                detail: r.get(9)?,
                prev_hash: r.get(10)?,
                hash: r.get(11)?,
            })
        }) else {
            return Vec::new();
        };

        rows.flatten().collect()
    }

    pub fn verify_chain(&self) -> serde_json::Value {
        let Ok(conn) = self.read_conn.lock() else {
            return serde_json::json!({ "ok": false, "error": "DB lock failed" });
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, ts, source, severity, proto, src, dest, port, action, detail, prev_hash, hash
             FROM events ORDER BY id ASC",
        ) else {
            return serde_json::json!({ "ok": false, "error": "Query failed" });
        };

        let mut expected_prev = "GENESIS".to_string();
        let mut checked: u64 = 0;

        let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)? as u16,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
            ))
        }) else {
            return serde_json::json!({ "ok": false, "error": "Iteration failed" });
        };

        for row in rows.flatten() {
            let (id, ts, source, severity, proto, src, dest, port, action, detail, prev_hash, hash) =
                row;
            let calc = compute_event_hash(
                &expected_prev,
                ts,
                &source,
                &severity,
                &proto,
                &src,
                &dest,
                port,
                &action,
                &detail,
            );
            if prev_hash != expected_prev || hash != calc {
                return serde_json::json!({
                    "ok": true,
                    "verified": false,
                    "checked": checked,
                    "broken_at_id": id,
                });
            }
            expected_prev = hash;
            checked += 1;
        }

        serde_json::json!({
            "ok": true,
            "verified": true,
            "checked": checked,
            "head_hash": expected_prev,
        })
    }

    pub fn scan_pcaps(&self) -> Vec<PcapEntry> {
        let mut dirs = vec![self.pcap_dir.clone(), PathBuf::from("/tmp")];
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd);
        }

        let mut entries: Vec<PcapEntry> = Vec::new();
        for dir in dirs {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext != "pcap" && ext != "pcapng" {
                    continue;
                }
                let Ok(meta) = e.metadata() else { continue };
                let modified_ts = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let sha256 = sha256_file(&p).unwrap_or_else(|| "read-error".into());
                entries.push(PcapEntry {
                    filename: p.file_name().unwrap_or_default().to_string_lossy().to_string(),
                    path: p.to_string_lossy().to_string(),
                    bytes: meta.len(),
                    modified_ts,
                    sha256,
                });
            }
        }

        // Enforce rolling 500 MB cap inside ~/.local/share/caprun/pcaps only
        enforce_pcap_cap(&self.pcap_dir, MAX_PCAP_ARCHIVE_BYTES);

        entries.sort_by(|a, b| b.modified_ts.cmp(&a.modified_ts));
        entries.truncate(60);
        entries
    }

    pub fn stats(&self) -> serde_json::Value {
        let total_events: i64 = self
            .read_conn
            .lock()
            .ok()
            .and_then(|c| c.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0)).ok())
            .unwrap_or(0);
        let db_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);
        let pcaps = self.scan_pcaps();
        let pcap_bytes: u64 = pcaps.iter().map(|p| p.bytes).sum();

        serde_json::json!({
            "ok": true,
            "total_events": total_events,
            "db_path": self.db_path.to_string_lossy(),
            "db_mb": ((db_bytes as f64 / 1_048_576.0) * 100.0).round() / 100.0,
            "pcap_dir": self.pcap_dir.to_string_lossy(),
            "pcap_count": pcaps.len(),
            "pcap_mb": ((pcap_bytes as f64 / 1_048_576.0) * 100.0).round() / 100.0,
        })
    }

    pub fn export_case_bundle(&self, query: &str, source: &str, action: &str) -> serde_json::Value {
        let events = self.search(query, source, action, 500);
        let pcaps = self.scan_pcaps();
        let chain = self.verify_chain();
        let payload = serde_json::json!({
            "schema": "caprun.forensic.case.v1",
            "exported_ts": now_s(),
            "filter": { "query": query, "source": source, "action": action },
            "chain_of_custody": chain,
            "event_count": events.len(),
            "events": events,
            "pcap_manifest": pcaps,
        });
        let raw = serde_json::to_string(&payload).unwrap_or_default();
        let digest = hex_sha256(raw.as_bytes());
        serde_json::json!({
            "bundle_sha256": digest,
            "case": payload,
        })
    }
}

fn init_schema(conn: &Connection) {
    let _ = conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA busy_timeout=4000;
         CREATE TABLE IF NOT EXISTS events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             source TEXT NOT NULL,
             severity TEXT NOT NULL,
             proto TEXT NOT NULL,
             src TEXT NOT NULL,
             dest TEXT NOT NULL,
             port INTEGER NOT NULL,
             action TEXT NOT NULL,
             detail TEXT NOT NULL,
             prev_hash TEXT NOT NULL,
             hash TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
         CREATE INDEX IF NOT EXISTS idx_events_dest ON events(dest);
         CREATE INDEX IF NOT EXISTS idx_events_source_action ON events(source, action);",
    );
}

#[allow(clippy::too_many_arguments)]
fn compute_event_hash(
    prev_hash: &str,
    ts: u64,
    source: &str,
    severity: &str,
    proto: &str,
    src: &str,
    dest: &str,
    port: u16,
    action: &str,
    detail: &str,
) -> String {
    let line = format!(
        "{prev_hash}|{ts}|{source}|{severity}|{proto}|{src}|{dest}|{port}|{action}|{detail}"
    );
    hex_sha256(line.as_bytes())
}

fn hex_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{:02x}", b));
    }
    Some(s)
}

fn enforce_pcap_cap(dir: &Path, max_bytes: u64) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut files: Vec<(PathBuf, u64, u64)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if !p.is_file() {
                return None;
            }
            let m = e.metadata().ok()?;
            let ts = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            Some((p, m.len(), ts))
        })
        .collect();
    files.sort_by_key(|f| f.2); // oldest first
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    for (p, sz, _) in files {
        if total <= max_bytes {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(sz);
        }
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
