use crate::store::TelemetryStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub label: String,
    pub operator: String,
    pub role: String, // "ADMIN" | "ANALYST" | "AUDITOR"
    pub token_hash: String,
    pub prefix: String,
    pub created_ts: u64,
    pub expires_ts: u64, // 0 = never
    pub revoked: bool,
    pub last_used_ts: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RbacPolicyFile {
    enforce: bool,
    tokens: Vec<TokenRecord>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthEvent {
    pub ts: u64,
    pub operator: String,
    pub role: String,
    pub method: String,
    pub path: String,
    pub decision: String, // "ALLOW" | "AUDIT-PASS" | "DENY-401" | "DENY-403"
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthIdentity {
    pub authenticated: bool,
    pub operator: String,
    pub role: String,
    pub rank: u8,
    pub token_id: String,
}

#[derive(Clone)]
pub struct RbacEngine {
    dir: PathBuf,
    policy_path: PathBuf,
    bootstrap_path: PathBuf,
    enforce: Arc<RwLock<bool>>,
    tokens: Arc<RwLock<Vec<TokenRecord>>>,
    events: Arc<RwLock<Vec<AuthEvent>>>,
    store: TelemetryStore,
}

impl RbacEngine {
    pub fn open_default(store: TelemetryStore) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let dir = PathBuf::from(home).join(".local/share/caprun/rbac");
        let _ = fs::create_dir_all(&dir);
        let policy_path = dir.join("policy.json");
        let bootstrap_path = dir.join("bootstrap-admin.token");

        let mut enforce = false;
        let mut tokens: Vec<TokenRecord> = Vec::new();

        if let Ok(raw) = fs::read_to_string(&policy_path) {
            if let Ok(pf) = serde_json::from_str::<RbacPolicyFile>(&raw) {
                enforce = pf.enforce;
                tokens = pf.tokens;
            }
        }

        let eng = Self {
            dir,
            policy_path,
            bootstrap_path,
            enforce: Arc::new(RwLock::new(enforce)),
            tokens: Arc::new(RwLock::new(tokens)),
            events: Arc::new(RwLock::new(Vec::new())),
            store,
        };

        // Ensure at least one active ADMIN token exists so operator can never be locked out
        let has_admin = eng
            .tokens
            .read()
            .unwrap()
            .iter()
            .any(|t| !t.revoked && t.role == "ADMIN");
        if !has_admin {
            if let Ok((raw_tok, _rec)) = eng.mint_token("bootstrap-admin", "local-admin", "ADMIN", 0) {
                let _ = fs::write(&eng.bootstrap_path, format!("{raw_tok}\n"));
                let _ = fs::set_permissions(&eng.bootstrap_path, fs::Permissions::from_mode(0o600));
                eprintln!(
                    "[caprun] RBAC bootstrap ADMIN token written to {}",
                    eng.bootstrap_path.display()
                );
            }
        }

        eng
    }

    fn save_policy(&self) -> Result<(), String> {
        let pf = RbacPolicyFile {
            enforce: *self.enforce.read().unwrap(),
            tokens: self.tokens.read().unwrap().clone(),
        };
        let raw = serde_json::to_string_pretty(&pf).map_err(|e| e.to_string())?;
        fs::write(&self.policy_path, raw).map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(&self.policy_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub fn is_enforced(&self) -> bool {
        *self.enforce.read().unwrap()
    }

    pub fn set_enforce(&self, enforce: bool, actor: &str) -> Result<bool, String> {
        *self.enforce.write().unwrap() = enforce;
        self.save_policy()?;
        let mode = if enforce { "ENFORCE" } else { "AUDIT" };
        self.store.record(
            "RBAC",
            if enforce { "WARN" } else { "INFO" },
            "POLICY",
            actor,
            "opsdeck",
            0,
            mode,
            &format!("RBAC enforcement mode switched to {mode}"),
        );
        Ok(enforce)
    }

    pub fn mint_token(
        &self,
        label: &str,
        operator: &str,
        role: &str,
        ttl_hours: u64,
    ) -> Result<(String, TokenRecord), String> {
        let norm_role = normalize_role(role)?;
        let clean_label = if label.trim().is_empty() {
            "scoped-key".to_string()
        } else {
            label.trim().to_string()
        };
        let clean_op = if operator.trim().is_empty() {
            "operator".to_string()
        } else {
            operator.trim().to_string()
        };

        let raw_token = format!("cap_{}_{}", norm_role.to_ascii_lowercase(), random_hex(24));
        let token_hash = sha256_hex(raw_token.as_bytes());
        let id = format!("tok_{}", random_hex(6));
        let prefix = raw_token.chars().take(14).collect::<String>();
        let now = now_s();
        let expires_ts = if ttl_hours == 0 {
            0
        } else {
            now.saturating_add(ttl_hours.saturating_mul(3600))
        };

        let rec = TokenRecord {
            id: id.clone(),
            label: clean_label.clone(),
            operator: clean_op.clone(),
            role: norm_role.to_string(),
            token_hash,
            prefix,
            created_ts: now,
            expires_ts,
            revoked: false,
            last_used_ts: 0,
        };

        self.tokens.write().unwrap().push(rec.clone());
        self.save_policy()?;
        self.store.record(
            "RBAC",
            "INFO",
            "TOKEN",
            &clean_op,
            &id,
            0,
            "MINT",
            &format!("Minted {norm_role} token '{clean_label}' (ttl_h={ttl_hours})"),
        );
        Ok((raw_token, rec))
    }

    pub fn revoke_token(&self, id: &str, actor: &str) -> Result<bool, String> {
        let mut list = self.tokens.write().unwrap();
        let active_admins = list
            .iter()
            .filter(|t| !t.revoked && t.role == "ADMIN")
            .count();

        let Some(tok) = list.iter_mut().find(|t| t.id == id) else {
            return Err(format!("Token {id} not found"));
        };
        if tok.role == "ADMIN" && !tok.revoked && active_admins <= 1 {
            return Err("Cannot revoke the last active ADMIN token.".into());
        }
        tok.revoked = true;
        let label = tok.label.clone();
        let role = tok.role.clone();
        drop(list);

        self.save_policy()?;
        self.store.record(
            "RBAC",
            "WARN",
            "TOKEN",
            actor,
            id,
            0,
            "REVOKE",
            &format!("Revoked {role} token '{label}'"),
        );
        Ok(true)
    }

    pub fn authenticate(&self, raw_token: Option<&str>) -> AuthIdentity {
        let Some(tok) = raw_token.map(str::trim).filter(|s| !s.is_empty()) else {
            return AuthIdentity {
                authenticated: false,
                operator: "anonymous".into(),
                role: "NONE".into(),
                rank: 0,
                token_id: String::new(),
            };
        };

        let h = sha256_hex(tok.as_bytes());
        let now = now_s();
        let mut list = self.tokens.write().unwrap();
        if let Some(rec) = list.iter_mut().find(|t| t.token_hash == h) {
            if rec.revoked || (rec.expires_ts > 0 && now > rec.expires_ts) {
                return AuthIdentity {
                    authenticated: false,
                    operator: rec.operator.clone(),
                    role: "EXPIRED_OR_REVOKED".into(),
                    rank: 0,
                    token_id: rec.id.clone(),
                };
            }
            rec.last_used_ts = now;
            return AuthIdentity {
                authenticated: true,
                operator: rec.operator.clone(),
                role: rec.role.clone(),
                rank: role_rank(&rec.role),
                token_id: rec.id.clone(),
            };
        }

        AuthIdentity {
            authenticated: false,
            operator: "invalid-token".into(),
            role: "NONE".into(),
            rank: 0,
            token_id: String::new(),
        }
    }

    pub fn record_decision(
        &self,
        ident: &AuthIdentity,
        method: &str,
        path: &str,
        decision: &str,
        reason: &str,
    ) {
        let ev = AuthEvent {
            ts: now_s(),
            operator: ident.operator.clone(),
            role: ident.role.clone(),
            method: method.to_string(),
            path: path.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
        };
        {
            let mut list = self.events.write().unwrap();
            if list.len() >= 250 {
                list.remove(0);
            }
            list.push(ev);
        }

        // Persist denials and all state-changing calls to Pillar 2 SQLite WAL Vault
        let is_denied = decision.starts_with("DENY");
        let is_mutation = matches!(method, "POST" | "PUT" | "DELETE" | "PATCH");
        if is_denied || is_mutation {
            let sev = if is_denied { "WARN" } else { "INFO" };
            self.store.record(
                "RBAC",
                sev,
                method,
                &ident.operator,
                path,
                0,
                decision,
                &format!("role={} {}", ident.role, reason),
            );
        }
    }

    pub fn status_snapshot(&self, current: &AuthIdentity) -> serde_json::Value {
        let tokens: Vec<serde_json::Value> = self
            .tokens
            .read()
            .unwrap()
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id,
                    "label": t.label,
                    "operator": t.operator,
                    "role": t.role,
                    "prefix": t.prefix,
                    "created_ts": t.created_ts,
                    "expires_ts": t.expires_ts,
                    "revoked": t.revoked,
                    "last_used_ts": t.last_used_ts,
                })
            })
            .collect();
        let events: Vec<AuthEvent> = self
            .events
            .read()
            .unwrap()
            .iter()
            .rev()
            .take(80)
            .cloned()
            .collect();

        serde_json::json!({
            "ok": true,
            "enforce": self.is_enforced(),
            "mode": if self.is_enforced() { "ENFORCE" } else { "AUDIT" },
            "policy_dir": self.dir.to_string_lossy(),
            "bootstrap_file": self.bootstrap_path.to_string_lossy(),
            "current": current,
            "tokens": tokens,
            "events": events,
        })
    }
}

/// Returns required minimum role rank (1=AUDITOR, 2=ANALYST, 3=ADMIN), or None for public routes.
pub fn required_role_rank(method: &str, path: &str) -> Option<u8> {
    if !path.starts_with("/api/") {
        return None;
    }
    // Always public bootstrap/status endpoints
    if matches!(
        path,
        "/api/rbac/whoami" | "/api/https/status" | "/api/https/ca.crt"
    ) {
        return None;
    }

    let is_mutation = matches!(method, "POST" | "PUT" | "DELETE" | "PATCH");

    // ADMIN-only control plane & security state changes
    if path.starts_with("/api/rbac/") {
        return Some(3);
    }
    if is_mutation
        && (path.starts_with("/api/sandbox/mode")
            || path.starts_with("/api/sandbox/telemetry/clear")
            || path.starts_with("/api/detect/rules")
            || path.starts_with("/api/detect/clear")
            || path.starts_with("/api/xdp/")
            || path.starts_with("/api/wg/")
            || path.starts_with("/api/onion/")
            || path.starts_with("/api/tor/"))
    {
        return Some(3);
    }

    // ANALYST: active browsing, scanning, AI triage, and general mutations
    if path.starts_with("/api/browser/")
        || path.starts_with("/api/sandbox/analyze")
        || path.starts_with("/api/detect/scan")
        || is_mutation
    {
        return Some(2);
    }

    // AUDITOR: read-only telemetry, vault hunting, case exports, dashboards
    Some(1)
}

pub fn role_rank(role: &str) -> u8 {
    match role.to_ascii_uppercase().as_str() {
        "ADMIN" => 3,
        "ANALYST" => 2,
        "AUDITOR" => 1,
        _ => 0,
    }
}

pub fn rank_name(rank: u8) -> &'static str {
    match rank {
        3 => "ADMIN",
        2 => "ANALYST",
        1 => "AUDITOR",
        _ => "PUBLIC",
    }
}

fn normalize_role(role: &str) -> Result<&'static str, String> {
    match role.trim().to_ascii_uppercase().as_str() {
        "ADMIN" => Ok("ADMIN"),
        "ANALYST" => Ok("ANALYST"),
        "AUDITOR" => Ok("AUDITOR"),
        other => Err(format!("Unknown role '{other}'. Use ADMIN, ANALYST, or AUDITOR.")),
    }
}

pub fn extract_token_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(tok) = headers.get("x-caprun-token").and_then(|v| v.to_str().ok()) {
        let t = tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(cookie_hdr) = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == "caprun_token" && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        let t = now_s().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = t[i % t.len()].wrapping_mul(31).wrapping_add(i as u8);
        }
    }
    let mut s = String::with_capacity(num_bytes * 2);
    for b in buf {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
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
