use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use reqwest::Url;
use serde::Serialize;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TRACKER_DOMAINS: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "facebook.net",
    "connect.facebook.net",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "clarity.ms",
    "scorecardresearch.com",
    "quantserve.com",
    "adservice.google.com",
    "googlesyndication.com",
    "taboola.com",
    "outbrain.com",
];

const TRACKING_PARAMS: &[&str] = &[
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "mc_eid", "mc_cid", "yclid", "igshid",
];

#[derive(Clone, Debug, Serialize)]
pub struct PageSnapshot {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub route: String,
    pub scripts_stripped: usize,
    pub trackers_stripped: usize,
    pub headers: Vec<(String, String)>,
    pub text_preview: String,
    pub ts: u64,
}

#[derive(Clone, Default)]
pub struct BrowserEngine {
    last_page: Arc<RwLock<Option<PageSnapshot>>>,
    history: Arc<RwLock<Vec<String>>>,
    store: Option<crate::store::TelemetryStore>,
    detect: Option<crate::detect::DetectEngine>,
    soar: Option<crate::soar::SoarEngine>,
}

impl BrowserEngine {
    pub fn new() -> Self {
        Self::default()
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

    pub fn meta_snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "page": self.last_page.read().unwrap().clone(),
            "history": self.history.read().unwrap().clone(),
        })
    }

    fn build_client(&self, use_tor: bool, tor_port: u16) -> Result<reqwest::Client, String> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(18))
            .timeout(Duration::from_secs(35))
            .redirect(reqwest::redirect::Policy::limited(6))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0");

        if use_tor {
            let proxy_url = format!("socks5h://127.0.0.1:{tor_port}");
            let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| format!("Proxy config error: {e}"))?;
            b = b.proxy(proxy);
        } else {
            b = b.no_proxy();
        }
        b.build().map_err(|e| format!("HTTP client error: {e}"))
    }

    pub async fn fetch_view(&self, raw_url: &str, route: &str) -> Response {
        let use_tor = route != "direct";
        let normalized = normalize_url(raw_url);
        let Ok(mut parsed) = Url::parse(&normalized) else {
            return html_error(StatusCode::BAD_REQUEST, "Invalid URL", &normalized);
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return html_error(StatusCode::FORBIDDEN, "Only http:// and https:// URLs are permitted", parsed.as_str());
        }

        // Strip tracking query parameters before sending request
        let mut stripped_params = 0usize;
        if parsed.query().is_some() {
            let kept: Vec<(String, String)> = parsed
                .query_pairs()
                .filter(|(k, _)| {
                    let low = k.to_ascii_lowercase();
                    if TRACKING_PARAMS.iter().any(|p| *p == low) {
                        stripped_params += 1;
                        false
                    } else {
                        true
                    }
                })
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if kept.is_empty() {
                parsed.set_query(None);
            } else {
                let mut qp = parsed.query_pairs_mut();
                qp.clear();
                for (k, v) in kept {
                    qp.append_pair(&k, &v);
                }
            }
        }

        // Block known tracker hosts outright
        if let Some(host) = parsed.host_str() {
            if is_tracker_host(host) {
                return empty_blocked_asset();
            }
            if let Some(ref sr) = self.soar {
                if let Some(ioc_hit) = sr.check_and_block(host, "BROWSER") {
                    return html_error(
                        StatusCode::FORBIDDEN,
                        &format!("Blocked by caprun SOAR Threat Intel: {ioc_hit}"),
                        parsed.as_str(),
                    );
                }
            }
        }

        let resp = if use_tor {
            let mut res = match self.build_client(true, 9150) {
                Ok(c) => send_hardened(&c, parsed.as_str()).await,
                Err(e) => Err(e),
            };
            if res.is_err() {
                if let Ok(c2) = self.build_client(true, 9050) {
                    if let Ok(ok2) = send_hardened(&c2, parsed.as_str()).await {
                        res = Ok(ok2);
                    }
                }
            }
            match res {
                Ok(r) => r,
                Err(e) => {
                    return html_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("Tor SOCKS5 fetch failed (is Onion Router running on :9150?): {e}"),
                        parsed.as_str(),
                    )
                }
            }
        } else {
            match self.build_client(false, 0) {
                Ok(c) => match send_hardened(&c, parsed.as_str()).await {
                    Ok(r) => r,
                    Err(e) => return html_error(StatusCode::BAD_GATEWAY, &format!("Direct fetch failed: {e}"), parsed.as_str()),
                },
                Err(e) => return html_error(StatusCode::INTERNAL_SERVER_ERROR, &e, parsed.as_str()),
            }
        };

        let status = resp.status().as_u16();
        let final_url = resp.url().clone();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();

        let headers_summary: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter(|(k, _)| {
                let n = k.as_str();
                matches!(
                    n,
                    "server" | "content-type" | "x-powered-by" | "strict-transport-security"
                        | "content-security-policy" | "x-frame-options" | "via" | "cf-ray"
                )
            })
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        let Ok(bytes) = resp.bytes().await else {
            return html_error(StatusCode::BAD_GATEWAY, "Failed reading upstream body", final_url.as_str());
        };

        if let Some(ref det) = self.detect {
            let _ = det.scan_bytes("BROWSER", final_url.as_str(), &bytes);
        }
        let ct_low = content_type.to_ascii_lowercase();
        let route_str = if use_tor { "tor" } else { "direct" };

        if ct_low.contains("text/html") || ct_low.contains("application/xhtml") {
            let raw_html = String::from_utf8_lossy(&bytes);
            let (clean_html, scripts_stripped, trackers_stripped, text_preview) =
                sanitize_and_rewrite_html(&raw_html, &final_url, route_str);

            let snap = PageSnapshot {
                url: parsed.to_string(),
                final_url: final_url.to_string(),
                status,
                content_type: content_type.clone(),
                route: route_str.to_string(),
                scripts_stripped,
                trackers_stripped: trackers_stripped + stripped_params,
                headers: headers_summary,
                text_preview,
                ts: now_s(),
            };
            *self.last_page.write().unwrap() = Some(snap);
            if let Some(ref st) = self.store {
                st.record(
                    "BROWSER",
                    "INFO",
                    "HTTP",
                    "opsdeck",
                    final_url.as_str(),
                    status,
                    &route_str.to_ascii_uppercase(),
                    &format!("scripts_stripped={} trackers_blocked={}", scripts_stripped, trackers_stripped + stripped_params),
                );
            }
            let mut hist = self.history.write().unwrap();
            if hist.last().map(|s| s.as_str()) != Some(final_url.as_str()) {
                hist.push(final_url.to_string());
                if hist.len() > 40 {
                    hist.remove(0);
                }
            }

            return build_safe_response(StatusCode::OK, "text/html; charset=utf-8", clean_html.into_bytes(), true);
        }

        if ct_low.contains("text/css") {
            let raw_css = String::from_utf8_lossy(&bytes);
            let rewritten = rewrite_css_urls(&raw_css, &final_url, route_str);
            return build_safe_response(StatusCode::OK, "text/css; charset=utf-8", rewritten.into_bytes(), false);
        }

        // Safe pass-through for images, fonts, icons, plain text, JSON
        let safe_ct = if ct_low.starts_with("image/")
            || ct_low.starts_with("font/")
            || ct_low.starts_with("text/plain")
            || ct_low.contains("json")
            || ct_low.contains("svg")
        {
            content_type.as_str()
        } else {
            "application/octet-stream"
        };
        build_safe_response(StatusCode::OK, safe_ct, bytes.to_vec(), false)
    }

    pub async fn ai_triage(&self, llm_url: Option<&str>) -> Result<String, String> {
        let Some(page) = self.last_page.read().unwrap().clone() else {
            return Ok("No page loaded in the Hardened Browser yet. Navigate to a URL first.".into());
        };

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

        let hdrs = page
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n");

        let body = serde_json::json!({
            "model": "local",
            "stream": false,
            "temperature": 0.1,
            "max_tokens": 420,
            "chat_template_kwargs": { "enable_thinking": false },
            "messages": [
                {
                    "role": "system",
                    "content": "You are caprun's offline web security & OSINT analyst. Given a sanitized webpage snapshot, output a concise 4-part triage: 1) Risk & Trust Level (LOW/MEDIUM/HIGH), 2) Page Summary, 3) Security/Phishing/Tracker Observations, 4) Recommendation (Safe in Zero-JS Viewer / Escalate to SandboxOS / Drop)."
                },
                {
                    "role": "user",
                    "content": format!(
                        "URL: {}\nHTTP: {} | Route: {} | Scripts Stripped: {} | Trackers Blocked: {}\nHeaders:\n{}\n\nExtracted Visible Text:\n{}",
                        page.final_url,
                        page.status,
                        page.route.to_uppercase(),
                        page.scripts_stripped,
                        page.trackers_stripped,
                        hdrs,
                        page.text_preview
                    )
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
            return Err("Local LLM returned an empty triage.".into());
        }
        Ok(cleaned.to_string())
    }
}

async fn send_hardened(client: &reqwest::Client, url: &str) -> Result<reqwest::Response, String> {
    client
        .get(url)
        .header(header::ACCEPT, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.5")
        .header("DNT", "1")
        .send()
        .await
        .map_err(|e| e.to_string())
}

fn normalize_url(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with("http://") || s.starts_with("https://") {
        s.to_string()
    } else {
        format!("https://{s}")
    }
}

fn is_tracker_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    TRACKER_DOMAINS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

fn empty_blocked_asset() -> Response {
    build_safe_response(StatusCode::OK, "text/plain; charset=utf-8", Vec::new(), false)
}

fn build_safe_response(status: StatusCode, content_type: &str, body: Vec<u8>, is_html: bool) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(content_type) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    h.insert("Cross-Origin-Resource-Policy", HeaderValue::from_static("same-origin"));
    h.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    h.insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
    if is_html {
        h.insert(
            "Content-Security-Policy",
            HeaderValue::from_static(
                "default-src 'self' data:; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; frame-ancestors 'self'",
            ),
        );
    }
    resp
}

fn html_error(status: StatusCode, msg: &str, url: &str) -> Response {
    let body = format!(
        "<!doctype html><html><body style='background:#050811;color:#e2e8f0;font-family:monospace;padding:20px'>\
         <h3 style='color:#f43f5e;margin-top:0'>CAPRUN HARDENED BROWSER // TRANSPORT BLOCKED</h3>\
         <p style='color:#fbbf24'>{}</p>\
         <p style='color:#94a3b8;font-size:12px'>Target: {}</p>\
         </body></html>",
        escape_html(msg),
        escape_html(url)
    );
    build_safe_response(status, "text/html; charset=utf-8", body.into_bytes(), true)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn strip_tag_blocks(input: &str, tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let low = input.to_ascii_lowercase();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut i = 0usize;
    let mut count = 0usize;

    while i < input.len() {
        if let Some(rel) = low[i..].find(&open_pat) {
            let start = i + rel;
            let after = start + open_pat.len();
            let boundary_ok = input
                .as_bytes()
                .get(after)
                .map(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
                .unwrap_or(false);
            if !boundary_ok {
                out.push_str(&input[i..after]);
                i = after;
                continue;
            }
            out.push_str(&input[i..start]);
            count += 1;
            if let Some(end_rel) = low[after..].find(&close_pat) {
                i = after + end_rel + close_pat.len();
            } else {
                break;
            }
        } else {
            out.push_str(&input[i..]);
            break;
        }
    }
    (out, count)
}

fn sanitize_and_rewrite_html(html: &str, base: &Url, route: &str) -> (String, usize, usize, String) {
    let (s1, scripts) = strip_tag_blocks(html, "script");
    let (s2, iframes) = strip_tag_blocks(&s1, "iframe");
    let (s3, objects) = strip_tag_blocks(&s2, "object");
    let (s4, embeds) = strip_tag_blocks(&s3, "embed");

    let mut trackers = iframes + objects + embeds;
    let mut out = String::with_capacity(s4.len() + 256);
    let mut text_acc = String::with_capacity(4096);

    let bytes = s4.as_bytes();
    let mut i = 0usize;
    let mut in_style = false;

    while i < s4.len() {
        if bytes[i] == b'<' {
            if let Some(gt_rel) = s4[i..].find('>') {
                let tag_raw = &s4[i..=i + gt_rel];
                let tag_low = tag_raw.to_ascii_lowercase();

                if tag_low.starts_with("<style") {
                    in_style = true;
                } else if tag_low.starts_with("</style") {
                    in_style = false;
                }

                // Drop meta refresh / base tags
                if (tag_low.starts_with("<meta") && tag_low.contains("refresh"))
                    || tag_low.starts_with("<base")
                {
                    trackers += 1;
                    i += gt_rel + 1;
                    continue;
                }

                let (rewritten_tag, t_hits) = rewrite_tag_attrs(tag_raw, base, route);
                trackers += t_hits;
                out.push_str(&rewritten_tag);
                i += gt_rel + 1;
                continue;
            }
        }

        // Plain text or inline <style> chunk until next '<'
        let next = s4[i..].find('<').map(|p| i + p).unwrap_or(s4.len());
        let chunk = &s4[i..next];
        if in_style {
            out.push_str(&rewrite_css_urls(chunk, base, route));
        } else {
            out.push_str(chunk);
            if text_acc.len() < 7500 {
                let trimmed = chunk.trim();
                if !trimmed.is_empty() {
                    text_acc.push_str(trimmed);
                    text_acc.push(' ');
                }
            }
        }
        i = next;
    }

    // Inject subtle caprun readability fallback without overriding page CSS
    let inject = "<style>html,body{max-width:100%;overflow-x:auto}img{max-width:100%;height:auto}</style>";
    if let Some(idx) = out.to_ascii_lowercase().find("</head>") {
        out.insert_str(idx, inject);
    } else {
        out.insert_str(0, inject);
    }

    let preview = text_acc.split_whitespace().collect::<Vec<_>>().join(" ");
    let preview = preview.chars().take(6000).collect::<String>();
    (out, scripts, trackers, preview)
}

fn rewrite_tag_attrs(tag: &str, base: &Url, route: &str) -> (String, usize) {
    if tag.starts_with("</") || tag.starts_with("<!--") || tag.starts_with("<!") {
        return (tag.to_string(), 0);
    }
    let mut trackers = 0usize;
    let mut out = String::with_capacity(tag.len() + 64);

    // Copy tag name up to first whitespace
    let Some(first_ws) = tag.find(|c: char| c.is_ascii_whitespace()) else {
        return (tag.to_string(), 0);
    };
    out.push_str(&tag[..first_ws]);
    let rest = &tag[first_ws..tag.len() - 1];
    let self_close = rest.trim_end().ends_with('/');
    let body = if self_close {
        rest.trim_end().trim_end_matches('/')
    } else {
        rest
    };

    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &body[name_start..i];
        let attr_low = attr_name.to_ascii_lowercase();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val: Option<String> = None;
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                attr_val = Some(body[vstart..i].to_string());
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                attr_val = Some(body[vstart..i].to_string());
            }
        }

        // Strip inline JS event handlers (onclick, onload, onerror, etc.) and srcset/integrity
        if attr_low.starts_with("on") || attr_low == "integrity" || attr_low == "nonce" || attr_low == "srcset" {
            trackers += 1;
            continue;
        }

        if let Some(val) = attr_val {
            if matches!(attr_low.as_str(), "href" | "src" | "action") {
                let (rewritten, blocked) = rewrite_url_attr(&val, base, route);
                if blocked {
                    trackers += 1;
                }
                out.push(' ');
                out.push_str(attr_name);
                out.push_str("=\"");
                out.push_str(&rewritten.replace('"', "&quot;"));
                out.push('"');
            } else if attr_low == "target" {
                // Force links to stay inside the sandboxed browser iframe
                out.push_str(" target=\"_self\"");
            } else {
                out.push(' ');
                out.push_str(attr_name);
                out.push_str("=\"");
                out.push_str(&val.replace('"', "&quot;"));
                out.push('"');
            }
        } else {
            out.push(' ');
            out.push_str(attr_name);
        }
    }

    if self_close {
        out.push_str(" />");
    } else {
        out.push('>');
    }
    (out, trackers)
}

fn rewrite_url_attr(val: &str, base: &Url, route: &str) -> (String, bool) {
    let v = val.trim();
    if v.is_empty() || v.starts_with('#') || v.starts_with("data:") || v.starts_with("mailto:") {
        return (v.to_string(), false);
    }
    if v.to_ascii_lowercase().starts_with("javascript:") {
        return ("#blocked-js".to_string(), true);
    }
    let Ok(abs) = base.join(v) else {
        return (v.to_string(), false);
    };
    if let Some(h) = abs.host_str() {
        if is_tracker_host(h) {
            return ("data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==".to_string(), true);
        }
    }
    (format!("/api/browser/view?route={route}&url={}", pct_encode(abs.as_str())), false)
}

fn rewrite_css_urls(css: &str, base: &Url, route: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let low = css.to_ascii_lowercase();
    let mut i = 0usize;
    while i < css.len() {
        if let Some(rel) = low[i..].find("url(") {
            let start = i + rel;
            out.push_str(&css[i..start + 4]);
            let after = start + 4;
            if let Some(end_rel) = css[after..].find(')') {
                let raw = css[after..after + end_rel].trim().trim_matches('"').trim_matches('\'');
                let (rewritten, _) = rewrite_url_attr(raw, base, route);
                out.push('"');
                out.push_str(&rewritten);
                out.push_str("\")");
                i = after + end_rel + 1;
            } else {
                out.push_str(&css[after..]);
                break;
            }
        } else {
            out.push_str(&css[i..]);
            break;
        }
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
