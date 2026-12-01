use crate::{
    cortex_stdp::{StdpCortex, Stim},
    ja4, soc_loop,
    spiderweb::{ChronoLine, Spiderweb},
};
use anyhow::Result;
use axum::{
    body::Bytes,
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, Path, RawQuery, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use aya::{
    include_bytes_aligned,
    maps::{HashMap as BpfHashMap, MapData, RingBuf},
    programs::{Xdp, XdpFlags},
    Ebpf,
};
use caprun_common::FlowEvent;
use serde::Deserialize;
use std::{
    collections::VecDeque,
    fs::OpenOptions,
    net::Ipv4Addr,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::broadcast;

static XDP_ELF: &[u8] = include_bytes_aligned!("../caprun-ebpf/target/bpfel-unknown-none/release/caprun-ebpf");
static OPSDECK_HTML: &str = include_str!("opsdeck.html");
const PY_BACKEND: &str = "http://127.0.0.1:8096";

struct SharedState {
    cortex: Mutex<StdpCortex>,
    stims: Mutex<Vec<Stim>>,
    events: Mutex<VecDeque<String>>,
    blocklist: Mutex<Option<BpfHashMap<MapData, u32, u8>>>,
    blocked_ips: Mutex<Vec<String>>,
    spiderweb: Arc<Mutex<Spiderweb>>,
    xdp_mode: String,
    iface: String,
    llm_url: String,
    http: reqwest::Client,
    frame_tx: broadcast::Sender<(Vec<u8>, String)>,
    chrono_tx: broadcast::Sender<ChronoLine>,
    pub tls: crate::tls_decrypt::TlsKeyStore,
    pub prism: crate::prism::PrismEngine,
    pub vpn: crate::vpn::VpnManager,
    pub onion: crate::onion::OnionRouter,
    pub mirage: crate::mirage::MirageEngine,
    pub sentinel: crate::sentinel::SentinelEngine,
    pub forge: crate::forge::ForgeEngine,
    pub suite: crate::silicon_suite::SiliconSuite,
    pub sandbox: crate::sandbox::SandboxEngine,
    pub browser: crate::browser::BrowserEngine,
    pub https_ca: Option<crate::tls_ca::TlsBundle>,
    pub store: crate::store::TelemetryStore,
    pub detect: crate::detect::DetectEngine,
    pub rbac: crate::rbac::RbacEngine,
    pub soar: crate::soar::SoarEngine,
    pub fleet: crate::fleet::FleetEngine,
}

fn push_event(st: &SharedState, line: String, x: u32, y: u32, amp: f32) {
    if let Ok(mut q) = st.events.lock() {
        if q.len() >= 40 { q.pop_front(); }
        q.push_back(line);
    }
    if let Ok(mut s) = st.stims.lock() {
        if s.len() < 64 { s.push(Stim { x: x % 512, y: y % 512, amp, _pad: 0 }); }
    }
}

fn arm_xdp_ip(st: &SharedState, ip_str: &str, add: bool) -> Result<String> {
    let ip: Ipv4Addr = ip_str.trim().parse()?;
    let key = u32::from_ne_bytes(ip.octets());
    if let Ok(mut guard) = st.blocklist.lock() {
        if let Some(map) = guard.as_mut() {
            if add { map.insert(key, 1u8, 0)?; } else { let _ = map.remove(&key); }
        }
    }
    if let Ok(mut list) = st.blocked_ips.lock() {
        if add && !list.contains(&ip.to_string()) { list.push(ip.to_string()); }
        if !add { list.retain(|x| x != &ip.to_string()); }
    }
    Ok(if add { format!("XDP_DROP armed for {ip}") } else { format!("Released {ip}") })
}

fn attach_xdp(iface: &str) -> (String, Option<Ebpf>, Option<BpfHashMap<MapData, u32, u8>>, Option<RingBuf<MapData>>) {
    unsafe {
        let rlim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
    let mut bpf = match Ebpf::load(XDP_ELF) {
        Ok(b) => b,
        Err(e) => return (format!("userspace_fallback (load: {e})"), None, None, None),
    };
    let mode = match bpf.program_mut("caprun_xdp").and_then(|p| TryInto::<&mut Xdp>::try_into(p).ok()) {
        Some(xdp) => match xdp.load() {
            Ok(()) => {
                if xdp.attach(iface, XdpFlags::default()).is_ok() {
                    format!("XDP_NATIVE attached to {iface}")
                } else {
                    match xdp.attach(iface, XdpFlags::SKB_MODE) {
                        Ok(_) => format!("XDP_SKB attached to {iface}"),
                        Err(e) => format!("userspace_fallback (attach: {e})"),
                    }
                }
            }
            Err(e) => format!("userspace_fallback (prog_load: {e})"),
        },
        None => "userspace_fallback (missing caprun_xdp)".into(),
    };
    let bl = bpf.take_map("BLOCKLIST").and_then(|m| BpfHashMap::try_from(m).ok());
    let ring = bpf.take_map("FLOW_RING").and_then(|m| RingBuf::try_from(m).ok());
    (mode, Some(bpf), bl, ring)
}

pub fn run_opsdeck(iface: String, port: u16, llm_url: String) -> Result<()> {
    let mut py_child = if std::path::Path::new("secsuite.py").exists() {
        let log = OpenOptions::new().create(true).append(true).open("/tmp/secsuite_8096.log").ok();
        let mut cmd = Command::new("python3");
        cmd.arg("./secsuite.py").env("SECSUITE_PORT", "8096");
        if let Some(f) = log {
            if let Ok(f2) = f.try_clone() { cmd.stdout(f).stderr(f2); }
        }
        cmd.spawn().ok()
    } else {
        None
    };

    let rt = tokio::runtime::Runtime::new()?;
    let res = rt.block_on(async move {
        let cortex = StdpCortex::new()?;
        let adapter = cortex.adapter_name.clone();
        let (frame_tx, _) = broadcast::channel(4);
        let (chrono_tx, _) = broadcast::channel(64);
        let (xdp_mode, ebpf_opt, bl_opt, ring_opt) = attach_xdp(&iface);
        let _keep_bpf = ebpf_opt;

        let spiderweb = Arc::new(Mutex::new(Spiderweb::new()));
        let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build().unwrap_or_default();

        let vault_store = crate::store::TelemetryStore::open_default();
        let soar_engine = crate::soar::SoarEngine::open_default(vault_store.clone());
        let detect_engine = crate::detect::DetectEngine::new(vault_store.clone()).with_soar(soar_engine.clone());
        let rbac_engine = crate::rbac::RbacEngine::open_default(vault_store.clone());
        let sandbox_engine = crate::sandbox::SandboxEngine::new()
            .with_store(vault_store.clone())
            .with_detect(detect_engine.clone())
            .with_soar(soar_engine.clone());
        soar_engine.attach_sandbox(sandbox_engine.clone());
        let fleet_engine = crate::fleet::FleetEngine::open_default(vault_store.clone(), soar_engine.clone(), detect_engine.clone());
        let state = Arc::new(SharedState {
            cortex: Mutex::new(cortex),
            stims: Mutex::new(Vec::new()),
            events: Mutex::new(VecDeque::new()),
            blocklist: Mutex::new(bl_opt),
            blocked_ips: Mutex::new(Vec::new()),
            spiderweb: spiderweb.clone(),
            xdp_mode: xdp_mode.clone(),
            iface: iface.clone(),
            llm_url,
            http,
            frame_tx,
            chrono_tx,
            tls: crate::tls_decrypt::TlsKeyStore::new(),
        prism: crate::prism::PrismEngine::new(),
        vpn: crate::vpn::VpnManager::new(),
        onion: crate::onion::OnionRouter::new(),
        mirage: crate::mirage::MirageEngine::new(),
        sentinel: crate::sentinel::SentinelEngine::new(),
        forge: crate::forge::ForgeEngine::new(),
        suite: crate::silicon_suite::SiliconSuite::new(),
        sandbox: sandbox_engine,
        browser: crate::browser::BrowserEngine::new().with_store(vault_store.clone()).with_detect(detect_engine.clone()).with_soar(soar_engine.clone()),
        https_ca: crate::tls_ca::TlsBundle::load_or_generate(8443).ok(),
            store: vault_store,
            detect: detect_engine,
            rbac: rbac_engine,
            soar: soar_engine,
            fleet: fleet_engine,
});

        // 1. Live AF_PACKET wire sniffer -> feeds BOTH Cortex 1 (STDP) and Cortex 2 (Chronovisor) + Spiderweb
        let st_sniff = state.clone();
        let sniffer_ok = crate::spiderweb::spawn_sniffer(spiderweb, move |msg, x, y, amp, line| {
            push_event(&st_sniff, msg, x, y, amp);
            let _ = st_sniff.chrono_tx.send(line);
        });

        // 2. Zero-copy eBPF RingBuf drainer
        if let Some(mut ring) = ring_opt {
            let st = state.clone();
            std::thread::spawn(move || loop {
                while let Some(item) = ring.next() {
                    if item.len() >= std::mem::size_of::<FlowEvent>() {
                        let ev = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const FlowEvent) };
                        let src = Ipv4Addr::from(ev.src_ip.to_ne_bytes());
                        let x = (ev.src_ip ^ (ev.src_ip >> 16)) % 512;
                        let y = (ev.dst_port as u32) % 512;
                        let syn = if (ev.tcp_flags & 2) != 0 { "SYN " } else { "" };
                        push_event(&st, format!("XDP {syn}{src} -> :{} ({}B)", ev.dst_port, ev.pkt_len), x, y, 1.35);
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            });
        }

        // 3. 30 FPS Persistent STDP VRAM Cortex ticker
        {
            let st = state.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(33));
                loop {
                    iv.tick().await;
                    let batch: Vec<Stim> = st.stims.lock().map(|mut s| s.drain(..).collect()).unwrap_or_default();
                    let (rgba, us, surp, tick) = {
                        let mut c = st.cortex.lock().unwrap();
                        let (r, u, s) = c.step(&batch);
                        (r, u, s, c.tick)
                    };
                    let meta = format!(
                        "{adapter} | {} | wire={} | tick {tick} | {:.2} ms | surprise {surp}",
                        st.xdp_mode, if sniffer_ok { "LIVE" } else { "OFF" }, us as f64 / 1000.0
                    );
                    let _ = st.frame_tx.send((rgba, meta));
                }
            });
        }

        let app = Router::new()
        .route("/login", get(api_auth_login_page))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
            .route("/", get(|| async { Html(OPSDECK_HTML) }))
            .route("/ws/cortex", get(ws_cortex))
            .route("/ws/chrono", get(ws_chrono))
            .route("/ws/term", get(ws_term))
            .route("/api/status", get(api_status))
            .route("/api/xdp/block", post(api_xdp_block))
            .route("/api/xdp/unblock", post(api_xdp_unblock))
            .route("/api/stdp/save", post(api_stdp_save))
            .route("/api/stdp/load", post(api_stdp_load))
            .route("/api/stdp/diff", post(api_stdp_diff))
            .route("/api/ja4", post(api_ja4))
            .route("/api/soc/triage", post(api_soc_triage))
            .route("/api/llm/inspect", post(api_llm_inspect))
            .route("/api/spiderweb/flows", get(api_sw_flows))
            .route("/api/spiderweb/iptraf", get(api_sw_iptraf))
            .route("/api/spiderweb/reconstruct", post(api_sw_reconstruct))
            .route("/api/{*path}", get(proxy_get).post(proxy_post))
        .route("/api/tls/keylog", post(api_tls_keylog))
        .route("/api/tls/status", get(api_tls_status))
        .route("/api/prism/status", get(api_prism_status))
        .route("/api/prism/inspect", post(api_prism_inspect))
        .route("/api/prism/synthesize", post(api_prism_synthesize))
        .route("/api/prism/arm", post(api_prism_arm))
        .route("/api/prism/rollback", post(api_prism_rollback))
        .route("/api/vpn/status", get(api_vpn_status))
        .route("/api/vpn/import", post(api_vpn_import))
        .route("/api/vpn/delete", post(api_vpn_delete))
        .route("/api/vpn/connect", post(api_vpn_connect))
        .route("/api/vpn/disconnect", post(api_vpn_disconnect))
        .route("/api/vpn/qr", post(api_vpn_qr))
        .route("/api/vpn/exit_ip", get(api_vpn_exit_ip))
        .route("/api/vpn/killswitch", post(api_vpn_killswitch))
        .route("/api/vpn/switch_endpoint", post(api_vpn_switch_endpoint))
        .route("/api/onion/status", get(api_onion_status))
        .route("/api/onion/start", post(api_onion_start))
        .route("/api/onion/stop", post(api_onion_stop))
        .route("/api/onion/exit", post(api_onion_exit))
        .route("/api/onion/newnym", post(api_onion_newnym))
        .route("/api/onion/exit_ip", get(api_onion_exit_ip))
        .route("/api/onion/fetch", post(api_onion_fetch))
        .route("/api/onion/relays", post(api_onion_relays))
        .route("/api/onion/service/status", get(api_onion_hs_status))
        .route("/api/onion/service/enable", post(api_onion_hs_enable))
        .route("/api/onion/service/disable", post(api_onion_hs_disable))
        .route("/api/onion/radar", get(api_onion_radar))
        .route("/api/onion/evade", post(api_onion_evade))
        .route("/api/onion/clear_radar", post(api_onion_clear_radar))
        .route("/api/onion/auto_rotate", post(api_onion_auto_rotate))
        .route("/api/onion/launch_browser", post(api_onion_launch_browser))
        .route("/api/intel/flow", post(api_intel_flow))
        .route("/api/intel/stego_scan", post(api_intel_stego_scan))
        .route("/api/mirage/status", get(api_mirage_status))
        .route("/api/mirage/start", post(api_mirage_start))
        .route("/api/mirage/stop", post(api_mirage_stop))
        .route("/api/mirage/clear", post(api_mirage_clear))
        .route("/api/sentinel/agents", get(api_sentinel_agents))
        .route("/api/sentinel/agent_signal", post(api_sentinel_agent_signal))
        .route("/api/sentinel/acr", post(api_sentinel_acr))
        .route("/api/sentinel/phish", post(api_sentinel_phish))
        .route("/api/sentinel/vocal", post(api_sentinel_vocal))
        .route("/api/sentinel/dns/status", get(api_sentinel_dns_status))
        .route("/api/sentinel/dns/start", post(api_sentinel_dns_start))
        .route("/api/sentinel/dns/stop", post(api_sentinel_dns_stop))
        .route("/api/sentinel/dns/clear", post(api_sentinel_dns_clear))
        .route("/api/forge/status", get(api_forge_status))
        .route("/api/forge/materialize", post(api_forge_materialize))
        .route("/api/forge/pin", post(api_forge_pin))
        .route("/api/forge/load", post(api_forge_load))
        .route("/api/forge/delete", post(api_forge_delete))
        .route("/api/forge/smtp_config", post(api_forge_smtp_config))
        .route("/api/forge/email", post(api_forge_email))
        .route("/api/forge/adb", post(api_forge_adb))
        .route("/api/forge/drop/upload", post(api_forge_drop_upload))
        .route("/api/forge/drop/get", post(api_forge_drop_get))
        .route("/api/forge/drop/clear", post(api_forge_drop_clear))
        .route("/api/forge/rtc/signal", post(api_forge_rtc_signal))
        .route("/api/forge/rtc/poll", post(api_forge_rtc_poll))
        .route("/api/forge/llm/ensure", post(api_forge_llm_ensure))
        .route("/api/suite/cleanroom/scrub", post(api_suite_cleanroom_scrub))
        .route("/api/suite/cleanroom/pii", post(api_suite_cleanroom_pii))
        .route("/api/suite/nettruth/run", post(api_suite_nettruth_run))
        .route("/api/suite/nettruth/history", get(api_suite_nettruth_history))
        .route("/api/suite/pixelsieve/scan", post(api_suite_pixelsieve_scan))
        .route("/api/suite/pixelsieve/trash", post(api_suite_pixelsieve_trash))
        .route("/api/suite/vault/password", post(api_suite_vault_password))
        .route("/api/suite/vault/secrets", post(api_suite_vault_secrets))
        .route("/api/sandbox/status", get(api_sandbox_status))
        .route("/api/sandbox/telemetry", get(api_sandbox_telemetry))
        .route("/api/sandbox/mode", post(api_sandbox_mode))
        .route("/api/sandbox/telemetry/clear", post(api_sandbox_telemetry_clear))
        .route("/api/sandbox/analyze", post(api_sandbox_analyze))
        .route("/api/browser/view", get(api_browser_view))
        .route("/api/browser/meta", get(api_browser_meta))
        .route("/api/browser/triage", post(api_browser_triage))
        .route("/api/https/status", get(api_https_ca_status))
        .route("/api/https/ca.crt", get(api_https_ca_crt))
        .route("/api/vault/stats", get(api_vault_stats))
        .route("/api/vault/search", get(api_vault_search))
        .route("/api/vault/verify", get(api_vault_verify))
        .route("/api/vault/pcaps", get(api_vault_pcaps))
        .route("/api/vault/record", post(api_vault_record))
        .route("/api/vault/export", get(api_vault_export))
        .route("/api/detect/summary", get(api_detect_summary))
        .route("/api/detect/scan", post(api_detect_scan))
        .route("/api/detect/rules", post(api_detect_add_rule))
        .route("/api/detect/clear", post(api_detect_clear))
        .route("/api/rbac/whoami", get(api_rbac_whoami))
        .route("/api/rbac/status", get(api_rbac_status))
        .route("/api/rbac/mode", post(api_rbac_mode))
        .route("/api/rbac/tokens", post(api_rbac_mint))
        .route("/api/rbac/revoke", post(api_rbac_revoke))
        .route("/api/soar/summary", get(api_soar_summary))
        .route("/api/soar/sync", post(api_soar_sync))
        .route("/api/soar/ioc/add", post(api_soar_ioc_add))
        .route("/api/soar/ioc/remove", post(api_soar_ioc_remove))
        .route("/api/soar/playbook/toggle", post(api_soar_pb_toggle))
        .route("/api/soar/playbook/add", post(api_soar_pb_add))
        .route("/api/soar/webhook", post(api_soar_webhook))
        .route("/api/soar/test", post(api_soar_test))
        .route("/api/fleet/summary", get(api_fleet_summary))
        .route("/api/fleet/heartbeat", post(api_fleet_heartbeat))
        .route("/api/fleet/ingest", post(api_fleet_ingest))
        .route("/api/fleet/task", post(api_fleet_task))
        .route("/api/fleet/result", post(api_fleet_result))
        .route("/api/fleet/remove", post(api_fleet_remove))
        .route("/wisp", get(api_sandbox_wisp))
        .route("/wisp/", get(api_sandbox_wisp))
        .route("/sandbox", get(api_sandbox_index))
        .route("/sandbox/", get(api_sandbox_index))
        .route("/assets/{*path}", get(api_sandbox_root_asset))
        .route("/sandbox/{*path}", get(api_sandbox_asset))
        .layer(axum::middleware::map_response(add_coop_coep_headers))
            .layer(axum::middleware::from_fn(auth_middleware))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(state.clone(), rbac_middleware));

        println!("caprun 10-tab OpsDeck ({xdp_mode} | wire_sniffer={sniffer_ok}) -> http://localhost:{port}");
        let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
        if let Some(tls_bundle) = state.https_ca.clone() {
            let https_app = app.clone();
            tokio::spawn(async move {
                match tls_bundle.rustls_config().await {
                    Ok(cfg) => {
                        let addr: std::net::SocketAddr = format!("0.0.0.0:{}", tls_bundle.https_port).parse().unwrap();
                        eprintln!("[caprun] Native rustls HTTPS listening on https://{}:{} (CA: /api/https/ca.crt)", tls_bundle.lan_ip, tls_bundle.https_port);
                        if let Err(e) = axum_server::bind_rustls(addr, cfg).serve(https_app.into_make_service()).await {
                            eprintln!("[caprun] HTTPS listener error: {e}");
                        }
                    }
                    Err(e) => eprintln!("[caprun] Failed to init rustls config: {e}"),
                }
            });
        }
        axum::serve(listener, app).await?;
        Ok(())
    });

    if let Some(ref mut ch) = py_child { let _ = ch.kill(); }
    res
}

async fn ws_cortex(ws: WebSocketUpgrade, State(st): State<Arc<SharedState>>) -> impl IntoResponse {
    ws.on_upgrade(move |mut sock: WebSocket| async move {
        let mut rx = st.frame_tx.subscribe();
        while let Ok((rgba, meta)) = rx.recv().await {
            if sock.send(Message::Binary(rgba.into())).await.is_err() { break; }
            if sock.send(Message::Text(meta.into())).await.is_err() { break; }
        }
    })
}

async fn ws_chrono(ws: WebSocketUpgrade, State(st): State<Arc<SharedState>>) -> impl IntoResponse {
    ws.on_upgrade(move |mut sock: WebSocket| async move {
        let mut rx = st.chrono_tx.subscribe();
        while let Ok(line) = rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&line) {
                if sock.send(Message::Text(txt.into())).await.is_err() { break; }
            }
        }
    })
}


async fn api_sw_iptraf(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let snap = st.spiderweb.lock().unwrap().iptraf_snapshot();
    Json(serde_json::to_value(snap).unwrap_or_default())
}

async fn api_sw_flows(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let flows = st.spiderweb.lock().unwrap().list_flows();
    Json(serde_json::json!({ "count": flows.len(), "flows": flows }))
}

#[derive(Deserialize)] struct ReconReq { id: u64 }
async fn api_sw_reconstruct(State(st): State<Arc<SharedState>>, Json(r): Json<ReconReq>) -> Json<serde_json::Value> {
    match st.spiderweb.lock().unwrap().reconstruct_with_tls(r.id, &st.tls) {
        Some(rec) => Json(serde_json::json!({ "ok": true, "reconstruction": rec })),
        None => Json(serde_json::json!({ "ok": false, "error": "Flow expired or not found" })),
    }
}

async fn proxy_get(State(st): State<Arc<SharedState>>, Path(path): Path<String>, RawQuery(q): RawQuery) -> impl IntoResponse {
    let url = match q {
        Some(qs) => format!("{PY_BACKEND}/api/{path}?{qs}"),
        None => format!("{PY_BACKEND}/api/{path}"),
    };
    match st.http.get(&url).send().await {
        Ok(r) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], r.text().await.unwrap_or_else(|_| "{}".into())),
        Err(e) => (StatusCode::BAD_GATEWAY, [(header::CONTENT_TYPE, "application/json")], format!(r#"{{"ok":false,"error":"backend_offline: {e}"}}"#)),
    }
}

async fn proxy_post(State(st): State<Arc<SharedState>>, Path(path): Path<String>, body: Bytes) -> impl IntoResponse {
    let h = blake3::hash(path.as_bytes());
    let b = h.as_bytes();
    push_event(&st, format!("TOOL /api/{path}"), (b[0] as u32) * 2, (b[1] as u32) * 2, 1.6);
    let url = format!("{PY_BACKEND}/api/{path}");
    match st.http.post(&url).header("Content-Type", "application/json").body(body).send().await {
        Ok(r) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], r.text().await.unwrap_or_else(|_| "{}".into())),
        Err(e) => (StatusCode::BAD_GATEWAY, [(header::CONTENT_TYPE, "application/json")], format!(r#"{{"ok":false,"error":"backend_offline: {e}"}}"#)),
    }
}

async fn api_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let blocked = st.blocked_ips.lock().unwrap().clone();
    let recent: Vec<String> = st.events.lock().unwrap().iter().rev().take(8).cloned().collect();
    Json(serde_json::json!({ "iface": st.iface, "xdp_mode": st.xdp_mode, "blocked_ips": blocked, "recent_events": recent }))
}

#[derive(Deserialize)] struct IpReq { ip: String }
async fn api_xdp_block(State(st): State<Arc<SharedState>>, Json(r): Json<IpReq>) -> Json<serde_json::Value> {
    match arm_xdp_ip(&st, &r.ip, true) {
        Ok(m) => { push_event(&st, format!("SPIKE {m}"), 420, 443, 2.0); Json(serde_json::json!({"ok": true, "msg": m})) }
        Err(e) => Json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}
async fn api_xdp_unblock(State(st): State<Arc<SharedState>>, Json(r): Json<IpReq>) -> Json<serde_json::Value> {
    match arm_xdp_ip(&st, &r.ip, false) {
        Ok(m) => Json(serde_json::json!({"ok": true, "msg": m})),
        Err(e) => Json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}

async fn api_stdp_save(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let res = st.cortex.lock().unwrap().save_baseline();
    Json(match res { Ok(m) => serde_json::json!({"ok": true, "msg": m}), Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}) })
}
async fn api_stdp_load(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let res = st.cortex.lock().unwrap().load_baseline();
    Json(match res { Ok(m) => serde_json::json!({"ok": true, "msg": m}), Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}) })
}
async fn api_stdp_diff(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let res = st.cortex.lock().unwrap().diff_baseline();
    Json(match res {
        Ok((max_d, drifted)) => serde_json::json!({"ok": true, "max_weight_delta": max_d, "drifted_neurons": drifted}),
        Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
    })
}

#[derive(Deserialize)] struct Ja4Req { ip: String, hex: Option<String> }
async fn api_ja4(State(st): State<Arc<SharedState>>, Json(r): Json<Ja4Req>) -> Json<serde_json::Value> {
    let sample: Vec<u8> = vec![
        0x16,0x03,0x01,0x00,0x41, 0x01,0x00,0x00,0x3d, 0x03,0x03,
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
        0x00, 0x00,0x06, 0x13,0x01,0x13,0x02,0x13,0x03, 0x01,0x00,
        0x00,0x0e, 0x00,0x00,0x00,0x00, 0x00,0x2b,0x00,0x03,0x02,0x03,0x04,
    ];
    let bytes = r.hex.as_deref().filter(|h| !h.trim().is_empty()).and_then(|h| {
        let clean: String = h.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..clean.len()).step_by(2).map(|i| u8::from_str_radix(&clean[i..i+2], 16).ok()).collect::<Option<Vec<u8>>>()
    }).unwrap_or(sample);

    let fp = ja4::parse_client_hello(&bytes).unwrap_or_else(|| "invalid_client_hello".into());
    let ip_u32 = r.ip.parse::<Ipv4Addr>().map(|a| u32::from_ne_bytes(a.octets())).unwrap_or(0);
    let (x, y) = ja4::cortex_coord(ip_u32, &fp);
    push_event(&st, format!("JA4 {} -> {fp} @({x},{y})", r.ip), x, y, 1.8);
    Json(serde_json::json!({"ok": true, "ip": r.ip, "ja4": fp, "cortex_xy": [x, y]}))
}

#[derive(Deserialize)] struct SocReq { ip: String, enforce: Option<bool> }
async fn api_soc_triage(State(st): State<Arc<SharedState>>, Json(r): Json<SocReq>) -> Json<serde_json::Value> {
    let recent: Vec<String> = st.events.lock().unwrap().iter().cloned().collect();
    let verdict = soc_loop::triage(&st.llm_url, &recent, &r.ip).await;
    let mut enforced = None;
    if r.enforce.unwrap_or(false) && verdict.action == "block_ip" {
        enforced = arm_xdp_ip(&st, &verdict.ip, true).ok();
    }
    Json(serde_json::json!({ "verdict": verdict, "enforced": enforced }))
}

async fn ws_term(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(|mut sock: WebSocket| async move {
        let mut sess = match crate::pty_term::spawn_bash(72, 14) {
            Ok(s) => s,
            Err(e) => {
                let _ = sock.send(Message::Text(format!("PTY error: {e}\r\n").into())).await;
                return;
            }
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
        std::thread::spawn(move || crate::pty_term::read_loop(sess.master_read, tx));
        loop {
            tokio::select! {
                Some(out) = rx.recv() => {
                    if sock.send(Message::Text(out.into())).await.is_err() { break; }
                }
                msg = sock.recv() => {
                    match msg {
                        Some(Ok(Message::Text(t))) => {
                            if !crate::pty_term::write_all(&mut sess.master_write, t.as_bytes()) { break; }
                        }
                        Some(Ok(Message::Binary(b))) => {
                            if !crate::pty_term::write_all(&mut sess.master_write, &b) { break; }
                        }
                        _ => break,
                    }
                }
            }
        }
        let _ = sess.child.kill();
    })
}

#[derive(Deserialize)] struct LlmReq { context: String }
async fn api_llm_inspect(State(st): State<Arc<SharedState>>, Json(r): Json<LlmReq>) -> Json<serde_json::Value> {
    let body = serde_json::json!({
        "model": "local",
        "temperature": 0.2,
        "max_tokens": 220,
        "messages": [
            { "role": "system", "content": "You are an expert packet dissector. Explain what this packet is doing, any security risks, and what data it carries in 3 concise bullet points." },
            { "role": "user", "content": r.context }
        ]
    });
    match st.http.post(format!("{}/v1/chat/completions", st.llm_url.trim_end_matches('/'))).json(&body).send().await {
        Ok(resp) => {
            let v = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let reply = v["choices"][0]["message"]["content"].as_str().unwrap_or("Empty LLM response").to_string();
            Json(serde_json::json!({ "ok": true, "source": "llama.cpp", "reply": reply }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "error": format!("llama-server offline on {}: {e}", st.llm_url) })),
    }
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct KeylogUploadReq {
    mode: String,          // "path" | "keylog_text" | "pcap_b64" | "raw_decrypt"
    path: Option<String>,
    content: Option<String>,
    secret_hex: Option<String>,
    cipher: Option<String>,
}

async fn api_tls_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.tls.refresh_from_disk();
    let (sessions, keys, path) = st.tls.stats();
    Json(serde_json::json!({ "ok": true, "sessions": sessions, "keys": keys, "keylog_path": path }))
}

async fn api_tls_keylog(State(st): State<Arc<SharedState>>, Json(r): Json<KeylogUploadReq>) -> Json<serde_json::Value> {
    match r.mode.as_str() {
        "path" => {
            let p = r.path.unwrap_or_default();
            match st.tls.load_keylog_file(&p) {
                Ok(added) => {
                    let (sessions, keys, _) = st.tls.stats();
                    Json(serde_json::json!({ "ok": true, "added": added, "sessions": sessions, "keys": keys, "watching": p }))
                }
                Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
            }
        }
        "keylog_text" => {
            let txt = r.content.unwrap_or_default();
            let added = st.tls.load_keylog_text(&txt);
            let (sessions, keys, _) = st.tls.stats();
            Json(serde_json::json!({ "ok": true, "added": added, "sessions": sessions, "keys": keys }))
        }
        "pcap_b64" => {
            let raw = b64_decode_simple(r.content.as_deref().unwrap_or(""));
            match crate::tls_decrypt::parse_pcap_payloads(&raw) {
                Ok(pkts) => {
                    let mut combined = Vec::new();
                    for pkt in &pkts {
                        combined.extend_from_slice(pkt);
                    }
                    let decrypted = st.tls.try_decrypt_stream(&combined, &combined);
                    let (sessions, keys, _) = st.tls.stats();
                    if let Some((info, plain)) = decrypted {
                        Json(serde_json::json!({
                            "ok": true,
                            "packets": pkts.len(),
                            "sessions": sessions,
                            "keys": keys,
                            "cipher": info,
                            "plaintext": String::from_utf8_lossy(&plain)
                        }))
                    } else {
                        Json(serde_json::json!({
                            "ok": true,
                            "packets": pkts.len(),
                            "sessions": sessions,
                            "keys": keys,
                            "plaintext": format!("Parsed {} TCP payloads from PCAP ({} bytes). Load matching SSLKEYLOGFILE keys to decrypt TLS 1.3 records.", pkts.len(), combined.len())
                        }))
                    }
                }
                Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
            }
        }
        _ => Json(serde_json::json!({ "ok": false, "error": "unknown mode" })),
    }
}

fn b64_decode_simple(input: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b == b'=' { break; }
        if let Some(pos) = T.iter().position(|&c| c == b) {
            buf = (buf << 6) | (pos as u32);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xff) as u8);
            }
        }
    }
    out
}



#[derive(Deserialize)]
struct PrismInspectReq {
    flow_id: u64,
    proto: String,
    src: String,
    dst: String,
}

#[derive(Deserialize)]
struct PrismRuleToggleReq {
    id: u64,
}

async fn api_prism_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let snaps = st.spiderweb.lock().unwrap().prism_snapshots();
    st.prism.ingest_snapshots(&snaps);
    let (flows, shadow, armed) = st.prism.summary_stats();
    Json(serde_json::json!({
        "ok": true,
        "tracked_flows": flows,
        "shadow_rules": shadow,
        "armed_rules": armed,
        "rules": st.prism.list_rules()
    }))
}

async fn api_prism_inspect(State(st): State<Arc<SharedState>>, Json(r): Json<PrismInspectReq>) -> Json<serde_json::Value> {
    let snaps = st.spiderweb.lock().unwrap().prism_snapshots();
    st.prism.ingest_snapshots(&snaps);
    let dna = st.prism.inspect_flow(r.flow_id, &r.proto, &r.src, &r.dst);
    Json(serde_json::json!({ "ok": true, "dna": dna, "rules": st.prism.list_rules() }))
}

async fn api_prism_synthesize(State(st): State<Arc<SharedState>>, Json(r): Json<PrismInspectReq>) -> Json<serde_json::Value> {
    let snaps = st.spiderweb.lock().unwrap().prism_snapshots();
    st.prism.ingest_snapshots(&snaps);
    let dna = st.prism.inspect_flow(r.flow_id, &r.proto, &r.src, &r.dst);

    let dst_ip = r.dst.split(':').next().unwrap_or(&r.dst).to_string();
    let dst_port = r.dst.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(0);
    let pid = dna.lineage.as_ref().map(|l| l.pid);

    let prompt = format!(
        "Flow {} {}->{} | Score={}/100 ({}) | IAT={}ms CV={} PAPR={} | Lineage={:?}. Recommend one containment action (XDP_DROP_TUPLE, FREEZE_PID, RATE_LIMIT, or PCAP_RECORD) and a 1-sentence reason.",
        dna.proto, dna.src, dna.dst, dna.beacon_score, dna.classification,
        dna.mean_iat_ms, dna.jitter_cv, dna.dft_papr, dna.lineage.as_ref().map(|l| &l.parent_chain)
    );

    let body = serde_json::json!({
        "model": "local",
        "temperature": 0.1,
        "max_tokens": 120,
        "messages": [
            { "role": "system", "content": "You are Prism, a Linux NDR/EDR policy synthesizer. Reply concisely with the recommended action name and a brief justification." },
            { "role": "user", "content": prompt }
        ]
    });

    let llm_reason = match st.http.post(format!("{}/v1/chat/completions", st.llm_url.trim_end_matches('/'))).json(&body).send().await {
        Ok(resp) => {
            let v = resp.json::<serde_json::Value>().await.unwrap_or_default();
            v["choices"][0]["message"]["content"].as_str().unwrap_or("Spectral/lineage threshold review").to_string()
        }
        Err(_) => format!("Heuristic Shadow Rule: {} (score {}/100)", dna.classification, dna.beacon_score),
    };

    let action = if llm_reason.contains("FREEZE_PID") && pid.is_some() {
        "FREEZE_PID"
    } else if llm_reason.contains("XDP_DROP_TUPLE") {
        "XDP_DROP_TUPLE"
    } else if llm_reason.contains("RATE_LIMIT") {
        "RATE_LIMIT"
    } else {
        "PCAP_RECORD"
    };

    let rule = st.prism.add_shadow_rule(action.into(), dst_ip, dst_port, pid, llm_reason);
    Json(serde_json::json!({ "ok": true, "rule": rule, "dna": dna, "rules": st.prism.list_rules() }))
}

async fn api_prism_arm(State(st): State<Arc<SharedState>>, Json(r): Json<PrismRuleToggleReq>) -> Json<serde_json::Value> {
    match st.prism.set_rule_mode(r.id, true) {
        Ok(rule) => Json(serde_json::json!({ "ok": true, "rule": rule, "rules": st.prism.list_rules() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_prism_rollback(State(st): State<Arc<SharedState>>, Json(r): Json<PrismRuleToggleReq>) -> Json<serde_json::Value> {
    match st.prism.set_rule_mode(r.id, false) {
        Ok(rule) => Json(serde_json::json!({ "ok": true, "rule": rule, "rules": st.prism.list_rules() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize)]
struct VpnImportReq {
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct VpnNameReq {
    name: String,
}

#[derive(Deserialize)]
struct VpnQrReq {
    mode: String, // "profile" | "mobile_peer"
    name: Option<String>,
    server_endpoint: Option<String>,
    server_pubkey: Option<String>,
    client_addr: Option<String>,
    dns: Option<String>,
}

#[derive(Deserialize)]
struct VpnKillSwitchReq {
    enabled: bool,
}

async fn api_vpn_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.vpn.status()).unwrap_or_default())
}

async fn api_vpn_import(State(st): State<Arc<SharedState>>, Json(r): Json<VpnImportReq>) -> Json<serde_json::Value> {
    match st.vpn.save_profile(&r.name, &r.content) {
        Ok(prof) => Json(serde_json::json!({ "ok": true, "profile": prof, "status": st.vpn.status() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_vpn_delete(State(st): State<Arc<SharedState>>, Json(r): Json<VpnNameReq>) -> Json<serde_json::Value> {
    match st.vpn.delete_profile(&r.name) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "status": st.vpn.status() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_vpn_connect(State(st): State<Arc<SharedState>>, Json(r): Json<VpnNameReq>) -> Json<serde_json::Value> {
    let vpn = st.vpn.clone();
    let name = r.name.clone();
    let res = tokio::task::spawn_blocking(move || vpn.connect(&name))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "output": msg, "status": st.vpn.status() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e, "status": st.vpn.status() })),
    }
}

async fn api_vpn_disconnect(State(st): State<Arc<SharedState>>, Json(r): Json<VpnNameReq>) -> Json<serde_json::Value> {
    let vpn = st.vpn.clone();
    let name = r.name.clone();
    let res = tokio::task::spawn_blocking(move || vpn.disconnect(&name))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "output": msg, "status": st.vpn.status() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e, "status": st.vpn.status() })),
    }
}

async fn api_vpn_qr(State(st): State<Arc<SharedState>>, Json(r): Json<VpnQrReq>) -> Json<serde_json::Value> {
    let res = match r.mode.as_str() {
        "profile" => st.vpn.qr_for_profile(r.name.as_deref().unwrap_or("")),
        "mobile_peer" => st.vpn.generate_mobile_peer(
            r.server_endpoint.as_deref().unwrap_or(""),
            r.server_pubkey.as_deref().unwrap_or(""),
            r.client_addr.as_deref().unwrap_or("10.99.0.2/32"),
            r.dns.as_deref().unwrap_or("1.1.1.1"),
        ),
        _ => Err("Unknown QR mode (expected 'profile' or 'mobile_peer')".into()),
    };
    match res {
        Ok(qr) => Json(serde_json::to_value(qr).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_vpn_exit_ip(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let req = st
        .http
        .get("https://api.ipify.org?format=json")
        .timeout(std::time::Duration::from_secs(4))
        .send()
        .await;
    match req {
        Ok(resp) => {
            let v = resp.json::<serde_json::Value>().await.unwrap_or_default();
            Json(serde_json::json!({ "ok": true, "ip": v["ip"].as_str().unwrap_or("unknown") }))
        }
        Err(e) => Json(serde_json::json!({ "ok": false, "error": format!("Exit IP lookup failed: {e}") })),
    }
}

async fn api_vpn_killswitch(State(st): State<Arc<SharedState>>, Json(r): Json<VpnKillSwitchReq>) -> Json<serde_json::Value> {
    let enabled = st.vpn.set_kill_switch(r.enabled);
    Json(serde_json::json!({ "ok": true, "kill_switch": enabled, "status": st.vpn.status() }))
}

#[derive(Deserialize)]
struct VpnSwitchEpReq {
    iface: String,
    peer_pubkey: String,
    endpoint: String,
    persist: Option<bool>,
}

#[derive(Deserialize)]
struct OnionStartReq {
    exit_nodes: Option<String>,
    strict_nodes: Option<bool>,
}

#[derive(Deserialize)]
struct OnionExitReq {
    exit_nodes: String,
    strict_nodes: Option<bool>,
}

#[derive(Deserialize)]
struct OnionFetchReq {
    url: String,
}

async fn api_vpn_switch_endpoint(State(st): State<Arc<SharedState>>, Json(r): Json<VpnSwitchEpReq>) -> Json<serde_json::Value> {
    let vpn = st.vpn.clone();
    let res = tokio::task::spawn_blocking(move || {
        vpn.switch_endpoint(&r.iface, &r.peer_pubkey, &r.endpoint, r.persist.unwrap_or(true))
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "output": msg, "status": st.vpn.status() })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e, "status": st.vpn.status() })),
    }
}

async fn api_onion_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.status())
        .await
        .unwrap_or_else(|_| st.onion.status());
    Json(serde_json::to_value(res).unwrap_or_default())
}

async fn api_onion_start(State(st): State<Arc<SharedState>>, Json(r): Json<OnionStartReq>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || {
        onion.start(r.exit_nodes.as_deref(), r.strict_nodes)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(st_val) => Json(serde_json::to_value(st_val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_stop(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.stop())
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(st_val) => Json(serde_json::to_value(st_val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_exit(State(st): State<Arc<SharedState>>, Json(r): Json<OnionExitReq>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || {
        onion.set_exit(&r.exit_nodes, r.strict_nodes.unwrap_or(true))
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(st_val) => Json(serde_json::to_value(st_val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_newnym(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.new_identity())
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_exit_ip(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.check_exit_ip())
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(val) => Json(serde_json::json!({ "ok": true, "tor_check": val })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_fetch(State(st): State<Arc<SharedState>>, Json(r): Json<OnionFetchReq>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.fetch_onion(&r.url))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(val) => Json(serde_json::to_value(val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize)]
struct OnionRelaySearchReq {
    country: Option<String>,
    query: Option<String>,
    min_mbps: Option<f64>,
    limit: Option<usize>,
    via_tor: Option<bool>,
}

async fn api_onion_relays(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<OnionRelaySearchReq>,
) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let country = r.country.unwrap_or_default();
    let query = r.query.unwrap_or_default();
    let min_mbps = r.min_mbps.unwrap_or(0.0).max(0.0);
    let limit = r.limit.unwrap_or(30);
    let via_tor = r.via_tor.unwrap_or(false);

    let res = tokio::task::spawn_blocking(move || {
        onion.search_exit_relays(&country, &query, min_mbps, limit, via_tor)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));

    match res {
        Ok((source, relays)) => Json(serde_json::json!({
            "ok": true,
            "source": source,
            "count": relays.len(),
            "relays": relays
        })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize)]
struct OnionHsEnableReq {
    require_auth: Option<bool>,
    rotate_key: Option<bool>,
}

#[derive(Deserialize)]
struct IntelFlowReq {
    flow_id: u64,
    proto: Option<String>,
    src: Option<String>,
    dst: Option<String>,
    hex_fallback: Option<String>,
}

#[derive(Deserialize)]
struct StegoUploadReq {
    b64_data: String,
}

#[derive(Deserialize)]
struct MirageStartReq {
    bind_addr: Option<String>,
    persona: Option<String>,
    tarpit_ms: Option<u64>,
    use_llm: Option<bool>,
}

async fn api_onion_hs_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.hidden_service_status())
        .await
        .unwrap_or_else(|_| st.onion.hidden_service_status());
    Json(serde_json::to_value(res).unwrap_or_default())
}

async fn api_onion_hs_enable(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<OnionHsEnableReq>,
) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let req_auth = r.require_auth.unwrap_or(true);
    let rotate = r.rotate_key.unwrap_or(false);
    let res = tokio::task::spawn_blocking(move || onion.enable_hidden_service(req_auth, rotate))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(val) => Json(serde_json::to_value(val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_hs_disable(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let res = tokio::task::spawn_blocking(move || onion.disable_hidden_service())
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(val) => Json(serde_json::to_value(val).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_intel_flow(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<IntelFlowReq>,
) -> Json<serde_json::Value> {
    let found = if r.flow_id > 0 {
        st.spiderweb.lock().unwrap().flow_payload_by_id(r.flow_id)
    } else {
        None
    };

    let (proto, src, dst, payload) = match found {
        Some(t) => t,
        None => {
            let bytes = r
                .hex_fallback
                .as_deref()
                .map(decode_hex_loose)
                .unwrap_or_default();
            (
                r.proto.unwrap_or_else(|| "TCP".into()),
                r.src.unwrap_or_default(),
                r.dst.unwrap_or_default(),
                bytes,
            )
        }
    };

    let report = crate::ja4_stego::analyze_flow(r.flow_id, &proto, &src, &dst, &payload);
    Json(serde_json::to_value(report).unwrap_or_default())
}

async fn api_intel_stego_scan(Json(r): Json<StegoUploadReq>) -> Json<serde_json::Value> {
    let raw = b64_decode_simple(&r.b64_data);
    let rep = crate::ja4_stego::scan_stego_bytes(&raw);
    Json(serde_json::json!({ "ok": true, "stego": rep }))
}

async fn api_mirage_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.mirage.status()).unwrap_or_default())
}

async fn api_mirage_start(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<MirageStartReq>,
) -> Json<serde_json::Value> {
    match st
        .mirage
        .start(
            r.bind_addr.unwrap_or_else(|| "0.0.0.0:2222".into()),
            r.persona.unwrap_or_else(|| "http_env".into()),
            r.tarpit_ms.unwrap_or(250),
            r.use_llm.unwrap_or(true),
            st.http.clone(),
            st.llm_url.clone(),
        )
        .await
    {
        Ok(s) => Json(serde_json::to_value(s).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_mirage_stop(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.mirage.stop()).unwrap_or_default())
}

async fn api_mirage_clear(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.mirage.clear_hits();
    Json(serde_json::to_value(st.mirage.status()).unwrap_or_default())
}

fn decode_hex_loose(s: &str) -> Vec<u8> {
    let hex: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.chunks_exact(2) {
        if let Ok(text) = std::str::from_utf8(pair) {
            if let Ok(v) = u8::from_str_radix(text, 16) {
                out.push(v);
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct AgentSignalReq {
    pid: u32,
    freeze: bool,
}

#[derive(Deserialize)]
struct LanAcrReq {
    decoy_ip: Option<String>,
}

#[derive(Deserialize)]
struct PhishReq {
    url: String,
    via_tor: Option<bool>,
    use_llm: Option<bool>,
}

#[derive(Deserialize)]
struct VocalReq {
    wav_b64: Option<String>,
    transcript: Option<String>,
    use_llm: Option<bool>,
}

async fn api_sentinel_agents(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let flows = st.spiderweb.lock().unwrap().recent_flow_samples();
    let sent = st.sentinel.clone();
    let rep = tokio::task::spawn_blocking(move || sent.scan_agents(&flows))
        .await
        .unwrap_or_else(|_| st.sentinel.scan_agents(&[]));
    Json(serde_json::to_value(rep).unwrap_or_default())
}

async fn api_sentinel_agent_signal(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<AgentSignalReq>,
) -> Json<serde_json::Value> {
    match st.sentinel.signal_agent_pid(r.pid, r.freeze) {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_sentinel_acr(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<LanAcrReq>,
) -> Json<serde_json::Value> {
    let flows = st.spiderweb.lock().unwrap().recent_flow_samples();
    let decoy = r.decoy_ip.unwrap_or_else(|| "127.0.0.1".into());
    let sent = st.sentinel.clone();
    let rep = tokio::task::spawn_blocking(move || sent.scan_lan_acr(&flows, &decoy))
        .await
        .unwrap_or_else(|_| st.sentinel.scan_lan_acr(&[], "127.0.0.1"));
    Json(serde_json::to_value(rep).unwrap_or_default())
}

async fn api_sentinel_phish(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<PhishReq>,
) -> Json<serde_json::Value> {
    let sent = st.sentinel.clone();
    let url = r.url.clone();
    let via_tor = r.via_tor.unwrap_or(true);
    let mut ev = match tokio::task::spawn_blocking(move || sent.detonate_link(&url, via_tor))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")))
    {
        Ok(v) => v,
        Err(e) => return Json(serde_json::json!({ "ok": false, "error": e })),
    };

    if r.use_llm.unwrap_or(true) {
        let prompt = format!(
            "URL: {}\nHost: {} (entropy={})\nStatus: {} | Redirects: {:?}\nTitle: {}\nPasswordField={} Forms={} ExternalAction={} ObfJS={:?}\nFlags: {:?}\nHTML snippet:\n{}",
            ev.url, ev.host, ev.domain_entropy, ev.status_line, ev.redirect_chain,
            ev.title, ev.has_password_field, ev.form_count, ev.external_form_action,
            ev.obfuscated_js_hits, ev.heuristic_flags, ev.html_snippet
        );
        let body = serde_json::json!({
            "model": "local",
            "temperature": 0.1,
            "max_tokens": 130,
            "messages": [
                { "role": "system", "content": "You are PhishLens, a zero-hour phishing analyst. Reply in 3 concise bullets: Verdict (SAFE/SUSPICIOUS/PHISHING), Key Evidence, and Recommended Action." },
                { "role": "user", "content": prompt }
            ]
        });
        let llm_ep = format!("{}/v1/chat/completions", st.llm_url.trim_end_matches('/'));
        if let Ok(resp) = st
            .http
            .post(llm_ep)
            .timeout(std::time::Duration::from_secs(5))
            .json(&body)
            .send()
            .await
        {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(txt) = v["choices"][0]["message"]["content"].as_str() {
                    ev.llm_verdict = Some(txt.trim().to_string());
                }
            }
        }
    }

    Json(serde_json::json!({ "ok": true, "evidence": ev }))
}

async fn api_sentinel_vocal(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<VocalReq>,
) -> Json<serde_json::Value> {
    let wav = r.wav_b64.as_deref().map(b64_decode_simple);
    let transcript = r.transcript.unwrap_or_default();
    let sent = st.sentinel.clone();
    let t_clone = transcript.clone();

    let mut rep = tokio::task::spawn_blocking(move || sent.analyze_vocal(wav.as_deref(), &t_clone))
        .await
        .unwrap_or_else(|_| st.sentinel.analyze_vocal(None, ""));

    if r.use_llm.unwrap_or(true) && !transcript.trim().is_empty() {
        let prompt = format!(
            "Audio DSP: analyzed={}, synth_score={}/100, rms_cv={}, zcr_cv={}, hf_ratio={}\nFlags: {:?}\nTranscript:\n{}",
            rep.audio_analyzed, rep.synthetic_voice_score, rep.rms_cv, rep.zcr_cv,
            rep.high_band_ratio, rep.flags, transcript.chars().take(1200).collect::<String>()
        );
        let body = serde_json::json!({
            "model": "local",
            "temperature": 0.1,
            "max_tokens": 130,
            "messages": [
                { "role": "system", "content": "You are VocalPrism, a phone scam & AI voice-clone defender. Reply in 3 short bullets: Risk Level, Manipulation Tactics Detected, and Safe Next Step for the user." },
                { "role": "user", "content": prompt }
            ]
        });
        let llm_ep = format!("{}/v1/chat/completions", st.llm_url.trim_end_matches('/'));
        if let Ok(resp) = st
            .http
            .post(llm_ep)
            .timeout(std::time::Duration::from_secs(5))
            .json(&body)
            .send()
            .await
        {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(txt) = v["choices"][0]["message"]["content"].as_str() {
                    rep.llm_triage = Some(txt.trim().to_string());
                }
            }
        }
    }

    Json(serde_json::to_value(rep).unwrap_or_default())
}

#[derive(Deserialize)]
struct DnsSinkholeStartReq {
    bind_addr: Option<String>,
    decoy_ip: Option<String>,
    upstream_dns: Option<String>,
    extra_domains: Option<Vec<String>>,
}

async fn api_sentinel_dns_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.sentinel.dns_status()).unwrap_or_default())
}

async fn api_sentinel_dns_start(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<DnsSinkholeStartReq>,
) -> Json<serde_json::Value> {
    match st
        .sentinel
        .dns_start(
            r.bind_addr.unwrap_or_else(|| "0.0.0.0:5353".into()),
            r.decoy_ip.unwrap_or_else(|| "auto".into()),
            r.upstream_dns.unwrap_or_else(|| "1.1.1.1:53".into()),
            r.extra_domains.unwrap_or_default(),
        )
        .await
    {
        Ok(status) => Json(serde_json::to_value(status).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_sentinel_dns_stop(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.sentinel.dns_stop()).unwrap_or_default())
}

async fn api_sentinel_dns_clear(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.sentinel.dns_clear()).unwrap_or_default())
}

#[derive(Deserialize)]
struct OnionEvadeReq {
    release_pinned_exit: Option<bool>,
}

async fn api_onion_radar(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let flows = st.spiderweb.lock().unwrap().recent_flow_samples();
    let onion = st.onion.clone();
    let rep = tokio::task::spawn_blocking(move || onion.threat_radar(&flows))
        .await
        .unwrap_or_else(|_| st.onion.threat_radar(&[]));
    Json(serde_json::to_value(rep).unwrap_or_default())
}

async fn api_onion_evade(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<OnionEvadeReq>,
) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let drop_pin = r.release_pinned_exit.unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || onion.evade_now(drop_pin))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_onion_clear_radar(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.onion.clear_radar();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct OnionAutoRotateReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct OnionBrowserReq {
    url: Option<String>,
}

async fn api_onion_auto_rotate(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<OnionAutoRotateReq>,
) -> Json<serde_json::Value> {
    let enabled = st.onion.set_auto_rotate(r.enabled);
    Json(serde_json::json!({ "ok": true, "auto_rotate": enabled }))
}

async fn api_onion_launch_browser(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<OnionBrowserReq>,
) -> Json<serde_json::Value> {
    let onion = st.onion.clone();
    let url = r.url.unwrap_or_else(|| "https://check.torproject.org".into());
    let res = tokio::task::spawn_blocking(move || onion.launch_hardened_browser(&url))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

// ==================== SINGLE-SHOT SESSION AUTH GATE ====================

static AUTH_SESSIONS: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn auth_sessions() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    AUTH_SESSIONS.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()))
}

fn extract_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == "caprun_session" && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn const_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn new_session_token() -> String {
    use std::io::Read as _;
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

async fn auth_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let path = req.uri().path();
    if path == "/login" || path == "/api/auth/login" || path == "/api/auth/logout" {
        return next.run(req).await;
    }

    if let Some(tok) = extract_session_cookie(req.headers()) {
        if auth_sessions().read().unwrap().contains(&tok) {
            return next.run(req).await;
        }
    }

    let wants_html = path == "/"
        || req
            .headers()
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|a| a.contains("text/html"))
            .unwrap_or(false);

    if wants_html {
        axum::response::Redirect::to("/login").into_response()
    } else {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "authentication required" })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct AuthLoginReq {
    username: String,
    password: String,
}

async fn api_auth_login_page() -> axum::response::Html<&'static str> {
    axum::response::Html(CAPRUN_LOGIN_HTML)
}

async fn api_auth_login(Json(r): Json<AuthLoginReq>) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let expected_user = std::env::var("CAPRUN_USER").unwrap_or_else(|_| "admin".to_string());
    let expected_pass = std::env::var("CAPRUN_PASS").unwrap_or_else(|_| "toma".to_string());

    if const_time_eq(r.username.trim(), &expected_user)
        && const_time_eq(&r.password, &expected_pass)
    {
        let tok = new_session_token();
        auth_sessions().write().unwrap().insert(tok.clone());
        let cookie = format!(
            "caprun_session={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200"
        );
        let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
        if let Ok(val) = axum::http::HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(axum::http::header::SET_COOKIE, val);
        }
        resp
    } else {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        (
            axum::http::StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Invalid username or password" })),
        )
            .into_response()
    }
}

async fn api_auth_logout(headers: axum::http::HeaderMap) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    if let Some(tok) = extract_session_cookie(&headers) {
        auth_sessions().write().unwrap().remove(&tok);
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(
        "caprun_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    ) {
        resp.headers_mut().insert(axum::http::header::SET_COOKIE, val);
    }
    resp
}

const CAPRUN_LOGIN_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>caprun // OpsDeck Login</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#050811;color:#e2e8f0;font-family:monospace;padding:16px}
  .box{width:100%;max-width:360px;background:#0b1222;border:1px solid #1e3a5f;border-radius:10px;padding:24px;box-shadow:0 12px 40px rgba(0,0,0,.6)}
  h1{margin:0 0 4px;font-size:16px;color:#38bdf8;letter-spacing:1px}
  .sub{font-size:11px;color:#94a3b8;margin-bottom:18px}
  label{display:block;font-size:11px;color:#cbd5e1;margin:10px 0 4px}
  input{width:100%;background:#050811;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:10px;font-family:monospace;font-size:13px;outline:none}
  input:focus{border-color:#38bdf8}
  button{width:100%;margin-top:16px;background:#0284c7;color:#fff;border:1px solid #38bdf8;border-radius:6px;padding:10px;font-family:monospace;font-size:13px;font-weight:bold;cursor:pointer}
  button:hover{background:#0369a1}
  #err{margin-top:12px;font-size:11px;color:#f87171;min-height:16px}
</style>
</head>
<body>
  <form class="box" id="f">
    <h1>CAPRUN // OPSDECK</h1>
    <div class="sub">10-Tab Telemetry, VPN &amp; Sentinel Control</div>
    <label for="u">Username</label>
    <input id="u" name="username" autocomplete="username" value="admin" required>
    <label for="p">Password</label>
    <input id="p" name="password" type="password" autocomplete="current-password" autofocus required>
    <button type="submit" id="btn">Unlock OpsDeck</button>
    <div id="err"></div>
  </form>
  <script>
    const f=document.getElementById('f'), u=document.getElementById('u'), p=document.getElementById('p'), err=document.getElementById('err'), btn=document.getElementById('btn');
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = 'Verifying...';
      try {
        const r = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: u.value, password: p.value })
        });
        const d = await r.json();
        if (d.ok) {
          window.location.href = '/';
        } else {
          err.textContent = d.error || 'Access denied';
          p.value = '';
          p.focus();
        }
      } catch (ex) {
        err.textContent = 'Connection error: ' + ex.message;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Unlock OpsDeck';
      }
    });
  </script>
</body>
</html>"##;

// ==================== TAB 11: MEGAFLOPPY / APPFORGE API ====================

#[derive(Deserialize)]
struct ForgeMaterializeReq {
    prompt: String,
    force_llm: Option<bool>,
}

#[derive(Deserialize)]
struct ForgePinReq {
    title: String,
    prompt: String,
    html: String,
}

#[derive(Deserialize)]
struct ForgeIdReq {
    id: String,
}

#[derive(Deserialize)]
struct ForgeEmailReq {
    to: String,
    subject: String,
    body: String,
    attach_name: Option<String>,
    attach_b64: Option<String>,
}

#[derive(Deserialize)]
struct ForgeAdbReq {
    action: String,
    number: String,
    text: Option<String>,
}

#[derive(Deserialize)]
struct ForgeDropUploadReq {
    name: String,
    mime: Option<String>,
    b64: String,
}

async fn api_forge_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let forge = st.forge.clone();
    let res = tokio::task::spawn_blocking(move || forge.status())
        .await
        .unwrap_or_else(|_| st.forge.status());
    Json(serde_json::to_value(res).unwrap_or_default())
}

async fn api_forge_materialize(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeMaterializeReq>,
) -> Json<serde_json::Value> {
    match st
        .forge
        .materialize(&r.prompt, r.force_llm.unwrap_or(false), &st.http, &st.llm_url)
        .await
    {
        Ok(cart) => Json(serde_json::json!({ "ok": true, "cartridge": cart })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_pin(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgePinReq>,
) -> Json<serde_json::Value> {
    match st.forge.pin_cartridge(&r.title, &r.prompt, &r.html) {
        Ok(meta) => Json(serde_json::json!({ "ok": true, "meta": meta })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_load(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeIdReq>,
) -> Json<serde_json::Value> {
    match st.forge.load_saved(&r.id) {
        Ok(cart) => Json(serde_json::json!({ "ok": true, "cartridge": cart })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_delete(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeIdReq>,
) -> Json<serde_json::Value> {
    match st.forge.delete_saved(&r.id) {
        Ok(()) => Json(serde_json::json!({ "ok": true })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_smtp_config(
    State(st): State<Arc<SharedState>>,
    Json(cfg): Json<crate::forge::SmtpConfig>,
) -> Json<serde_json::Value> {
    match st.forge.save_smtp(cfg) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "message": "SMTP bridge saved (chmod 0600)." })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_email(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeEmailReq>,
) -> Json<serde_json::Value> {
    let forge = st.forge.clone();
    let res = tokio::task::spawn_blocking(move || {
        forge.send_email(
            &r.to,
            &r.subject,
            &r.body,
            r.attach_name.as_deref(),
            r.attach_b64.as_deref(),
        )
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_adb(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeAdbReq>,
) -> Json<serde_json::Value> {
    let forge = st.forge.clone();
    let res = tokio::task::spawn_blocking(move || {
        forge.adb_phone_action(&r.action, &r.number, r.text.as_deref())
    })
    .await
    .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_drop_upload(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeDropUploadReq>,
) -> Json<serde_json::Value> {
    let raw = b64_decode_simple(&r.b64);
    match st
        .forge
        .add_lan_drop(&r.name, r.mime.as_deref().unwrap_or("application/octet-stream"), raw)
    {
        Ok(item) => Json(serde_json::json!({ "ok": true, "item": item })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_drop_get(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeIdReq>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    match st.forge.get_lan_drop(&r.id) {
        Some(item) => {
            let mut resp = item.bytes.into_response();
            if let Ok(ct) = axum::http::HeaderValue::from_str(&item.mime) {
                resp.headers_mut().insert(axum::http::header::CONTENT_TYPE, ct);
            }
            if let Ok(cd) = axum::http::HeaderValue::from_str(&format!(
                "attachment; filename=\"{}\"",
                item.name
            )) {
                resp.headers_mut()
                    .insert(axum::http::header::CONTENT_DISPOSITION, cd);
            }
            resp
        }
        None => (
            axum::http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Drop not found" })),
        )
            .into_response(),
    }
}

async fn api_forge_drop_clear(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.forge.clear_lan_drops();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct ForgeRtcSignalReq {
    room: String,
    role: String,
    kind: String,
    payload: Option<String>,
}

#[derive(Deserialize)]
struct ForgeRtcPollReq {
    room: String,
}

async fn api_forge_rtc_signal(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeRtcSignalReq>,
) -> Json<serde_json::Value> {
    match st
        .forge
        .rtc_signal(&r.room, &r.role, &r.kind, r.payload.as_deref().unwrap_or(""))
    {
        Ok(room) => Json(serde_json::json!({ "ok": true, "room": room })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_forge_rtc_poll(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<ForgeRtcPollReq>,
) -> Json<serde_json::Value> {
    let room = st.forge.rtc_poll(&r.room);
    Json(serde_json::json!({ "ok": true, "room": room }))
}

async fn api_forge_llm_ensure(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    match st.forge.ensure_llm_ready(&st.llm_url).await {
        Ok(info) => Json(serde_json::json!({ "ok": true, "llm": info })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e, "llm": st.forge.status().llm })),
    }
}

// ==================== TAB 12: SILICONSUITE API ====================

#[derive(Deserialize)]
struct SuiteScrubReq { filename: String, b64: String }
#[derive(Deserialize)]
struct SuiteTextReq { text: String }
#[derive(Deserialize)]
struct SuitePathReq { path: String }
#[derive(Deserialize)]
struct SuiteTrashReq { paths: Vec<String> }
#[derive(Deserialize)]
struct SuitePwReq { password: String, check_hibp: Option<bool> }

async fn api_suite_cleanroom_scrub(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuiteScrubReq>,
) -> Json<serde_json::Value> {
    let suite = st.suite.clone();
    let res = tokio::task::spawn_blocking(move || suite.cleanroom_scrub(&r.filename, &r.b64))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(rep) => Json(serde_json::to_value(rep).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_suite_cleanroom_pii(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuiteTextReq>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "hits": st.suite.cleanroom_scan_text(&r.text) }))
}

async fn api_suite_nettruth_run(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let rep = st.suite.nettruth_audit().await;
    Json(serde_json::to_value(rep).unwrap_or_default())
}

async fn api_suite_nettruth_history(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "history": st.suite.nettruth_history() }))
}

async fn api_suite_pixelsieve_scan(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuitePathReq>,
) -> Json<serde_json::Value> {
    let suite = st.suite.clone();
    let res = tokio::task::spawn_blocking(move || suite.pixelsieve_scan(&r.path))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(rep) => Json(serde_json::to_value(rep).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_suite_pixelsieve_trash(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuiteTrashReq>,
) -> Json<serde_json::Value> {
    match st.suite.pixelsieve_trash(&r.paths) {
        Ok(msg) => Json(serde_json::json!({ "ok": true, "message": msg })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_suite_vault_password(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuitePwReq>,
) -> Json<serde_json::Value> {
    let rep = st.suite.vaultaudit_password(&r.password, r.check_hibp.unwrap_or(false)).await;
    Json(serde_json::to_value(rep).unwrap_or_default())
}

async fn api_suite_vault_secrets(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SuitePathReq>,
) -> Json<serde_json::Value> {
    let suite = st.suite.clone();
    let res = tokio::task::spawn_blocking(move || suite.vaultaudit_scan_secrets(&r.path))
        .await
        .unwrap_or_else(|e| Err(format!("Join error: {e}")));
    match res {
        Ok(rep) => Json(serde_json::to_value(rep).unwrap_or_default()),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

// ==================== TAB 13: SANDBOXOS (UNKERNEL WASM LINUX) ====================

async fn add_coop_coep_headers(mut resp: axum::response::Response) -> axum::response::Response {
    let h = resp.headers_mut();
    if !h.contains_key("Cross-Origin-Opener-Policy") {
        h.insert("Cross-Origin-Opener-Policy", axum::http::HeaderValue::from_static("same-origin"));
    }
    if !h.contains_key("Cross-Origin-Embedder-Policy") {
        h.insert("Cross-Origin-Embedder-Policy", axum::http::HeaderValue::from_static("require-corp"));
    }
    resp
}

async fn api_sandbox_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(st.sandbox.status()).unwrap_or_default())
}

async fn api_sandbox_index(
    State(st): State<Arc<SharedState>>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let range = headers.get(axum::http::header::RANGE).and_then(|v| v.to_str().ok());
    st.sandbox.serve("index.html", range)
}

async fn api_sandbox_asset(
    State(st): State<Arc<SharedState>>,
    axum::extract::Path(path): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let range = headers.get(axum::http::header::RANGE).and_then(|v| v.to_str().ok());
    st.sandbox.serve(&path, range)
}

async fn api_sandbox_root_asset(
    State(st): State<Arc<SharedState>>,
    axum::extract::Path(path): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let range = headers.get(axum::http::header::RANGE).and_then(|v| v.to_str().ok());
    st.sandbox.serve(&format!("assets/{path}"), range)
}

#[derive(Deserialize)]
struct SandboxModeReq { mode: String }

async fn api_sandbox_wisp(
    ws: axum::extract::ws::WebSocketUpgrade,
    State(st): State<Arc<SharedState>>,
) -> axum::response::Response {
    let eng = st.sandbox.clone();
    ws.on_upgrade(move |socket| eng.handle_wisp_socket(socket))
}

async fn api_sandbox_telemetry(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.sandbox.telemetry_snapshot())
}

async fn api_sandbox_mode(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SandboxModeReq>,
) -> Json<serde_json::Value> {
    let mode = st.sandbox.set_mode(&r.mode);
    Json(serde_json::json!({ "ok": true, "mode": mode }))
}

async fn api_sandbox_telemetry_clear(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.sandbox.clear_telemetry();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct SandboxAnalyzeReq {
    #[serde(default)]
    llm_url: String,
}

async fn api_sandbox_analyze(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SandboxAnalyzeReq>,
) -> Json<serde_json::Value> {
    let url = if r.llm_url.trim().is_empty() { None } else { Some(r.llm_url.as_str()) };
    match st.sandbox.analyze_telemetry(url).await {
        Ok(verdict) => Json(serde_json::json!({ "ok": true, "verdict": verdict })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

// ==================== HYBRID HARDENED BROWSER (ZERO-JS TOR + AI TRIAGE) ====================

#[derive(Deserialize)]
struct BrowserViewQuery {
    url: String,
    #[serde(default = "default_tor_route")]
    route: String,
}
fn default_tor_route() -> String { "tor".into() }

async fn api_browser_view(
    State(st): State<Arc<SharedState>>,
    axum::extract::Query(q): axum::extract::Query<BrowserViewQuery>,
) -> axum::response::Response {
    st.browser.fetch_view(&q.url, &q.route).await
}

async fn api_browser_meta(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.browser.meta_snapshot())
}

async fn api_browser_triage(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SandboxAnalyzeReq>,
) -> Json<serde_json::Value> {
    let url = if r.llm_url.trim().is_empty() { None } else { Some(r.llm_url.as_str()) };
    match st.browser.ai_triage(url).await {
        Ok(verdict) => Json(serde_json::json!({ "ok": true, "verdict": verdict })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

// ==================== PILLAR 1: NATIVE RUSTLS HTTPS + LOCAL CA ====================

async fn api_https_ca_status(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    match &st.https_ca {
        Some(b) => Json(serde_json::json!({
            "ok": true,
            "enabled": true,
            "https_port": b.https_port,
            "lan_ip": b.lan_ip,
            "https_url": format!("https://{}:{}", b.lan_ip, b.https_port),
            "ca_url": "/api/https/ca.crt",
            "cert_dir": b.cert_dir.to_string_lossy(),
        })),
        None => Json(serde_json::json!({ "ok": true, "enabled": false })),
    }
}

async fn api_https_ca_crt(State(st): State<Arc<SharedState>>) -> axum::response::Response {
    let Some(b) = &st.https_ca else {
        return axum::response::Response::builder()
            .status(axum::http::StatusCode::NOT_FOUND)
            .body(axum::body::Body::from("Local CA not initialized"))
            .unwrap();
    };
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "application/x-x509-ca-cert")
        .header(axum::http::header::CONTENT_DISPOSITION, "attachment; filename=\"caprun-root-ca.crt\"")
        .body(axum::body::Body::from(b.ca_pem.clone()))
        .unwrap()
}

// ==================== PILLAR 2: PERSISTENT SQLITE WAL VAULT & PCAP INDEX ====================

#[derive(Deserialize, Default)]
struct VaultSearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct VaultRecordReq {
    #[serde(default = "default_analyst")]
    source: String,
    #[serde(default = "default_info")]
    severity: String,
    #[serde(default = "default_note_proto")]
    proto: String,
    #[serde(default)]
    src: String,
    #[serde(default)]
    dest: String,
    #[serde(default)]
    port: u16,
    #[serde(default = "default_note_action")]
    action: String,
    detail: String,
}
fn default_analyst() -> String { "ANALYST".into() }
fn default_info() -> String { "INFO".into() }
fn default_note_proto() -> String { "NOTE".into() }
fn default_note_action() -> String { "LOG".into() }

async fn api_vault_stats(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.store.stats())
}

async fn api_vault_search(
    State(st): State<Arc<SharedState>>,
    axum::extract::Query(q): axum::extract::Query<VaultSearchQuery>,
) -> Json<serde_json::Value> {
    let events = st.store.search(&q.q, &q.source, &q.action, q.limit.unwrap_or(120));
    Json(serde_json::json!({ "ok": true, "count": events.len(), "events": events }))
}

async fn api_vault_verify(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.store.verify_chain())
}

async fn api_vault_pcaps(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    let pcaps = st.store.scan_pcaps();
    Json(serde_json::json!({ "ok": true, "count": pcaps.len(), "pcaps": pcaps }))
}

async fn api_vault_record(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<VaultRecordReq>,
) -> Json<serde_json::Value> {
    st.store.record(&r.source, &r.severity, &r.proto, &r.src, &r.dest, r.port, &r.action, &r.detail);
    Json(serde_json::json!({ "ok": true }))
}

async fn api_vault_export(
    State(st): State<Arc<SharedState>>,
    axum::extract::Query(q): axum::extract::Query<VaultSearchQuery>,
) -> axum::response::Response {
    let bundle = st.store.export_case_bundle(&q.q, &q.source, &q.action);
    let body = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".into());
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            "attachment; filename=\"caprun-forensic-case.json\"",
        )
        .body(axum::body::Body::from(body))
        .unwrap()
}

// ==================== PILLAR 3: JA4 FINGERPRINTING + BEACONING + YARA ENGINE ====================

#[derive(Deserialize, Default)]
struct DetectScanReq {
    #[serde(default)]
    target: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    file_path: String,
}

#[derive(Deserialize)]
struct DetectRuleReq {
    rule: String,
}

async fn api_detect_summary(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.detect.summary())
}

async fn api_detect_scan(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<DetectScanReq>,
) -> Json<serde_json::Value> {
    let (label, bytes) = if !r.file_path.trim().is_empty() {
        let p = r.file_path.trim();
        match std::fs::read(p) {
            Ok(b) => (p.to_string(), b),
            Err(e) => return Json(serde_json::json!({ "ok": false, "error": format!("Cannot read {p}: {e}") })),
        }
    } else {
        let lbl = if r.target.trim().is_empty() { "manual-input".to_string() } else { r.target.trim().to_string() };
        (lbl, r.text.into_bytes())
    };
    let hits = st.detect.scan_bytes("MANUAL", &label, &bytes);
    Json(serde_json::json!({
        "ok": true,
        "target": label,
        "bytes_scanned": bytes.len(),
        "hit_count": hits.len(),
        "hits": hits,
    }))
}

async fn api_detect_add_rule(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<DetectRuleReq>,
) -> Json<serde_json::Value> {
    match st.detect.add_custom_rule(&r.rule) {
        Ok(total) => Json(serde_json::json!({ "ok": true, "rule_count": total })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_detect_clear(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.detect.clear_alerts();
    Json(serde_json::json!({ "ok": true }))
}

// ==================== PILLAR 4: RBAC + SCOPED TOKENS + AUDIT ATTRIBUTION ====================

async fn rbac_middleware(
    State(st): State<Arc<SharedState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();

    let Some(req_rank) = crate::rbac::required_role_rank(&method, &path) else {
        return next.run(req).await;
    };

    let raw_tok = crate::rbac::extract_token_from_headers(req.headers());
    let ident = st.rbac.authenticate(raw_tok.as_deref());
    let enforced = st.rbac.is_enforced();

    if ident.authenticated && ident.rank >= req_rank {
        st.rbac.record_decision(&ident, &method, &path, "ALLOW", "authorized");
        return next.run(req).await;
    }

    if !enforced {
        // Soft-enforce AUDIT mode: log attribution without breaking existing workflows
        let note = format!("audit-mode pass (requires {})", crate::rbac::rank_name(req_rank));
        st.rbac.record_decision(&ident, &method, &path, "AUDIT-PASS", &note);
        return next.run(req).await;
    }

    let (status, decision, reason) = if !ident.authenticated {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            "DENY-401",
            format!("Missing or invalid token (requires {})", crate::rbac::rank_name(req_rank)),
        )
    } else {
        (
            axum::http::StatusCode::FORBIDDEN,
            "DENY-403",
            format!(
                "Role {} insufficient (requires {})",
                ident.role,
                crate::rbac::rank_name(req_rank)
            ),
        )
    };

    st.rbac.record_decision(&ident, &method, &path, decision, &reason);
    let body = serde_json::json!({
        "ok": false,
        "error": reason,
        "required_role": crate::rbac::rank_name(req_rank),
        "your_role": ident.role,
    })
    .to_string();

    axum::response::Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .unwrap()
}

#[derive(Deserialize)]
struct RbacModeReq {
    enforce: bool,
}

#[derive(Deserialize)]
struct RbacMintReq {
    #[serde(default)]
    label: String,
    #[serde(default)]
    operator: String,
    #[serde(default = "default_analyst_role")]
    role: String,
    #[serde(default)]
    ttl_hours: u64,
}
fn default_analyst_role() -> String { "ANALYST".into() }

#[derive(Deserialize)]
struct RbacRevokeReq {
    id: String,
}

async fn api_rbac_whoami(
    State(st): State<Arc<SharedState>>,
    headers: axum::http::HeaderMap,
) -> Json<serde_json::Value> {
    let tok = crate::rbac::extract_token_from_headers(&headers);
    let ident = st.rbac.authenticate(tok.as_deref());
    Json(serde_json::json!({
        "ok": true,
        "enforce": st.rbac.is_enforced(),
        "mode": if st.rbac.is_enforced() { "ENFORCE" } else { "AUDIT" },
        "identity": ident,
    }))
}

async fn api_rbac_status(
    State(st): State<Arc<SharedState>>,
    headers: axum::http::HeaderMap,
) -> Json<serde_json::Value> {
    let tok = crate::rbac::extract_token_from_headers(&headers);
    let ident = st.rbac.authenticate(tok.as_deref());
    Json(st.rbac.status_snapshot(&ident))
}

async fn api_rbac_mode(
    State(st): State<Arc<SharedState>>,
    headers: axum::http::HeaderMap,
    Json(r): Json<RbacModeReq>,
) -> Json<serde_json::Value> {
    let tok = crate::rbac::extract_token_from_headers(&headers);
    let ident = st.rbac.authenticate(tok.as_deref());
    match st.rbac.set_enforce(r.enforce, &ident.operator) {
        Ok(enforced) => Json(serde_json::json!({
            "ok": true,
            "enforce": enforced,
            "mode": if enforced { "ENFORCE" } else { "AUDIT" }
        })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_rbac_mint(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<RbacMintReq>,
) -> Json<serde_json::Value> {
    match st.rbac.mint_token(&r.label, &r.operator, &r.role, r.ttl_hours) {
        Ok((raw_token, rec)) => Json(serde_json::json!({
            "ok": true,
            "token": raw_token,
            "record": {
                "id": rec.id,
                "label": rec.label,
                "operator": rec.operator,
                "role": rec.role,
                "prefix": rec.prefix,
                "expires_ts": rec.expires_ts,
            }
        })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_rbac_revoke(
    State(st): State<Arc<SharedState>>,
    headers: axum::http::HeaderMap,
    Json(r): Json<RbacRevokeReq>,
) -> Json<serde_json::Value> {
    let tok = crate::rbac::extract_token_from_headers(&headers);
    let ident = st.rbac.authenticate(tok.as_deref());
    match st.rbac.revoke_token(&r.id, &ident.operator) {
        Ok(_) => Json(serde_json::json!({ "ok": true })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

// ==================== PILLAR 5: SOAR PLAYBOOKS + STIX 2.1 / IOC FEED SYNC ====================

#[derive(Deserialize, Default)]
struct SoarSyncReq {
    #[serde(default)]
    preset: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    stix_or_text: String,
}

#[derive(Deserialize)]
struct SoarIocReq {
    indicator: String,
    #[serde(default)]
    feed: String,
}

#[derive(Deserialize)]
struct SoarPbToggleReq {
    id: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct SoarPbAddReq {
    name: String,
    trigger_kind: String,
    min_severity: String,
    action: String,
}

#[derive(Deserialize)]
struct SoarWebhookReq {
    url: String,
}

async fn api_soar_summary(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.soar.summary())
}

async fn api_soar_sync(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarSyncReq>,
) -> Json<serde_json::Value> {
    match st.soar.sync_feed(&r.preset, &r.url, &r.stix_or_text).await {
        Ok((feed, added, total)) => Json(serde_json::json!({
            "ok": true, "feed": feed, "added": added, "total": total
        })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_soar_ioc_add(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarIocReq>,
) -> Json<serde_json::Value> {
    match st.soar.add_ioc(&r.indicator, &r.feed) {
        Ok(entry) => Json(serde_json::json!({ "ok": true, "entry": entry })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_soar_ioc_remove(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarIocReq>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": st.soar.remove_ioc(&r.indicator) }))
}

async fn api_soar_pb_toggle(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarPbToggleReq>,
) -> Json<serde_json::Value> {
    match st.soar.toggle_playbook(&r.id, r.enabled) {
        Ok(enabled) => Json(serde_json::json!({ "ok": true, "enabled": enabled })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_soar_pb_add(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarPbAddReq>,
) -> Json<serde_json::Value> {
    match st.soar.add_playbook(&r.name, &r.trigger_kind, &r.min_severity, &r.action) {
        Ok(pb) => Json(serde_json::json!({ "ok": true, "playbook": pb })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_soar_webhook(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<SoarWebhookReq>,
) -> Json<serde_json::Value> {
    match st.soar.set_webhook(&r.url) {
        Ok(u) => Json(serde_json::json!({ "ok": true, "webhook_url": u })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_soar_test(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    st.soar.evaluate_alert(
        "YARA",
        "CRITICAL",
        "SOAR-DRILL",
        "drill.c2.local",
        "Simulated_Critical_Drill",
        "Operator-triggered SOAR containment drill",
    );
    Json(serde_json::json!({ "ok": true, "message": "Executed simulated CRITICAL YARA playbook drill." }))
}

// ==================== PILLAR 6: DISTRIBUTED FLEET CONTROL PLANE ====================

#[derive(Deserialize)]
struct FleetTaskReq {
    node_id: String,
    command: String,
    #[serde(default)]
    arg: String,
}

#[derive(Deserialize)]
struct FleetRemoveReq {
    node_id: String,
}

async fn api_fleet_summary(State(st): State<Arc<SharedState>>) -> Json<serde_json::Value> {
    Json(st.fleet.summary())
}

async fn api_fleet_heartbeat(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<crate::fleet::HeartbeatReq>,
) -> Json<serde_json::Value> {
    let tasks = st.fleet.handle_heartbeat(r);
    Json(serde_json::json!({ "ok": true, "tasks": tasks }))
}

async fn api_fleet_ingest(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<crate::fleet::IngestReq>,
) -> Json<serde_json::Value> {
    let (count, ioc_hits) = st.fleet.handle_ingest(r);
    Json(serde_json::json!({ "ok": true, "ingested": count, "ioc_hits": ioc_hits }))
}

async fn api_fleet_task(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<FleetTaskReq>,
) -> Json<serde_json::Value> {
    match st.fleet.queue_task(&r.node_id, &r.command, &r.arg) {
        Ok(task) => Json(serde_json::json!({ "ok": true, "task": task })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e })),
    }
}

async fn api_fleet_result(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<crate::fleet::TaskResultReq>,
) -> Json<serde_json::Value> {
    st.fleet.handle_task_result(r);
    Json(serde_json::json!({ "ok": true }))
}

async fn api_fleet_remove(
    State(st): State<Arc<SharedState>>,
    Json(r): Json<FleetRemoveReq>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": st.fleet.remove_node(&r.node_id) }))
}
