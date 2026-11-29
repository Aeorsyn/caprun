# caprun — Kernel-Rate Network Telemetry, Privacy & Ephemeral App Suite

`caprun` is a self-hosted Rust network telemetry, active defense, privacy routing, and on-demand micro-app suite built around an **12-tab Web OpsDeck (`:8095`)**. It combines **eBPF/XDP** wire-speed capture and **Vulkan WGSL** GPU compute with **WireGuard**, a **Tor Onion Router + Hardened Browser**, **local AI/STDP detectors**, **Sentinel Shield**, and **AppForge** (zero-byte ephemeral micro-apps).

---

## Core Capabilities & Modules

### 1. Kernel Capture, XDP Enforcement & Autonomous SOC (Tab 1)
* **eBPF / XDP Native Hook (`wlo1`):** Line-rate packet inspection and kernel-level dropping before traffic reaches the Linux stack.
* **Arm XDP Drop & XDP Enforce:** Toggle between passive logging and active enforcement to drop flagged source IPs automatically when threat scores cross threshold.
* **Prism Live Flow Engine & Wire Sniffer:** Real-time flow tracking with byte/packet counters, SNI hostnames, protocol breakdowns, and passive wire sniffing.
* **TLS Keylog Inspector (`SSLKEYLOGFILE`):** Reads NSS TLS session keys to inspect local TLS flows without MITM root certificates.
* **JA4+ & Stego Fingerprinting (`src/ja4.rs`, `src/ja4_stego.rs`):** Computes JA4 client/server fingerprints to identify tools and beacons, paired with GPU LSB steganography payload checks.

### 2. Spiderweb Live Topology Graph
* **Real-Time Host-to-Host Mapping:** Renders active LAN and external endpoints as an interactive force-directed connection graph from live XDP/Prism flows.
* **Traffic Cluster & Beacon Visibility:** Surfaces chatty IoT devices, sudden fan-out scans, unexpected outbound connections, and peer-to-peer edges at a glance.
* **Flow Drill-Down:** Inspect node metadata, protocols, ports, and flow volume directly from the graph to isolate anomalies fast.

### 3. Chrono Timeline & Infinite Scroll Archive
* **Flood-Proof History:** **Infinite Scroll** toggle buffers up to **10,000 deduplicated events** in RAM, loading older batches of 100 rows on scroll so 10-second traffic floods never push hits off-screen.
* **Refind & Freeze Controls:** Substring search across IPs, ports, domains, and tags, plus **Freeze / Resume** to lock the viewport while capture continues.

### 4. GPU Keyspace & Vulkan WGSL Compute (Tab 3)
* **Intel Iris Xe Vulkan Dispatch (`wgsl/`):** Submits parallel WGSL compute shaders to the local GPU for keyspace sweeps, payload analysis, LSB steganography scans, and audio FFT processing.

### 5. Rethunk Onion Router, OnionRadar & Hardened Browser
* **Local Tor SOCKS5 Proxy (`127.0.0.1:9150`):** Tor daemon control, live exit relay directory, circuit rotation (`SIGNAL NEWNYM`), and local `.onion` hidden service hosting.
* **OnionRadar Leak Monitor:** Watches live traffic for DNS leaks, non-proxied UDP/STUN leaks, and probes; includes **Auto-Rotate** (`SIGNAL NEWNYM`, max once per 30s) on high-severity alerts (`>= 55`).
* **1-Click Hardened Browser Launcher:** Spawns an isolated Chromium or Firefox profile locked to `socks5h://127.0.0.1:9150` with WebRTC non-proxied UDP and QUIC disabled for leak-hardened `.onion` and anonymous browsing.

### 6. WireGuard VPN & Mirage Defense
* **WireGuard Tunnel Manager:** Import `.conf` profiles, generate mobile QR codes, toggle tunnels, and monitor peer handshakes and transfer stats.
* **Host Kill Switch:** Blocks non-tunnel outbound traffic via firewall rules if the WireGuard tunnel drops.
* **Compact Draggable VPN/Tor Pill:** Floating pill capped at `240px` with a `⋮⋮` drag grip (saved in `localStorage`) so it never blocks toolbar controls.
* **Mirage Decoy Listener:** Arms local decoy ports to catch unauthorized LAN scans and fingerprint probing hosts.

### 7. AI Detectors & Sentinel Shield (`src/sentinel.rs`)
* **Cortex STDP Anomaly Detector:** Spiking-neural-style temporal anomaly scoring over packet cadence, inter-arrival timing, and flow entropy.
* **Local LLM SOC Triage:** Sends high-anomaly flow summaries and STDP spikes to local `llama-server` (`:8080`) or Ollama (`:11434`) for automated threat verdicts and XDP actions.
* **PhishLens:** Evaluates suspicious URLs and message text for credential-harvesting patterns via heuristics and local LLM triage.
* **VocalPrism (Voice-Clone Detector):** Analyzes mic clips or uploaded audio via GPU FFT spectral analysis to flag synthetic/cloned voice harmonics.
* **AgentGate Process Firewall:** Lists local AI/agent processes with 1-click suspend (`SIGSTOP`) or resume (`SIGCONT`).
* **LAN ACR Mirage & UDP DNS Sinkhole:** Scans for Smart TV/IoT Automatic Content Recognition beacons and runs a local UDP DNS sinkhole to block trackers LAN-wide.

### 8. Tab 11: AppForge — Zero-Byte On-Demand Micro-Apps (`src/forge.rs`)
Docked beside Tab 10 in the tab bar, **AppForge** materializes single-purpose micro-apps in RAM and wipes them back to 0 bytes on eject:
* **Predictive Intent Bar & Instant Seed Cartridges (`< 50ms`):** Auto-detects intent or pasted emails/phones/JSON to launch **Ephemeral Email** (`curl smtps://` + MIME attachments or `mailto:`), **Dialer & SMS** (`tel:`/`sms:` + optional `adb`), **LAN File Drop** (16 MB RAM-only), **LAN Voice Call** (WebRTC P2P `iceServers: []`, zero cloud), and **JSON Workbench**.
* **Automated `LlmSupervisor`:** Probes `llama-server` (`:8080`), falls back to Ollama (`:11434`), or auto-discovers `llama-server` + a local `.gguf` (`>= 50 MB`) and streams responses via SSE (`stream: true`, `enable_thinking: false`, 300s ceiling, zero-idle socket pooling, 1-shot auto-retry) to synthesize compact offline HTML5/Canvas/JS micro-apps inside a sandboxed `<iframe>` with an explicit `postMessage` bridge whitelist.
* **Pin / Export / Eject:** Pin cartridges to `~/.config/caprun/floppy/`, export standalone `.html`, or eject to wipe RAM.

### 9. Tab 12: SiliconSuite — Everyday Privacy, Network & Storage Tools (`src/silicon_suite.rs`)
Docked beside `11. AppForge`, **SiliconSuite** bundles four zero-cloud, native-Rust utilities:
* **CleanRoom (Metadata & PII Scrubber + Interactive Redactor):** Strips hidden JPEG (`APP1`–`APP15`/`COM`), PNG (`tEXt`/`iTXt`/`eXIf`/`tIME`), and PDF (`/Author`, `/Producer`, XMP) metadata in RAM with before/after SHA-256 hashes, scans text/files for emails, SSNs, phones, and Luhn credit cards, and includes a mouse/touch `<canvas>` redactor to permanently black-out or mosaic-pixelate faces and text before downloading.
* **NetTruth (ISP Bufferbloat, Throttling & DNS Auditor):** Grades unloaded vs. loaded TCP latency (`A+`–`F`), measures throughput, checks for ISP DNS NXDOMAIN hijacking, and compares bare-ISP vs. WireGuard VPN runs to expose content throttling.
* **PixelSieve (Offline Exact & Near-Duplicate Reclaimer):** Walks local directories at native Rust speed using SHA-256 exact hashing and perceptual image clustering to reclaim disk space with safe move-to-Trash cleanup.
* **VaultAudit (Password Stress-Tester & Local Secret Scanner):** Estimates GPU-rig crack times offline (with optional zero-knowledge 5-char SHA-1 HIBP k-anonymity lookup) and sweeps local folders for exposed AWS keys, GitHub tokens, PEM private keys, and `.env` secrets.

### 10. LAN Session Auth, Hover Previews & Embedded PTY
* **Single-Shot LAN Login Gate (`0.0.0.0:8095`):** Cookie-backed `HttpOnly; SameSite=Lax` auth (256-bit token, 12h TTL, 400 ms backoff) protecting all 12 tabs and `/api/*`. Defaults: `admin` / `toma` (override via `CAPRUN_USER` / `CAPRUN_PASS`).
* **Pre-Click Hover Previews (`#caprunTip`):** Hover any tab, toggle, or action button across all 12 tabs for a brief description before clicking.
* **Embedded PTY Terminal:** Interactive local shell inside OpsDeck.

---

## Quick Start (Ubuntu 24.04 / Linux)

```bash
cd ~/caprun
cargo build --release
sudo setcap cap_bpf,cap_net_admin,cap_net_raw,cap_perfmon,cap_sys_resource,cap_net_bind_service=eip ./target/release/caprun
touch /tmp/sslkeys.log
SSLKEYLOGFILE=/tmp/sslkeys.log nohup ./target/release/caprun opsdeck --iface wlo1 > /tmp/caprun_opsdeck.log 2>&1 &
```

* **Local:** `http://localhost:8095` | **LAN / Phone:** `http://<YOUR_LAN_IP>:8095`
* **Env Overrides:** `CAPRUN_USER`, `CAPRUN_PASS`, `CAPRUN_MODEL`, `CAPRUN_LLAMA_BIN`, `SSLKEYLOGFILE`

---

## Key API Endpoints

| Subsystem | Endpoints |
|---|---|
| **Auth** | `GET /login`, `POST /api/auth/login`, `POST /api/auth/logout` |
| **AppForge (Core)** | `GET /api/forge/status`, `POST /api/forge/materialize`, `POST /api/forge/llm/ensure`, `POST /api/forge/pin`, `POST /api/forge/load`, `POST /api/forge/delete` |
| **AppForge (Bridges)** | `POST /api/forge/smtp_config`, `POST /api/forge/email`, `POST /api/forge/adb`, `POST /api/forge/drop/*`, `POST /api/forge/rtc/signal`, `POST /api/forge/rtc/poll` |
| **Telemetry & Intel** | `GET /api/tls/status`, `GET /api/prism/status`, `POST /api/intel/flow` |
| **VPN & Mirage** | `GET /api/vpn/status`, `GET /api/mirage/status` |
| **Onion & Radar** | `GET /api/onion/status`, `GET /api/onion/service/status`, `GET /api/onion/radar` |
| **Sentinel Shield** | `GET /api/sentinel/agents`, `POST /api/sentinel/acr`, `GET /api/sentinel/dns/status`, `POST /api/sentinel/dns/clear` |
| **SiliconSuite (Tab 12)** | `POST /api/suite/cleanroom/scrub`, `POST /api/suite/cleanroom/pii`, `POST /api/suite/nettruth/run`, `GET /api/suite/nettruth/history`, `POST /api/suite/pixelsieve/scan`, `POST /api/suite/pixelsieve/trash`, `POST /api/suite/vault/password`, `POST /api/suite/vault/secrets` |
