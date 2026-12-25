use crate::bot::{run_bot_probe, BlockIdMap, BotReport};
use crate::config::{HostingProvider, ProviderMode};
use crate::dns::{resolve_host_addrs, resolve_mc_srv};
use crate::hardware::{detect_hardware, HardwareProfile};
use crate::json::{json_escape, parse_json, JsonValue};
use crate::ripe::{expand_ipv4_cidr, fetch_ripe_announced_prefixes, normalize_asn};
use crate::slp::ping_slp;
use crate::{format_results_csv, format_results_json, FoundServer, ScanTarget};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_HTTP_BODY: usize = 1024 * 1024;

#[derive(Clone)]
struct SharedState {
    catalog: Vec<HostingProvider>,
    hardware: HardwareProfile,
    running: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    phase: Arc<Mutex<String>>,
    scanned: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    bot_done: Arc<AtomicUsize>,
    bot_total: Arc<AtomicUsize>,
    results: Arc<Mutex<Vec<FoundServer>>>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl SharedState {
    fn log(&self, msg: impl Into<String>) {
        if let Ok(mut logs) = self.logs.lock() {
            logs.push_back(msg.into());
            while logs.len() > 200 {
                logs.pop_front();
            }
        }
    }

    fn snapshot_json(&self) -> String {
        let running = self.running.load(Ordering::Relaxed);
        let phase = self.phase.lock().map(|g| g.clone()).unwrap_or_default();
        let scanned = self.scanned.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed);
        let bot_done = self.bot_done.load(Ordering::Relaxed);
        let bot_total = self.bot_total.load(Ordering::Relaxed);
        let results_json = self
            .results
            .lock()
            .map(|r| format_results_json(&r))
            .unwrap_or_else(|_| "[]".to_string());
        let logs_json = self
            .logs
            .lock()
            .map(|l| {
                let items: Vec<String> = l.iter().map(|s| json_escape(s)).collect();
                format!("[{}]", items.join(","))
            })
            .unwrap_or_else(|_| "[]".to_string());
        format!(
            "{{\"running\":{running},\"phase\":{},\"scanned\":{scanned},\"total\":{total},\"bot_done\":{bot_done},\"bot_total\":{bot_total},\"results\":{results_json},\"logs\":{logs_json}}}",
            json_escape(&phase)
        )
    }

    fn config_json(&self) -> String {
        let mut provs = Vec::with_capacity(self.catalog.len());
        for p in &self.catalog {
            let mode = match p.mode {
                ProviderMode::DirectAsn => "direct_asn",
                ProviderMode::ManualCidr => "manual_cidr",
                ProviderMode::SharedUpstream => "shared_upstream",
                ProviderMode::ProxyHostname => "proxy_hostname",
            };
            let asns: Vec<String> = p.asns.iter().map(|s| json_escape(s)).collect();
            let cidrs: Vec<String> = p.cidrs.iter().map(|s| json_escape(s)).collect();
            let sfxs: Vec<String> = p.suffixes.iter().map(|s| json_escape(s)).collect();
            provs.push(format!(
                "{{\"id\":{},\"name\":{},\"mode\":{},\"asns\":[{}],\"cidrs\":[{}],\"suffixes\":[{}],\"note\":{}}}",
                json_escape(&p.id),
                json_escape(&p.name),
                json_escape(mode),
                asns.join(","),
                cidrs.join(","),
                sfxs.join(","),
                json_escape(&p.note)
            ));
        }
        let hw = &self.hardware;
        let prism_path = hw
            .prism_path
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        format!(
            "{{\"hardware\":{{\"cpu_threads\":{},\"total_ram_gb\":{:.2},\"avail_ram_gb\":{:.2},\"bandwidth_mbps\":{},\"recommended_ping_workers\":{},\"recommended_bots\":{},\"max_bots\":{},\"prism_detected\":{},\"prism_path\":{}}},\"providers\":[{}]}}",
            hw.cpu_threads,
            hw.total_ram_gb,
            hw.avail_ram_gb,
            hw.bandwidth_mbps,
            hw.recommended_ping_workers,
            hw.recommended_bots,
            hw.max_bots,
            hw.prism_detected,
            prism_path,
            provs.join(",")
        )
    }
}

pub fn serve_ui(
    port: u16,
    open_browser: bool,
    catalog: Vec<HostingProvider>,
    bandwidth_mbps: u64,
) -> Result<(), String> {
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind UI server on {bind_addr}: {e}"))?;
    let url = format!("http://127.0.0.1:{port}");
    let hardware = detect_hardware(bandwidth_mbps);

    println!("[ui] MC Host Scanner UI running at {url} (localhost only)");
    println!(
        "[hw] CPU: {} threads | RAM: {:.1}/{:.1} GB free | Link: {} Mbps | Bots: rec={} max={}",
        hardware.cpu_threads,
        hardware.avail_ram_gb,
        hardware.total_ram_gb,
        hardware.bandwidth_mbps,
        hardware.recommended_bots,
        hardware.max_bots
    );
    if hardware.prism_detected {
        println!(
            "[hw] Prism Launcher detected ({}) — tokens are NOT read automatically; online-mode servers are flagged cleanly.",
            hardware.prism_path.as_deref().unwrap_or("")
        );
    }

    if open_browser {
        open_url_windows(&url);
    }

    let state = SharedState {
        catalog,
        hardware,
        running: Arc::new(AtomicBool::new(false)),
        cancel_flag: Arc::new(AtomicBool::new(false)),
        phase: Arc::new(Mutex::new("idle".to_string())),
        scanned: Arc::new(AtomicUsize::new(0)),
        total: Arc::new(AtomicUsize::new(0)),
        bot_done: Arc::new(AtomicUsize::new(0)),
        bot_total: Arc::new(AtomicUsize::new(0)),
        results: Arc::new(Mutex::new(Vec::new())),
        logs: Arc::new(Mutex::new(VecDeque::new())),
    };

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let st = state.clone();
        thread::spawn(move || {
            let _ = handle_client(stream, st);
        });
    }
    Ok(())
}

fn open_url_windows(url: &str) {
    #[cfg(windows)]
    {
        let _ = Command::new("cmd").args(["/c", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

fn handle_client(mut stream: TcpStream, state: SharedState) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 65536 {
            return send_response(&mut stream, 431, "text/plain; charset=utf-8", b"headers too large");
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_len > MAX_HTTP_BODY {
        return send_response(&mut stream, 413, "text/plain; charset=utf-8", b"body too large");
    }

    let body_start = header_end + 4;
    while buf.len().saturating_sub(body_start) < content_len {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_bytes = if buf.len() >= body_start + content_len {
        &buf[body_start..body_start + content_len]
    } else {
        &[]
    };
    let body_str = String::from_utf8_lossy(body_bytes);

    match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(&mut stream, 200, "text/html; charset=utf-8", INDEX_HTML.as_bytes())
        }
        ("GET", "/api/config") => {
            let json = state.config_json();
            send_response(&mut stream, 200, "application/json; charset=utf-8", json.as_bytes())
        }
        ("GET", "/api/status") => {
            let json = state.snapshot_json();
            send_response(&mut stream, 200, "application/json; charset=utf-8", json.as_bytes())
        }
        ("GET", "/api/export/json") => {
            let out = state
                .results
                .lock()
                .map(|r| format_results_json(&r))
                .unwrap_or_else(|_| "[]".to_string());
            send_response_download(&mut stream, "application/json; charset=utf-8", "mc_scan_results.json", out.as_bytes())
        }
        ("GET", "/api/export/csv") => {
            let out = state
                .results
                .lock()
                .map(|r| format_results_csv(&r))
                .unwrap_or_default();
            send_response_download(&mut stream, "text/csv; charset=utf-8", "mc_scan_results.csv", out.as_bytes())
        }
        ("POST", "/api/stop") => {
            state.cancel_flag.store(true, Ordering::Relaxed);
            state.log("Остановка запрошена пользователем...");
            send_response(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#)
        }
        ("POST", "/api/scan") => {
            if state.running.swap(true, Ordering::SeqCst) {
                return send_response(&mut stream, 409, "application/json; charset=utf-8", br#"{"error":"scan already running"}"#);
            }
            let req = match parse_json(&body_str) {
                Ok(v) => v,
                Err(e) => {
                    state.running.store(false, Ordering::SeqCst);
                    let msg = format!("{{\"error\":{}}}", json_escape(&e));
                    return send_response(&mut stream, 400, "application/json; charset=utf-8", msg.as_bytes());
                }
            };
            state.cancel_flag.store(false, Ordering::Relaxed);
            state.scanned.store(0, Ordering::Relaxed);
            state.total.store(0, Ordering::Relaxed);
            state.bot_done.store(0, Ordering::Relaxed);
            state.bot_total.store(0, Ordering::Relaxed);
            if let Ok(mut r) = state.results.lock() {
                r.clear();
            }
            if let Ok(mut l) = state.logs.lock() {
                l.clear();
            }
            let st = state.clone();
            thread::spawn(move || {
                run_ui_scan_job(st.clone(), req);
                st.running.store(false, Ordering::SeqCst);
                if let Ok(mut ph) = st.phase.lock() {
                    *ph = "done".to_string();
                }
            });
            send_response(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#)
        }
        ("POST", "/api/bot/check") => {
            let Ok(req) = parse_json(&body_str) else {
                return send_response(&mut stream, 400, "application/json; charset=utf-8", br#"{"error":"invalid json"}"#);
            };
            let Some(address) = req.get("address").and_then(JsonValue::as_str) else {
                return send_response(&mut stream, 400, "application/json; charset=utf-8", br#"{"error":"missing address"}"#);
            };
            let addr_owned = address.to_string();
            let bot_secs = req
                .get("bot_seconds")
                .and_then(JsonValue::as_u64)
                .unwrap_or(5)
                .clamp(2, 15);
            let st = state.clone();
            thread::spawn(move || {
                check_single_server_bot(&st, &addr_owned, bot_secs);
            });
            send_response(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#)
        }
        ("POST", "/api/prism/join") => {
            let Ok(req) = parse_json(&body_str) else {
                return send_response(&mut stream, 400, "application/json; charset=utf-8", br#"{"error":"invalid json"}"#);
            };
            let Some(address) = req.get("address").and_then(JsonValue::as_str) else {
                return send_response(&mut stream, 400, "application/json; charset=utf-8", br#"{"error":"missing address"}"#);
            };
            let protocol = req.get("protocol").and_then(JsonValue::as_i64).unwrap_or(0);
            match write_prism_switch_files(address, protocol) {
                Ok(dir) => {
                    state.log(format!(
                        "[prism] Отправлено в 26.2 Fabric: {address} (protocol={protocol}) -> {dir}"
                    ));
                    send_response(&mut stream, 200, "application/json; charset=utf-8", br#"{"ok":true}"#)
                }
                Err(e) => {
                    state.log(format!("[prism] Ошибка: {e}"));
                    let msg = format!("{{\"error\":{}}}", json_escape(&e));
                    send_response(&mut stream, 500, "application/json; charset=utf-8", msg.as_bytes())
                }
            }
        }
        ("POST", "/api/prism/queue") => {
            let count = {
                let Ok(list) = state.results.lock() else {
                    return send_response(&mut stream, 500, "application/json; charset=utf-8", br#"{"error":"lock"}"#);
                };
                match write_prism_queue(&list) {
                    Ok(n) => n,
                    Err(e) => {
                        let msg = format!("{{\"error\":{}}}", json_escape(&e));
                        return send_response(&mut stream, 500, "application/json; charset=utf-8", msg.as_bytes());
                    }
                }
            };
            state.log(format!(
                "[prism-bot] Добавлено {count} серверов в config/mod-spoofer/queue.txt (проверка внутри MC в фоне с модами)"
            ));
            let resp = format!("{{\"ok\":true,\"queued\":{count}}}");
            send_response(&mut stream, 200, "application/json; charset=utf-8", resp.as_bytes())
        }
        ("GET", "/api/prism/results") => {
            let out = read_prism_bot_results();
            send_response(&mut stream, 200, "application/json; charset=utf-8", out.as_bytes())
        }
        ("POST", "/api/modpack/resolve") => {
            let Ok(req) = parse_json(&body_str) else {
                return send_response(&mut stream, 400, "application/json; charset=utf-8", br#"{"error":"invalid json"}"#);
            };
            let query = req.get("query").and_then(JsonValue::as_str).unwrap_or("");
            let mc_ver = req.get("mc_version").and_then(JsonValue::as_str);
            let host = req.get("host").and_then(JsonValue::as_str);
            match crate::modpack::resolve_modpack(query, mc_ver, host) {
                Ok(prof) => {
                    state.log(format!(
                        "[modpack] {} ({}) -> '{}' [{}], {} модов (loader={})",
                        host.unwrap_or("-"),
                        query,
                        prof.title,
                        prof.source,
                        prof.mod_ids.len(),
                        prof.loader
                    ));
                    let json = prof.to_json();
                    send_response(&mut stream, 200, "application/json; charset=utf-8", json.as_bytes())
                }
                Err(e) => {
                    state.log(format!("[modpack] Не найдено '{}': {e}", query));
                    let msg = format!("{{\"error\":{}}}", json_escape(&e));
                    send_response(&mut stream, 404, "application/json; charset=utf-8", msg.as_bytes())
                }
            }
        }
        _ => send_response(&mut stream, 404, "text/plain; charset=utf-8", b"not found"),
    }
}

fn mod_spoofer_dir() -> Result<std::path::PathBuf, String> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "APPDATA env var not set".to_string())?;
    Ok(std::path::PathBuf::from(appdata)
        .join("PrismLauncher")
        .join("instances")
        .join("26.2 Fabric")
        .join("minecraft")
        .join("config")
        .join("mod-spoofer"))
}

fn write_prism_queue(list: &[FoundServer]) -> Result<usize, String> {
    let dir = mod_spoofer_dir()?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let mut lines = Vec::with_capacity(list.len());
    for s in list {
        let host = if !s.hostname.is_empty() {
            &s.hostname
        } else {
            &s.address
        };
        if (4..=1000).contains(&s.protocol) {
            lines.push(format!("{host}|{}", s.protocol));
        } else {
            lines.push(host.to_string());
        }
    }
    let path = dir.join("queue.txt");
    let body = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    std::fs::write(&path, body)
        .map_err(|e| format!("failed to write queue.txt: {e}"))?;
    Ok(lines.len())
}

fn read_prism_bot_results() -> String {
    let Ok(dir) = mod_spoofer_dir() else {
        return "[]".to_string();
    };
    let path = dir.join("bot_results.jsonl");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return "[]".to_string();
    };
    let items: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{') && l.ends_with('}'))
        .collect();
    format!("[{}]", items.join(","))
}

fn write_prism_switch_files(address: &str, protocol: i64) -> Result<String, String> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return Err("invalid server address".to_string());
    }
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "APPDATA env var not set".to_string())?;
    let bridge_dir = std::path::PathBuf::from(appdata)
        .join("PrismLauncher")
        .join("instances")
        .join("26.2 Fabric")
        .join("minecraft")
        .join("config")
        .join("neoforge-bridge");
    std::fs::create_dir_all(&bridge_dir)
        .map_err(|e| format!("failed to create {}: {e}", bridge_dir.display()))?;

    if (4..=1000).contains(&protocol) {
        let ver_path = bridge_dir.join("target_version.txt");
        let content = format!("{trimmed}|{protocol}\n");
        std::fs::write(&ver_path, content)
            .map_err(|e| format!("failed to write target_version.txt: {e}"))?;
        // Give mod-spoofer's tick loop a moment to switch ViaFabricPlus before neoforge-bridge connects.
        thread::sleep(Duration::from_millis(200));
    }
    let next_path = bridge_dir.join("next_server.txt");
    std::fs::write(&next_path, format!("{trimmed}\n"))
        .map_err(|e| format!("failed to write next_server.txt: {e}"))?;
    Ok(bridge_dir.display().to_string())
}

fn check_single_server_bot(state: &SharedState, address: &str, bot_secs: u64) {
    let target = {
        let Ok(list) = state.results.lock() else { return };
        list.iter().find(|r| r.address == address).cloned()
    };
    let Some(entry) = target else { return };
    let Ok(sa) = entry.address.parse::<SocketAddr>() else { return };
    let hs_host = entry
        .hostname
        .split(':')
        .next()
        .unwrap_or(&entry.ip)
        .to_string();
    let bm = BlockIdMap::load_for_protocol(entry.protocol, None);
    state.log(format!("[bot] Проверка {} ({})...", entry.hostname, entry.address));
    let report = run_bot_probe(
        sa,
        &hs_host,
        entry.port,
        entry.protocol,
        "ReconBot",
        Duration::from_secs(4),
        Duration::from_secs(bot_secs),
        bm.as_ref(),
    );
    state.log(format!(
        "[bot] {} -> status={}, players={:?}, life={}, entities={}, verdict={} ({})",
        entry.hostname,
        report.status,
        report.bot_players,
        report.has_life,
        report.entities_total,
        report.grief_verdict,
        report.grief_signals.join(", ")
    ));
    if let Ok(mut list) = state.results.lock() {
        if let Some(row) = list.iter_mut().find(|r| r.address == address) {
            row.bot = Some(report);
        }
    }
}

fn run_ui_scan_job(state: SharedState, req: JsonValue) {
    let set_phase = |s: &str| {
        if let Ok(mut p) = state.phase.lock() {
            *p = s.to_string();
        }
    };
    set_phase("resolving");

    let providers: Vec<String> = req
        .get("providers")
        .and_then(JsonValue::as_array)
        .map(|a| a.iter().filter_map(JsonValue::as_str).map(|s| s.to_string()).collect())
        .unwrap_or_default();
    let custom_cidrs = req.get("cidrs").and_then(JsonValue::as_str).unwrap_or("");
    let custom_asns = req.get("asns").and_then(JsonValue::as_str).unwrap_or("");
    let wordlist = req.get("wordlist").and_then(JsonValue::as_str).unwrap_or("");
    let ports_spec = req.get("ports").and_then(JsonValue::as_str).unwrap_or("25565");
    let ports = crate::parse_ports(ports_spec).unwrap_or_else(|_| vec![25565]);
    let timeout_secs = req.get("timeout").and_then(JsonValue::as_u64).unwrap_or(2).clamp(1, 15);
    let ping_workers = req
        .get("workers")
        .and_then(JsonValue::as_u64)
        .unwrap_or(state.hardware.recommended_ping_workers as u64)
        .clamp(1, 512) as usize;
    let max_ips_per_asn = req
        .get("max_ips_per_asn")
        .and_then(JsonValue::as_u64)
        .unwrap_or(1024)
        .clamp(16, 65536) as usize;
    let max_total_ips = req
        .get("max_total_ips")
        .and_then(JsonValue::as_u64)
        .unwrap_or(4096)
        .clamp(16, 131072) as usize;
    let skip_empty = matches!(req.get("skip_empty"), Some(JsonValue::Bool(true)));
    let with_sample = matches!(req.get("with_sample"), Some(JsonValue::Bool(true)));
    let max_players = req.get("max_players").and_then(JsonValue::as_u64);
    let run_bots = matches!(req.get("run_bots"), Some(JsonValue::Bool(true)));
    let bot_workers = req
        .get("bot_workers")
        .and_then(JsonValue::as_u64)
        .unwrap_or(state.hardware.recommended_bots as u64)
        .clamp(1, state.hardware.max_bots.max(16) as u64) as usize;
    let bot_seconds = req
        .get("bot_seconds")
        .and_then(JsonValue::as_u64)
        .unwrap_or(5)
        .clamp(2, 15);

    let mut targets: Vec<ScanTarget> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut total_ips = 0usize;

    let words: Vec<&str> = wordlist
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    for pid in &providers {
        if state.cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let Some(p) = state.catalog.iter().find(|c| c.id.eq_ignore_ascii_case(pid)) else {
            continue;
        };
        if p.mode == ProviderMode::ProxyHostname {
            if !words.is_empty() {
                for sfx in &p.suffixes {
                    let sfx_clean = sfx.trim_matches('.');
                    for w in &words {
                        let host = if w.contains('.') { w.to_string() } else { format!("{w}.{sfx_clean}") };
                        crate::push_hostname_target(&host, &p.id, &format!("subdomain:{sfx_clean}"), ports[0], false, &mut targets, &mut seen);
                    }
                }
            } else {
                state.log(format!("[note] {} ({}) — добавьте список доменов/слов в поле ниже.", p.name, p.id));
            }
            continue;
        }
        for asn in &p.asns {
            let Ok(norm) = normalize_asn(asn) else { continue };
            state.log(format!("[ripe] {} ({})...", norm, p.id));
            if let Ok(pref) = fetch_ripe_announced_prefixes(&norm, timeout_secs) {
                let mut added_asn = 0usize;
                for cidr in pref.ipv4 {
                    let budget = max_ips_per_asn.saturating_sub(added_asn).min(max_total_ips.saturating_sub(total_ips));
                    if budget == 0 {
                        break;
                    }
                    if let Ok((ips, _)) = expand_ipv4_cidr(&cidr, budget) {
                        added_asn += ips.len();
                        crate::push_ip_targets(&mut targets, &mut seen, ips, &ports, &p.id, &format!("{norm}:{cidr}"), max_total_ips, &mut total_ips);
                    }
                }
            } else {
                state.log(format!("[warn] не удалось получить префиксы RIPEstat для {norm}"));
            }
        }
        for cidr in &p.cidrs {
            let budget = max_total_ips.saturating_sub(total_ips);
            if let Ok((ips, _)) = expand_ipv4_cidr(cidr, budget) {
                crate::push_ip_targets(&mut targets, &mut seen, ips, &ports, &p.id, &format!("cidr:{cidr}"), max_total_ips, &mut total_ips);
            }
        }
    }

    for part in custom_asns.split([',', '\n', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(norm) = normalize_asn(part) {
            state.log(format!("[ripe] {norm} (custom)..."));
            if let Ok(pref) = fetch_ripe_announced_prefixes(&norm, timeout_secs) {
                let mut added_asn = 0usize;
                for cidr in pref.ipv4 {
                    let budget = max_ips_per_asn.saturating_sub(added_asn).min(max_total_ips.saturating_sub(total_ips));
                    if budget == 0 {
                        break;
                    }
                    if let Ok((ips, _)) = expand_ipv4_cidr(&cidr, budget) {
                        added_asn += ips.len();
                        crate::push_ip_targets(&mut targets, &mut seen, ips, &ports, "custom-asn", &format!("{norm}:{cidr}"), max_total_ips, &mut total_ips);
                    }
                }
            }
        }
    }

    for part in custom_cidrs.split([',', '\n', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if part.contains('/') {
            let budget = max_total_ips.saturating_sub(total_ips);
            if let Ok((ips, _)) = expand_ipv4_cidr(part, budget) {
                crate::push_ip_targets(&mut targets, &mut seen, ips, &ports, "custom-cidr", &format!("cidr:{part}"), max_total_ips, &mut total_ips);
            }
        } else {
            crate::push_hostname_target(part, "custom-host", "manual", ports[0], false, &mut targets, &mut seen);
        }
    }

    if providers.is_empty() && !words.is_empty() {
        for w in &words {
            crate::push_hostname_target(w, "wordlist", "manual", ports[0], false, &mut targets, &mut seen);
        }
    }

    let total = targets.len();
    state.total.store(total, Ordering::Relaxed);
    state.log(format!("[plan] {total} целей (ping workers={ping_workers}, bots={run_bots}/{bot_workers})"));
    if total == 0 || state.cancel_flag.load(Ordering::Relaxed) {
        return;
    }

    set_phase("scanning");
    let queue = Mutex::new(VecDeque::from(targets));
    let timeout = Duration::from_secs(timeout_secs);
    let wcount = ping_workers.min(total);
    let bot_queue: Mutex<VecDeque<FoundServer>> = Mutex::new(VecDeque::new());

    thread::scope(|s| {
        for _ in 0..wcount {
            s.spawn(|| loop {
                if state.cancel_flag.load(Ordering::Relaxed) {
                    break;
                }
                let target = {
                    let Ok(mut q) = queue.lock() else { break };
                    match q.pop_front() {
                        Some(t) => t,
                        None => break,
                    }
                };
                let (connect_addr, hs_host, hs_port) = if let Some(sa) = target.connect_addr {
                    (Some(sa), target.handshake_host.clone(), target.handshake_port)
                } else {
                    let mut resolved = None;
                    if target.use_srv {
                        if let Some(srv) = resolve_mc_srv(&target.handshake_host, None, timeout) {
                            if let Ok(addrs) = resolve_host_addrs(&srv.host, srv.port) {
                                resolved = Some((addrs[0], target.handshake_host.clone(), srv.port));
                            }
                        }
                    }
                    if resolved.is_none() {
                        if let Ok(addrs) = resolve_host_addrs(&target.handshake_host, target.handshake_port) {
                            resolved = Some((addrs[0], target.handshake_host.clone(), target.handshake_port));
                        }
                    }
                    match resolved {
                        Some((sa, hh, hp)) => (Some(sa), hh, hp),
                        None => (None, target.handshake_host.clone(), target.handshake_port),
                    }
                };

                if let Some(sa) = connect_addr {
                    if let Ok(slp) = ping_slp(sa, &hs_host, hs_port, timeout) {
                        let pass_empty = !skip_empty || slp.online_players > 0;
                        let pass_sample = !with_sample || !slp.sample_players.is_empty();
                        let pass_max = max_players.map(|m| slp.online_players <= m).unwrap_or(true);
                        if pass_empty && pass_sample && pass_max {
                            let entry = FoundServer {
                                address: sa.to_string(),
                                ip: sa.ip().to_string(),
                                port: sa.port(),
                                hostname: target.display_host.clone(),
                                provider: target.provider.clone(),
                                source: target.source.clone(),
                                online: slp.online_players,
                                max_players: slp.max_players,
                                version: slp.version,
                                protocol: slp.protocol,
                                motd: slp.motd,
                                latency_ms: slp.latency_ms,
                                sample_players: slp.sample_players,
                                bot: None,
                            };
                            if let Ok(mut list) = state.results.lock() {
                                list.push(entry.clone());
                            }
                            if run_bots {
                                if let Ok(mut bq) = bot_queue.lock() {
                                    bq.push_back(entry);
                                }
                            }
                        }
                    }
                }
                state.scanned.fetch_add(1, Ordering::Relaxed);
            });
        }
    });

    let found_count = state.results.lock().map(|r| r.len()).unwrap_or(0);
    state.log(format!("[scan] Найдено серверов: {found_count}"));

    if run_bots && !state.cancel_flag.load(Ordering::Relaxed) {
        let jobs: Vec<FoundServer> = bot_queue
            .into_inner()
            .unwrap_or_default()
            .into_iter()
            .collect();
        if !jobs.is_empty() {
            set_phase("bot_checking");
            state.bot_total.store(jobs.len(), Ordering::Relaxed);
            state.log(format!(
                "[bot] Запуск {} параллельных ботов для {} серверов...",
                bot_workers.min(jobs.len()),
                jobs.len()
            ));
            let jq = Mutex::new(VecDeque::from(jobs));
            let bcount = bot_workers.min(state.bot_total.load(Ordering::Relaxed));
            let jq_ref = &jq;
            let state_ref = &state;
            thread::scope(|s| {
                for worker_idx in 0..bcount {
                    s.spawn(move || {
                        let bot_name = format!("Recon{:03}", worker_idx % 999);
                        loop {
                            if state_ref.cancel_flag.load(Ordering::Relaxed) {
                                break;
                            }
                            let entry = {
                                let Ok(mut q) = jq_ref.lock() else { break };
                                match q.pop_front() {
                                    Some(e) => e,
                                    None => break,
                                }
                            };
                            let Ok(sa) = entry.address.parse::<SocketAddr>() else {
                                state_ref.bot_done.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let hs_host = entry
                                .hostname
                                .split(':')
                                .next()
                                .unwrap_or(&entry.ip)
                                .to_string();
                            let bm = BlockIdMap::load_for_protocol(entry.protocol, None);
                            let report: BotReport = run_bot_probe(
                                sa,
                                &hs_host,
                                entry.port,
                                entry.protocol,
                                &bot_name,
                                Duration::from_secs(4),
                                Duration::from_secs(bot_seconds),
                                bm.as_ref(),
                            );
                            if let Ok(mut list) = state_ref.results.lock() {
                                if let Some(row) = list.iter_mut().find(|r| r.address == entry.address) {
                                    row.bot = Some(report);
                                }
                            }
                            state_ref.bot_done.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            });
            state.log("[bot] Проверка ботами завершена.");
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn send_response(stream: &mut TcpStream, code: u16, content_type: &str, body: &[u8]) -> Result<(), String> {
    let status = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())
}

fn send_response_download(
    stream: &mut TcpStream,
    content_type: &str,
    filename: &str,
    body: &[u8],
) -> Result<(), String> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())
}

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MC Host Scanner & Recon Bots</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: rgba(19, 25, 36, 0.88);
    --panel-2: #161d2b;
    --border: rgba(148, 163, 184, 0.16);
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #6366f1;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --purple: #a78bfa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: Inter, "Segoe UI", system-ui, -apple-system, sans-serif;
    background: radial-gradient(circle at 12% 0%, rgba(56,189,248,.12), transparent 38%),
                radial-gradient(circle at 88% 8%, rgba(99,102,241,.14), transparent 42%), var(--bg);
    color: var(--text);
    min-height: 100vh;
  }
  .wrap { max-width: 1520px; margin: 0 auto; padding: 20px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    gap: 16px; flex-wrap: wrap; margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
  h1 span { color: var(--accent); }
  .hw-bar {
    display: flex; gap: 10px; flex-wrap: wrap; font-size: 12px; color: var(--muted);
  }
  .pill {
    background: var(--panel-2); border: 1px solid var(--border);
    border-radius: 999px; padding: 5px 11px; display: inline-flex; align-items: center; gap: 6px;
  }
  .pill b { color: var(--text); font-weight: 600; }
  .grid { display: grid; grid-template-columns: 360px 1fr; gap: 16px; align-items: start; }
  @media (max-width: 1080px) { .grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 16px; backdrop-filter: blur(10px); box-shadow: 0 12px 30px rgba(0,0,0,.28);
  }
  .section-title { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 14px 0 8px; }
  .section-title:first-child { margin-top: 0; }
  label.field { display: block; font-size: 12px; color: var(--muted); margin-bottom: 8px; }
  input[type=text], input[type=number], textarea, select {
    width: 100%; margin-top: 4px; padding: 8px 10px; border-radius: 8px;
    background: #0f1522; border: 1px solid var(--border); color: var(--text); font-size: 13px;
  }
  textarea { resize: vertical; min-height: 68px; font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .check {
    display: flex; align-items: center; gap: 8px; font-size: 13px; margin: 7px 0; cursor: pointer;
  }
  .check input { accent-color: var(--accent); width: 15px; height: 15px; }
  .prov-box {
    max-height: 210px; overflow-y: auto; border: 1px solid var(--border); border-radius: 10px;
    padding: 8px; background: #0f1522;
  }
  .prov-item { display: flex; align-items: flex-start; gap: 8px; padding: 4px 2px; font-size: 12px; }
  .prov-tag { font-size: 10px; padding: 1px 6px; border-radius: 99px; background: rgba(56,189,248,.14); color: var(--accent); margin-left: auto; }
  .prov-tag.proxy { background: rgba(167,139,250,.15); color: var(--purple); }
  .prov-tag.shared { background: rgba(245,158,11,.15); color: var(--warn); }
  .btns { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
  button {
    border: 0; border-radius: 9px; padding: 9px 14px; font-size: 13px; font-weight: 600;
    cursor: pointer; transition: opacity .15s, transform .08s;
  }
  button:hover { opacity: .92; }
  button:active { transform: translateY(1px); }
  .btn-primary { background: linear-gradient(135deg, var(--accent), var(--accent-2)); color: #06101b; flex: 1; }
  .btn-stop { background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }
  .btn-ghost { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); }
  .btn-xs { padding: 4px 9px; font-size: 11px; border-radius: 7px; }
  .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 14px; }
  @media (max-width: 900px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
  .kpi { background: var(--panel-2); border: 1px solid var(--border); border-radius: 12px; padding: 12px; }
  .kpi .lbl { font-size: 11px; color: var(--muted); }
  .kpi .val { font-size: 22px; font-weight: 700; margin-top: 2px; }
  .prog { height: 7px; background: #0f1522; border-radius: 99px; overflow: hidden; margin-bottom: 12px; border: 1px solid var(--border); }
  .prog > div { height: 100%; background: linear-gradient(90deg, var(--accent), var(--accent-2)); width: 0%; transition: width .25s; }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
  .toolbar input { max-width: 260px; margin-top: 0; }
  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; background: #0f1522; max-height: 540px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 9px 10px; text-align: left; border-bottom: 1px solid rgba(148,163,184,.08); vertical-align: top; }
  th { position: sticky; top: 0; background: #141c2b; color: var(--muted); font-weight: 600; z-index: 2; cursor: pointer; user-select: none; white-space: nowrap; }
  tr:hover td { background: rgba(56,189,248,.05); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; white-space: nowrap; }
  .b-ok { background: rgba(34,197,94,.16); color: #86efac; }
  .b-warn { background: rgba(245,158,11,.18); color: #fcd34d; }
  .b-bad { background: rgba(239,68,68,.20); color: #fca5a5; }
  .b-auth { background: rgba(167,139,250,.18); color: #ddd6fe; }
  .b-muted { background: rgba(148,163,184,.14); color: var(--muted); }
  .mono { font-family: ui-monospace, Consolas, monospace; }
  .logs { margin-top: 12px; background: #0a0f19; border: 1px solid var(--border); border-radius: 10px; padding: 8px 10px; font-family: ui-monospace, Consolas, monospace; font-size: 11px; color: var(--muted); max-height: 120px; overflow-y: auto; white-space: pre-wrap; }
  .bot-box { background: rgba(99,102,241,.08); border: 1px solid rgba(99,102,241,.28); border-radius: 10px; padding: 10px; margin-top: 10px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MC Host <span>Scanner</span> &amp; Recon Bots</h1>
      <div style="font-size:12px;color:var(--muted);margin-top:2px;">Сканирование хостингов (ASN/CIDR/домены), ники без бота (SLP), проверка спавна, мобов и паттернов грифа ботами</div>
    </div>
    <div class="hw-bar" id="hwBar"></div>
  </header>

  <div class="grid">
    <aside class="card">
      <div class="section-title">Хостинги (<span id="provCount">0</span>)</div>
      <div style="display:flex;gap:6px;margin-bottom:6px;">
        <button class="btn-ghost btn-xs" onclick="selectMode('direct_asn', true)">Все Direct ASN</button>
        <button class="btn-ghost btn-xs" onclick="selectMode('all', false)">Сброс</button>
      </div>
      <div class="prov-box" id="provList"></div>

      <div class="section-title">Свои CIDR / ASN / Словарь доменов</div>
      <label class="field">CIDR / IP:port (через запятую или строку)
        <textarea id="cidrs" placeholder="185.206.60.0/24"></textarea>
      </label>
      <label class="field">Свои ASN
        <input id="asns" type="text" placeholder="AS209018, AS212027">
      </label>
      <label class="field">Словарь субдоменов (для Aternos, exaroton, Minehut…)
        <textarea id="wordlist" placeholder="myserver&#10;survival2025&#10;smp"></textarea>
      </label>
      <label class="field">Поиск сборки на Modrinth / CurseForge (для подмены)
        <div style="display:flex;gap:6px;margin-top:4px;">
          <input id="packQuery" type="text" placeholder="All The Horror Mods" style="margin-top:0;">
          <button class="btn-ghost btn-xs" onclick="resolvePackManual()">Найти</button>
        </div>
      </label>

      <div class="section-title">Фильтры и сеть</div>
      <div class="row2">
        <label class="field">Порты<input id="ports" type="text" value="25565"></label>
        <label class="field">Таймаут (сек)<input id="timeout" type="number" value="2" min="1" max="15"></label>
      </div>
      <div class="row2">
        <label class="field">Макс. игроков<input id="maxPlayers" type="number" placeholder="любое" min="0"></label>
        <label class="field">Ping потоки<input id="workers" type="number" value="64" min="1" max="512"></label>
      </div>
      <div class="row2">
        <label class="field">IP лимит / ASN<input id="maxIpsAsn" type="number" value="1024" min="16"></label>
        <label class="field">Всего IP лимит<input id="maxTotalIps" type="number" value="4096" min="16"></label>
      </div>
      <label class="check"><input type="checkbox" id="skipEmpty"> Только серверы с онлайном &gt; 0</label>
      <label class="check"><input type="checkbox" id="withSample"> Только где видны ники (SLP)</label>

      <div class="bot-box">
        <label class="check" style="font-weight:600;color:#e2e8f0;margin-top:0;">
          <input type="checkbox" id="runBots"> Запускать ботов в фоне (авто-чек)
        </label>
        <div style="font-size:11px;color:var(--muted);margin-bottom:8px;">
          Заходят в Play state, собирают таб-лист, проверяют спавн на сущности, block entities и признаки грифа. Online-mode помечается отдельно (токены Prism не читаются).
        </div>
        <div class="row2">
          <label class="field">Ботов одновременно<input id="botWorkers" type="number" value="64" min="1" max="320"></label>
          <label class="field">Время на сервер (с)<input id="botSeconds" type="number" value="5" min="2" max="15"></label>
        </div>
        <input id="botSlider" type="range" min="1" max="256" value="64" style="width:100%;accent-color:var(--accent-2);">
      </div>

      <div class="btns">
        <button class="btn-primary" onclick="startScan()">▶ Начать скан</button>
        <button class="btn-stop" onclick="stopScan()">■ Стоп</button>
      </div>
      <div class="btns" style="margin-top:8px;">
        <button class="btn-ghost" style="flex:1" onclick="queuePrism()">В очередь MC</button>
        <button class="btn-ghost" style="flex:1" onclick="location='/api/export/json'">JSON</button>
        <button class="btn-ghost" style="flex:1" onclick="location='/api/export/csv'">CSV</button>
      </div>
    </aside>

    <main class="card">
      <div class="kpis">
        <div class="kpi"><div class="lbl">Найдено серверов</div><div class="val" id="kFound">0</div></div>
        <div class="kpi"><div class="lbl">Видны ники (SLP)</div><div class="val" id="kSample">0</div></div>
        <div class="kpi"><div class="lbl">Проверено ботом</div><div class="val" id="kBot">0</div></div>
        <div class="kpi"><div class="lbl">С жизнью / мобами</div><div class="val" id="kLife">0</div></div>
        <div class="kpi"><div class="lbl">Подозр. / Гриф</div><div class="val" id="kGrief">0</div></div>
      </div>

      <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--muted);margin-bottom:5px;">
        <span id="phaseLbl">Ожидание</span>
        <span id="progLbl">0 / 0</span>
      </div>
      <div class="prog"><div id="progBar"></div></div>

      <div class="toolbar">
        <input id="searchBox" type="text" placeholder="Поиск по хосту, нику, MOTD, провайдеру…" oninput="renderTable()">
        <select id="griefFilter" style="width:auto;margin-top:0;" onchange="renderTable()">
          <option value="">Любой статус</option>
          <option value="clean">Чистые</option>
          <option value="suspicious">Подозрительные</option>
          <option value="likely_griefed">Вероятный гриф</option>
          <option value="online_mode">Online-mode (лицензия)</option>
          <option value="life">Есть жизнь / сущности</option>
        </select>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th onclick="sortBy('hostname')">Хост / IP</th>
              <th onclick="sortBy('provider')">Провайдер</th>
              <th onclick="sortBy('online')">Онлайн</th>
              <th onclick="sortBy('latency_ms')">Пинг</th>
              <th onclick="sortBy('version')">Версия</th>
              <th>Ники (SLP)</th>
              <th>Ники (Бот)</th>
              <th>Жизнь / Мобы</th>
              <th>Блоки спавна</th>
              <th onclick="sortBy('grief')">Гриф / Статус</th>
              <th>MOTD</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
      <div class="logs" id="logs"></div>
    </main>
  </div>
</div>

<script>
let cfg = null;
let rows = [];
let sortKey = 'online';
let sortDir = -1;

async function init() {
  const res = await fetch('/api/config');
  cfg = await res.json();
  const hw = cfg.hardware;
  const bar = document.getElementById('hwBar');
  const pills = [
    ['CPU', hw.cpu_threads + ' потоков'],
    ['RAM', hw.avail_ram_gb.toFixed(1) + ' / ' + hw.total_ram_gb.toFixed(1) + ' GB'],
    ['Сеть', hw.bandwidth_mbps + ' Мбит/с'],
    ['Боты (рек/макс)', hw.recommended_bots + ' / ' + hw.max_bots],
    ['Prism', hw.prism_detected ? 'найден (токены не читаются)' : 'не найден'],
  ];
  bar.textContent = '';
  for (const [k, v] of pills) {
    const d = document.createElement('span');
    d.className = 'pill';
    d.textContent = k + ': ';
    const b = document.createElement('b');
    b.textContent = v;
    d.appendChild(b);
    bar.appendChild(d);
  }
  document.getElementById('workers').value = hw.recommended_ping_workers;
  const bw = document.getElementById('botWorkers');
  const bs = document.getElementById('botSlider');
  bw.value = hw.recommended_bots;
  bw.max = hw.max_bots;
  bs.value = hw.recommended_bots;
  bs.max = hw.max_bots;
  bs.oninput = () => bw.value = bs.value;
  bw.oninput = () => bs.value = bw.value;

  const list = document.getElementById('provList');
  document.getElementById('provCount').textContent = cfg.providers.length;
  for (const p of cfg.providers) {
    const row = document.createElement('label');
    row.className = 'prov-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = p.id;
    cb.dataset.mode = p.mode;
    cb.checked = (p.mode === 'direct_asn' || p.mode === 'manual_cidr');
    const txt = document.createElement('span');
    txt.textContent = p.name;
    const tag = document.createElement('span');
    tag.className = 'prov-tag ' + (p.mode === 'proxy_hostname' ? 'proxy' : (p.mode === 'shared_upstream' ? 'shared' : ''));
    tag.textContent = p.asns.length ? p.asns[0] : (p.mode === 'proxy_hostname' ? 'proxy' : 'cidr');
    row.appendChild(cb); row.appendChild(txt); row.appendChild(tag);
    list.appendChild(row);
  }
  poll();
  setInterval(poll, 1000);
}

function selectMode(mode, checked) {
  document.querySelectorAll('#provList input[type=checkbox]').forEach(cb => {
    if (mode === 'all') cb.checked = checked;
    else if (cb.dataset.mode === mode || cb.dataset.mode === 'manual_cidr') cb.checked = checked;
  });
}

async function startScan() {
  const providers = Array.from(document.querySelectorAll('#provList input:checked')).map(cb => cb.value);
  const maxP = document.getElementById('maxPlayers').value.trim();
  const payload = {
    providers,
    cidrs: document.getElementById('cidrs').value,
    asns: document.getElementById('asns').value,
    wordlist: document.getElementById('wordlist').value,
    ports: document.getElementById('ports').value,
    timeout: Number(document.getElementById('timeout').value || 2),
    workers: Number(document.getElementById('workers').value || 64),
    max_ips_per_asn: Number(document.getElementById('maxIpsAsn').value || 1024),
    max_total_ips: Number(document.getElementById('maxTotalIps').value || 4096),
    skip_empty: document.getElementById('skipEmpty').checked,
    with_sample: document.getElementById('withSample').checked,
    max_players: maxP === '' ? null : Number(maxP),
    run_bots: document.getElementById('runBots').checked,
    bot_workers: Number(document.getElementById('botWorkers').value || 32),
    bot_seconds: Number(document.getElementById('botSeconds').value || 5),
  };
  await fetch('/api/scan', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  poll();
}

async function stopScan() {
  await fetch('/api/stop', { method: 'POST' });
}

async function runSingleBot(address) {
  const secs = Number(document.getElementById('botSeconds').value || 5);
  await fetch('/api/bot/check', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({address, bot_seconds: secs}) });
}

async function joinInPrism(address, protocol) {
  await fetch('/api/prism/join', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({address, protocol}) });
  poll();
}

async function queuePrism() {
  const res = await fetch('/api/prism/queue', { method: 'POST' });
  const data = await res.json();
  if (data.queued !== undefined) poll();
}

async function resolvePack(host, query, version) {
  await fetch('/api/modpack/resolve', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({host, query, mc_version: version || ''})
  });
  poll();
}

async function resolvePackManual() {
  const q = document.getElementById('packQuery').value.trim();
  if (!q) return;
  await resolvePack('default', q, '');
}

async function poll() {
  const res = await fetch('/api/status');
  const st = await res.json();
  rows = st.results || [];
  try {
    const pr = await fetch('/api/prism/results');
    const pitems = await pr.json();
    const byAddr = new Map();
    for (const it of pitems) byAddr.set((it.address || '').toLowerCase(), it);
    for (const r of rows) {
      const m = byAddr.get((r.hostname || '').toLowerCase()) || byAddr.get((r.address || '').toLowerCase());
      if (m) r.bot = m;
    }
  } catch (e) {}
  const pct = st.phase === 'bot_checking'
    ? (st.bot_total ? Math.round(st.bot_done * 100 / st.bot_total) : 0)
    : (st.total ? Math.round(st.scanned * 100 / st.total) : 0);
  document.getElementById('progBar').style.width = pct + '%';
  document.getElementById('phaseLbl').textContent =
    st.phase === 'resolving' ? 'Получение префиксов / DNS…' :
    st.phase === 'scanning' ? 'Сканирование SLP…' :
    st.phase === 'bot_checking' ? 'Проверка ботами в фоне…' :
    st.phase === 'done' ? 'Готово' : 'Ожидание';
  document.getElementById('progLbl').textContent = st.phase === 'bot_checking'
    ? `Боты: ${st.bot_done} / ${st.bot_total}`
    : `${st.scanned} / ${st.total}`;

  document.getElementById('kFound').textContent = rows.length;
  document.getElementById('kSample').textContent = rows.filter(r => (r.sample_players||[]).length > 0).length;
  document.getElementById('kBot').textContent = rows.filter(r => r.bot).length;
  document.getElementById('kLife').textContent = rows.filter(r => r.bot && r.bot.has_life).length;
  document.getElementById('kGrief').textContent = rows.filter(r => r.bot && (r.bot.grief_verdict === 'suspicious' || r.bot.grief_verdict === 'likely_griefed')).length;

  const logEl = document.getElementById('logs');
  logEl.textContent = (st.logs || []).join('\n');
  logEl.scrollTop = logEl.scrollHeight;
  renderTable();
}

function sortBy(key) {
  if (sortKey === key) sortDir *= -1;
  else { sortKey = key; sortDir = key === 'hostname' || key === 'provider' ? 1 : -1; }
  renderTable();
}

function badge(text, cls, title) {
  const s = document.createElement('span');
  s.className = 'badge ' + cls;
  s.textContent = text;
  if (title) s.title = title;
  return s;
}

function renderTable() {
  const q = document.getElementById('searchBox').value.trim().toLowerCase();
  const gf = document.getElementById('griefFilter').value;
  let filtered = rows.filter(r => {
    if (gf === 'online_mode' && !(r.bot && r.bot.auth_required)) return false;
    if (gf === 'life' && !(r.bot && r.bot.has_life)) return false;
    if (['clean','suspicious','likely_griefed'].includes(gf) && !(r.bot && r.bot.grief_verdict === gf)) return false;
    if (!q) return true;
    const hay = [r.hostname, r.address, r.provider, r.motd, r.version, ...(r.sample_players||[]), ...((r.bot&&r.bot.bot_players)||[])].join(' ').toLowerCase();
    return hay.includes(q);
  });
  filtered.sort((a, b) => {
    let av = sortKey === 'grief' ? (a.bot ? a.bot.grief_score : -1) : a[sortKey];
    let bv = sortKey === 'grief' ? (b.bot ? b.bot.grief_score : -1) : b[sortKey];
    if (typeof av === 'string') return av.localeCompare(bv) * sortDir;
    return ((av || 0) - (bv || 0)) * sortDir;
  });

  const tb = document.getElementById('tbody');
  tb.textContent = '';
  for (const r of filtered) {
    const tr = document.createElement('tr');
    const b = r.bot;
    const addCell = (nodeOrText, cls) => {
      const td = document.createElement('td');
      if (cls) td.className = cls;
      if (typeof nodeOrText === 'string') td.textContent = nodeOrText;
      else td.appendChild(nodeOrText);
      tr.appendChild(td);
    };

    const hostDiv = document.createElement('div');
    hostDiv.className = 'mono';
    hostDiv.textContent = r.hostname;
    const sub = document.createElement('div');
    sub.style.cssText = 'font-size:10px;color:var(--muted)';
    sub.textContent = r.address;
    hostDiv.appendChild(sub);
    addCell(hostDiv);

    addCell(badge(r.provider, 'b-muted'));
    addCell(`${r.online}/${r.max_players}`, 'mono');
    addCell(`${r.latency_ms}ms`, 'mono');
    addCell(r.version);
    addCell((r.sample_players && r.sample_players.length) ? r.sample_players.join(', ') : '—');
    addCell((b && b.bot_players && b.bot_players.length) ? b.bot_players.join(', ') : '—');

    if (!b) addCell('—');
    else if (b.status !== 'ok') addCell(badge('—', 'b-muted'));
    else addCell(badge(b.has_life ? `Живой (${b.entities_total})` : 'Пустой', b.has_life ? 'b-ok' : 'b-muted', `Сущностей рядом: ${b.entities_near_spawn}`));

    if (!b || b.status !== 'ok') addCell('—');
    else {
      const info = b.player_blocks_near_spawn ? `Есть (BE:${b.block_entities_count})` : `Нет (ч:${b.chunks_scanned})`;
      addCell(badge(info, b.player_blocks_near_spawn ? 'b-warn' : 'b-muted', `Lava:${b.lava_blocks} Water:${b.water_blocks} Fire:${b.fire_blocks} TNT:${b.tnt_blocks}`));
    }

    if (!b) addCell(badge('не чекан', 'b-muted'));
    else if (b.status === 'online_mode') addCell(badge('Online-mode', 'b-auth', b.disconnect_reason || ''));
    else if (b.status !== 'ok') addCell(badge(b.status, 'b-muted', b.disconnect_reason || ''));
    else {
      const sig = (b.grief_signals || []).join(', ');
      if (b.grief_verdict === 'likely_griefed') addCell(badge(`Гриф ${b.grief_score}`, 'b-bad', sig));
      else if (b.grief_verdict === 'suspicious') addCell(badge(`Подозр. ${b.grief_score}`, 'b-warn', sig));
      else if (b.grief_verdict === 'void') addCell(badge('Пустота', 'b-muted', sig));
      else addCell(badge(`Чисто ${b.grief_score}`, 'b-ok', sig));
    }

    addCell(r.motd || '—');
    const actWrap = document.createElement('div');
    actWrap.style.cssText = 'display:flex;gap:4px;flex-wrap:nowrap;';
    const actBtn = document.createElement('button');
    actBtn.className = 'btn-ghost btn-xs';
    actBtn.textContent = 'Бот';
    actBtn.onclick = () => runSingleBot(r.address);
    const joinBtn = document.createElement('button');
    joinBtn.className = 'btn-primary btn-xs';
    joinBtn.textContent = 'Войти';
    joinBtn.title = 'Переключить ViaFabricPlus на нужный protocol и войти в Prism 26.2 Fabric';
    joinBtn.onclick = () => joinInPrism(r.hostname || r.address, r.protocol || 0);
    const packBtn = document.createElement('button');
    packBtn.className = 'btn-ghost btn-xs';
    packBtn.textContent = 'Сборка';
    packBtn.title = 'Найти сборку по MOTD на Modrinth/CurseForge и сохранить профиль подмены модов';
    packBtn.onclick = () => resolvePack(r.hostname || r.address, r.motd || '', r.version || '');
    actWrap.appendChild(packBtn);
    actWrap.appendChild(actBtn);
    actWrap.appendChild(joinBtn);
    addCell(actWrap);
    tb.appendChild(tr);
  }
}

init();
</script>
</body>
</html>
"##;
