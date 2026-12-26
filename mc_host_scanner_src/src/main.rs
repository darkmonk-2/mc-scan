mod bot;
mod config;
mod dns;
mod hardware;
mod json;
mod modpack;
mod ripe;
mod slp;
mod spoof;
mod web_ui;

use bot::{run_bot_probe, BlockIdMap, BotReport};
use config::{load_catalog, HostingProvider, ProviderMode};
use dns::{resolve_host_addrs, resolve_mc_srv};
use hardware::detect_hardware;
use json::{json_escape, json_opt_str, parse_json, JsonValue};
use ripe::{expand_ipv4_cidr, fetch_ripe_announced_prefixes, normalize_asn};
use slp::ping_slp;
use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
struct Args {
    catalog: PathBuf,
    list: bool,
    all: bool,
    include_shared: bool,
    providers: Vec<String>,
    asns: Vec<String>,
    cidrs: Vec<String>,
    host_list: Option<PathBuf>,
    subdomains: Option<PathBuf>,
    suffixes: Vec<String>,
    input_file: Option<PathBuf>,
    ports: Vec<u16>,
    ports_explicit: bool,
    dns_server: Option<SocketAddr>,
    workers: usize,
    timeout_secs: u64,
    max_players: Option<u64>,
    min_players: u64,
    skip_empty: bool,
    with_sample: bool,
    player_filter: Option<String>,
    max_ips_per_asn: usize,
    max_total_ips: usize,
    dry_run: bool,
    output: Option<PathBuf>,
    csv_output: Option<PathBuf>,
    no_srv: bool,
    ui: bool,
    ui_port: u16,
    open_browser: bool,
    show_hw: bool,
    bandwidth_mbps: u64,
    bot_check: bool,
    bot_workers: Option<usize>,
    bot_seconds: u64,
    resolve_modpack: Option<String>,
    mc_version_hint: Option<String>,
    save_host: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub provider: String,
    pub source: String,
    pub display_host: String,
    pub handshake_host: String,
    pub handshake_port: u16,
    pub connect_addr: Option<SocketAddr>,
    pub use_srv: bool,
}

#[derive(Debug, Clone)]
pub struct FoundServer {
    pub address: String,
    pub ip: String,
    pub port: u16,
    pub hostname: String,
    pub provider: String,
    pub source: String,
    pub online: u64,
    pub max_players: u64,
    pub version: String,
    pub protocol: i64,
    pub motd: String,
    pub latency_ms: u64,
    pub sample_players: Vec<String>,
    pub bot: Option<BotReport>,
}

fn default_catalog_path() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("hostings.json");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("hostings.json")
}

fn print_help() {
    println!(
        "mc_host_scanner - Scan Minecraft hosting ASNs, CIDRs, and proxy hostnames (Aternos, Falix, Minehut, etc.)

USAGE:
  mc_host_scanner.exe [OPTIONS]

OPTIONS:
  --list                       List all configured hosting providers and exit
  --catalog <PATH>             Path to hostings.json (default: next to exe or ./hostings.json)
  --all                        Scan all direct_asn + manual_cidr providers from catalog
  --include-shared             Include large shared_upstream ASNs (e.g. AS60068) with --all
  --provider <IDS>             Comma-separated provider IDs (e.g. falix,pebblehost or aternos)
  --asn <ASNS>                 Comma-separated ASNs to query via RIPEstat (e.g. AS209018,AS212027)
  --cidr <CIDRS>               Comma-separated IPv4 CIDRs (e.g. 185.206.60.0/24)
  --host-list <FILE>           File with hostnames / ip:port / CIDRs / ASNs (one per line)
  --subdomains <FILE>          Wordlist of subdomains to combine with --suffix or proxy --provider
  --suffix <DOMAINS>           Comma-separated suffixes (e.g. aternos.me,minehut.gg)
  --file <FILE>                Import targets from plain text or mc_scanner.exe JSON output
  --ports <PORTS>              Ports or ranges for direct IP/CIDR scans [default: 25565] (e.g. 25565,25566-25570)
  --dns <IP[:PORT]>            Optional UDP DNS server for _minecraft._tcp SRV queries
  --no-srv                     Skip DNS SRV lookups for hostnames
  --workers <N>                Concurrent ping workers [default: 64]
  --timeout <SEC>              TCP/SLP socket timeout in seconds [default: 2]
  --max-players <N>            Keep only servers with online <= N
  --min-players <N>            Keep only servers with online >= N [default: 0]
  --skip-empty                 Skip servers with 0 online players
  --with-sample                Keep only servers exposing player nicknames in SLP
  --player <NAME>              Filter by player nickname substring (case-insensitive, via SLP)
  --max-ips-per-asn <N>        Cap expanded IPv4 addresses per ASN [default: 2048]
  --max-total-ips <N>          Cap total expanded IPv4 targets across run [default: 10000]
  --dry-run                    Resolve and count targets without pinging
  --output <FILE>              Save matching results as JSON
  --csv <FILE>                 Save matching results as CSV (includes Players & Bot columns)
  --ui                         Start modern local Web UI on http://127.0.0.1:8787
  --ui-port <PORT>             Port for --ui server [default: 8787]
  --open                       Automatically open browser when starting --ui
  --hw                         Show detected CPU/RAM/network tuning & max bot count
  --bandwidth <MBPS>           Internet speed for bot concurrency tuning [default: 500]
  --bot-check                  Run headless Play-state bot pool after scanning
  --bot-workers <N>            Concurrent bot workers (default: auto from hardware)
  --bot-seconds <SEC>          Seconds per server for bot recon [default: 5]
  --resolve-modpack <NAME>     Search Modrinth (and CurseForge w/ key) and save spoof profile
  --mc-version <VER>           Optional MC version hint for --resolve-modpack (e.g. 1.20.1)
  --save-host <HOST>           Save resolved modpack profile for host in Prism mod-spoofer
  -h, --help                   Show this help"
    );
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut args = Args {
        catalog: default_catalog_path(),
        list: false,
        all: false,
        include_shared: false,
        providers: Vec::new(),
        asns: Vec::new(),
        cidrs: Vec::new(),
        host_list: None,
        subdomains: None,
        suffixes: Vec::new(),
        input_file: None,
        ports: vec![25565],
        ports_explicit: false,
        dns_server: None,
        workers: 64,
        timeout_secs: 2,
        max_players: None,
        min_players: 0,
        skip_empty: false,
        with_sample: false,
        player_filter: None,
        max_ips_per_asn: 2048,
        max_total_ips: 10000,
        dry_run: false,
        output: None,
        csv_output: None,
        no_srv: false,
        ui: false,
        ui_port: 8787,
        open_browser: false,
        show_hw: false,
        bandwidth_mbps: 500,
        bot_check: false,
        bot_workers: None,
        bot_seconds: 5,
        resolve_modpack: None,
        mc_version_hint: None,
        save_host: None,
    };

    let raw: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < raw.len() {
        let flag = raw[i].as_str();
        let next_val = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--list" => args.list = true,
            "--all" => args.all = true,
            "--include-shared" => args.include_shared = true,
            "--skip-empty" => args.skip_empty = true,
            "--with-sample" => args.with_sample = true,
            "--dry-run" => args.dry_run = true,
            "--no-srv" => args.no_srv = true,
            "--ui" => args.ui = true,
            "--open" => args.open_browser = true,
            "--hw" => args.show_hw = true,
            "--bot-check" => args.bot_check = true,
            "--ui-port" => {
                args.ui_port = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --ui-port value")?;
            }
            "--bandwidth" => {
                args.bandwidth_mbps = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --bandwidth value")?;
            }
            "--bot-workers" => {
                let n: usize = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --bot-workers value")?;
                args.bot_workers = Some(n.clamp(1, 512));
            }
            "--bot-seconds" => {
                let s: u64 = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --bot-seconds value")?;
                args.bot_seconds = s.clamp(2, 20);
            }
            "--resolve-modpack" => args.resolve_modpack = Some(next_val(&mut i)?),
            "--mc-version" => args.mc_version_hint = Some(next_val(&mut i)?),
            "--save-host" => args.save_host = Some(next_val(&mut i)?),
            "--player" => args.player_filter = Some(next_val(&mut i)?.to_ascii_lowercase()),
            "--csv" => args.csv_output = Some(PathBuf::from(next_val(&mut i)?)),
            "--catalog" => args.catalog = PathBuf::from(next_val(&mut i)?),
            "--provider" => args.providers.extend(split_csv(&next_val(&mut i)?)),
            "--asn" => args.asns.extend(split_csv(&next_val(&mut i)?)),
            "--cidr" => args.cidrs.extend(split_csv(&next_val(&mut i)?)),
            "--suffix" => args.suffixes.extend(split_csv(&next_val(&mut i)?)),
            "--host-list" => args.host_list = Some(PathBuf::from(next_val(&mut i)?)),
            "--subdomains" => args.subdomains = Some(PathBuf::from(next_val(&mut i)?)),
            "--file" => args.input_file = Some(PathBuf::from(next_val(&mut i)?)),
            "--output" => args.output = Some(PathBuf::from(next_val(&mut i)?)),
            "--ports" => {
                args.ports = parse_ports(&next_val(&mut i)?)?;
                args.ports_explicit = true;
            }
            "--dns" => args.dns_server = Some(parse_dns_addr(&next_val(&mut i)?)?),
            "--workers" => {
                let w: usize = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --workers value")?;
                args.workers = w.clamp(1, 512);
            }
            "--timeout" => {
                let t: u64 = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --timeout value")?;
                args.timeout_secs = t.clamp(1, 30);
            }
            "--max-players" => {
                let n: u64 = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-players value")?;
                args.max_players = Some(n);
            }
            "--min-players" => {
                let n: u64 = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --min-players value")?;
                args.min_players = n;
            }
            "--max-ips-per-asn" => {
                args.max_ips_per_asn = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-ips-per-asn value")?;
            }
            "--max-total-ips" => {
                args.max_total_ips = next_val(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-total-ips value")?;
            }
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    Ok(Some(args))
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
        .collect()
}

pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start: u16 = a.trim().parse().map_err(|_| format!("invalid port '{a}'"))?;
            let end: u16 = b.trim().parse().map_err(|_| format!("invalid port '{b}'"))?;
            if start == 0 || end == 0 || start > end {
                return Err(format!("invalid port range '{p}'"));
            }
            if (end as u32 - start as u32) > 4096 {
                return Err(format!("port range too wide (>4096): '{p}'"));
            }
            for port in start..=end {
                ports.push(port);
            }
        } else {
            let port: u16 = p.parse().map_err(|_| format!("invalid port '{p}'"))?;
            if port == 0 {
                return Err("port cannot be 0".to_string());
            }
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("no valid ports specified".to_string());
    }
    Ok(ports)
}

fn parse_dns_addr(spec: &str) -> Result<SocketAddr, String> {
    if let Ok(sa) = spec.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let ip: IpAddr = spec
        .parse()
        .map_err(|_| format!("invalid --dns address '{spec}'"))?;
    Ok(SocketAddr::new(ip, 53))
}

fn parse_host_port(raw: &str, default_port: u16) -> (String, u16, bool) {
    let s = raw.trim();
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(p) = port_str.parse::<u16>() {
                if p > 0 {
                    return (host.to_string(), p, true);
                }
            }
        }
    }
    (s.to_string(), default_port, false)
}

fn read_lines(path: &Path) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect())
}

fn print_providers(providers: &[HostingProvider]) {
    for mode in [
        ProviderMode::DirectAsn,
        ProviderMode::ManualCidr,
        ProviderMode::SharedUpstream,
        ProviderMode::ProxyHostname,
    ] {
        let label = match mode {
            ProviderMode::DirectAsn => "DIRECT ASN (auto-scanned with --all)",
            ProviderMode::ManualCidr => "MANUAL CIDR (auto-scanned with --all)",
            ProviderMode::SharedUpstream => "SHARED UPSTREAM (requires --include-shared or --provider)",
            ProviderMode::ProxyHostname => "PROXY / HOSTNAME (scan via --provider <id> --subdomains <file>)",
        };
        println!("\n=== {label} ===");
        for p in providers.iter().filter(|p| p.mode == mode) {
            let mut meta = Vec::new();
            if !p.asns.is_empty() {
                meta.push(format!("ASN: {}", p.asns.join(",")));
            }
            if !p.cidrs.is_empty() {
                meta.push(format!("CIDR: {}", p.cidrs.join(",")));
            }
            if !p.suffixes.is_empty() {
                meta.push(format!("suffix: {}", p.suffixes.join(",")));
            }
            println!(
                "  {:<16} {:<38} [{}]",
                p.id,
                p.name,
                meta.join(" | ")
            );
            if !p.note.is_empty() {
                println!("                   {}", p.note);
            }
        }
    }
}

pub fn push_ip_targets(
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
    ips: Vec<Ipv4Addr>,
    ports: &[u16],
    provider: &str,
    source: &str,
    max_total_ips: usize,
    total_ips_added: &mut usize,
) -> bool {
    let mut hit_global_cap = false;
    for ip in ips {
        if *total_ips_added >= max_total_ips {
            hit_global_cap = true;
            break;
        }
        *total_ips_added += 1;
        for &port in ports {
            let key = format!("{ip}:{port}");
            if seen.insert(key.clone()) {
                targets.push(ScanTarget {
                    provider: provider.to_string(),
                    source: source.to_string(),
                    display_host: key,
                    handshake_host: ip.to_string(),
                    handshake_port: port,
                    connect_addr: Some(SocketAddr::new(IpAddr::V4(ip), port)),
                    use_srv: false,
                });
            }
        }
    }
    hit_global_cap
}

fn push_asn_targets(
    asn: &str,
    provider: &str,
    ports: &[u16],
    timeout_secs: u64,
    max_per_asn: usize,
    max_total_ips: usize,
    total_ips_added: &mut usize,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) {
    let norm = match normalize_asn(asn) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[warn] {e}");
            return;
        }
    };
    println!("[ripe] fetching announced prefixes for {norm} ({provider})...");
    let prefixes = match fetch_ripe_announced_prefixes(&norm, timeout_secs) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[warn] {e}");
            return;
        }
    };
    println!(
        "[ripe] {norm}: {} IPv4 prefix(es), {} IPv6 skipped",
        prefixes.ipv4.len(),
        prefixes.ipv6_skipped
    );

    let mut added_for_asn = 0usize;
    for cidr in prefixes.ipv4 {
        let remaining_asn = max_per_asn.saturating_sub(added_for_asn);
        let remaining_total = max_total_ips.saturating_sub(*total_ips_added);
        let budget = remaining_asn.min(remaining_total);
        if budget == 0 {
            println!(
                "[cap] {norm} reached IP cap (per-asn={max_per_asn}, total={max_total_ips})"
            );
            break;
        }
        match expand_ipv4_cidr(&cidr, budget) {
            Ok((ips, trunc)) => {
                let count = ips.len();
                added_for_asn += count;
                let source = format!("{norm}:{cidr}");
                push_ip_targets(
                    targets,
                    seen,
                    ips,
                    ports,
                    provider,
                    &source,
                    max_total_ips,
                    total_ips_added,
                );
                if trunc {
                    println!("[cap] {cidr} truncated to {count} IPs (budget reached)");
                }
            }
            Err(e) => eprintln!("[warn] skipping CIDR '{cidr}': {e}"),
        }
    }
}

fn push_cidr_targets(
    cidr: &str,
    provider: &str,
    ports: &[u16],
    max_total_ips: usize,
    total_ips_added: &mut usize,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) {
    let budget = max_total_ips.saturating_sub(*total_ips_added);
    if budget == 0 {
        println!("[cap] total IP cap ({max_total_ips}) reached; skipping {cidr}");
        return;
    }
    match expand_ipv4_cidr(cidr, budget) {
        Ok((ips, trunc)) => {
            let count = ips.len();
            let source = format!("cidr:{cidr}");
            push_ip_targets(
                targets,
                seen,
                ips,
                ports,
                provider,
                &source,
                max_total_ips,
                total_ips_added,
            );
            if trunc {
                println!("[cap] {cidr} truncated to {count} IPs (total cap {max_total_ips})");
            }
        }
        Err(e) => eprintln!("[warn] invalid CIDR '{cidr}': {e}"),
    }
}

pub fn push_hostname_target(
    raw: &str,
    provider: &str,
    source: &str,
    default_port: u16,
    no_srv: bool,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) {
    let (host, port, explicit_port) = parse_host_port(raw, default_port);
    if host.is_empty() {
        return;
    }
    let key = if explicit_port {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    if !seen.insert(format!("host:{key}")) {
        return;
    }
    let connect_addr = host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port));
    let use_srv = !no_srv && !explicit_port && connect_addr.is_none();
    targets.push(ScanTarget {
        provider: provider.to_string(),
        source: source.to_string(),
        display_host: key,
        handshake_host: host,
        handshake_port: port,
        connect_addr,
        use_srv,
    });
}

fn import_targets_from_file(
    path: &Path,
    ports: &[u16],
    timeout_secs: u64,
    max_per_asn: usize,
    max_total_ips: usize,
    no_srv: bool,
    total_ips_added: &mut usize,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) -> Result<(), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Ok(val) = parse_json(trimmed) {
            let items = if let Some(a) = val.as_array() {
                a.to_vec()
            } else if let Some(a) = val.get("servers").and_then(JsonValue::as_array) {
                a.to_vec()
            } else if let Some(a) = val.get("results").and_then(JsonValue::as_array) {
                a.to_vec()
            } else {
                Vec::new()
            };
            for item in items {
                let host = item
                    .get("address")
                    .or_else(|| item.get("host"))
                    .or_else(|| item.get("hostname"))
                    .or_else(|| item.get("ip"))
                    .and_then(JsonValue::as_str);
                let port = item
                    .get("port")
                    .and_then(JsonValue::as_u64)
                    .filter(|&p| (1..=65535).contains(&p))
                    .map(|p| p as u16)
                    .unwrap_or(ports[0]);
                if let Some(h) = host {
                    let prov = item
                        .get("provider")
                        .or_else(|| item.get("source"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("file");
                    push_hostname_target(h, prov, "import:json", port, no_srv, targets, seen);
                }
            }
            return Ok(());
        }
    }

    for line in trimmed.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("AS") && upper[2..].bytes().all(|b| b.is_ascii_digit()) && upper.len() > 2 {
            push_asn_targets(
                &upper,
                "custom-asn",
                ports,
                timeout_secs,
                max_per_asn,
                max_total_ips,
                total_ips_added,
                targets,
                seen,
            );
        } else if line.contains('/') && !line.contains(' ') {
            push_cidr_targets(
                line,
                "custom-cidr",
                ports,
                max_total_ips,
                total_ips_added,
                targets,
                seen,
            );
        } else {
            push_hostname_target(line, "file", "import:text", ports[0], no_srv, targets, seen);
        }
    }
    Ok(())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn pad_cell(s: &str, width: usize) -> String {
    let truncated = truncate_chars(s, width);
    let len = truncated.chars().count();
    if len >= width {
        truncated
    } else {
        let mut out = truncated;
        for _ in 0..(width - len) {
            out.push(' ');
        }
        out
    }
}

fn format_players_cell(players: &[String]) -> String {
    if players.is_empty() {
        "-".to_string()
    } else {
        players.join(", ")
    }
}

fn print_results_table(results: &[FoundServer]) {
    if results.is_empty() {
        return;
    }
    let w_host = 26;
    let w_prov = 14;
    let w_on = 7;
    let w_ping = 6;
    let w_ver = 14;
    let w_players = 26;
    let w_motd = 32;

    let sep = format!(
        "+-{}-+-{}-+-{}-+-{}-+-{}-+-{}-+-{}-+",
        "-".repeat(w_host),
        "-".repeat(w_prov),
        "-".repeat(w_on),
        "-".repeat(w_ping),
        "-".repeat(w_ver),
        "-".repeat(w_players),
        "-".repeat(w_motd),
    );

    println!("\n{sep}");
    println!(
        "| {} | {} | {} | {} | {} | {} | {} |",
        pad_cell("HOST / IP", w_host),
        pad_cell("PROVIDER", w_prov),
        pad_cell("ONLINE", w_on),
        pad_cell("PING", w_ping),
        pad_cell("VERSION", w_ver),
        pad_cell("PLAYERS (SLP)", w_players),
        pad_cell("MOTD", w_motd),
    );
    println!("{sep}");

    for r in results {
        let online_str = format!("{}/{}", r.online, r.max_players);
        let ping_str = format!("{}ms", r.latency_ms);
        let players_str = format_players_cell(&r.sample_players);
        let motd_str = if r.motd.is_empty() { "-" } else { &r.motd };
        println!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            pad_cell(&r.hostname, w_host),
            pad_cell(&r.provider, w_prov),
            pad_cell(&online_str, w_on),
            pad_cell(&ping_str, w_ping),
            pad_cell(&r.version, w_ver),
            pad_cell(&players_str, w_players),
            pad_cell(motd_str, w_motd),
        );
    }
    println!("{sep}\n");
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn format_results_csv(results: &[FoundServer]) -> String {
    let mut out = String::from("hostname,address,provider,source,online,max_players,latency_ms,version,protocol,players_slp,bot_status,bot_players,auth_required,has_life,entities_total,block_entities,player_blocks_near_spawn,grief_score,grief_verdict,grief_signals,motd\n");
    for r in results {
        let players = r.sample_players.join("; ");
        let (bstat, bpl, bauth, blife, bent, bbe, bpblk, bscore, bverd, bsig) = match &r.bot {
            Some(b) => (
                b.status.as_str(),
                b.bot_players.join("; "),
                b.auth_required.to_string(),
                b.has_life.to_string(),
                b.entities_total.to_string(),
                b.block_entities_count.to_string(),
                b.player_blocks_near_spawn.to_string(),
                b.grief_score.to_string(),
                b.grief_verdict.as_str(),
                b.grief_signals.join("; "),
            ),
            None => (
                "",
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                "",
                String::new(),
            ),
        };
        let row = [
            csv_escape(&r.hostname),
            csv_escape(&r.address),
            csv_escape(&r.provider),
            csv_escape(&r.source),
            r.online.to_string(),
            r.max_players.to_string(),
            r.latency_ms.to_string(),
            csv_escape(&r.version),
            r.protocol.to_string(),
            csv_escape(&players),
            csv_escape(bstat),
            csv_escape(&bpl),
            bauth,
            blife,
            bent,
            bbe,
            bpblk,
            bscore,
            csv_escape(bverd),
            csv_escape(&bsig),
            csv_escape(&r.motd),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

pub fn format_results_json(results: &[FoundServer]) -> String {
    let mut out = String::from("[\n");
    for (idx, r) in results.iter().enumerate() {
        let samples: Vec<String> = r.sample_players.iter().map(|s| json_escape(s)).collect();
        let bot_json = match &r.bot {
            Some(b) => b.to_json(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "  {{\"address\":{},\"ip\":{},\"port\":{},\"hostname\":{},\"provider\":{},\"source\":{},\"online\":{},\"max_players\":{},\"version\":{},\"protocol\":{},\"motd\":{},\"latency_ms\":{},\"sample_players\":[{}],\"bot\":{}}}",
            json_escape(&r.address),
            json_escape(&r.ip),
            r.port,
            json_escape(&r.hostname),
            json_escape(&r.provider),
            json_escape(&r.source),
            r.online,
            r.max_players,
            json_escape(&r.version),
            r.protocol,
            json_opt_str(if r.motd.is_empty() { None } else { Some(&r.motd) }),
            r.latency_ms,
            samples.join(","),
            bot_json
        ));
        if idx + 1 < results.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

fn main() {
    let args = match parse_args() {
        Ok(Some(a)) => a,
        Ok(None) => return,
        Err(e) => {
            eprintln!("error: {e}\nRun with --help for usage.");
            std::process::exit(2);
        }
    };

    let catalog = load_catalog(&args.catalog).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    });

    if args.show_hw {
        let hw = detect_hardware(args.bandwidth_mbps);
        println!("CPU threads:              {}", hw.cpu_threads);
        println!("RAM (available / total):  {:.2} GB / {:.2} GB", hw.avail_ram_gb, hw.total_ram_gb);
        println!("Link bandwidth target:    {} Mbps", hw.bandwidth_mbps);
        println!("Recommended ping workers: {}", hw.recommended_ping_workers);
        println!("Recommended bots:         {}", hw.recommended_bots);
        println!("Maximum bots (tuned cap): {}", hw.max_bots);
        println!(
            "Prism Launcher detected:  {} {}",
            hw.prism_detected,
            hw.prism_path.as_deref().unwrap_or("")
        );
        return;
    }

    if let Some(pack_query) = &args.resolve_modpack {
        match modpack::resolve_modpack(
            pack_query,
            args.mc_version_hint.as_deref(),
            args.save_host.as_deref(),
        ) {
            Ok(profile) => {
                println!("{}", profile.to_json());
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    if args.ui {
        if let Err(e) = web_ui::serve_ui(args.ui_port, args.open_browser, catalog, args.bandwidth_mbps) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    if args.list {
        println!("Loaded {} providers from {}", catalog.len(), args.catalog.display());
        print_providers(&catalog);
        return;
    }

    let nothing_selected = !args.all
        && args.providers.is_empty()
        && args.asns.is_empty()
        && args.cidrs.is_empty()
        && args.host_list.is_none()
        && args.subdomains.is_none()
        && args.input_file.is_none();
    if nothing_selected {
        print_help();
        eprintln!("\nerror: no scan source selected (try --all, --list, --provider, --asn, --cidr, or --host-list)");
        std::process::exit(2);
    }

    let mut targets: Vec<ScanTarget> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut total_ips_added = 0usize;
    let mut extra_suffixes: Vec<(String, String)> = Vec::new(); // (provider_id, suffix)

    if args.all {
        for p in &catalog {
            let eff_ports = if args.ports_explicit {
                &args.ports
            } else {
                &p.default_ports
            };
            match p.mode {
                ProviderMode::DirectAsn => {
                    for asn in &p.asns {
                        push_asn_targets(
                            asn,
                            &p.id,
                            eff_ports,
                            args.timeout_secs,
                            args.max_ips_per_asn,
                            args.max_total_ips,
                            &mut total_ips_added,
                            &mut targets,
                            &mut seen,
                        );
                    }
                }
                ProviderMode::ManualCidr => {
                    for cidr in &p.cidrs {
                        push_cidr_targets(
                            cidr,
                            &p.id,
                            eff_ports,
                            args.max_total_ips,
                            &mut total_ips_added,
                            &mut targets,
                            &mut seen,
                        );
                    }
                }
                ProviderMode::SharedUpstream if args.include_shared => {
                    for asn in &p.asns {
                        push_asn_targets(
                            asn,
                            &p.id,
                            eff_ports,
                            args.timeout_secs,
                            args.max_ips_per_asn,
                            args.max_total_ips,
                            &mut total_ips_added,
                            &mut targets,
                            &mut seen,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    for pid in &args.providers {
        let Some(p) = catalog.iter().find(|c| c.id.eq_ignore_ascii_case(pid)) else {
            eprintln!("[warn] unknown provider id '{pid}' (see --list)");
            continue;
        };
        let eff_ports = if args.ports_explicit {
            &args.ports
        } else {
            &p.default_ports
        };
        if p.mode == ProviderMode::ProxyHostname {
            if args.subdomains.is_some() {
                for sfx in &p.suffixes {
                    extra_suffixes.push((p.id.clone(), sfx.clone()));
                }
            } else {
                println!(
                    "[note] '{}' ({}) has no standalone ASN (routes by handshake hostname: {}). Pass --subdomains <wordlist> or --host-list <file>.",
                    p.name,
                    p.id,
                    p.suffixes.join(", ")
                );
            }
            continue;
        }
        for asn in &p.asns {
            push_asn_targets(
                asn,
                &p.id,
                eff_ports,
                args.timeout_secs,
                args.max_ips_per_asn,
                args.max_total_ips,
                &mut total_ips_added,
                &mut targets,
                &mut seen,
            );
        }
        for cidr in &p.cidrs {
            push_cidr_targets(
                cidr,
                &p.id,
                eff_ports,
                args.max_total_ips,
                &mut total_ips_added,
                &mut targets,
                &mut seen,
            );
        }
    }

    for asn in &args.asns {
        push_asn_targets(
            asn,
            "custom-asn",
            &args.ports,
            args.timeout_secs,
            args.max_ips_per_asn,
            args.max_total_ips,
            &mut total_ips_added,
            &mut targets,
            &mut seen,
        );
    }

    for cidr in &args.cidrs {
        push_cidr_targets(
            cidr,
            "custom-cidr",
            &args.ports,
            args.max_total_ips,
            &mut total_ips_added,
            &mut targets,
            &mut seen,
        );
    }

    for sfx in &args.suffixes {
        extra_suffixes.push(("custom-suffix".to_string(), sfx.clone()));
    }

    if let Some(sub_path) = &args.subdomains {
        let words = read_lines(sub_path).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        });
        if extra_suffixes.is_empty() {
            eprintln!("[warn] --subdomains provided without --suffix or proxy --provider");
        } else {
            for (prov, sfx) in &extra_suffixes {
                let sfx_clean = sfx.trim_start_matches('.').trim_end_matches('.');
                for w in &words {
                    let host = if w.contains('.') {
                        w.clone()
                    } else {
                        format!("{w}.{sfx_clean}")
                    };
                    push_hostname_target(
                        &host,
                        prov,
                        &format!("subdomain:{sfx_clean}"),
                        args.ports[0],
                        args.no_srv,
                        &mut targets,
                        &mut seen,
                    );
                }
            }
        }
    }

    if let Some(hl) = &args.host_list {
        import_targets_from_file(
            hl,
            &args.ports,
            args.timeout_secs,
            args.max_ips_per_asn,
            args.max_total_ips,
            args.no_srv,
            &mut total_ips_added,
            &mut targets,
            &mut seen,
        )
        .unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        });
    }

    if let Some(inf) = &args.input_file {
        import_targets_from_file(
            inf,
            &args.ports,
            args.timeout_secs,
            args.max_ips_per_asn,
            args.max_total_ips,
            args.no_srv,
            &mut total_ips_added,
            &mut targets,
            &mut seen,
        )
        .unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        });
    }

    println!(
        "[plan] {} target(s) queued (workers={}, timeout={}s, ports={:?})",
        targets.len(),
        args.workers,
        args.timeout_secs,
        args.ports
    );

    if args.dry_run || targets.is_empty() {
        if let Some(out) = &args.output {
            fs::write(out, "[]\n").ok();
        }
        return;
    }

    let total = targets.len();
    let queue = Mutex::new(VecDeque::from(targets));
    let results: Mutex<Vec<FoundServer>> = Mutex::new(Vec::new());
    let done = AtomicUsize::new(0);
    let online_hits = AtomicUsize::new(0);
    let timeout = Duration::from_secs(args.timeout_secs);
    let worker_count = args.workers.min(total);

    thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| loop {
                let target = {
                    let mut q = match queue.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    match q.pop_front() {
                        Some(t) => t,
                        None => break,
                    }
                };

                let (connect_addr, hs_host, hs_port) = if let Some(sa) = target.connect_addr {
                    (Some(sa), target.handshake_host.clone(), target.handshake_port)
                } else {
                    let mut resolved: Option<(SocketAddr, String, u16)> = None;
                    if target.use_srv {
                        if let Some(srv) = resolve_mc_srv(&target.handshake_host, args.dns_server, timeout) {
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
                        let pass_empty = !args.skip_empty || slp.online_players > 0;
                        let pass_min = slp.online_players >= args.min_players;
                        let pass_max = args
                            .max_players
                            .map(|m| slp.online_players <= m)
                            .unwrap_or(true);
                        let pass_sample = !args.with_sample || !slp.sample_players.is_empty();
                        let pass_player = args
                            .player_filter
                            .as_ref()
                            .map(|needle| {
                                slp.sample_players
                                    .iter()
                                    .any(|n| n.to_ascii_lowercase().contains(needle))
                            })
                            .unwrap_or(true);
                        if pass_empty && pass_min && pass_max && pass_sample && pass_player {
                            online_hits.fetch_add(1, Ordering::Relaxed);
                            let entry = FoundServer {
                                address: sa.to_string(),
                                ip: sa.ip().to_string(),
                                port: sa.port(),
                                hostname: target.display_host.clone(),
                                provider: target.provider.clone(),
                                source: target.source.clone(),
                                online: slp.online_players,
                                max_players: slp.max_players,
                                version: slp.version.clone(),
                                protocol: slp.protocol,
                                motd: slp.motd.clone(),
                                latency_ms: slp.latency_ms,
                                sample_players: slp.sample_players.clone(),
                                bot: None,
                            };
                            let players_preview = format_players_cell(&entry.sample_players);
                            println!(
                                "[HIT] {} ({}) [{}] {}/{} | {} | {}ms | players: {} | {}",
                                entry.hostname,
                                entry.address,
                                entry.provider,
                                entry.online,
                                entry.max_players,
                                entry.version,
                                entry.latency_ms,
                                players_preview,
                                entry.motd
                            );
                            if let Ok(mut r) = results.lock() {
                                r.push(entry);
                            }
                        }
                    }
                }

                let cur = done.fetch_add(1, Ordering::Relaxed) + 1;
                if cur % 250 == 0 || cur == total {
                    eprintln!(
                        "[progress] {cur}/{total} scanned, {} matching",
                        online_hits.load(Ordering::Relaxed)
                    );
                }
            });
        }
    });

    let mut final_results = results.into_inner().unwrap_or_default();
    if args.bot_check && !final_results.is_empty() {
        let hw = detect_hardware(args.bandwidth_mbps);
        let bworkers = args
            .bot_workers
            .unwrap_or(hw.recommended_bots)
            .min(hw.max_bots.max(1))
            .min(final_results.len());
        println!(
            "[bot] Running {} concurrent headless bot(s) on {} server(s) ({}s each; hw max={})...",
            bworkers,
            final_results.len(),
            args.bot_seconds,
            hw.max_bots
        );
        let total_b = final_results.len();
        let idx_queue = Mutex::new((0..total_b).collect::<VecDeque<usize>>());
        let reports: Mutex<Vec<(usize, BotReport)>> = Mutex::new(Vec::new());
        let bdone = AtomicUsize::new(0);
        let snap = final_results.clone();
        let idx_queue_ref = &idx_queue;
        let reports_ref = &reports;
        let bdone_ref = &bdone;
        let snap_ref = &snap;
        let bot_secs = args.bot_seconds;
        thread::scope(|s| {
            for wid in 0..bworkers {
                s.spawn(move || {
                    let bot_name = format!("Recon{:03}", wid % 999);
                    loop {
                        let idx = {
                            let Ok(mut q) = idx_queue_ref.lock() else { break };
                            match q.pop_front() {
                                Some(i) => i,
                                None => break,
                            }
                        };
                        let entry = &snap_ref[idx];
                        if let Ok(sa) = entry.address.parse::<SocketAddr>() {
                            let hs_host = entry.hostname.split(':').next().unwrap_or(&entry.ip);
                            let bm = BlockIdMap::load_for_protocol(entry.protocol, None);
                            let rep = run_bot_probe(
                                sa,
                                hs_host,
                                entry.port,
                                entry.protocol,
                                &bot_name,
                                Duration::from_secs(4),
                                Duration::from_secs(bot_secs),
                                bm.as_ref(),
                            );
                            if let Ok(mut rm) = reports_ref.lock() {
                                rm.push((idx, rep));
                            }
                        }
                        let cur = bdone_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        if cur % 10 == 0 || cur == total_b {
                            eprintln!("[bot-progress] {cur}/{total_b}");
                        }
                    }
                });
            }
        });
        if let Ok(rm) = reports.into_inner() {
            for (idx, rep) in rm {
                final_results[idx].bot = Some(rep);
            }
        }
    }

    final_results.sort_by(|a, b| {
        a.provider
            .cmp(&b.provider)
            .then_with(|| b.online.cmp(&a.online))
            .then_with(|| a.address.cmp(&b.address))
    });

    print_results_table(&final_results);

    println!(
        "[done] scanned {total} target(s), found {} matching server(s).",
        final_results.len()
    );

    if let Some(out_path) = &args.output {
        let json_out = format_results_json(&final_results);
        fs::write(out_path, json_out).unwrap_or_else(|e| {
            eprintln!("error: failed to write '{}': {e}", out_path.display());
            std::process::exit(1);
        });
        println!("[saved] {}", out_path.display());
    }

    if let Some(csv_path) = &args.csv_output {
        let csv_out = format_results_csv(&final_results);
        fs::write(csv_path, csv_out).unwrap_or_else(|e| {
            eprintln!("error: failed to write '{}': {e}", csv_path.display());
            std::process::exit(1);
        });
        println!("[saved] {}", csv_path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_and_pads_utf8_safely() {
        assert_eq!(truncate_chars("Привет мир", 6), "Приве…");
        assert_eq!(pad_cell("Кир", 5).chars().count(), 5);
    }

    #[test]
    fn escapes_csv_fields() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a, \"b\""), "\"a, \"\"b\"\"\"");
    }
}
