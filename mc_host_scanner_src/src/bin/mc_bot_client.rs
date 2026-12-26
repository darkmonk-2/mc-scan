#[path = "../bot.rs"]
mod bot;
#[path = "../config.rs"]
mod config;
#[path = "../dns.rs"]
mod dns;
#[path = "../hardware.rs"]
mod hardware;
#[path = "../json.rs"]
mod json;
#[path = "../modpack.rs"]
mod modpack;
#[path = "../ripe.rs"]
mod ripe;
#[path = "../slp.rs"]
mod slp;
#[path = "../spoof.rs"]
mod spoof;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug)]
struct TargetServer {
    address: String,
    ip: String,
    port: u16,
    hostname: String,
    protocol: i64,
    online: i64,
    max_players: i64,
    version: String,
    motd: String,
}

fn is_likely_vanilla_proxy(version: &str, motd: &str) -> bool {
    let low = format!("{version} {motd}").to_ascii_lowercase();
    [
        "paper",
        "purpur",
        "velocity",
        "bungee",
        "folia",
        "canvas",
        "leaf",
        "shreddedpaper",
        "universespigot",
        "spigot",
        "waterfall",
    ]
    .iter()
    .any(|k| low.contains(k))
}

fn parse_scan_json(path: &Path, include_vanilla: bool, max_players: i64) -> Result<Vec<TargetServer>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let val = json::parse_json(&raw).map_err(|e| format!("json parse: {e}"))?;
    let arr = val.as_array().ok_or_else(|| "expected JSON array".to_string())?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for item in arr {
        let ip = item.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let port = item.get("port").and_then(|v| v.as_i64()).unwrap_or(25565) as u16;
        let address = item
            .get("address")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{ip}:{port}"));
        if ip.is_empty() || !seen.insert(address.clone()) {
            continue;
        }
        let online = item.get("online").and_then(|v| v.as_i64()).unwrap_or(0);
        if online <= 0 || (max_players > 0 && online > max_players) {
            continue;
        }
        let max_p = item.get("max_players").and_then(|v| v.as_i64()).unwrap_or(0);
        let protocol = item.get("protocol").and_then(|v| v.as_i64()).unwrap_or(0);
        let version = item.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let motd = item.get("motd").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let hostname = item
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or(&ip)
            .to_string();

        if !include_vanilla && is_likely_vanilla_proxy(&version, &motd) {
            continue;
        }

        out.push(TargetServer {
            address,
            ip,
            port,
            hostname,
            protocol,
            online,
            max_players: max_p,
            version,
            motd,
        });
    }
    Ok(out)
}

fn resolve_socket_addr(ip_or_host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = ip_or_host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (ip_or_host, port).to_socket_addrs().ok()?.next()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_usage() {
    println!(
        "mc_bot_client — Headless multi-bot Minecraft client (Forge / Fabric / NeoForge spoofing + terrain scan)\n\n\
         USAGE:\n\
           mc_bot_client --input <scan.json> [options]\n\
           mc_bot_client --server <host:port> [--protocol <proto>] [options]\n\n\
         OPTIONS:\n\
           --input <path>        JSON output from mc_host_scanner (e.g. scan_modded_fresh.json)\n\
           --server <host:port>  Single target server (repeatable)\n\
           --protocol <n>        Override protocol version (e.g. 763 for 1.20.1, 767 for 1.21.1)\n\
           --all                 Include Paper/Purpur/Velocity servers (default: modded/non-vanilla only)\n\
           --max-players <n>     Skip servers with more than <n> players (default: 0 = no limit)\n\
           --workers <n>         Parallel bots (default: auto-tuned from CPU/RAM)\n\
           --timeout <sec>       Connect/config timeout in seconds (default: 8)\n\
           --observe <sec>       Play-state chunk/entity observation time (default: 3)\n\
           --username <name>     Bot username prefix (default: ReconBot)\n\
           --output <path>       Save JSON results (default: bot_client_results.json)\n"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    let mut input_path: Option<String> = None;
    let mut single_servers: Vec<String> = Vec::new();
    let mut proto_override: Option<i64> = None;
    let mut include_vanilla = false;
    let mut max_players: i64 = 0;
    let mut workers_opt: Option<usize> = None;
    let mut timeout_sec: u64 = 8;
    let mut observe_sec: u64 = 3;
    let mut username = "ReconBot".to_string();
    let mut output_path = "bot_client_results.json".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" if i + 1 < args.len() => {
                input_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--server" if i + 1 < args.len() => {
                single_servers.push(args[i + 1].clone());
                i += 2;
            }
            "--protocol" if i + 1 < args.len() => {
                proto_override = args[i + 1].parse().ok();
                i += 2;
            }
            "--all" => {
                include_vanilla = true;
                i += 1;
            }
            "--max-players" if i + 1 < args.len() => {
                max_players = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--workers" if i + 1 < args.len() => {
                workers_opt = args[i + 1].parse().ok();
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_sec = args[i + 1].parse().unwrap_or(8).max(2);
                i += 2;
            }
            "--observe" if i + 1 < args.len() => {
                observe_sec = args[i + 1].parse().unwrap_or(3).max(1);
                i += 2;
            }
            "--username" if i + 1 < args.len() => {
                username = args[i + 1].clone();
                i += 2;
            }
            "--output" if i + 1 < args.len() => {
                output_path = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("[warn] unknown arg: {other}");
                i += 1;
            }
        }
    }

    let mut targets: Vec<TargetServer> = Vec::new();
    if let Some(p) = &input_path {
        match parse_scan_json(Path::new(p), include_vanilla, max_players) {
            Ok(mut list) => targets.append(&mut list),
            Err(e) => {
                eprintln!("[error] {e}");
                std::process::exit(1);
            }
        }
    }
    for s in single_servers {
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().unwrap_or(25565)),
            None => (s.clone(), 25565),
        };
        targets.push(TargetServer {
            address: format!("{host}:{port}"),
            ip: host.clone(),
            port,
            hostname: host,
            protocol: proto_override.unwrap_or(0),
            online: 1,
            max_players: 20,
            version: String::new(),
            motd: String::new(),
        });
    }

    if targets.is_empty() {
        eprintln!("[error] no matching targets to scan");
        std::process::exit(1);
    }

    let hw = hardware::detect_hardware(500);
    let workers = workers_opt
        .unwrap_or(hw.recommended_bots)
        .clamp(1, targets.len().max(1));

    println!(
        "[mc_bot_client] hw: {} threads, {:.1} GB RAM | targets={} | workers={} | spoof=ON (Forge/Fabric/NeoForge)",
        hw.cpu_threads,
        hw.total_ram_gb,
        targets.len(),
        workers
    );

    let queue = Arc::new(Mutex::new(targets.into_iter().enumerate().collect::<Vec<_>>()));
    let results: Arc<Mutex<Vec<(TargetServer, bot::BotReport)>>> = Arc::new(Mutex::new(Vec::new()));
    let connect_timeout = Duration::from_secs(timeout_sec);
    let observe_duration = Duration::from_secs(observe_sec);

    let mut handles = Vec::with_capacity(workers);
    for wid in 0..workers {
        let q = Arc::clone(&queue);
        let res = Arc::clone(&results);
        let uname = format!("{username}{}", if wid == 0 { String::new() } else { wid.to_string() });
        handles.push(thread::spawn(move || loop {
            let next = {
                let mut g = q.lock().unwrap();
                if g.is_empty() {
                    None
                } else {
                    Some(g.remove(0))
                }
            };
            let Some((_idx, tgt)) = next else { break };

            let Some(sock) = resolve_socket_addr(&tgt.ip, tgt.port) else {
                let mut rep = bot::BotReport::empty("dns_error");
                rep.disconnect_reason = Some(format!("failed resolving {}", tgt.ip));
                res.lock().unwrap().push((tgt, rep));
                continue;
            };

            let mut proto = proto_override.unwrap_or(tgt.protocol);
            if !(47..=900).contains(&proto) {
                if let Ok(slp_res) = slp::ping_slp(sock, &tgt.hostname, tgt.port, Duration::from_secs(2)) {
                    proto = slp_res.protocol;
                }
            }
            if !(47..=900).contains(&proto) {
                proto = 767;
            }

            let block_map = bot::BlockIdMap::load_for_protocol(proto, None);
            let rep = bot::run_bot_probe_with_spoof(
                sock,
                &tgt.hostname,
                tgt.port,
                proto,
                &uname,
                connect_timeout,
                observe_duration,
                block_map.as_ref(),
                true,
            );
            println!(
                "[bot] {:22} | p={:3} | {:12} | loader={:8} | spoof={}/{} | players={} | blocks={} (built={}) | ent={} | {}",
                tgt.address,
                proto,
                rep.status,
                rep.loader_detected,
                rep.spoofed_mods,
                rep.spoofed_channels,
                rep.bot_players.len(),
                rep.non_air_blocks,
                rep.built_blocks,
                rep.entities_total,
                rep.disconnect_reason.as_deref().unwrap_or(&rep.grief_verdict)
            );
            res.lock().unwrap().push((tgt, rep));
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let mut all = results.lock().unwrap();
    all.sort_by(|a, b| {
        let a_ok = a.1.status == "ok";
        let b_ok = b.1.status == "ok";
        b_ok.cmp(&a_ok)
            .then_with(|| b.1.bot_players.len().cmp(&a.1.bot_players.len()))
            .then_with(|| b.1.built_blocks.cmp(&a.1.built_blocks))
            .then_with(|| b.1.entities_total.cmp(&a.1.entities_total))
    });

    let ok_count = all.iter().filter(|(_, r)| r.status == "ok").count();
    println!("\n=== SUMMARY: {ok_count}/{} servers entered PLAY ===", all.len());
    for (tgt, rep) in all.iter().filter(|(_, r)| r.status == "ok") {
        println!(
            "  [OK] {} ({}) | loader={} | spoofMods={} spoofCh={} | players={:?} | built={} | ent={} | {}",
            tgt.address,
            tgt.motd.replace('\n', " "),
            rep.loader_detected,
            rep.spoofed_mods,
            rep.spoofed_channels,
            rep.bot_players,
            rep.built_blocks,
            rep.entities_total,
            rep.grief_verdict
        );
    }

    let mut json_out = String::from("[\n");
    for (idx, (tgt, rep)) in all.iter().enumerate() {
        if idx > 0 {
            json_out.push_str(",\n");
        }
        json_out.push_str(&format!(
            "  {{\"address\":{},\"protocol\":{},\"online_slp\":{},\"version\":{},\"motd\":{},\"bot\":{}}}",
            json_escape(&tgt.address),
            tgt.protocol,
            tgt.online,
            json_escape(&tgt.version),
            json_escape(&tgt.motd),
            rep.to_json()
        ));
    }
    json_out.push_str("\n]\n");
    if let Err(e) = fs::write(&output_path, json_out) {
        eprintln!("[error] failed writing {output_path}: {e}");
    } else {
        println!("[saved] {output_path}");
    }
}
