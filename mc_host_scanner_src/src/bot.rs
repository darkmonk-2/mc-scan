use crate::json::{json_escape, json_opt_str, parse_json, JsonValue};
use crate::slp::write_varint;
use miniz_oxide::deflate::compress_to_vec_zlib;
use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_RAW_PACKET_LEN: usize = 4 * 1024 * 1024;
const MAX_DECOMPRESSED_LEN: usize = 4 * 1024 * 1024;
const MAX_CHUNKS_TRACKED: usize = 25;
const MAX_PACKETS_PER_BOT: usize = 600;
const MAX_ENTITIES_TRACKED: usize = 512;

#[derive(Debug, Clone, Default)]
pub struct BlockIdMap {
    pub state_to_category: HashMap<i32, BlockCategory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCategory {
    Lava,
    Water,
    Fire,
    Tnt,
    Obsidian,
    Cobble,
    PlayerBuilt,
}

impl BlockIdMap {
    /// Optional exact mapping loaded from `block_ids_<protocol>.json` next to exe or CWD.
    /// Format: {"protocol":767,"categories":{"lava":[[min,max],...],"water":[...],"fire":[...],"tnt":[...],"obsidian":[...],"cobble":[...],"player_built":[...]}}
    pub fn load_for_protocol(protocol: i64, search_dir: Option<&Path>) -> Option<Self> {
        let filename = format!("block_ids_{protocol}.json");
        let mut candidates = Vec::new();
        if let Some(d) = search_dir {
            candidates.push(d.join(&filename));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(d) = exe.parent() {
                candidates.push(d.join(&filename));
            }
        }
        candidates.push(Path::new(&filename).to_path_buf());

        for path in candidates {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(map) = Self::parse_json(&raw) {
                    return Some(map);
                }
            }
        }
        None
    }

    fn parse_json(raw: &str) -> Result<Self, String> {
        let root = parse_json(raw)?;
        let cats = root
            .get("categories")
            .ok_or("block_ids JSON missing 'categories'")?;
        let mut map = HashMap::new();
        for (key, cat) in [
            ("lava", BlockCategory::Lava),
            ("water", BlockCategory::Water),
            ("fire", BlockCategory::Fire),
            ("tnt", BlockCategory::Tnt),
            ("obsidian", BlockCategory::Obsidian),
            ("cobble", BlockCategory::Cobble),
            ("player_built", BlockCategory::PlayerBuilt),
        ] {
            if let Some(ranges) = cats.get(key).and_then(JsonValue::as_array) {
                for r in ranges {
                    if let Some(pair) = r.as_array() {
                        if pair.len() == 2 {
                            let a = pair[0].as_i64().unwrap_or(0);
                            let b = pair[1].as_i64().unwrap_or(a);
                            if a >= 0 && b >= a && (b - a) <= 2048 {
                                for id in a..=b {
                                    map.insert(id as i32, cat);
                                }
                            }
                        }
                    } else if let Some(id) = r.as_i64() {
                        if id >= 0 && id <= i32::MAX as i64 {
                            map.insert(id as i32, cat);
                        }
                    }
                }
            }
        }
        Ok(Self {
            state_to_category: map,
        })
    }
}

#[derive(Debug, Clone)]
pub struct BotReport {
    pub status: String, // "ok" | "online_mode" | "disconnected" | "connect_error" | "protocol_unsupported" | "timeout"
    pub auth_required: bool,
    pub disconnect_reason: Option<String>,
    pub bot_players: Vec<String>,
    pub spawn_pos: Option<[f64; 3]>,
    pub chunks_scanned: usize,
    pub non_air_blocks: u64,
    pub block_entities_count: usize,
    pub block_entity_types: Vec<i32>,
    pub entities_total: usize,
    pub entities_near_spawn: usize,
    pub has_life: bool,
    pub player_blocks_near_spawn: bool,
    pub lava_blocks: u64,
    pub water_blocks: u64,
    pub fire_blocks: u64,
    pub tnt_blocks: u64,
    pub obsidian_blocks: u64,
    pub cobble_blocks: u64,
    pub built_blocks: u64,
    pub block_map_loaded: bool,
    pub sky_anomaly_sections: usize,
    pub high_entropy_sections: usize,
    pub max_section_palette: usize,
    pub grief_score: u8,
    pub grief_verdict: String, // "clean" | "suspicious" | "likely_griefed" | "void" | "unknown"
    pub grief_signals: Vec<String>,
    pub loader_detected: String,
    pub spoofed_mods: usize,
    pub spoofed_channels: usize,
    pub duration_ms: u64,
}

impl BotReport {
    pub fn empty(status: &str) -> Self {
        Self {
            status: status.to_string(),
            auth_required: false,
            disconnect_reason: None,
            bot_players: Vec::new(),
            spawn_pos: None,
            chunks_scanned: 0,
            non_air_blocks: 0,
            block_entities_count: 0,
            block_entity_types: Vec::new(),
            entities_total: 0,
            entities_near_spawn: 0,
            has_life: false,
            player_blocks_near_spawn: false,
            lava_blocks: 0,
            water_blocks: 0,
            fire_blocks: 0,
            tnt_blocks: 0,
            obsidian_blocks: 0,
            cobble_blocks: 0,
            built_blocks: 0,
            block_map_loaded: false,
            sky_anomaly_sections: 0,
            high_entropy_sections: 0,
            max_section_palette: 0,
            grief_score: 0,
            grief_verdict: "unknown".to_string(),
            grief_signals: Vec::new(),
            loader_detected: "unknown".to_string(),
            spoofed_mods: 0,
            spoofed_channels: 0,
            duration_ms: 0,
        }
    }

    pub fn to_json(&self) -> String {
        let players: Vec<String> = self.bot_players.iter().map(|s| json_escape(s)).collect();
        let signals: Vec<String> = self.grief_signals.iter().map(|s| json_escape(s)).collect();
        let be_types: Vec<String> = self.block_entity_types.iter().map(|n| n.to_string()).collect();
        let spawn_json = match self.spawn_pos {
            Some([x, y, z]) => format!("[{:.1},{:.1},{:.1}]", x, y, z),
            None => "null".to_string(),
        };
        format!(
            "{{\"status\":{},\"auth_required\":{},\"disconnect_reason\":{},\"bot_players\":[{}],\"spawn_pos\":{},\"chunks_scanned\":{},\"non_air_blocks\":{},\"block_entities_count\":{},\"block_entity_types\":[{}],\"entities_total\":{},\"entities_near_spawn\":{},\"has_life\":{},\"player_blocks_near_spawn\":{},\"lava_blocks\":{},\"water_blocks\":{},\"fire_blocks\":{},\"tnt_blocks\":{},\"obsidian_blocks\":{},\"cobble_blocks\":{},\"built_blocks\":{},\"block_map_loaded\":{},\"sky_anomaly_sections\":{},\"high_entropy_sections\":{},\"max_section_palette\":{},\"grief_score\":{},\"grief_verdict\":{},\"grief_signals\":[{}],\"loader_detected\":{},\"spoofed_mods\":{},\"spoofed_channels\":{},\"duration_ms\":{}}}",
            json_escape(&self.status),
            self.auth_required,
            json_opt_str(self.disconnect_reason.as_deref()),
            players.join(","),
            spawn_json,
            self.chunks_scanned,
            self.non_air_blocks,
            self.block_entities_count,
            be_types.join(","),
            self.entities_total,
            self.entities_near_spawn,
            self.has_life,
            self.player_blocks_near_spawn,
            self.lava_blocks,
            self.water_blocks,
            self.fire_blocks,
            self.tnt_blocks,
            self.obsidian_blocks,
            self.cobble_blocks,
            self.built_blocks,
            self.block_map_loaded,
            self.sky_anomaly_sections,
            self.high_entropy_sections,
            self.max_section_palette,
            self.grief_score,
            json_escape(&self.grief_verdict),
            signals.join(","),
            json_escape(&self.loader_detected),
            self.spoofed_mods,
            self.spoofed_channels,
            self.duration_ms
        )
    }
}

struct PlayPacketIds {
    spawn_entity: i32,
    chunk_data: i32,
    keep_alive_cb: i32,
    keep_alive_sb: i32,
    ping_cb: i32,
    pong_sb: i32,
    player_info_update: i32,
    sync_pos: i32,
    confirm_tp_sb: i32,
    disconnect: i32,
}

fn play_ids_for_protocol(proto: i64) -> Option<PlayPacketIds> {
    match proto {
        764 => Some(PlayPacketIds {
            spawn_entity: 0x01,
            chunk_data: 0x25,
            keep_alive_cb: 0x24,
            keep_alive_sb: 0x14,
            ping_cb: 0x33,
            pong_sb: 0x23,
            player_info_update: 0x3C,
            sync_pos: 0x3E,
            confirm_tp_sb: 0x00,
            disconnect: 0x1A,
        }),
        765 => Some(PlayPacketIds {
            spawn_entity: 0x01,
            chunk_data: 0x25,
            keep_alive_cb: 0x24,
            keep_alive_sb: 0x15,
            ping_cb: 0x33,
            pong_sb: 0x24,
            player_info_update: 0x3C,
            sync_pos: 0x3E,
            confirm_tp_sb: 0x00,
            disconnect: 0x1B,
        }),
        766 | 767 => Some(PlayPacketIds {
            spawn_entity: 0x01,
            chunk_data: 0x27,
            keep_alive_cb: 0x26,
            keep_alive_sb: 0x18,
            ping_cb: 0x35,
            pong_sb: 0x27,
            player_info_update: 0x3E,
            sync_pos: 0x40,
            confirm_tp_sb: 0x00,
            disconnect: 0x1D,
        }),
        768 | 769 => Some(PlayPacketIds {
            spawn_entity: 0x01,
            chunk_data: 0x28,
            keep_alive_cb: 0x27,
            keep_alive_sb: 0x1A,
            ping_cb: 0x36,
            pong_sb: 0x29,
            player_info_update: 0x40,
            sync_pos: 0x42,
            confirm_tp_sb: 0x00,
            disconnect: 0x1D,
        }),
        _ => None,
    }
}

struct ConfigPacketIds {
    disconnect: i32,
    finish_config_cb: i32,
    finish_config_sb: i32,
    keep_alive_cb: i32,
    keep_alive_sb: i32,
    ping_cb: i32,
    pong_sb: i32,
    known_packs_cb: Option<i32>,
    known_packs_sb: Option<i32>,
}

fn config_ids_for_protocol(proto: i64) -> ConfigPacketIds {
    if proto >= 766 {
        ConfigPacketIds {
            disconnect: 0x02,
            finish_config_cb: 0x03,
            finish_config_sb: 0x03,
            keep_alive_cb: 0x04,
            keep_alive_sb: 0x04,
            ping_cb: 0x05,
            pong_sb: 0x05,
            known_packs_cb: Some(0x0E),
            known_packs_sb: Some(0x07),
        }
    } else {
        ConfigPacketIds {
            disconnect: 0x01,
            finish_config_cb: 0x02,
            finish_config_sb: 0x02,
            keep_alive_cb: 0x03,
            keep_alive_sb: 0x03,
            ping_cb: 0x04,
            pong_sb: 0x04,
            known_packs_cb: None,
            known_packs_sb: None,
        }
    }
}

pub fn run_bot_probe(
    addr: SocketAddr,
    handshake_host: &str,
    handshake_port: u16,
    protocol: i64,
    bot_username: &str,
    connect_timeout: Duration,
    observe_duration: Duration,
    block_map: Option<&BlockIdMap>,
) -> BotReport {
    run_bot_probe_with_spoof(
        addr,
        handshake_host,
        handshake_port,
        protocol,
        bot_username,
        connect_timeout,
        observe_duration,
        block_map,
        false,
    )
}

pub fn run_bot_probe_with_spoof(
    addr: SocketAddr,
    handshake_host: &str,
    handshake_port: u16,
    protocol: i64,
    bot_username: &str,
    connect_timeout: Duration,
    observe_duration: Duration,
    block_map: Option<&BlockIdMap>,
    spoof_enabled: bool,
) -> BotReport {
    let proto = if (47..=900).contains(&protocol) {
        protocol
    } else {
        767
    };
    let marker = if spoof_enabled {
        crate::spoof::LoaderMarker::for_protocol(proto)
    } else {
        crate::spoof::LoaderMarker::None
    };
    let mut spoof_state = crate::spoof::SpoofState::new(marker);
    let max_attempts = if spoof_enabled { 4 } else { 1 };
    let mut last_report = BotReport::empty("connect_error");

    for _attempt in 0..max_attempts {
        spoof_state.neoforge_retry_needed = false;
        let rep = run_bot_probe_once(
            addr,
            handshake_host,
            handshake_port,
            proto,
            bot_username,
            connect_timeout,
            observe_duration,
            block_map,
            spoof_enabled,
            marker,
            &mut spoof_state,
        );
        last_report = rep;
        if last_report.status == "ok" || !spoof_state.neoforge_retry_needed {
            break;
        }
    }
    last_report.loader_detected = spoof_state.loader_detected;
    last_report.spoofed_mods = spoof_state.spoofed_mods;
    last_report.spoofed_channels = spoof_state.spoofed_channels;
    last_report
}

fn run_bot_probe_once(
    addr: SocketAddr,
    handshake_host: &str,
    handshake_port: u16,
    proto: i64,
    bot_username: &str,
    connect_timeout: Duration,
    observe_duration: Duration,
    block_map: Option<&BlockIdMap>,
    spoof_enabled: bool,
    marker: crate::spoof::LoaderMarker,
    spoof_state: &mut crate::spoof::SpoofState,
) -> BotReport {
    let start = Instant::now();
    let mut report = BotReport::empty("connect_error");
    report.block_map_loaded = block_map.is_some();

    let mut stream = match TcpStream::connect_timeout(&addr, connect_timeout) {
        Ok(s) => s,
        Err(e) => {
            report.disconnect_reason = Some(format!("connect failed: {e}"));
            report.duration_ms = start.elapsed().as_millis() as u64;
            return report;
        }
    };
    stream.set_read_timeout(Some(connect_timeout.min(Duration::from_secs(3)))).ok();
    stream.set_write_timeout(Some(connect_timeout.min(Duration::from_secs(3)))).ok();
    stream.set_nodelay(true).ok();

    let mut compression: i32 = -1;

    // 1. Handshake (state = 2 [Login])
    let effective_host = if spoof_enabled && !handshake_host.contains('\0') {
        format!("{}{}", handshake_host, marker.suffix())
    } else {
        handshake_host.to_string()
    };
    let mut hs = Vec::with_capacity(effective_host.len() + 16);
    write_varint(&mut hs, 0x00);
    write_varint(&mut hs, proto as i32);
    let hb = effective_host.as_bytes();
    if hb.len() > 255 {
        report.disconnect_reason = Some("handshake host > 255 bytes".to_string());
        report.duration_ms = start.elapsed().as_millis() as u64;
        return report;
    }
    write_varint(&mut hs, hb.len() as i32);
    hs.extend_from_slice(hb);
    hs.extend_from_slice(&handshake_port.to_be_bytes());
    write_varint(&mut hs, 2);
    if let Err(e) = write_packet(&mut stream, &hs, compression) {
        report.disconnect_reason = Some(e);
        report.duration_ms = start.elapsed().as_millis() as u64;
        return report;
    }

    // 2. Login Start
    let mut login = Vec::with_capacity(48);
    write_varint(&mut login, 0x00);
    let clean_name = sanitize_username(bot_username);
    write_string(&mut login, &clean_name);
    let uuid = offline_uuid_bytes(&clean_name);
    if proto >= 764 {
        login.extend_from_slice(&uuid);
    } else if proto >= 761 {
        login.push(1);
        login.extend_from_slice(&uuid);
    } else if proto >= 759 {
        login.push(0); // no sig
        login.push(0); // no uuid
    }
    if let Err(e) = write_packet(&mut stream, &login, compression) {
        report.disconnect_reason = Some(e);
        report.duration_ms = start.elapsed().as_millis() as u64;
        return report;
    }

    // 3. Login state loop
    let login_deadline = Instant::now() + connect_timeout.max(Duration::from_secs(4));
    let mut logged_in = false;
    while Instant::now() < login_deadline {
        let (pkt_id, payload) = match read_packet(&mut stream, compression) {
            Ok(p) => p,
            Err(e) => {
                report.status = "disconnected".to_string();
                report.disconnect_reason = Some(e);
                report.duration_ms = start.elapsed().as_millis() as u64;
                return report;
            }
        };
        match pkt_id {
            0x00 => {
                // Login Disconnect (JSON text)
                let reason = parse_reason_text(&payload);
                let low = reason.to_ascii_lowercase();
                if low.contains("verify username")
                    || low.contains("authentication")
                    || low.contains("mojang")
                    || low.contains("online mode")
                    || low.contains("not authenticated")
                {
                    report.status = "online_mode".to_string();
                    report.auth_required = true;
                } else {
                    report.status = "disconnected".to_string();
                }
                report.disconnect_reason = Some(reason);
                report.duration_ms = start.elapsed().as_millis() as u64;
                return report;
            }
            0x01 => {
                // Encryption Request -> server is online-mode (requires Mojang/MS session auth)
                report.status = "online_mode".to_string();
                report.auth_required = true;
                report.disconnect_reason = Some(
                    "Сервер в online-mode (требуется лицензионная сессия Mojang/Microsoft)".to_string(),
                );
                report.duration_ms = start.elapsed().as_millis() as u64;
                return report;
            }
            0x03 => {
                // Set Compression
                let mut cur = Cursor::new(&payload);
                if let Ok(thresh) = cur.read_varint() {
                    compression = thresh;
                }
            }
            0x02 => {
                // Login Success
                logged_in = true;
                if proto >= 764 {
                    let mut ack = Vec::new();
                    write_varint(&mut ack, 0x03); // Login Acknowledged
                    let _ = write_packet(&mut stream, &ack, compression);
                }
                break;
            }
            0x04 => {
                // Login Plugin Request
                let mut cur = Cursor::new(&payload);
                if let Ok(msg_id) = cur.read_varint() {
                    let mut resp = Vec::new();
                    write_varint(&mut resp, 0x02);
                    write_varint(&mut resp, msg_id);
                    if spoof_enabled {
                        if let Ok(channel) = cur.read_string(256) {
                            let rest = &payload[cur.pos..];
                            if let Some(reply_bytes) = crate::spoof::handle_login_plugin_query(&channel, rest, spoof_state) {
                                resp.push(1); // understood = true
                                resp.extend_from_slice(&reply_bytes);
                            } else {
                                resp.push(0); // understood = false
                            }
                        } else {
                            resp.push(0);
                        }
                    } else {
                        resp.push(0); // understood = false
                    }
                    let _ = write_packet(&mut stream, &resp, compression);
                }
            }
            _ => {}
        }
    }

    if !logged_in {
        report.status = "timeout".to_string();
        report.disconnect_reason = Some("login timeout".to_string());
        report.duration_ms = start.elapsed().as_millis() as u64;
        return report;
    }

    // 4. Configuration state (1.20.2+)
    if proto >= 764 {
        let cids = config_ids_for_protocol(proto);
        let cfg_deadline = Instant::now() + Duration::from_secs(6);
        let mut entered_play = false;
        let mut cfg_packets = 0usize;
        while Instant::now() < cfg_deadline && cfg_packets < 200 {
            cfg_packets += 1;
            let (pkt_id, payload) = match read_packet(&mut stream, compression) {
                Ok(p) => p,
                Err(e) => {
                    report.status = "disconnected".to_string();
                    report.disconnect_reason = Some(format!("config phase error: {e}"));
                    report.duration_ms = start.elapsed().as_millis() as u64;
                    return report;
                }
            };
            if pkt_id == cids.disconnect {
                report.status = "disconnected".to_string();
                report.disconnect_reason = Some(parse_nbt_or_json_reason(&payload));
                report.duration_ms = start.elapsed().as_millis() as u64;
                return report;
            } else if pkt_id == 0x01 && spoof_enabled {
                // Clientbound CustomPayload in Configuration (0x01 across 1.20.2-1.21.11)
                let mut cur = Cursor::new(&payload);
                if let Ok(channel) = cur.read_string(256) {
                    let rest = &payload[cur.pos..];
                    for (reply_ch, reply_bytes) in crate::spoof::handle_config_custom_payload(&channel, rest, spoof_state) {
                        let mut out = Vec::with_capacity(reply_ch.len() + reply_bytes.len() + 8);
                        write_varint(&mut out, 0x02); // Serverbound CustomPayload in Configuration
                        write_string(&mut out, &reply_ch);
                        out.extend_from_slice(&reply_bytes);
                        let _ = write_packet(&mut stream, &out, compression);
                    }
                }
            } else if pkt_id == cids.keep_alive_cb {
                let mut resp = Vec::with_capacity(12);
                write_varint(&mut resp, cids.keep_alive_sb);
                resp.extend_from_slice(&payload);
                let _ = write_packet(&mut stream, &resp, compression);
            } else if pkt_id == cids.ping_cb {
                let mut resp = Vec::with_capacity(8);
                write_varint(&mut resp, cids.pong_sb);
                resp.extend_from_slice(&payload);
                let _ = write_packet(&mut stream, &resp, compression);
            } else if Some(pkt_id) == cids.known_packs_cb {
                if let Some(sb) = cids.known_packs_sb {
                    let mut resp = Vec::new();
                    write_varint(&mut resp, sb);
                    write_varint(&mut resp, 0);
                    let _ = write_packet(&mut stream, &resp, compression);
                }
            } else if pkt_id == cids.finish_config_cb {
                let mut resp = Vec::new();
                write_varint(&mut resp, cids.finish_config_sb);
                let _ = write_packet(&mut stream, &resp, compression);
                entered_play = true;
                break;
            }
        }
        if !entered_play {
            report.status = "timeout".to_string();
            report.disconnect_reason = Some("configuration timeout".to_string());
            report.duration_ms = start.elapsed().as_millis() as u64;
            return report;
        }
    }

    // 5. Play state recon
    let Some(pids) = play_ids_for_protocol(proto) else {
        report.status = "protocol_unsupported".to_string();
        report.disconnect_reason = Some(format!(
            "Login ok (offline-mode), но авторазбор чанков поддерживается для protocol 764-769 (1.20.2-1.21.4); получен {proto}"
        ));
        report.duration_ms = start.elapsed().as_millis() as u64;
        return report;
    };

    let play_deadline = Instant::now() + observe_duration.max(Duration::from_secs(2));
    stream.set_read_timeout(Some(Duration::from_millis(900))).ok();

    let mut player_set: HashSet<String> = HashSet::new();
    let mut be_types_set: HashSet<i32> = HashSet::new();
    let mut entity_ids_seen: HashSet<i32> = HashSet::new();
    let mut packet_count = 0usize;
    let mut spawn_pos: Option<[f64; 3]> = None;

    while Instant::now() < play_deadline && packet_count < MAX_PACKETS_PER_BOT {
        let (pkt_id, payload) = match read_packet(&mut stream, compression) {
            Ok(p) => p,
            Err(e) => {
                if e.contains("timed out") || e.contains("10060") || e.contains("WouldBlock") {
                    continue;
                }
                if report.chunks_scanned > 0 || !player_set.is_empty() || spawn_pos.is_some() {
                    break;
                }
                report.status = "disconnected".to_string();
                report.disconnect_reason = Some(e);
                report.duration_ms = start.elapsed().as_millis() as u64;
                return report;
            }
        };
        packet_count += 1;

        if pkt_id == pids.disconnect {
            if report.chunks_scanned == 0 && player_set.is_empty() && spawn_pos.is_none() {
                report.status = "disconnected".to_string();
            } else {
                report.status = "ok".to_string();
            }
            report.disconnect_reason = Some(parse_nbt_or_json_reason(&payload));
            break;
        } else if pkt_id == pids.keep_alive_cb {
            let mut resp = Vec::with_capacity(12);
            write_varint(&mut resp, pids.keep_alive_sb);
            resp.extend_from_slice(&payload);
            let _ = write_packet(&mut stream, &resp, compression);
        } else if pkt_id == pids.ping_cb {
            let mut resp = Vec::with_capacity(8);
            write_varint(&mut resp, pids.pong_sb);
            resp.extend_from_slice(&payload);
            let _ = write_packet(&mut stream, &resp, compression);
        } else if pkt_id == pids.sync_pos {
            let mut cur = Cursor::new(&payload);
            if proto >= 768 {
                if let Ok(tp_id) = cur.read_varint() {
                    if let (Ok(x), Ok(y), Ok(z)) = (cur.read_f64(), cur.read_f64(), cur.read_f64()) {
                        if x.is_finite() && y.is_finite() && z.is_finite() {
                            spawn_pos = Some([x, y, z]);
                        }
                    }
                    let mut ack = Vec::new();
                    write_varint(&mut ack, pids.confirm_tp_sb);
                    write_varint(&mut ack, tp_id);
                    let _ = write_packet(&mut stream, &ack, compression);
                }
            } else if let (Ok(x), Ok(y), Ok(z)) = (cur.read_f64(), cur.read_f64(), cur.read_f64()) {
                if x.is_finite() && y.is_finite() && z.is_finite() {
                    spawn_pos = Some([x, y, z]);
                }
                let _ = cur.read_f32();
                let _ = cur.read_f32();
                let _ = cur.read_u8();
                if let Ok(tp_id) = cur.read_varint() {
                    let mut ack = Vec::new();
                    write_varint(&mut ack, pids.confirm_tp_sb);
                    write_varint(&mut ack, tp_id);
                    let _ = write_packet(&mut stream, &ack, compression);
                }
            }
        } else if pkt_id == pids.player_info_update {
            parse_player_info_names(&payload, &mut player_set);
        } else if pkt_id == pids.spawn_entity {
            if entity_ids_seen.len() < MAX_ENTITIES_TRACKED {
                let mut cur = Cursor::new(&payload);
                if let Ok(eid) = cur.read_varint() {
                    if entity_ids_seen.insert(eid) {
                        let _ = cur.skip(16); // uuid
                        let _ = cur.read_varint(); // type id
                        if let (Ok(x), Ok(y), Ok(z)) = (cur.read_f64(), cur.read_f64(), cur.read_f64()) {
                            report.entities_total += 1;
                            if let Some([sx, sy, sz]) = spawn_pos {
                                let dx = x - sx;
                                let dy = y - sy;
                                let dz = z - sz;
                                if dx * dx + dy * dy + dz * dz <= 48.0 * 48.0 {
                                    report.entities_near_spawn += 1;
                                }
                            } else {
                                report.entities_near_spawn += 1;
                            }
                        }
                    }
                }
            }
        } else if pkt_id == pids.chunk_data && report.chunks_scanned < MAX_CHUNKS_TRACKED {
            analyze_chunk_packet(&payload, proto, block_map, &mut report, &mut be_types_set);
        }
    }

    report.spawn_pos = spawn_pos;
    let mut players: Vec<String> = player_set
        .into_iter()
        .filter(|n| !n.eq_ignore_ascii_case(&clean_name))
        .collect();
    players.sort();
    report.bot_players = players;

    let mut be_types: Vec<i32> = be_types_set.into_iter().collect();
    be_types.sort();
    report.block_entity_types = be_types;

    if report.status != "disconnected" {
        report.status = "ok".to_string();
    }

    finalize_heuristics(&mut report);
    report.duration_ms = start.elapsed().as_millis() as u64;
    report
}

fn finalize_heuristics(report: &mut BotReport) {
    report.player_blocks_near_spawn = report.block_entities_count > 0 || report.built_blocks > 0;
    report.has_life = report.entities_total > 0
        || !report.bot_players.is_empty()
        || report.block_entities_count > 0;

    if report.chunks_scanned == 0 {
        report.grief_verdict = "unknown".to_string();
        return;
    }

    let mut score: u32 = 0;
    let mut signals = Vec::new();

    if report.non_air_blocks == 0 {
        report.grief_verdict = "void".to_string();
        report.grief_signals.push("empty_void_spawn".to_string());
        report.grief_score = 0;
        return;
    }

    if report.block_map_loaded {
        if report.lava_blocks >= 40 {
            score += 45;
            signals.push(format!("heavy_lava({})", report.lava_blocks));
        } else if report.lava_blocks >= 10 {
            score += 20;
            signals.push(format!("lava_present({})", report.lava_blocks));
        }
        if report.fire_blocks >= 8 {
            score += 25;
            signals.push(format!("fire({})", report.fire_blocks));
        }
        if report.tnt_blocks >= 4 {
            score += 35;
            signals.push(format!("tnt({})", report.tnt_blocks));
        }
        if report.cobble_blocks >= 80 && report.lava_blocks >= 6 && report.water_blocks >= 6 {
            score += 30;
            signals.push("lavacast_pattern".to_string());
        }
        if report.obsidian_blocks >= 25 {
            score += 15;
            signals.push(format!("obsidian_cluster({})", report.obsidian_blocks));
        }
    }

    if report.sky_anomaly_sections >= 2 {
        score += 20;
        signals.push(format!("sky_pillars_or_bridges({})", report.sky_anomaly_sections));
    }
    if report.high_entropy_sections >= 3 {
        score += 15;
        signals.push(format!("surface_clutter({})", report.high_entropy_sections));
    }
    if report.block_entities_count >= 12 {
        signals.push(format!("dense_player_base_entities({})", report.block_entities_count));
    } else if report.block_entities_count > 0 {
        signals.push(format!("block_entities({})", report.block_entities_count));
    }
    if !report.block_map_loaded && report.lava_blocks == 0 {
        signals.push("structural_only_no_block_map".to_string());
    }

    let capped = score.min(100) as u8;
    report.grief_score = capped;
    report.grief_signals = signals;
    report.grief_verdict = if capped >= 50 {
        "likely_griefed".to_string()
    } else if capped >= 20 {
        "suspicious".to_string()
    } else {
        "clean".to_string()
    };
}

fn parse_player_info_names(payload: &[u8], out: &mut HashSet<String>) {
    let mut cur = Cursor::new(payload);
    let Ok(actions) = cur.read_u8() else { return };
    if (actions & 0x01) == 0 {
        return; // ADD_PLAYER not set
    }
    let Ok(count) = cur.read_varint() else { return };
    let count = count.clamp(0, 128) as usize;
    for _ in 0..count {
        if cur.skip(16).is_err() {
            break;
        }
        if let Ok(name) = cur.read_string(32) {
            let clean = strip_mc_codes_bot(&name);
            let trimmed = clean.trim();
            if !trimmed.is_empty() && out.len() < 128 {
                out.insert(trimmed.to_string());
            }
        } else {
            break;
        }
        // Only safely parse further if no other trailing variable-length fields block subsequent entries.
        if let Ok(props) = cur.read_varint() {
            if props < 0 || props > 16 {
                break;
            }
            let mut ok = true;
            for _ in 0..props {
                if cur.read_string(128).is_err() || cur.read_string(4096).is_err() {
                    ok = false;
                    break;
                }
                match cur.read_u8() {
                    Ok(1) => {
                        if cur.read_string(4096).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    Ok(0) => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
        } else {
            break;
        }
        // Remaining action fields for this player (if any) vary by version; stop if extra actions present.
        if (actions & !0x01) != 0 {
            break;
        }
    }
}

fn analyze_chunk_packet(
    payload: &[u8],
    _proto: i64,
    block_map: Option<&BlockIdMap>,
    report: &mut BotReport,
    be_types_set: &mut HashSet<i32>,
) {
    let mut cur = Cursor::new(payload);
    if cur.read_i32().is_err() || cur.read_i32().is_err() {
        return; // chunk_x, chunk_z
    }
    // 1.20.2+ sends rootless NBT TAG_Compound for heightmaps
    if skip_nbt_compound_rootless(&mut cur).is_err() {
        return;
    }
    let Ok(data_len) = cur.read_varint() else { return };
    if data_len < 0 || (data_len as usize) > 1024 * 1024 {
        return;
    }
    let Ok(section_bytes) = cur.read_bytes(data_len as usize) else { return };

    let mut scur = Cursor::new(section_bytes);
    let mut section_idx = 0usize;
    while scur.remaining() >= 3 && section_idx < 32 {
        let Ok(non_air_i16) = scur.read_i16() else { break };
        let non_air = non_air_i16.max(0) as u64;
        report.non_air_blocks = report.non_air_blocks.saturating_add(non_air);

        // Parse block paletted container
        let Ok(bpe) = scur.read_u8() else { break };
        let palette_len: usize;
        if bpe == 0 {
            let Ok(single_id) = scur.read_varint() else { break };
            palette_len = 1;
            if let Some(bm) = block_map {
                if let Some(cat) = bm.state_to_category.get(&single_id) {
                    add_block_count(report, *cat, 4096);
                }
            }
        } else if bpe <= 8 {
            let Ok(plen) = scur.read_varint() else { break };
            if plen < 0 || plen > 1024 {
                break;
            }
            palette_len = plen as usize;
            let mut palette = Vec::with_capacity(palette_len);
            let mut ok = true;
            for _ in 0..palette_len {
                match scur.read_varint() {
                    Ok(v) => palette.push(v),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            let Ok(longs_len) = scur.read_varint() else { break };
            if longs_len < 0 || longs_len > 2048 {
                break;
            }
            let Ok(long_bytes) = scur.read_bytes((longs_len as usize) * 8) else { break };
            if let Some(bm) = block_map {
                count_packed_blocks(long_bytes, bpe, Some(&palette), bm, report);
            }
        } else {
            let Ok(longs_len) = scur.read_varint() else { break };
            if longs_len < 0 || longs_len > 2048 {
                break;
            }
            let Ok(long_bytes) = scur.read_bytes((longs_len as usize) * 8) else { break };
            palette_len = 64; // direct global palette implies high variety
            if let Some(bm) = block_map {
                count_packed_blocks(long_bytes, bpe, None, bm, report);
            }
        }

        // Skip biome paletted container
        if skip_paletted_container(&mut scur).is_err() {
            break;
        }

        if palette_len > report.max_section_palette {
            report.max_section_palette = palette_len;
        }
        // Heuristic: high-altitude sparse sections (in overworld -64..320, section >= 12 is Y >= 128)
        if section_idx >= 12 && (5..=250).contains(&non_air) {
            report.sky_anomaly_sections += 1;
        }
        if section_idx >= 4 && palette_len >= 28 && non_air >= 50 {
            report.high_entropy_sections += 1;
        }
        section_idx += 1;
    }

    // Parse Block Entities list following chunk section data
    if let Ok(be_count) = cur.read_varint() {
        let count = be_count.clamp(0, 512) as usize;
        for _ in 0..count {
            if cur.read_u8().is_err() || cur.read_i16().is_err() {
                break;
            }
            let Ok(be_type) = cur.read_varint() else { break };
            report.block_entities_count += 1;
            if be_types_set.len() < 64 {
                be_types_set.insert(be_type);
            }
            if skip_nbt_value_rootless(&mut cur).is_err() {
                break;
            }
        }
    }

    report.chunks_scanned += 1;
}

fn count_packed_blocks(
    long_bytes: &[u8],
    bpe: u8,
    palette: Option<&[i32]>,
    bm: &BlockIdMap,
    report: &mut BotReport,
) {
    let entries_per_long = (64 / (bpe as usize)).max(1);
    let mask = if bpe >= 32 { u64::MAX } else { (1u64 << bpe) - 1 };
    let mut visited = 0usize;
    for chunk in long_bytes.chunks_exact(8) {
        let word = u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        for i in 0..entries_per_long {
            if visited >= 4096 {
                return;
            }
            let raw_idx = ((word >> (i * (bpe as usize))) & mask) as usize;
            let state_id = match palette {
                Some(pal) => match pal.get(raw_idx) {
                    Some(&id) => id,
                    None => {
                        visited += 1;
                        continue;
                    }
                },
                None => raw_idx as i32,
            };
            if let Some(cat) = bm.state_to_category.get(&state_id) {
                add_block_count(report, *cat, 1);
            }
            visited += 1;
        }
    }
}

fn add_block_count(report: &mut BotReport, cat: BlockCategory, n: u64) {
    match cat {
        BlockCategory::Lava => report.lava_blocks = report.lava_blocks.saturating_add(n),
        BlockCategory::Water => report.water_blocks = report.water_blocks.saturating_add(n),
        BlockCategory::Fire => report.fire_blocks = report.fire_blocks.saturating_add(n),
        BlockCategory::Tnt => report.tnt_blocks = report.tnt_blocks.saturating_add(n),
        BlockCategory::Obsidian => report.obsidian_blocks = report.obsidian_blocks.saturating_add(n),
        BlockCategory::Cobble => report.cobble_blocks = report.cobble_blocks.saturating_add(n),
        BlockCategory::PlayerBuilt => report.built_blocks = report.built_blocks.saturating_add(n),
    }
}

fn skip_paletted_container(cur: &mut Cursor<'_>) -> Result<(), String> {
    let bpe = cur.read_u8()?;
    if bpe == 0 {
        cur.read_varint()?;
        return Ok(());
    }
    if bpe <= 3 {
        let plen = cur.read_varint()?;
        if plen < 0 || plen > 256 {
            return Err("invalid biome palette".to_string());
        }
        for _ in 0..plen {
            cur.read_varint()?;
        }
    }
    let longs_len = cur.read_varint()?;
    if longs_len < 0 || longs_len > 1024 {
        return Err("invalid biome longs".to_string());
    }
    cur.skip((longs_len as usize) * 8)
}

fn skip_nbt_value_rootless(cur: &mut Cursor<'_>) -> Result<(), String> {
    let tag = cur.read_u8()?;
    if tag == 0 {
        return Ok(());
    }
    if tag == 10 {
        return skip_nbt_payload(cur, 10, 0);
    }
    skip_nbt_payload(cur, tag, 0)
}

fn skip_nbt_compound_rootless(cur: &mut Cursor<'_>) -> Result<(), String> {
    let tag = cur.read_u8()?;
    if tag == 0 {
        return Ok(());
    }
    if tag != 10 {
        return Err(format!("expected NBT TAG_Compound (10), got {tag}"));
    }
    skip_nbt_payload(cur, 10, 0)
}

fn skip_nbt_payload(cur: &mut Cursor<'_>, tag: u8, depth: usize) -> Result<(), String> {
    if depth > 24 {
        return Err("NBT nesting too deep".to_string());
    }
    match tag {
        0 => Ok(()),
        1 => cur.skip(1),
        2 => cur.skip(2),
        3 | 5 => cur.skip(4),
        4 | 6 => cur.skip(8),
        7 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 1024 * 1024 {
                return Err("NBT byte array size invalid".to_string());
            }
            cur.skip(n as usize)
        }
        8 => {
            let n = cur.read_u16()? as usize;
            cur.skip(n)
        }
        9 => {
            let elem_tag = cur.read_u8()?;
            let n = cur.read_i32()?;
            if n < 0 || n > 16384 {
                return Err("NBT list size invalid".to_string());
            }
            for _ in 0..n {
                skip_nbt_payload(cur, elem_tag, depth + 1)?;
            }
            Ok(())
        }
        10 => {
            let mut guard = 0usize;
            loop {
                guard += 1;
                if guard > 4096 {
                    return Err("NBT compound too large".to_string());
                }
                let t = cur.read_u8()?;
                if t == 0 {
                    return Ok(());
                }
                let name_len = cur.read_u16()? as usize;
                cur.skip(name_len)?;
                skip_nbt_payload(cur, t, depth + 1)?;
            }
        }
        11 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 262144 {
                return Err("NBT int array size invalid".to_string());
            }
            cur.skip((n as usize) * 4)
        }
        12 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 131072 {
                return Err("NBT long array size invalid".to_string());
            }
            cur.skip((n as usize) * 8)
        }
        _ => Err(format!("unknown NBT tag {tag}")),
    }
}

fn strip_mc_codes_bot(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '§' {
            let _ = chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

fn parse_nbt_or_json_reason(payload: &[u8]) -> String {
    if let Some(&first) = payload.first() {
        if first == 10 || first == 8 {
            let mut cur = Cursor::new(&payload[1..]);
            let mut out = Vec::new();
            if extract_nbt_strings(&mut cur, first, 0, &mut out).is_ok() && !out.is_empty() {
                let joined = out.join(" ").trim().to_string();
                if !joined.is_empty() {
                    return strip_mc_codes_bot(&joined);
                }
            }
        }
    }
    parse_reason_text(payload)
}

fn extract_nbt_strings(
    cur: &mut Cursor<'_>,
    tag: u8,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > 16 || out.len() > 64 {
        return Ok(());
    }
    match tag {
        0 => Ok(()),
        1 => cur.skip(1),
        2 => cur.skip(2),
        3 | 5 => cur.skip(4),
        4 | 6 => cur.skip(8),
        7 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 65536 {
                return Err("nbt byte[]".to_string());
            }
            cur.skip(n as usize)
        }
        8 => {
            let n = cur.read_u16()? as usize;
            let b = cur.read_bytes(n)?;
            let s = String::from_utf8_lossy(b).trim().to_string();
            if !s.is_empty() && s != "translate" && s != "text" && s != "extra" && s != "with" {
                out.push(s);
            }
            Ok(())
        }
        9 => {
            let elem_tag = cur.read_u8()?;
            let n = cur.read_i32()?;
            if n < 0 || n > 256 {
                return Err("nbt list".to_string());
            }
            for _ in 0..n {
                extract_nbt_strings(cur, elem_tag, depth + 1, out)?;
            }
            Ok(())
        }
        10 => {
            let mut guard = 0usize;
            loop {
                guard += 1;
                if guard > 256 {
                    return Err("nbt compound".to_string());
                }
                let t = cur.read_u8()?;
                if t == 0 {
                    return Ok(());
                }
                let name_len = cur.read_u16()? as usize;
                let key_bytes = cur.read_bytes(name_len)?;
                let key = String::from_utf8_lossy(key_bytes);
                if matches!(key.as_ref(), "text" | "translate" | "fallback" | "extra" | "with") {
                    extract_nbt_strings(cur, t, depth + 1, out)?;
                } else {
                    skip_nbt_payload(cur, t, depth + 1)?;
                }
            }
        }
        11 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 65536 {
                return Err("nbt int[]".to_string());
            }
            cur.skip((n as usize) * 4)
        }
        12 => {
            let n = cur.read_i32()?;
            if n < 0 || n > 32768 {
                return Err("nbt long[]".to_string());
            }
            cur.skip((n as usize) * 8)
        }
        _ => Err("nbt tag".to_string()),
    }
}

fn parse_reason_text(payload: &[u8]) -> String {
    let mut cur = Cursor::new(payload);
    if let Ok(s) = cur.read_string(32768) {
        let trimmed = s.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('"') {
            if let Ok(val) = parse_json(trimmed) {
                let mut out = String::new();
                collect_text(&val, &mut out);
                let clean = out.trim().to_string();
                if !clean.is_empty() {
                    return clean;
                }
            }
        }
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "disconnected".to_string()
}

fn collect_text(val: &JsonValue, out: &mut String) {
    match val {
        JsonValue::String(s) => out.push_str(s),
        JsonValue::Array(arr) => {
            for item in arr {
                collect_text(item, out);
            }
        }
        JsonValue::Object(_) => {
            if let Some(t) = val.get("text").and_then(JsonValue::as_str) {
                out.push_str(t);
            }
            if let Some(extra) = val.get("extra").and_then(JsonValue::as_array) {
                for item in extra {
                    collect_text(item, out);
                }
            }
        }
        _ => {}
    }
}

fn sanitize_username(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(16)
        .collect();
    if cleaned.len() >= 3 {
        cleaned
    } else {
        "ReconBot".to_string()
    }
}

fn offline_uuid_bytes(username: &str) -> [u8; 16] {
    // Deterministic 16-byte v3-style offline identifier
    let seed = format!("OfflinePlayer:{username}");
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for b in seed.bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (b as u64).rotate_left(3);
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&h1.to_be_bytes());
    bytes[8..].copy_from_slice(&h2.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0F) | 0x30;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    bytes
}

fn write_string(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    write_varint(buf, b.len() as i32);
    buf.extend_from_slice(b);
}

fn write_packet(stream: &mut TcpStream, payload: &[u8], compression: i32) -> Result<(), String> {
    let mut frame = Vec::new();
    if compression >= 0 {
        if payload.len() >= compression as usize {
            let compressed = compress_to_vec_zlib(payload, 4);
            let mut inner = Vec::with_capacity(compressed.len() + 5);
            write_varint(&mut inner, payload.len() as i32);
            inner.extend_from_slice(&compressed);
            write_varint(&mut frame, inner.len() as i32);
            frame.extend_from_slice(&inner);
        } else {
            let mut inner = Vec::with_capacity(payload.len() + 5);
            write_varint(&mut inner, 0);
            inner.extend_from_slice(payload);
            write_varint(&mut frame, inner.len() as i32);
            frame.extend_from_slice(&inner);
        }
    } else {
        write_varint(&mut frame, payload.len() as i32);
        frame.extend_from_slice(payload);
    }
    stream
        .write_all(&frame)
        .map_err(|e| format!("write error: {e}"))
}

fn read_packet(stream: &mut TcpStream, compression: i32) -> Result<(i32, Vec<u8>), String> {
    let packet_len = read_varint_stream(stream)? as usize;
    if packet_len == 0 || packet_len > MAX_RAW_PACKET_LEN {
        return Err(format!("invalid packet length {packet_len}"));
    }
    let mut raw = vec![0u8; packet_len];
    stream
        .read_exact(&mut raw)
        .map_err(|e| format!("read error: {e}"))?;

    let decompressed = if compression >= 0 {
        let mut cur = Cursor::new(&raw);
        let data_len = cur.read_varint()?;
        if data_len == 0 {
            raw[cur.pos..].to_vec()
        } else if data_len > 0 && (data_len as usize) <= MAX_DECOMPRESSED_LEN {
            decompress_to_vec_zlib_with_limit(&raw[cur.pos..], MAX_DECOMPRESSED_LEN)
                .map_err(|e| format!("zlib error: {e:?}"))?
        } else {
            return Err(format!("invalid decompressed length {data_len}"));
        }
    } else {
        raw
    };

    let mut cur = Cursor::new(&decompressed);
    let pkt_id = cur.read_varint()?;
    let body = decompressed[cur.pos..].to_vec();
    Ok((pkt_id, body))
}

fn read_varint_stream<R: Read>(r: &mut R) -> Result<i32, String> {
    let mut num = 0usize;
    let mut result = 0u32;
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b).map_err(|e| format!("{e}"))?;
        result |= ((b[0] & 0x7F) as u32) << (7 * num);
        num += 1;
        if num > 5 {
            return Err("VarInt too large".to_string());
        }
        if (b[0] & 0x80) == 0 {
            return Ok(result as i32);
        }
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
    fn skip(&mut self, n: usize) -> Result<(), String> {
        let end = self.pos.checked_add(n).ok_or("overflow")?;
        if end > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        self.pos = end;
        Ok(())
    }
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("overflow")?;
        if end > self.bytes.len() {
            return Err("unexpected EOF".to_string());
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }
    fn read_i16(&mut self) -> Result<i16, String> {
        let b = self.read_bytes(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }
    fn read_u16(&mut self) -> Result<u16, String> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn read_i32(&mut self) -> Result<i32, String> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_f32(&mut self) -> Result<f32, String> {
        let b = self.read_bytes(4)?;
        Ok(f32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_f64(&mut self) -> Result<f64, String> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn read_varint(&mut self) -> Result<i32, String> {
        let mut num = 0usize;
        let mut result = 0u32;
        loop {
            let byte = self.read_u8()?;
            result |= ((byte & 0x7F) as u32) << (7 * num);
            num += 1;
            if num > 5 {
                return Err("VarInt too large".to_string());
            }
            if (byte & 0x80) == 0 {
                return Ok(result as i32);
            }
        }
    }
    fn read_string(&mut self, max_bytes: usize) -> Result<String, String> {
        let len = self.read_varint()?;
        if len < 0 || (len as usize) > max_bytes {
            return Err("string length out of bounds".to_string());
        }
        let b = self.read_bytes(len as usize)?;
        std::str::from_utf8(b)
            .map(|s| s.to_string())
            .map_err(|_| "invalid UTF-8 string".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn bot_completes_login_config_and_play_recon_on_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Handshake + Login Start
            let _ = read_packet(&mut sock, -1).unwrap();
            let _ = read_packet(&mut sock, -1).unwrap();

            // Set Compression (threshold = 0 -> compress everything!)
            let mut comp = Vec::new();
            write_varint(&mut comp, 0x03);
            write_varint(&mut comp, 0);
            write_packet(&mut sock, &comp, -1).unwrap();

            // Login Success (0x02)
            let mut ok = Vec::new();
            write_varint(&mut ok, 0x02);
            ok.extend_from_slice(&[0u8; 16]);
            write_string(&mut ok, "ReconBot");
            write_varint(&mut ok, 0);
            write_packet(&mut sock, &ok, 0).unwrap();

            // Login Acknowledged (0x03)
            let (ack_id, _) = read_packet(&mut sock, 0).unwrap();
            assert_eq!(ack_id, 0x03);

            // Finish Configuration (0x03 for proto 767)
            let mut fc = Vec::new();
            write_varint(&mut fc, 0x03);
            write_packet(&mut sock, &fc, 0).unwrap();
            let (fc_ack, _) = read_packet(&mut sock, 0).unwrap();
            assert_eq!(fc_ack, 0x03);

            // Play: Player Info Update (0x3E) with ADD_PLAYER = 0x01
            let mut pi = Vec::new();
            write_varint(&mut pi, 0x3E);
            pi.push(0x01);
            write_varint(&mut pi, 1);
            pi.extend_from_slice(&[1u8; 16]);
            write_string(&mut pi, "Steve");
            write_varint(&mut pi, 0);
            write_packet(&mut sock, &pi, 0).unwrap();

            // Play: Synchronize Player Position (0x40)
            let mut sp = Vec::new();
            write_varint(&mut sp, 0x40);
            sp.extend_from_slice(&10.0f64.to_be_bytes());
            sp.extend_from_slice(&64.0f64.to_be_bytes());
            sp.extend_from_slice(&(-5.0f64).to_be_bytes());
            sp.extend_from_slice(&0.0f32.to_be_bytes());
            sp.extend_from_slice(&0.0f32.to_be_bytes());
            sp.push(0);
            write_varint(&mut sp, 42);
            write_packet(&mut sock, &sp, 0).unwrap();
            let (tp_id, _) = read_packet(&mut sock, 0).unwrap();
            assert_eq!(tp_id, 0x00);

            // Play: Spawn Entity (0x01)
            let mut ent = Vec::new();
            write_varint(&mut ent, 0x01);
            write_varint(&mut ent, 99);
            ent.extend_from_slice(&[2u8; 16]);
            write_varint(&mut ent, 25);
            ent.extend_from_slice(&12.0f64.to_be_bytes());
            ent.extend_from_slice(&64.0f64.to_be_bytes());
            ent.extend_from_slice(&(-4.0f64).to_be_bytes());
            write_packet(&mut sock, &ent, 0).unwrap();

            // Play: Chunk Data (0x27) with 1 section (single-valued lava ID 102) + 1 block entity
            let mut ch = Vec::new();
            write_varint(&mut ch, 0x27);
            ch.extend_from_slice(&0i32.to_be_bytes());
            ch.extend_from_slice(&0i32.to_be_bytes());
            ch.push(10); // rootless TAG_Compound
            ch.push(0); // TAG_End
            let mut sec = Vec::new();
            sec.extend_from_slice(&4096i16.to_be_bytes());
            sec.push(0); // bpe 0
            write_varint(&mut sec, 102); // lava
            sec.push(0); // biome bpe 0
            write_varint(&mut sec, 0);
            write_varint(&mut ch, sec.len() as i32);
            ch.extend_from_slice(&sec);
            write_varint(&mut ch, 1); // 1 block entity
            ch.push(0x12);
            ch.extend_from_slice(&64i16.to_be_bytes());
            write_varint(&mut ch, 0); // chest type
            ch.push(0); // TAG_End
            write_packet(&mut sock, &ch, 0).unwrap();
        });

        let mut bm = BlockIdMap::default();
        bm.state_to_category.insert(102, BlockCategory::Lava);

        let report = run_bot_probe(
            addr,
            "127.0.0.1",
            addr.port(),
            767,
            "ReconBot",
            Duration::from_secs(2),
            Duration::from_secs(2),
            Some(&bm),
        );
        srv.join().unwrap();

        assert_eq!(report.status, "ok");
        assert_eq!(report.bot_players, vec!["Steve".to_string()]);
        assert_eq!(report.entities_near_spawn, 1);
        assert!(report.has_life);
        assert!(report.player_blocks_near_spawn);
        assert_eq!(report.block_entities_count, 1);
        assert_eq!(report.lava_blocks, 4096);
        assert_eq!(report.grief_verdict, "suspicious");
    }

    #[test]
    fn bot_detects_online_mode_encryption_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_packet(&mut sock, -1).unwrap();
            let _ = read_packet(&mut sock, -1).unwrap();
            let mut enc = Vec::new();
            write_varint(&mut enc, 0x01); // Encryption Request
            write_string(&mut enc, "");
            write_packet(&mut sock, &enc, -1).unwrap();
        });

        let report = run_bot_probe(
            addr,
            "127.0.0.1",
            addr.port(),
            767,
            "ReconBot",
            Duration::from_secs(2),
            Duration::from_secs(1),
            None,
        );
        srv.join().unwrap();
        assert_eq!(report.status, "online_mode");
        assert!(report.auth_required);
    }

    #[test]
    fn parses_nbt_disconnect_and_strips_color_codes() {
        // Rootless TAG_Compound { "text": "§cNot allowed" }
        let mut nbt = vec![10u8, 8u8, 0, 4];
        nbt.extend_from_slice(b"text");
        let msg = "§cNot allowed".as_bytes();
        nbt.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        nbt.extend_from_slice(msg);
        nbt.push(0); // TAG_End
        assert_eq!(parse_nbt_or_json_reason(&nbt), "Not allowed");
        assert_eq!(strip_mc_codes_bot("§a§lSteve"), "Steve");
    }
}
