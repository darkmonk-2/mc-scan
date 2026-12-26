use std::collections::{BTreeMap, BTreeSet};

/// Loader / handshake marker selected for a target protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderMarker {
    None,
    Fml2,
    Fml3,
    NeoForge,
}

impl LoaderMarker {
    pub fn for_protocol(protocol: i64) -> Self {
        if (759..=763).contains(&protocol) {
            Self::Fml3
        } else if (735..=758).contains(&protocol) {
            Self::Fml2
        } else if protocol >= 764 {
            Self::NeoForge
        } else {
            Self::None
        }
    }

    pub fn suffix(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Fml2 => "\0FML2\0",
            Self::Fml3 => "\0FML3\0",
            Self::NeoForge => "\0NEOFORGE\0",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "vanilla",
            Self::Fml2 | Self::Fml3 => "forge",
            Self::NeoForge => "neoforge",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpoofState {
    pub loader_detected: String,
    pub server_brand: String,
    pub spoofed_mods: usize,
    pub spoofed_channels: usize,
    /// Learned NeoForge channels: (phase, channel_id, version, flow)
    /// phase: 4 = CONFIGURATION, 1 = PLAY
    pub neoforge_channels: BTreeMap<(i32, String), (String, i32)>,
    pub neoforge_retry_needed: bool,
}

impl SpoofState {
    pub fn new(marker: LoaderMarker) -> Self {
        Self {
            loader_detected: marker.label().to_string(),
            ..Default::default()
        }
    }
}

pub fn write_varint(buf: &mut Vec<u8>, mut val: i32) {
    let mut u = val as u32;
    loop {
        if (u & !0x7F) == 0 {
            buf.push(u as u8);
            return;
        }
        buf.push(((u & 0x7F) | 0x80) as u8);
        u >>= 7;
        val = u as i32;
        let _ = val;
    }
}

pub fn read_varint_slice(data: &[u8], pos: &mut usize) -> Result<i32, ()> {
    let mut num_read = 0;
    let mut result: u32 = 0;
    loop {
        if *pos >= data.len() {
            return Err(());
        }
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u32) << (7 * num_read);
        num_read += 1;
        if num_read > 5 {
            return Err(());
        }
        if (b & 0x80) == 0 {
            return Ok(result as i32);
        }
    }
}

pub fn write_mc_string(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    write_varint(buf, bytes.len() as i32);
    buf.extend_from_slice(bytes);
}

pub fn read_mc_string(data: &[u8], pos: &mut usize, max_len: usize) -> Result<String, ()> {
    let len = read_varint_slice(data, pos)?;
    if len < 0 || (len as usize) > max_len || *pos + (len as usize) > data.len() {
        return Err(());
    }
    let s = String::from_utf8_lossy(&data[*pos..*pos + (len as usize)]).into_owned();
    *pos += len as usize;
    Ok(s)
}

fn wrap_fml_loginwrapper(inner_channel: &str, inner_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inner_channel.len() + inner_payload.len() + 16);
    write_mc_string(&mut out, inner_channel);
    write_varint(&mut out, inner_payload.len() as i32);
    out.extend_from_slice(inner_payload);
    out
}

fn build_fml_ack() -> Vec<u8> {
    let mut inner = Vec::with_capacity(4);
    write_varint(&mut inner, 99); // C2SAcknowledge
    wrap_fml_loginwrapper("fml:handshake", &inner)
}

/// Handle a `Login Plugin Request` (0x04) payload (`channel`, `data`).
/// Returns `Some(reply_bytes)` when understood=true, or `None` when understood=false.
pub fn handle_login_plugin_query(
    channel: &str,
    raw: &[u8],
    state: &mut SpoofState,
) -> Option<Vec<u8>> {
    // Fabric mod login queries
    match channel {
        "automodpack:connect" => {
            state.loader_detected = "fabric".to_string();
            return Some(vec![3]); // JoinOutcome.CLIENT_REJECTED
        }
        "automodpack:handshake" => {
            state.loader_detected = "fabric".to_string();
            return Some(raw.to_vec());
        }
        "automodpack:data" => {
            state.loader_detected = "fabric".to_string();
            let mut out = Vec::new();
            write_mc_string(&mut out, "false");
            return Some(out);
        }
        "modpack-checker:version_check" => {
            state.loader_detected = "fabric".to_string();
            let mut out = Vec::new();
            write_mc_string(&mut out, "0.0.0");
            return Some(out);
        }
        "fabric-networking-api-v1:early_registration" => {
            state.loader_detected = "fabric".to_string();
            return Some(raw.to_vec());
        }
        "fabric:custom_ingredient_sync" => {
            state.loader_detected = "fabric".to_string();
            return Some(raw.to_vec());
        }
        "forgeconfigapiport:sync_configs"
        | "forgeconfigapiport:modded_connection"
        | "origins:handshake" => {
            state.loader_detected = "fabric".to_string();
            return Some(Vec::new());
        }
        _ => {}
    }

    if channel != "fml:loginwrapper" {
        return None;
    }

    state.loader_detected = "forge".to_string();
    let mut pos = 0usize;
    let inner_channel = match read_mc_string(raw, &mut pos, 256) {
        Ok(s) => s,
        Err(()) => return Some(build_fml_ack()),
    };
    let inner_len = match read_varint_slice(raw, &mut pos) {
        Ok(l) if l >= 0 => l as usize,
        _ => return Some(build_fml_ack()),
    };
    if pos + inner_len > raw.len() {
        return Some(build_fml_ack());
    }
    let inner = &raw[pos..pos + inner_len];
    if inner_channel != "fml:handshake" {
        return Some(build_fml_ack());
    }

    let mut ipos = 0usize;
    let msg_id = match read_varint_slice(inner, &mut ipos) {
        Ok(id) => id,
        Err(()) => return Some(build_fml_ack()),
    };

    match msg_id {
        1 => {
            // S2CModList
            let mod_count = read_varint_slice(inner, &mut ipos).unwrap_or(0).clamp(0, 8192) as usize;
            let mut mods = BTreeSet::new();
            for _ in 0..mod_count {
                match read_mc_string(inner, &mut ipos, 256) {
                    Ok(m) => {
                        mods.insert(m);
                    }
                    Err(()) => break,
                }
            }
            let chan_count = read_varint_slice(inner, &mut ipos).unwrap_or(0).clamp(0, 8192) as usize;
            let mut channels = Vec::with_capacity(chan_count);
            for _ in 0..chan_count {
                let ch = match read_mc_string(inner, &mut ipos, 256) {
                    Ok(c) => c,
                    Err(()) => break,
                };
                let ver = match read_mc_string(inner, &mut ipos, 256) {
                    Ok(v) => v,
                    Err(()) => break,
                };
                channels.push((ch, ver));
            }
            state.spoofed_mods = mods.len();
            state.spoofed_channels = channels.len();

            let mut reply = Vec::with_capacity(mods.len() * 16 + channels.len() * 24 + 16);
            write_varint(&mut reply, 2); // C2SModListReply
            write_varint(&mut reply, mods.len() as i32);
            for m in &mods {
                write_mc_string(&mut reply, m);
            }
            write_varint(&mut reply, channels.len() as i32);
            for (ch, ver) in &channels {
                write_mc_string(&mut reply, ch);
                write_mc_string(&mut reply, ver);
            }
            write_varint(&mut reply, 0); // empty registry markers
            Some(wrap_fml_loginwrapper(&inner_channel, &reply))
        }
        3 | 4 => Some(build_fml_ack()), // S2CRegistry / S2CConfigData -> C2SAcknowledge(99)
        2 | 5 | 6 => None,              // S2CModData / S2CChannelMismatchData -> silent
        _ => Some(build_fml_ack()),
    }
}

/// Build a `neoforge:register` payload from learned channels.
pub fn build_neoforge_register_payload(channels: &BTreeMap<(i32, String), (String, i32)>) -> Vec<u8> {
    let mut cfg = Vec::new();
    let mut play = Vec::new();
    for ((phase, id), (ver, flow)) in channels {
        if *phase == 4 {
            cfg.push((id.as_str(), ver.as_str(), *flow));
        } else {
            play.push((id.as_str(), ver.as_str(), *flow));
        }
    }
    let mut buf = Vec::new();
    let group_count = 1 + usize::from(!play.is_empty());
    write_varint(&mut buf, group_count as i32);

    // Phase 4 (CONFIGURATION)
    write_varint(&mut buf, 4);
    write_varint(&mut buf, (cfg.len() + 4) as i32);
    for (id, ver, flow) in cfg {
        write_mc_string(&mut buf, id);
        write_mc_string(&mut buf, ver);
        if flow >= 0 {
            buf.push(1);
            write_varint(&mut buf, flow);
        } else {
            buf.push(0);
        }
    }

    // Phase 1 (PLAY)
    if !play.is_empty() {
        write_varint(&mut buf, 1);
        write_varint(&mut buf, play.len() as i32);
        for (id, ver, flow) in play {
            write_mc_string(&mut buf, id);
            write_mc_string(&mut buf, ver);
            if flow >= 0 {
                buf.push(1);
                write_varint(&mut buf, flow);
            } else {
                buf.push(0);
            }
        }
    }
    buf
}

/// Learn missing channel identifiers from a `neoforge:modded_network_setup_failed` payload.
pub fn learn_neoforge_failed_channels(raw: &[u8], state: &mut SpoofState) -> usize {
    let text = String::from_utf8_lossy(raw);
    let mut added = 0usize;
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '_' || c == '.' || c == '/' || c == '-')) {
        let Some((ns, path)) = token.split_once(':') else { continue };
        if ns.is_empty() || path.is_empty() { continue; }
        if matches!(ns, "neoforge" | "minecraft" | "translate" | "with" | "multiplayer") {
            continue;
        }
        if !ns.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            continue;
        }
        if state.neoforge_channels.insert((1, token.to_string()), ("1".to_string(), -1)).is_none() {
            added += 1;
        }
    }
    if added > 0 {
        state.neoforge_retry_needed = true;
    }
    added
}

/// Handle a `CONFIGURATION` `CustomPayload` (`channel`, `data`).
/// Returns `Vec<(reply_channel, reply_bytes)>` to send back via `ServerboundCustomPayload`.
pub fn handle_config_custom_payload(
    channel: &str,
    raw: &[u8],
    state: &mut SpoofState,
) -> Vec<(String, Vec<u8>)> {
    let mut replies = Vec::new();
    match channel {
        "minecraft:brand" => {
            let mut pos = 0usize;
            if let Ok(b) = read_mc_string(raw, &mut pos, 256) {
                state.server_brand = b.clone();
                let low = b.to_ascii_lowercase();
                if low.contains("neoforge") {
                    state.loader_detected = "neoforge".to_string();
                } else if low.contains("forge") || low.contains("fml") {
                    state.loader_detected = "forge".to_string();
                } else if low.contains("fabric") {
                    state.loader_detected = "fabric".to_string();
                }
            }
        }
        "neoforge:register" => {
            state.loader_detected = "neoforge".to_string();
            let reg = build_neoforge_register_payload(&state.neoforge_channels);
            state.spoofed_channels = state.neoforge_channels.len();
            replies.push(("neoforge:register".to_string(), reg));
        }
        "neoforge:modded_network_setup_failed" => {
            state.loader_detected = "neoforge".to_string();
            learn_neoforge_failed_channels(raw, state);
        }
        "neoforge:known_registry_data_maps" => {
            state.loader_detected = "neoforge".to_string();
            replies.push(("neoforge:known_registry_data_maps_reply".to_string(), raw.to_vec()));
        }
        "neoforge:extensible_enum_data" => {
            state.loader_detected = "neoforge".to_string();
            replies.push(("neoforge:extensible_enum_ack".to_string(), Vec::new()));
        }
        "neoforge:feature_flags" => {
            state.loader_detected = "neoforge".to_string();
            replies.push(("neoforge:feature_flags_ack".to_string(), Vec::new()));
        }
        "c:version" => {
            if state.loader_detected == "unknown" || state.loader_detected == "vanilla" {
                state.loader_detected = "fabric".to_string();
            }
            replies.push(("c:version".to_string(), raw.to_vec()));
        }
        "c:register" => {
            if state.loader_detected == "unknown" || state.loader_detected == "vanilla" {
                state.loader_detected = "fabric".to_string();
            }
            state.spoofed_channels = state.spoofed_channels.max(1);
            replies.push(("c:register".to_string(), raw.to_vec()));
        }
        _ => {}
    }
    replies
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_by_protocol() {
        assert_eq!(LoaderMarker::for_protocol(763), LoaderMarker::Fml3);
        assert_eq!(LoaderMarker::for_protocol(758), LoaderMarker::Fml2);
        assert_eq!(LoaderMarker::for_protocol(767), LoaderMarker::NeoForge);
        assert_eq!(LoaderMarker::for_protocol(47), LoaderMarker::None);
    }

    #[test]
    fn fml_s2c_mod_list_reply() {
        let mut inner = Vec::new();
        write_varint(&mut inner, 1); // S2CModList
        write_varint(&mut inner, 2);
        write_mc_string(&mut inner, "create");
        write_mc_string(&mut inner, "jei");
        write_varint(&mut inner, 1);
        write_mc_string(&mut inner, "create:network");
        write_mc_string(&mut inner, "1");
        let wrapped = wrap_fml_loginwrapper("fml:handshake", &inner);

        let mut st = SpoofState::new(LoaderMarker::Fml3);
        let reply = handle_login_plugin_query("fml:loginwrapper", &wrapped, &mut st)
            .expect("must reply to S2CModList");
        assert_eq!(st.loader_detected, "forge");
        assert_eq!(st.spoofed_mods, 2);
        assert_eq!(st.spoofed_channels, 1);

        let mut pos = 0;
        assert_eq!(read_mc_string(&reply, &mut pos, 64).unwrap(), "fml:handshake");
        let ilen = read_varint_slice(&reply, &mut pos).unwrap() as usize;
        let ibody = &reply[pos..pos + ilen];
        let mut ip = 0;
        assert_eq!(read_varint_slice(ibody, &mut ip).unwrap(), 2); // C2SModListReply
        assert_eq!(read_varint_slice(ibody, &mut ip).unwrap(), 2);
    }

    #[test]
    fn fabric_login_and_config_echo() {
        let mut st = SpoofState::new(LoaderMarker::NeoForge);
        assert_eq!(
            handle_login_plugin_query("automodpack:connect", &[], &mut st),
            Some(vec![3])
        );
        assert_eq!(
            handle_login_plugin_query("fabric-networking-api-v1:early_registration", &[1, 2, 3], &mut st),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            handle_login_plugin_query("origins:handshake", &[], &mut st),
            Some(Vec::new())
        );

        let cfg_replies = handle_config_custom_payload("c:register", &[0x01, 0x02], &mut st);
        assert_eq!(cfg_replies, vec![("c:register".to_string(), vec![0x01, 0x02])]);
    }

    #[test]
    fn neoforge_register_and_failure_learning() {
        let mut st = SpoofState::new(LoaderMarker::NeoForge);
        let added = learn_neoforge_failed_channels(b"missing create:network and ae2:main", &mut st);
        assert_eq!(added, 2);
        assert!(st.neoforge_retry_needed);
        let reg = build_neoforge_register_payload(&st.neoforge_channels);
        assert!(!reg.is_empty());
    }
}
