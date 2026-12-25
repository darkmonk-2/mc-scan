use crate::json::{parse_json, JsonValue};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_PACKET_LEN: usize = 1024 * 1024;
const PROTOCOL_VERSION_DEFAULT: i32 = 767; // 1.21.1

#[derive(Debug, Clone)]
pub struct SlpResult {
    pub online_players: u64,
    pub max_players: u64,
    pub version: String,
    pub protocol: i64,
    pub motd: String,
    pub sample_players: Vec<String>,
    pub latency_ms: u64,
}

pub fn ping_slp(
    addr: SocketAddr,
    handshake_host: &str,
    handshake_port: u16,
    timeout: Duration,
) -> Result<SlpResult, String> {
    let start = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect failed: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    stream.set_nodelay(true).ok();

    // Build Handshake packet (ID = 0x00, next state = 1 [status])
    let mut hs = Vec::with_capacity(handshake_host.len() + 16);
    write_varint(&mut hs, 0x00);
    write_varint(&mut hs, PROTOCOL_VERSION_DEFAULT);
    let host_bytes = handshake_host.as_bytes();
    if host_bytes.len() > 255 {
        return Err("handshake hostname > 255 bytes".to_string());
    }
    write_varint(&mut hs, host_bytes.len() as i32);
    hs.extend_from_slice(host_bytes);
    hs.extend_from_slice(&handshake_port.to_be_bytes());
    write_varint(&mut hs, 1);
    send_packet(&mut stream, &hs)?;

    // Build Status Request packet (ID = 0x00)
    send_packet(&mut stream, &[0x00])?;

    // Read Status Response packet
    let packet_len = read_varint(&mut stream)? as usize;
    if packet_len == 0 || packet_len > MAX_PACKET_LEN {
        return Err(format!("invalid SLP packet length: {packet_len}"));
    }
    let (packet_id, id_bytes) = read_varint_counted(&mut stream)?;
    if packet_id != 0x00 {
        return Err(format!("unexpected SLP packet id: 0x{packet_id:02x}"));
    }
    let (json_len, len_bytes) = read_varint_counted(&mut stream)?;
    let remaining = packet_len
        .checked_sub(id_bytes + len_bytes)
        .ok_or("SLP packet header underflow")?;
    if json_len < 0 || (json_len as usize) > remaining || (json_len as usize) > MAX_PACKET_LEN {
        return Err(format!("invalid SLP JSON length: {json_len}"));
    }
    let mut json_buf = vec![0u8; json_len as usize];
    stream
        .read_exact(&mut json_buf)
        .map_err(|e| format!("SLP read failed: {e}"))?;
    let latency_ms = start.elapsed().as_millis() as u64;

    let json_str = String::from_utf8(json_buf).map_err(|_| "SLP payload not UTF-8".to_string())?;
    let parsed = parse_json(&json_str).map_err(|e| format!("SLP JSON parse error: {e}"))?;

    let version = parsed
        .get("version")
        .and_then(|v| v.get("name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let protocol = parsed
        .get("version")
        .and_then(|v| v.get("protocol"))
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let online_players = parsed
        .get("players")
        .and_then(|p| p.get("online"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let max_players = parsed
        .get("players")
        .and_then(|p| p.get("max"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let sample_players = parsed
        .get("players")
        .and_then(|p| p.get("sample"))
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(JsonValue::as_str))
                .map(|s| strip_mc_codes(s).replace(['\r', '\n'], " ").trim().to_string())
                .filter(|s| !s.is_empty())
                .take(32)
                .collect()
        })
        .unwrap_or_default();
    let motd = parsed
        .get("description")
        .map(extract_component_text)
        .map(|s| strip_mc_codes(&s))
        .unwrap_or_default()
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();

    Ok(SlpResult {
        online_players,
        max_players,
        version,
        protocol,
        motd,
        sample_players,
        latency_ms,
    })
}

fn send_packet(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 5);
    write_varint(&mut frame, payload.len() as i32);
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .map_err(|e| format!("write failed: {e}"))
}

pub fn write_varint(buf: &mut Vec<u8>, mut val: i32) {
    let mut u = val as u32;
    let _ = &mut val;
    loop {
        if (u & !0x7Fu32) == 0 {
            buf.push(u as u8);
            break;
        }
        buf.push(((u & 0x7F) | 0x80) as u8);
        u >>= 7;
    }
}

fn read_varint<R: Read>(r: &mut R) -> Result<i32, String> {
    Ok(read_varint_counted(r)?.0)
}

fn read_varint_counted<R: Read>(r: &mut R) -> Result<(i32, usize), String> {
    let mut num_read = 0usize;
    let mut result = 0u32;
    let mut byte = [0u8; 1];
    loop {
        r.read_exact(&mut byte)
            .map_err(|e| format!("varint read failed: {e}"))?;
        let val = (byte[0] & 0x7F) as u32;
        result |= val << (7 * num_read);
        num_read += 1;
        if num_read > 5 {
            return Err("VarInt too big".to_string());
        }
        if (byte[0] & 0x80) == 0 {
            return Ok((result as i32, num_read));
        }
    }
}

fn extract_component_text(val: &JsonValue) -> String {
    match val {
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(arr) => {
            let mut s = String::new();
            for item in arr {
                s.push_str(&extract_component_text(item));
            }
            s
        }
        JsonValue::Object(_) => {
            let mut s = String::new();
            if let Some(t) = val.get("text").and_then(JsonValue::as_str) {
                s.push_str(t);
            }
            if let Some(extra) = val.get("extra").and_then(JsonValue::as_array) {
                for item in extra {
                    s.push_str(&extract_component_text(item));
                }
            }
            s
        }
        _ => String::new(),
    }
}

fn strip_mc_codes(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn pings_loopback_mock_slp_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _hs_len = read_varint(&mut sock).unwrap();
            let hs_id = read_varint(&mut sock).unwrap();
            assert_eq!(hs_id, 0);
            let _proto = read_varint(&mut sock).unwrap();
            let host_len = read_varint(&mut sock).unwrap() as usize;
            let mut host = vec![0u8; host_len];
            sock.read_exact(&mut host).unwrap();
            assert_eq!(String::from_utf8(host).unwrap(), "demo.aternos.me");
            let mut tail = [0u8; 3]; // port(2) + next_state(1)
            sock.read_exact(&mut tail).unwrap();

            let _req_len = read_varint(&mut sock).unwrap();
            let _req_id = read_varint(&mut sock).unwrap();

            let body = r#"{"version":{"name":"Paper 1.21.1","protocol":767},"players":{"max":20,"online":3,"sample":[{"name":"Steve"}]},"description":{"text":"§aHello ","extra":[{"text":"Aternos"}]}}"#;
            let mut pkt = Vec::new();
            write_varint(&mut pkt, 0);
            write_varint(&mut pkt, body.len() as i32);
            pkt.extend_from_slice(body.as_bytes());
            let mut frame = Vec::new();
            write_varint(&mut frame, pkt.len() as i32);
            frame.extend_from_slice(&pkt);
            sock.write_all(&frame).unwrap();
        });

        let res = ping_slp(addr, "demo.aternos.me", addr.port(), Duration::from_secs(2)).unwrap();
        server.join().unwrap();
        assert_eq!(res.online_players, 3);
        assert_eq!(res.max_players, 20);
        assert_eq!(res.version, "Paper 1.21.1");
        assert_eq!(res.motd, "Hello Aternos");
        assert_eq!(res.sample_players, vec!["Steve".to_string()]);
    }
}
