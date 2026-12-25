use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_PACKET: usize = 4096;
const MAX_COMPRESSION_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvTarget {
    pub host: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

/// Resolves `_minecraft._tcp.<host>` SRV record.
/// Uses custom UDP DNS server when `dns_server` is provided, otherwise Win32 DnsQuery_W on Windows.
pub fn resolve_mc_srv(host: &str, dns_server: Option<SocketAddr>, timeout: Duration) -> Option<SrvTarget> {
    let qname = format!("_minecraft._tcp.{}", host.trim_end_matches('.'));
    let mut records = if let Some(server) = dns_server {
        query_srv_udp(&qname, server, timeout).ok()?
    } else {
        query_srv_system(&qname)?
    };
    if records.is_empty() {
        return None;
    }
    records.sort_by_key(|r| (r.priority, std::cmp::Reverse(r.weight)));
    records.into_iter().next()
}

pub fn resolve_host_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let target = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve failed for '{target}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for '{target}'"));
    }
    Ok(addrs)
}

#[cfg(windows)]
fn query_srv_system(qname: &str) -> Option<Vec<SrvTarget>> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DnsSrvDataW {
        p_name_target: *mut u16,
        w_priority: u16,
        w_weight: u16,
        w_port: u16,
        pad: u16,
    }

    #[repr(C)]
    struct DnsRecordHeaderW {
        p_next: *mut DnsRecordHeaderW,
        p_name: *mut u16,
        w_type: u16,
        w_data_length: u16,
        flags: u32,
        dw_ttl: u32,
        dw_reserved: u32,
        data: DnsSrvDataW,
    }

    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsQuery_W(
            psz_name: *const u16,
            w_type: u16,
            options: u32,
            p_extra: *mut c_void,
            pp_query_results: *mut *mut DnsRecordHeaderW,
            p_reserved: *mut c_void,
        ) -> i32;
        fn DnsRecordListFree(p_record_list: *mut DnsRecordHeaderW, free_type: i32);
    }

    let wide: Vec<u16> = qname.encode_utf16().chain(std::iter::once(0)).collect();
    let mut head: *mut DnsRecordHeaderW = ptr::null_mut();
    // DNS_QUERY_STANDARD = 0, DnsFreeRecordList = 1
    let status = unsafe { DnsQuery_W(wide.as_ptr(), DNS_TYPE_SRV, 0, ptr::null_mut(), &mut head, ptr::null_mut()) };
    if status != 0 || head.is_null() {
        if !head.is_null() {
            unsafe { DnsRecordListFree(head, 1) };
        }
        return None;
    }

    let mut out = Vec::new();
    let mut cur = head;
    let mut guard = 0usize;
    while !cur.is_null() && guard < 64 {
        guard += 1;
        unsafe {
            let rec = &*cur;
            if rec.w_type == DNS_TYPE_SRV && !rec.data.p_name_target.is_null() && rec.data.w_port > 0 {
                let target = wide_ptr_to_string(rec.data.p_name_target);
                let trimmed = target.trim_end_matches('.');
                if !trimmed.is_empty() {
                    out.push(SrvTarget {
                        host: trimmed.to_string(),
                        port: rec.data.w_port,
                        priority: rec.data.w_priority,
                        weight: rec.data.w_weight,
                    });
                }
            }
            cur = rec.p_next;
        }
    }
    unsafe { DnsRecordListFree(head, 1) };
    Some(out)
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(not(windows))]
fn query_srv_system(_qname: &str) -> Option<Vec<SrvTarget>> {
    None
}

fn query_srv_udp(qname: &str, server: SocketAddr, timeout: Duration) -> Result<Vec<SrvTarget>, String> {
    let bind_addr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();

    let tx_id: u16 = 0x4D43;
    let query = build_dns_query(tx_id, qname, DNS_TYPE_SRV)?;
    sock.send_to(&query, server)
        .map_err(|e| format!("DNS send failed: {e}"))?;

    let mut buf = [0u8; MAX_DNS_PACKET];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("DNS recv failed: {e}"))?;
    parse_dns_srv_response(&buf[..n], tx_id)
}

pub fn build_dns_query(tx_id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{name}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(pkt)
}

pub fn parse_dns_srv_response(pkt: &[u8], expected_tx_id: u16) -> Result<Vec<SrvTarget>, String> {
    if pkt.len() < 12 {
        return Err("DNS response too short".to_string());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err("DNS tx_id mismatch".to_string());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x000F) != 0 {
        return Ok(Vec::new());
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, pos)?;
        pos = next.checked_add(4).ok_or("overflow")?;
        if pos > pkt.len() {
            return Err("truncated DNS question".to_string());
        }
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        let (_, after_name) = read_dns_name(pkt, pos)?;
        let header_end = after_name.checked_add(10).ok_or("overflow")?;
        if header_end > pkt.len() {
            return Err("truncated DNS answer".to_string());
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = header_end;
        let rdata_end = rdata_start.checked_add(rdlen).ok_or("overflow")?;
        if rdata_end > pkt.len() {
            return Err("truncated DNS rdata".to_string());
        }
        if rtype == DNS_TYPE_SRV && rdlen >= 7 {
            let priority = u16::from_be_bytes([pkt[rdata_start], pkt[rdata_start + 1]]);
            let weight = u16::from_be_bytes([pkt[rdata_start + 2], pkt[rdata_start + 3]]);
            let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
            let (host, _) = read_dns_name(pkt, rdata_start + 6)?;
            if port > 0 && !host.is_empty() {
                out.push(SrvTarget {
                    host,
                    port,
                    priority,
                    weight,
                });
            }
        }
        pos = rdata_end;
    }
    Ok(out)
}

fn read_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_pos = start;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return Err("DNS name out of bounds".to_string());
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                next_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("truncated DNS pointer".to_string());
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err("DNS compression loop detected".to_string());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        let l = len as usize;
        let end = pos.checked_add(1 + l).ok_or("overflow")?;
        if end > pkt.len() {
            return Err("truncated DNS label".to_string());
        }
        let s = std::str::from_utf8(&pkt[pos + 1..end])
            .map_err(|_| "invalid UTF-8 in DNS label")?;
        labels.push(s.to_string());
        pos = end;
        if !jumped {
            next_pos = pos;
        }
    }
    Ok((labels.join("."), next_pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_srv_wire_packet() {
        let mut pkt = build_dns_query(0x1234, "_minecraft._tcp.example.aternos.me", DNS_TYPE_SRV).unwrap();
        // Mark as response with 1 answer
        pkt[2] = 0x81;
        pkt[3] = 0x80;
        pkt[7] = 1;
        // Answer: pointer to offset 12, type SRV, class IN, ttl 60
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&10u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&5u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&31240u16.to_be_bytes()); // port
        for label in ["node4", "aternos", "me"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let srvs = parse_dns_srv_response(&pkt, 0x1234).unwrap();
        assert_eq!(srvs.len(), 1);
        assert_eq!(srvs[0].host, "node4.aternos.me");
        assert_eq!(srvs[0].port, 31240);
    }
}
