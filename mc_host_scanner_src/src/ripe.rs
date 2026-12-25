use crate::json::{parse_json, JsonValue};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

const MAX_RIPESTAT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AsnPrefixes {
    pub ipv4: Vec<String>,
    pub ipv6_skipped: usize,
}

pub fn normalize_asn(input: &str) -> Result<String, String> {
    let trimmed = input.trim().to_ascii_uppercase();
    let digits = trimmed.strip_prefix("AS").unwrap_or(&trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid ASN: '{input}'"));
    }
    let num: u32 = digits
        .parse()
        .map_err(|_| format!("ASN out of range: '{input}'"))?;
    if num == 0 {
        return Err(format!("ASN cannot be 0: '{input}'"));
    }
    Ok(format!("AS{num}"))
}

pub fn fetch_ripe_announced_prefixes(asn: &str, timeout_secs: u64) -> Result<AsnPrefixes, String> {
    let norm = normalize_asn(asn)?;
    let url = format!(
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource={norm}"
    );
    let curl_bin = if Path::new(r"C:\Windows\System32\curl.exe").exists() {
        r"C:\Windows\System32\curl.exe"
    } else {
        "curl.exe"
    };

    let timeout_str = timeout_secs.max(5).min(60).to_string();
    let max_size_str = MAX_RIPESTAT_BYTES.to_string();

    let output = Command::new(curl_bin)
        .args([
            "-fsSL",
            "--max-time",
            &timeout_str,
            "--max-filesize",
            &max_size_str,
            &url,
        ])
        .output()
        .map_err(|e| format!("failed to run curl for {norm}: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "RIPEstat curl failed for {norm} (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    if output.stdout.len() > MAX_RIPESTAT_BYTES {
        return Err(format!("RIPEstat response too large for {norm}"));
    }

    let body = String::from_utf8(output.stdout)
        .map_err(|_| format!("RIPEstat response for {norm} was not valid UTF-8"))?;
    parse_ripe_prefixes(&body)
}

pub fn parse_ripe_prefixes(body: &str) -> Result<AsnPrefixes, String> {
    let root = parse_json(body)?;
    let prefixes = root
        .get("data")
        .and_then(|d| d.get("prefixes"))
        .and_then(JsonValue::as_array)
        .ok_or("RIPEstat JSON missing data.prefixes array")?;

    let mut ipv4 = Vec::new();
    let mut ipv6_skipped = 0usize;
    for entry in prefixes {
        let Some(p) = entry.get("prefix").and_then(JsonValue::as_str) else {
            continue;
        };
        if p.contains(':') {
            ipv6_skipped += 1;
        } else {
            ipv4.push(p.to_string());
        }
    }
    ipv4.sort();
    ipv4.dedup();
    Ok(AsnPrefixes { ipv4, ipv6_skipped })
}

pub fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u8), String> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("missing '/' in CIDR '{cidr}'"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid IPv4 in CIDR '{cidr}'"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid prefix length in CIDR '{cidr}'"))?;
    if prefix_len > 32 {
        return Err(format!("IPv4 prefix length > 32 in '{cidr}'"));
    }
    let mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let net = u32::from(ip) & mask;
    Ok((net, prefix_len))
}

/// Expands an IPv4 CIDR up to `limit` usable addresses.
/// Returns `(ips, truncated)`.
pub fn expand_ipv4_cidr(cidr: &str, limit: usize) -> Result<(Vec<Ipv4Addr>, bool), String> {
    if limit == 0 {
        return Ok((Vec::new(), true));
    }
    let (net, prefix_len) = parse_ipv4_cidr(cidr)?;
    let total_hosts: u64 = 1u64 << (32 - prefix_len as u32);
    let (start_offset, end_offset) = if prefix_len >= 31 {
        (0u64, total_hosts)
    } else {
        (1u64, total_hosts.saturating_sub(1))
    };

    let available = end_offset.saturating_sub(start_offset);
    let take = (available as usize).min(limit);
    let truncated = available > (take as u64);

    let mut out = Vec::with_capacity(take);
    for i in 0..take {
        let addr_u32 = net.wrapping_add((start_offset as u32).wrapping_add(i as u32));
        out.push(Ipv4Addr::from(addr_u32));
    }
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_cidr_with_bounds() {
        let (ips, trunc) = expand_ipv4_cidr("192.0.2.0/30", 10).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]);
        assert!(!trunc);

        let (ips32, trunc32) = expand_ipv4_cidr("192.0.2.5/32", 10).unwrap();
        assert_eq!(ips32, vec![Ipv4Addr::new(192, 0, 2, 5)]);
        assert!(!trunc32);

        let (ips24, trunc24) = expand_ipv4_cidr("185.206.60.0/24", 5).unwrap();
        assert_eq!(ips24.len(), 5);
        assert_eq!(ips24[0], Ipv4Addr::new(185, 206, 60, 1));
        assert!(trunc24);
    }

    #[test]
    fn parses_ripestat_json() {
        let sample = r#"{"data":{"prefixes":[{"prefix":"185.206.60.0/24"},{"prefix":"2001:db8::/32"},{"prefix":"185.206.60.0/24"}]}}"#;
        let res = parse_ripe_prefixes(sample).unwrap();
        assert_eq!(res.ipv4, vec!["185.206.60.0/24".to_string()]);
        assert_eq!(res.ipv6_skipped, 1);
    }

    #[test]
    fn normalizes_asn() {
        assert_eq!(normalize_asn("as209018").unwrap(), "AS209018");
        assert_eq!(normalize_asn("205796").unwrap(), "AS205796");
        assert!(normalize_asn("AS0").is_err());
        assert!(normalize_asn("bad").is_err());
    }
}
