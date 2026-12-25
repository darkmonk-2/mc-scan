use crate::json::{parse_json, JsonValue};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMode {
    DirectAsn,
    ManualCidr,
    SharedUpstream,
    ProxyHostname,
}

impl ProviderMode {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "direct_asn" => Some(ProviderMode::DirectAsn),
            "manual_cidr" => Some(ProviderMode::ManualCidr),
            "shared_upstream" => Some(ProviderMode::SharedUpstream),
            "proxy_hostname" => Some(ProviderMode::ProxyHostname),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostingProvider {
    pub id: String,
    pub name: String,
    pub mode: ProviderMode,
    pub asns: Vec<String>,
    pub cidrs: Vec<String>,
    pub suffixes: Vec<String>,
    pub default_ports: Vec<u16>,
    pub note: String,
}

pub fn load_catalog(path: &Path) -> Result<Vec<HostingProvider>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read catalog '{}': {e}", path.display()))?;
    parse_catalog_json(&raw)
}

pub fn parse_catalog_json(raw: &str) -> Result<Vec<HostingProvider>, String> {
    let root = parse_json(raw)?;
    let arr = root
        .get("providers")
        .and_then(JsonValue::as_array)
        .ok_or("catalog missing 'providers' array")?;

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let id = item
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("provider[{idx}] missing string 'id'"))?
            .to_string();
        let name = item
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or(&id)
            .to_string();
        let mode_str = item
            .get("mode")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("provider '{id}' missing string 'mode'"))?;
        let mode = ProviderMode::from_str(mode_str)
            .ok_or_else(|| format!("provider '{id}' invalid mode '{mode_str}'"))?;

        let asns = read_str_vec(item, "asns");
        let cidrs = read_str_vec(item, "cidrs");
        let suffixes = read_str_vec(item, "suffixes");
        let mut default_ports = Vec::new();
        if let Some(pa) = item.get("default_ports").and_then(JsonValue::as_array) {
            for pv in pa {
                if let Some(n) = pv.as_u64() {
                    if (1..=65535).contains(&n) {
                        default_ports.push(n as u16);
                    }
                }
            }
        }
        if default_ports.is_empty() {
            default_ports.push(25565);
        }
        let note = item
            .get("note")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();

        out.push(HostingProvider {
            id,
            name,
            mode,
            asns,
            cidrs,
            suffixes,
            default_ports,
            note,
        });
    }
    Ok(out)
}

fn read_str_vec(obj: &JsonValue, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}
