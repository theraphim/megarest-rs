//! Reverse-proxy header trust & subpath normalization (`ProxyMeta`).

use std::net::{IpAddr, SocketAddrV6};

use http::HeaderMap;

use crate::config::IpNet;
use crate::http::telemetry::PeerInfo;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyMeta {
    pub base_path: String,
    pub is_https: bool,
    pub client_ip: String,
    pub trusted_peer: bool,
}

pub fn normalize_base_path(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some((first, _)) = s.split_once(',') {
        s = first.trim();
    }
    if s.is_empty() || s == "/" {
        return String::new();
    }
    if !s.starts_with('/') || s.starts_with("//") {
        return String::new();
    }
    for b in s.bytes() {
        if b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#') {
            return String::new();
        }
    }
    s = s.trim_end_matches('/');
    if s.is_empty() {
        return String::new();
    }
    for seg in s[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return String::new();
        }
    }
    s.to_string()
}

pub fn prefixed_path(base_path: &str, path: &str) -> String {
    if path.is_empty() {
        if base_path.is_empty() {
            return "/".to_string();
        }
        return base_path.to_string();
    }
    if path.starts_with('/') {
        format!("{base_path}{path}")
    } else {
        format!("{base_path}/{path}")
    }
}

pub fn cookie_path(base_path: &str) -> String {
    if base_path.is_empty() {
        "/".to_string()
    } else {
        base_path.to_string()
    }
}

fn ip_in_trusted(ip: IpAddr, trusted: &[IpNet]) -> bool {
    let canonical = ip.to_canonical();
    trusted.iter().any(|net| net.contains(canonical))
}

fn parse_ip_maybe_port(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if s.starts_with('[') {
        if let Ok(sa6) = s.parse::<SocketAddrV6>() {
            return Some(IpAddr::V6(*sa6.ip()).to_canonical());
        }
        let (inner, port_str) = s.strip_prefix('[')?.split_once("]:")?;
        let _port: u16 = port_str.parse().ok()?;
        let ip: IpAddr = inner.parse().ok()?;
        return Some(ip.to_canonical());
    }
    if let Some((host, port_str)) = s.rsplit_once(':')
        && !host.contains(':')
        && port_str.parse::<u16>().is_ok()
    {
        let ip: IpAddr = host.parse().ok()?;
        return Some(ip.to_canonical());
    }
    None
}

fn resolve_forwarded_ip(headers: &HeaderMap, trusted: &[IpNet], fallback: &str) -> String {
    let mut xff_items: Vec<&str> = Vec::new();
    for hv in headers.get_all("x-forwarded-for") {
        if let Ok(s) = hv.to_str() {
            xff_items.extend(s.split(','));
        }
    }

    let mut last_valid: Option<IpAddr> = None;
    for raw in xff_items.into_iter().rev() {
        let cand = raw.trim();
        if cand.is_empty() {
            continue;
        }
        let Some(addr) = parse_ip_maybe_port(cand) else {
            break;
        };
        last_valid = Some(addr);
        if !ip_in_trusted(addr, trusted) {
            return addr.to_string();
        }
    }
    if let Some(addr) = last_valid {
        return addr.to_string();
    }

    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Some(addr) = parse_ip_maybe_port(xri)
    {
        return addr.to_string();
    }
    fallback.to_string()
}

pub fn effective_host<'a>(headers: &'a HeaderMap, trusted_peer: bool) -> Option<&'a str> {
    if trusted_peer
        && let Some(xfh) = headers.get("x-forwarded-host").and_then(|v| v.to_str().ok())
    {
        let first = xfh.split(',').next().unwrap_or("").trim();
        if !first.is_empty() {
            return Some(first);
        }
    }
    headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

impl ProxyMeta {
    pub fn from_request(headers: &HeaderMap, peer: PeerInfo, trusted_proxies: &[IpNet]) -> Self {
        let trusted_peer = peer.is_unix
            || peer
                .remote_ip
                .is_some_and(|ip| ip_in_trusted(ip, trusted_proxies));
        let fallback_ip = peer.client_ip_label();

        if !trusted_peer {
            return Self {
                base_path: String::new(),
                is_https: peer.is_tls,
                client_ip: fallback_ip,
                trusted_peer: false,
            };
        }

        let base_path = headers
            .get("x-forwarded-prefix")
            .and_then(|v| v.to_str().ok())
            .map(normalize_base_path)
            .unwrap_or_default();

        let proto_https = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));

        let is_https = peer.is_tls || proto_https;
        let client_ip = resolve_forwarded_ip(headers, trusted_proxies, &fallback_ip);

        Self {
            base_path,
            is_https,
            client_ip,
            trusted_peer: true,
        }
    }

    pub fn prefixed(&self, path: &str) -> String {
        prefixed_path(&self.base_path, path)
    }

    pub fn cookie_path(&self) -> String {
        cookie_path(&self.base_path)
    }
}
