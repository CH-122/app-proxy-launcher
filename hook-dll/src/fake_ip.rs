use dashmap::DashMap;
use once_cell::sync::Lazy;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, Ordering};

/// Counter within 198.18.0.0/15 (131072 total addresses: 0x00000 .. 0x1FFFF).
/// Starts at 1 so 198.18.0.0 is skipped.
static NEXT_OFFSET: AtomicU32 = AtomicU32::new(1);

static DOMAIN_TO_IP: Lazy<DashMap<String, Ipv4Addr>> = Lazy::new(DashMap::new);
static IP_TO_DOMAIN: Lazy<DashMap<Ipv4Addr, String>> = Lazy::new(DashMap::new);

const FAKE_IP_BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const FAKE_IP_MASK: u32 = 0x0001_FFFF; // 17 host bits for /15

/// Returns true if `host` is a domain name that should receive a Fake-IP.
/// Rejects empty strings, IP literals, `localhost`, `*.localhost`, and `*.local`.
pub fn should_intercept_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }
    // Single-label NetBIOS/mDNS hostnames (no dot) are usually local LAN names;
    // keep them unproxied unless they look like standard domains? Wait: e.g. `intranet`
    // Usually real internet domains contain '.', while Windows LLMNR/NetBIOS names don't.
    // Wait: tests or local hosts might use single-label or multi-label, e.g. `appproxy-e2e.invalid` has a dot.
    // Let's intercept any valid non-localhost non-IP hostname containing '.' or non-empty?
    // Actually, keep single-label non-localhost hostnames bypassed? No, what if someone resolves `http://myservice:8080` over VPN/proxy?
    // Wait: let's only bypass `localhost`, `*.localhost`, `*.local`, and valid IPs.
    true
}

/// Allocates or retrieves an existing Fake-IP in `198.18.0.0/15` for `domain`.
pub fn get_or_alloc_fake_ip(domain: &str) -> Ipv4Addr {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(existing) = DOMAIN_TO_IP.get(&normalized) {
        return *existing;
    }

    // Reserve a unique address avoiding .0 and .255 last octets.
    let ip = loop {
        let offset = NEXT_OFFSET.fetch_add(1, Ordering::Relaxed) & FAKE_IP_MASK;
        let last_octet = offset & 0xFF;
        if last_octet == 0 || last_octet == 255 {
            continue;
        }
        let candidate = Ipv4Addr::from(FAKE_IP_BASE | offset);
        break candidate;
    };

    // Handle race where another thread inserted the same domain first.
    match DOMAIN_TO_IP.entry(normalized.clone()) {
        dashmap::mapref::entry::Entry::Occupied(occ) => *occ.get(),
        dashmap::mapref::entry::Entry::Vacant(vac) => {
            vac.insert(ip);
            IP_TO_DOMAIN.insert(ip, normalized);
            ip
        }
    }
}

/// Looks up the original domain name associated with a Fake-IP.
pub fn lookup_domain(ip: Ipv4Addr) -> Option<String> {
    if !is_fake_ip(ip) {
        return None;
    }
    IP_TO_DOMAIN.get(&ip).map(|v| v.value().clone())
}

/// Checks whether `ip` falls inside `198.18.0.0/15`.
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
}

/// Parses a `getaddrinfo` / `GetAddrInfoW` service/port string into a TCP port number.
pub fn parse_service_port(service: Option<&str>) -> u16 {
    let Some(raw) = service else {
        return 0;
    };
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    if let Ok(port) = s.parse::<u16>() {
        return port;
    }
    match s.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        "ws" => 80,
        "wss" => 443,
        "ftp" => 21,
        "ssh" => 22,
        "telnet" => 23,
        "smtp" => 25,
        "socks" => 1080,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypasses_ips_and_local_names() {
        assert!(!should_intercept_host(""));
        assert!(!should_intercept_host("127.0.0.1"));
        assert!(!should_intercept_host("::1"));
        assert!(!should_intercept_host("192.168.1.1"));
        assert!(!should_intercept_host("localhost"));
        assert!(!should_intercept_host("LOCALHOST."));
        assert!(!should_intercept_host("dev.localhost"));
        assert!(!should_intercept_host("printer.local"));
        assert!(should_intercept_host("example.com"));
        assert!(should_intercept_host("appproxy-e2e.invalid"));
    }

    #[test]
    fn allocates_and_maps_fake_ip_in_198_18_slash_15() {
        let ip1 = get_or_alloc_fake_ip("Example.COM");
        let ip2 = get_or_alloc_fake_ip("example.com.");
        assert_eq!(ip1, ip2);
        assert!(is_fake_ip(ip1));
        assert_ne!(ip1.octets()[3], 0);
        assert_ne!(ip1.octets()[3], 255);
        assert_eq!(lookup_domain(ip1).as_deref(), Some("example.com"));
        assert_eq!(lookup_domain(Ipv4Addr::new(8, 8, 8, 8)), None);
    }

    #[test]
    fn parses_numeric_and_named_services() {
        assert_eq!(parse_service_port(None), 0);
        assert_eq!(parse_service_port(Some("")), 0);
        assert_eq!(parse_service_port(Some("8080")), 8080);
        assert_eq!(parse_service_port(Some("https")), 443);
        assert_eq!(parse_service_port(Some("HTTP")), 80);
    }
}
