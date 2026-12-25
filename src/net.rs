use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct DnsPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub primary: &'static str,
    pub secondary: &'static str,
}

pub const DNS_PRESETS: &[DnsPreset] = &[
    DnsPreset {
        id: "cloudflare",
        label: "Cloudflare",
        primary: "1.1.1.1",
        secondary: "1.0.0.1",
    },
    DnsPreset {
        id: "google",
        label: "Google",
        primary: "8.8.8.8",
        secondary: "8.8.4.4",
    },
    DnsPreset {
        id: "quad9",
        label: "Quad9",
        primary: "9.9.9.9",
        secondary: "149.112.112.112",
    },
    DnsPreset {
        id: "opendns",
        label: "OpenDNS",
        primary: "208.67.222.222",
        secondary: "208.67.220.220",
    },
    DnsPreset {
        id: "adguard",
        label: "AdGuard",
        primary: "94.140.14.14",
        secondary: "94.140.15.15",
    },
];

pub fn find_dns_preset(id: &str) -> Option<&'static DnsPreset> {
    DNS_PRESETS.iter().find(|p| p.id.eq_ignore_ascii_case(id))
}

pub fn is_valid_port(s: &str) -> bool {
    matches!(s.parse::<u16>(), Ok(p) if p >= 1)
}

pub fn is_valid_mtu(val: u32) -> bool {
    (1280..=9000).contains(&val)
}

pub fn is_valid_ipv4_cidr(line: &str) -> bool {
    let mut parts = line.split('/');
    let (Some(ip), Some(prefix), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let octets: Vec<&str> = ip.split('.').collect();
    if octets.len() != 4 || !octets.iter().all(|o| o.parse::<u8>().is_ok()) {
        return false;
    }
    matches!(prefix.parse::<u8>(), Ok(p) if p <= 32)
}

pub fn mask_sensitive(text: &str) -> String {
    text.split_whitespace()
        .map(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
            let octets: Vec<&str> = trimmed.split('.').collect();
            if octets.len() == 4 && octets.iter().all(|o| o.parse::<u8>().is_ok()) {
                format!("{}.{}.x.x", octets[0], octets[1])
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn tcp_port_check(host: &str, port: u16, timeout: Duration) -> bool {
    let addr_str = format!("{host}:{port}");
    let Ok(addrs) = addr_str.to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}
