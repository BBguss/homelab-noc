//! Facts about the client: its real address, whether that is nearby (and may use the PIN), and
//! a short device label.
use axum::http::HeaderMap;
use std::net::{IpAddr, Ipv4Addr};

/// Stands for "came through a proxy that did not say from where": never nearby.
const UNKNOWN: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// The visitor's address. A tunnel or reverse proxy on the hub machine connects from loopback,
/// so its word is taken: `CF-Connecting-IP` (Cloudflare), else the last `X-Forwarded-For` entry
/// (the one the proxy itself added). From any other peer these headers prove nothing except that
/// the peer may not be the visitor, so the address becomes unknown.
pub fn real_ip(peer: IpAddr, h: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    let cf = h.get("cf-connecting-ip");
    let xff = h.get_all("x-forwarded-for").iter().next_back();
    if cf.is_none() && xff.is_none() && !h.contains_key("forwarded") {
        return peer;
    }
    if !peer.is_loopback() {
        return UNKNOWN;
    }
    let parse = |s: &str| s.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    match cf {
        // Cloudflare only ever sees public addresses; a nearby one is made up.
        Some(v) => v.to_str().ok().and_then(parse).filter(|ip| !nearby(*ip)),
        None => xff
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .and_then(parse)
            .filter(|ip| !ip.is_loopback()),
    }
    .unwrap_or(UNKNOWN)
}

/// PIN sign-in is only for nearby clients.
pub fn pin_allowed(ip: IpAddr) -> bool {
    nearby(ip)
}

/// Loopback, RFC 1918, CGNAT/Tailscale 100.64.0.0/10, and IPv6 ULA fc00::/7. v4-mapped IPv6
/// peers are judged as IPv4.
pub fn nearby(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() || v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// "Firefox · Linux"-style summary of a User-Agent header (never the raw header).
pub fn device(ua: &str) -> String {
    let browser = if ua.contains("Firefox/") {
        "Firefox"
    } else if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") {
        "Opera"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else if ua.starts_with("curl/") {
        "curl"
    } else {
        ""
    };
    let os = if ua.contains("Android") {
        "Android"
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Linux") || ua.contains("X11") {
        "Linux"
    } else {
        ""
    };
    match (browser, os) {
        ("", "") => "Unknown".to_string(),
        (b, "") => b.to_string(),
        ("", o) => o.to_string(),
        (b, o) => format!("{b} · {o}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_address_behind_a_proxy() {
        let real = |peer: &str, hs: &[(&'static str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in hs {
                h.append(*k, v.parse().unwrap());
            }
            real_ip(peer.parse().unwrap(), &h).to_string()
        };
        let cf = "cf-connecting-ip";
        let xff = "x-forwarded-for";
        assert_eq!(real("192.168.1.9", &[]), "192.168.1.9");
        assert_eq!(real("127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(
            real(
                "::ffff:127.0.0.1",
                &[(cf, "203.0.113.7"), (xff, "10.0.0.1")]
            ),
            "203.0.113.7"
        );
        // the visitor can write the first entries, the proxy writes the last one
        assert_eq!(
            real("127.0.0.1", &[(xff, "127.0.0.1, 192.168.1.4")]),
            "192.168.1.4"
        );
        for (peer, h) in [
            ("127.0.0.1", (cf, "192.168.1.4")),
            ("127.0.0.1", (cf, "junk")),
            ("127.0.0.1", (xff, "127.0.0.1")),
            ("127.0.0.1", ("forwarded", "for=192.168.1.4")),
            ("192.168.1.9", (cf, "203.0.113.7")),
        ] {
            assert_eq!(real(peer, &[h]), "0.0.0.0", "{peer} {h:?}");
        }
        assert!(!pin_allowed(UNKNOWN));
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn pin_address_rule() {
        for ok in [
            "127.0.0.1",
            "::1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.9",
            "100.64.0.1",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
            "fc00::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(pin_allowed(ip(ok)), "{ok}");
        }
        for bad in [
            "192.0.2.5",
            "198.51.100.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.254.1.1",
            "2001:db8::1",
            "fe80::1",
            "::ffff:198.51.100.1",
        ] {
            assert!(!pin_allowed(ip(bad)), "{bad}");
        }
    }

    #[test]
    fn device_labels() {
        let ff = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0";
        assert_eq!(device(ff), "Firefox · Linux");
        let chrome_android = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36";
        assert_eq!(device(chrome_android), "Chrome · Android");
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0";
        assert_eq!(device(edge), "Edge · Windows");
        let safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
        assert_eq!(device(safari), "Safari · iOS");
        assert_eq!(device("curl/8.5.0"), "curl");
        assert_eq!(device(""), "Unknown");
    }
}
