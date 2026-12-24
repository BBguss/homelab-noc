//! Pure helpers for the Windows readers in [`super::windows`]: IP Helper table fields,
//! interface kinds, memory and product-name rules. They compile everywhere so their tests
//! run on any host.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `MIB_TCP_STATE` → the state names the TCP summary uses on Linux.
pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSE",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECV",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        _ => "",
    }
}

/// IP Helper ports: the low 16 bits of the DWORD, in network byte order.
pub fn port_from_dw(dw: u32) -> u16 {
    u16::from_be((dw & 0xffff) as u16)
}

/// IP Helper IPv4 addresses: a DWORD whose in-memory bytes are the address in network
/// order (`dw.to_ne_bytes()` = a.b.c.d).
pub fn ipv4_from_dw(dw: u32) -> Ipv4Addr {
    Ipv4Addr::from(dw.to_ne_bytes())
}

/// IPv6 bytes; v4-mapped addresses are shown as IPv4 like on Linux.
pub fn ip_from_v6(b: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(b);
    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
}

/// `IF_TYPE_SOFTWARE_LOOPBACK`.
pub const IF_TYPE_LOOPBACK: u32 = 24;
/// `IF_TYPE_TUNNEL`.
const IF_TYPE_TUNNEL: u32 = 131;
/// `IF_TYPE_PPP` (VPN dial-up adapters).
const IF_TYPE_PPP: u32 = 23;

/// Interface kind like `net::iface_kind` on Linux: hardware NICs are `phys`, tunnel and
/// VPN adapters `tunnel` (also by name: WireGuard, Tailscale, ZeroTier, OpenVPN TAP), and
/// other software adapters (Hyper-V/WSL vEthernet, VirtualBox host-only, ...) `virtual`.
pub fn if_kind(if_type: u32, hardware: bool, alias: &str, description: &str) -> &'static str {
    let text = format!("{alias} {description}").to_ascii_lowercase();
    let vpn = [
        "wireguard",
        "tailscale",
        "zerotier",
        "openvpn",
        "tap-windows",
        "wintun",
    ]
    .iter()
    .any(|k| text.contains(k));
    if if_type == IF_TYPE_TUNNEL || if_type == IF_TYPE_PPP || vpn {
        "tunnel"
    } else if hardware {
        "phys"
    } else {
        "virtual"
    }
}

/// `MIB_IF_ROW2.InterfaceAndOperStatusFlags` bits.
pub fn if_flags(bits: u8) -> (bool, bool) {
    // HardwareInterface is bit 0, FilterInterface bit 1.
    (bits & 1 != 0, bits & 2 != 0)
}

/// Swap from `GlobalMemoryStatusEx`: the commit limit minus RAM is the page file; the
/// committed bytes beyond what RAM holds are its use. Returns (total, used).
pub fn swap_from_commit(
    total_phys: u64,
    avail_phys: u64,
    total_page: u64,
    avail_page: u64,
) -> (u64, u64) {
    let total = total_page.saturating_sub(total_phys);
    let committed = total_page.saturating_sub(avail_page);
    let in_ram = total_phys.saturating_sub(avail_phys);
    (total, committed.saturating_sub(in_ram).min(total))
}

/// FILETIME halves → 100 ns ticks.
pub fn filetime(low: u32, high: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

/// Product name for the `os` field. Windows 11 still reports `Windows 10 ...` as
/// `ProductName`; builds from 22000 on are Windows 11. `display` is `DisplayVersion`
/// (`24H2`), shown when present.
pub fn product_name(product: &str, build: u32, display: &str) -> String {
    let mut p = product.trim().to_string();
    if p.is_empty() {
        p = "Windows".into();
    }
    if build >= 22000 && p.starts_with("Windows 10") {
        p = p.replacen("Windows 10", "Windows 11", 1);
    }
    match display.trim() {
        "" => p,
        d => format!("{p} {d}"),
    }
}

/// UTF-16 (possibly NUL-terminated) → String.
pub fn from_wide(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// String → NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_addresses_are_network_order() {
        // Port 22 stored as 0x1600 in the low word on a little-endian host.
        assert_eq!(port_from_dw(u32::from(22u16.to_be())), 22);
        assert_eq!(port_from_dw(u32::from(3389u16.to_be()) | 0xabcd_0000), 3389);
        let dw = u32::from_ne_bytes([192, 0, 2, 7]);
        assert_eq!(ipv4_from_dw(dw), Ipv4Addr::new(192, 0, 2, 7));
        let mut m = [0u8; 16];
        m[10] = 0xff;
        m[11] = 0xff;
        m[12..].copy_from_slice(&[198, 51, 100, 1]);
        assert_eq!(ip_from_v6(m).to_string(), "198.51.100.1");
        assert_eq!(tcp_state_name(5), "ESTABLISHED");
        assert_eq!(tcp_state_name(2), "LISTEN");
        assert_eq!(tcp_state_name(99), "");
    }

    #[test]
    fn interface_kinds() {
        assert_eq!(
            if_kind(6, true, "Ethernet", "Intel(R) Ethernet Connection"),
            "phys"
        );
        assert_eq!(if_kind(71, true, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201"), "phys");
        assert_eq!(
            if_kind(
                6,
                false,
                "vEthernet (WSL)",
                "Hyper-V Virtual Ethernet Adapter"
            ),
            "virtual"
        );
        assert_eq!(
            if_kind(53, false, "Tailscale", "Tailscale Tunnel"),
            "tunnel"
        );
        assert_eq!(
            if_kind(131, false, "Teredo", "Teredo Tunneling Pseudo-Interface"),
            "tunnel"
        );
        assert_eq!(if_flags(0b01), (true, false));
        assert_eq!(if_flags(0b11), (true, true));
    }

    #[test]
    fn swap_and_product() {
        let g = 1u64 << 30;
        // 16 GiB RAM, 4 GiB free; commit limit 20 GiB, 6 GiB of it free.
        assert_eq!(
            swap_from_commit(16 * g, 4 * g, 20 * g, 6 * g),
            (4 * g, 2 * g)
        );
        // No page file.
        assert_eq!(swap_from_commit(16 * g, 4 * g, 16 * g, 4 * g), (0, 0));
        assert_eq!(
            product_name("Windows 10 Pro", 26100, "24H2"),
            "Windows 11 Pro 24H2"
        );
        assert_eq!(
            product_name("Windows 10 Pro", 19045, "22H2"),
            "Windows 10 Pro 22H2"
        );
        assert_eq!(
            product_name("Windows Server 2022 Standard", 20348, ""),
            "Windows Server 2022 Standard"
        );
        assert_eq!(filetime(1, 1), (1 << 32) + 1);
        assert_eq!(from_wide(&wide("C:\\")), "C:\\");
    }
}
