//! Outbound SSRF and self-MX loop prevention guardrails.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use meghaduta_domain::Hostname;

/// Returns `true` if `ip` is a publicly routable unicast address safe for outbound MTA connections.
///
/// Rejects loopback, RFC 1918 private, link-local, multicast, unspecified, broadcast,
/// CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`) addresses.
#[must_use]
pub fn is_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_routable_ipv4(v4),
        IpAddr::V6(v6) => is_routable_ipv6(v6),
    }
}

const fn is_routable_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || is_cgnat)
}

const fn is_routable_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_routable_ipv4(mapped_v4);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local)
}

/// Returns `true` if `mx_host` matches `local_hostname` (preventing self-MX delivery loops).
#[must_use]
pub fn is_self_mx(mx_host: &Hostname, local_hostname: &Hostname) -> bool {
    mx_host
        .as_str()
        .eq_ignore_ascii_case(local_hostname.as_str())
}
