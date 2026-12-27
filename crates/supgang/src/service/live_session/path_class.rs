//! A direct path's coarse class. A private path (LAN IPv4, unique-local or
//! link-local IPv6) is never given up for an internet path while it still
//! answers: a spike on a LAN is ridden out on the LAN, and a LAN that stops
//! answering is left once a probe confirms it is gone, by silence recovery or
//! by an offered connection on any path (see `liveness::superseded`).

use std::net::{IpAddr, SocketAddr};

use crate::{contact::PeerContact, network};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::service) enum PathClass {
    Internet,
    Private,
}

impl PathClass {
    pub(in crate::service) const fn of(ip: IpAddr) -> Self {
        let private = match ip.to_canonical() {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_loopback(),
        };
        if private { Self::Private } else { Self::Internet }
    }
}

/// Whether moving a session from `current` to `offered` gives up a private
/// path for an internet one.
pub(in crate::service) fn is_downgrade(current: IpAddr, offered: IpAddr) -> bool {
    #[cfg(test)]
    if crate::service::test_controls::path_class_ignored() {
        return false;
    }
    PathClass::of(offered) < PathClass::of(current)
}

/// Keeps the candidates a connected peer may be redialled over: a directly
/// attached path, or any other path when the live one is measurably degraded,
/// never the live address itself and never a worse class than it.
pub(super) fn retain_for_connected(
    candidates: &mut Vec<(PeerContact, SocketAddr)>,
    current: SocketAddr,
    networks: &[network::InterfaceNetwork],
    quality_replacement: bool,
) {
    let canonical = crate::candidate::canonical_socket_address(current);
    candidates.retain(|(_, address)| {
        let ip = address.ip().to_canonical();
        crate::candidate::canonical_socket_address(*address) != canonical
            && (quality_replacement || networks.iter().any(|network| network.contains(ip)))
            && !is_downgrade(current.ip(), ip)
    });
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{PathClass, is_downgrade};

    const LAN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    const MAPPED_LAN: IpAddr = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 20).to_ipv6_mapped());
    const GLOBAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 20));
    const ULA: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 20));
    const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));

    #[test]
    fn an_ipv4_mapped_lan_address_is_as_private_as_the_plain_one() {
        assert_eq!(PathClass::of(MAPPED_LAN), PathClass::Private);
        assert_eq!(PathClass::of(ULA), PathClass::Private);
        assert_eq!(PathClass::of(GLOBAL_V6), PathClass::Internet);
    }

    #[test]
    fn only_leaving_a_private_path_for_an_internet_one_is_a_downgrade() {
        assert!(is_downgrade(LAN, GLOBAL_V6));
        assert!(is_downgrade(MAPPED_LAN, PUBLIC_V4));
        assert!(!is_downgrade(LAN, ULA));
        assert!(!is_downgrade(GLOBAL_V6, LAN));
        assert!(!is_downgrade(GLOBAL_V6, PUBLIC_V4));
    }
}
