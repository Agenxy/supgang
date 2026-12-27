//! A member with no path to another reaches it through a granted relay
//! (ADR 0016), on production services over the simulated network.
//!
//! The founder B sits on a public lab address. A and C are each behind a
//! symmetric home gateway, so neither direct, introduced nor synchronized
//! attempts can join them. Once the root grants B the relay role, A reaches C
//! through B, both sides label the session relayed via B, no relayed flow
//! address is ever shown, and no computer sends a datagram to any address that
//! does not belong to a member.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use super::sim_harness::{Error, Fleet, PORT, add_mapped, eventually, request, wait_connected, wait_mapped};
use crate::{
    cli_peer_types::{PeerConnection, PeerRoute},
    control::{ControlReply, ControlRequest},
    ids::NodeId,
    relay_grant::GrantRequest,
    simnet::{Nat44, Network, SiteSpec, V4Access},
};

const PAIRING: Duration = Duration::from_secs(30);
/// Grant spread, two failed retry rounds, and the relayed handshake on a
/// loaded host.
const RELAYED: Duration = Duration::from_secs(90);
const LAB: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const HOME_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
/// Global, so C's owner can publish a port forward on it.
const HOME_C: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 30);

fn home(public: Ipv4Addr, lan: Ipv4Addr) -> SiteSpec {
    SiteSpec {
        v4: Some(V4Access::Translated {
            public,
            lan,
            nat: Nat44::symmetric(),
        }),
        v6: None,
    }
}

pub(super) fn connection(fleet: &Fleet, index: usize, peer: NodeId) -> Result<Option<PeerConnection>, Error> {
    let Some(ControlReply::Peers { value }) = request(&fleet.computer(index)?.path, ControlRequest::Peers)? else {
        return Ok(None);
    };
    let peer = peer.to_string();
    Ok(value
        .peers
        .into_iter()
        .find(|row| row.node_id == peer && row.connected == Some(true))
        .and_then(|row| row.connection))
}

pub(super) fn relayed_via(connection: &PeerConnection, relay: NodeId) -> bool {
    matches!(&connection.route, Some(PeerRoute::Relayed { relay: named }) if named.node_id == relay.to_string())
        && connection.remote_address.is_none()
}

/// The relay B (index 0), and A and C (1 and 2), each behind a symmetric
/// gateway: what a relayed test starts from.
pub(super) struct RelayedFleet {
    pub network: Arc<Network>,
    pub fleet: Fleet,
    pub hosts: [crate::simnet::HostId; 3],
    pub site_c: crate::simnet::SiteId,
    pub nodes: [NodeId; 3],
}

/// Starts the relay, A and C, checks that nothing relays before the grant,
/// grants B the relay role, and waits until A and C are joined through it.
pub(super) fn relayed_fleet(seed: u64) -> Result<RelayedFleet, Error> {
    let network = Network::new(seed);
    let lab = network.add_site(SiteSpec {
        v4: Some(V4Access::Public { first: LAB }),
        v6: None,
    })?;
    let site_a = network.add_site(home(HOME_A, Ipv4Addr::new(192, 168, 10, 0)))?;
    let site_c = network.add_site(home(HOME_C, Ipv4Addr::new(192, 168, 20, 0)))?;
    let hosts = [
        network.add_host(Some(lab))?,
        network.add_host(Some(site_a))?,
        network.add_host(Some(site_c))?,
    ];
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    let [relay, a, c] = [0, 1, 2].map(|index| fleet.computers.get(index).map(|computer| computer.node));
    let (relay, a, c) = (relay.ok_or("no relay")?, a.ok_or("no a")?, c.ok_or("no c")?);
    fleet.start_all()?;
    wait_connected(&fleet, 1, 0, PAIRING)?.ok_or("A never reached the lab")?;
    wait_connected(&fleet, 2, 0, PAIRING)?.ok_or("C never reached the lab")?;

    // Without a grant nothing relays: A stays unconnected to C.
    std::thread::sleep(Duration::from_secs(5));
    assert!(connection(&fleet, 1, c)?.is_none(), "A reached C without a relay");

    let granted = request(
        &fleet.computer(0)?.path,
        ControlRequest::Relay(GrantRequest::Grant {
            node_id: relay,
            days: 1,
            max_flows: 8,
            max_mbit: 20,
        }),
    )?;
    assert!(
        matches!(
            granted,
            Some(ControlReply::RelayGrants {
                serial: 1,
                changed: true
            })
        ),
        "{granted:?}"
    );

    let at_a = eventually(RELAYED, || {
        Ok(connection(&fleet, 1, c)?.filter(|connection| relayed_via(connection, relay)))
    })?
    .ok_or("A never reached C through the relay")?;
    assert!(at_a.remote_address.is_none());
    let at_c = eventually(RELAYED, || {
        Ok(connection(&fleet, 2, a)?.filter(|connection| relayed_via(connection, relay)))
    })?
    .ok_or("C never labelled A relayed")?;
    assert!(at_c.remote_address.is_none());
    Ok(RelayedFleet {
        network,
        fleet,
        hosts,
        site_c,
        nodes: [relay, a, c],
    })
}

#[test]
fn a_member_reaches_an_unreachable_member_through_a_granted_relay() -> Result<(), Error> {
    let RelayedFleet {
        network,
        fleet,
        hosts,
        site_c,
        nodes: [relay, a, c],
    } = relayed_fleet(0x0016)?;
    // The direct sessions to the relay stay direct.
    let to_relay = connection(&fleet, 1, relay)?.ok_or("A lost the lab")?;
    assert_eq!(to_relay.route, Some(PeerRoute::Direct));

    let Some(ControlReply::RelayRuntime { value }) = request(&fleet.computer(0)?.path, ControlRequest::RelayStatus)?
    else {
        return Err("relay status missing".into());
    };
    assert_eq!(value.serving, "on");
    assert!(value.active_flows >= 1, "{value:?}");
    assert_eq!(value.flow_limit, 8);

    // C's owner forwards its port. A direct session then replaces the
    // working relayed one on both sides, without either reporting the other
    // disconnected in between, and the relayed connection closes, so its
    // flow at the relay ends rather than being held open.
    network.forward_udp(site_c, PORT, hosts[2], PORT)?;
    let mapped = std::net::SocketAddrV4::new(HOME_C, PORT);
    add_mapped(fleet.computer(2)?, mapped)?;
    wait_mapped(&fleet, 1, 2, mapped)?;
    let mut gaps = 0_usize;
    let direct = eventually(RELAYED, || {
        let at_a = connection(&fleet, 1, c)?;
        let at_c = connection(&fleet, 2, a)?;
        gaps += usize::from(at_a.is_none()) + usize::from(at_c.is_none());
        Ok(at_a
            .zip(at_c)
            .filter(|(at_a, at_c)| at_a.route == Some(PeerRoute::Direct) && at_c.route == Some(PeerRoute::Direct)))
    })?;
    assert!(direct.is_some(), "the direct session never replaced the relayed one");
    assert_eq!(
        gaps,
        0,
        "a side read the relayed-to-direct handover as a disconnection; A {:?}; C {:?}",
        super::trio::recent_connections(fleet.computer(1)?),
        super::trio::recent_connections(fleet.computer(2)?)
    );
    let released = eventually(RELAYED, || {
        Ok(match request(&fleet.computer(0)?.path, ControlRequest::RelayStatus)? {
            Some(ControlReply::RelayRuntime { value }) if value.active_flows == 0 => Some(()),
            _ => None,
        })
    })?;
    assert!(
        released.is_some(),
        "the replaced relayed connection kept its relay flow"
    );

    // Strict mode: every datagram any computer sent went to a member's own
    // address or its home gateway, never to a relayed flow's synthetic
    // address or any other non-member address.
    let mut member_addresses = vec![IpAddr::V4(LAB), IpAddr::V4(HOME_A), IpAddr::V4(HOME_C)];
    for host in hosts {
        member_addresses.extend(network.host_addresses(host)?);
    }
    let stats = network.stats()?;
    for host in hosts {
        for destination in stats.destinations(host) {
            assert!(
                member_addresses.contains(&destination),
                "a computer sent to a non-member address {destination}"
            );
            assert!(!crate::relay_flow::socket::is_flow_address(std::net::SocketAddr::new(
                destination,
                1
            )));
        }
    }
    drop(fleet);
    Ok(())
}
