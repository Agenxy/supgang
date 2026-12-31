//! Leaving a home whose computers met over global IPv6.
//!
//! The session was made on the home link, but its remote address means the
//! same computer from anywhere. QUIC carries such a session to the laptop's
//! new address if the laptop dialed it; if Solis did, it is dead, because a
//! QUIC client ignores a server that moved. Losing the home link must cut
//! neither the first nor delay replacing the second.

use std::{
    io::{Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use super::{
    super::sim_harness::Computer, CELLULAR_PREFIX, Error, HomeGateway, Ipv6Policy, LAPTOP, PAIRING, PORT, ROAMING,
    SOLIS, STALE_PATH_RETIREMENT, World, cellular_site, connection, connection_history, eventually, home_site,
    moved::events_since, open_tunnel, tunnel_round_trip, wait_connected,
};
use crate::{
    control::ConnectionEvent,
    simnet::{Network, SiteId, SiteSpec},
};

/// From the laptop's service noticing its new network until a dead session is
/// retired: one probe over a LAN-speed session (two 500 ms windows), plus one
/// second for a busy test machine.
const DEAD_SESSION_RETIREMENT: Duration = Duration::from_secs(2);
/// Pairings tried for one with the wanted node order, a coin toss each.
const PAIRINGS: usize = 64;

/// Whether Solis holds a session from the laptop's cellular address.
pub(super) fn solis_sees_cellular(world: &World) -> Result<bool, Error> {
    let laptop = world.fleet.computer(LAPTOP)?.node;
    Ok(
        connection(world.fleet.computer(SOLIS)?, laptop)?.is_some_and(|address| match address.ip() {
            IpAddr::V6(source) => source.segments().get(..4) == CELLULAR_PREFIX.segments().get(..4),
            IpAddr::V4(_) => false,
        }),
    )
}

/// Waits until both ends hold a session over the laptop's cellular IPv6
/// address: the home session if QUIC carried it there, or a new one. Just
/// after a move both ends still report a home session made over global IPv6,
/// so the laptop's own view cannot tell, and a carried session records no new
/// connection. Returns the address the laptop reports.
pub(super) fn wait_cellular_ipv6(world: &World) -> Result<SocketAddr, Error> {
    let solis = world.fleet.computer(SOLIS)?.node;
    eventually(ROAMING, || {
        let local = connection(world.fleet.computer(LAPTOP)?, solis)?.filter(SocketAddr::is_ipv6);
        Ok(if solis_sees_cellular(world)? { local } else { None })
    })?
    .ok_or_else(|| format!("no cellular IPv6 session on both ends; {}", world.fleet.histories()).into())
}

/// Connects Solis and the laptop in a home without IPv4, `dialer` having
/// dialed. The lower node ID's connection is the preferred one, and the other
/// end lets it dial first at start, so pairing repeats until the order fits.
fn connected_over_ipv6(dialer: usize, seed: u64) -> Result<World, Error> {
    let network = Network::new(seed);
    let home = network.add_site(SiteSpec {
        v4: None,
        ..home_site(HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::Pinhole,
        })
    })?;
    let hosts = [network.add_host(Some(home))?, network.add_host(Some(home))?];
    let [solis, _] = hosts;
    network.pinhole_v6(home, solis, PORT)?;
    let answerer = if dialer == SOLIS { LAPTOP } else { SOLIS };
    for _ in 0..PAIRINGS {
        let mut fleet = super::Fleet::pair(Arc::clone(&network), &hosts)?;
        if fleet.computer(dialer)?.node > fleet.computer(answerer)?.node {
            continue;
        }
        fleet.start(answerer)?;
        fleet.start(dialer)?;
        for (from, to) in [(LAPTOP, SOLIS), (SOLIS, LAPTOP)] {
            wait_connected(&fleet, from, to, PAIRING)?.ok_or("the computers never connected at home")?;
        }
        let world = World { network, home, fleet };
        super::moved::settle(&world)?;
        return Ok(world);
    }
    Err("no pairing had the wanted node order".into())
}

/// Moves the laptop to a cellular network and waits until its service has
/// polled its interfaces there.
pub(super) fn move_to_cellular(world: &World) -> Result<SiteId, Error> {
    let away = world.network.add_site(cellular_site())?;
    let before = world.fleet.interface_changes(LAPTOP)?;
    world
        .network
        .move_host(world.fleet.computer(LAPTOP)?.host, Some(away))?;
    eventually(STALE_PATH_RETIREMENT, || {
        Ok((world.fleet.interface_changes(LAPTOP)? > before).then_some(()))
    })?
    .ok_or("the laptop never noticed its new network")?;
    Ok(away)
}

/// The first session that ended after `before` was read. The connections the
/// computers replaced while pairing stay in the history and do not count.
fn ended_since(laptop: &Computer, before: &[ConnectionEvent]) -> Result<Option<ConnectionEvent>, Error> {
    Ok(events_since(&connection_history(laptop)?, before)
        .iter()
        .find(|event| event.event == "ended")
        .cloned())
}

#[test]
fn a_session_carried_to_the_new_network_keeps_its_tunnel() -> Result<(), Error> {
    let world = connected_over_ipv6(LAPTOP, 106)?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let echo = super::super::sim_harness::expose_echoes(solis, "ssh", 2)?;
    let mut held = open_tunnel(laptop, solis.node, "ssh")?;
    held.write_all(b"before")?;

    let before = connection_history(laptop)?;
    move_to_cellular(&world)?;
    wait_cellular_ipv6(&world)?;
    // Longer than the probe takes: its verdict must have been to keep it.
    let ended = eventually(DEAD_SESSION_RETIREMENT, || ended_since(laptop, &before))?;
    assert!(
        ended.is_none(),
        "a working session was ended; {}",
        world.fleet.histories()
    );

    assert_eq!(tunnel_round_trip(laptop, solis.node, "ssh", b"new")?, b"new");
    held.write_all(b" and after")?;
    held.shutdown(std::net::Shutdown::Write)?;
    let mut returned = Vec::new();
    held.read_to_end(&mut returned)?;
    assert_eq!(returned, b"before and after", "leaving home cut the held tunnel");
    echo.join().map_err(|_| "echo server panicked")??;
    Ok(())
}

#[test]
fn a_session_the_move_killed_is_retired_and_replaced_promptly() -> Result<(), Error> {
    let world = connected_over_ipv6(SOLIS, 107)?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let echo = super::super::sim_harness::expose_echo(solis, "ssh")?;

    let before = connection_history(laptop)?;
    move_to_cellular(&world)?;
    let retired = eventually(DEAD_SESSION_RETIREMENT, || ended_since(laptop, &before))?
        .ok_or_else(|| format!("the dead home session was kept; {}", world.fleet.histories()))?;
    assert_eq!(retired.reason, "local network left this computer");

    wait_cellular_ipv6(&world)?;
    assert_eq!(tunnel_round_trip(laptop, solis.node, "ssh", b"new")?, b"new");
    echo.join().map_err(|_| "echo server panicked")??;
    Ok(())
}

#[test]
fn leaving_while_the_first_dials_still_cross_leaves_no_false_connection() -> Result<(), Error> {
    let world = super::just_met_at_home(
        HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        108,
    )?;
    let solis = world.fleet.computer(SOLIS)?.node;
    move_to_cellular(&world)?;
    eventually(STALE_PATH_RETIREMENT, || {
        Ok(connection(world.fleet.computer(LAPTOP)?, solis)?
            .is_none()
            .then_some(()))
    })?
    .ok_or_else(|| format!("the home connection was kept; {}", world.fleet.histories()))?;
    super::assert_unreachable(&world)
}
