//! Moving the laptop between networks, and telling the session made after a
//! move from one left over from before it.

use std::{net::SocketAddr, time::Duration};

use super::{
    super::sim_harness::{Error, connection, eventually},
    LAPTOP, SOLIS, World, connection_history,
};
use crate::{control::ConnectionEvent, simnet::SiteSpec};

/// After a move, the connection over the old network must stop being
/// reported within this bound; the service polls interfaces every five seconds.
pub(super) const STALE_PATH_RETIREMENT: Duration = Duration::from_secs(10);

/// Moves the laptop to a new site and waits until its service has noticed:
/// the connection made over the home LAN is no longer reported. Returns the
/// laptop's connection history from before the move.
pub(super) fn travel(world: &World, spec: SiteSpec) -> Result<Vec<ConnectionEvent>, Error> {
    let away = world.network.add_site(spec)?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let Some(before) = connection(laptop, solis.node)? else {
        return Err(format!(
            "not connected before travelling; laptop history: {:?}; solis history: {:?}",
            connection_history(laptop)?,
            connection_history(solis)?
        )
        .into());
    };
    let before_history = connection_history(laptop)?;
    let before_changes = world.fleet.interface_changes(LAPTOP)?;
    world.network.move_host(laptop.host, Some(away))?;
    let retired = eventually(STALE_PATH_RETIREMENT, || {
        if connection(laptop, solis.node)?.is_none_or(|path| path != before) {
            return Ok(Some(()));
        }
        // When the home connection used Solis's global IPv6 address and the
        // destination site reaches that same address through a pinhole, a fast
        // retire-and-reconnect between polls reports the same remote address.
        // Only an explicit departure retirement event proves the prior session
        // ended (ignoring non-departure replacements such as fallback swaps).
        let history = connection_history(laptop)?;
        let new_events = history.strip_prefix(before_history.as_slice()).unwrap_or(&[]);
        let departed = new_events.iter().any(|event| {
            event.event == "ended"
                && matches!(
                    event.reason.as_str(),
                    "local network left this computer" | "network route changed" | "path went silent"
                )
        });
        Ok(departed.then_some(()))
    })?;
    assert!(
        retired.is_some(),
        "the connection over the home LAN was still reported {STALE_PATH_RETIREMENT:?} after leaving \
         (interface_changes={}->{}, history={:?})",
        before_changes,
        world.fleet.interface_changes(LAPTOP)?,
        connection_history(laptop)?,
    );
    Ok(before_history)
}

/// The path class the connection history records for `address`.
pub(super) fn path_class(address: SocketAddr) -> &'static str {
    let ip = address.ip().to_canonical();
    let private = match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_loopback(),
    };
    match (private, ip.is_ipv4()) {
        (true, true) => "private-ipv4",
        (true, false) => "private-ipv6",
        (false, true) => "internet-ipv4",
        (false, false) => "internet-ipv6",
    }
}

/// The events recorded after `before`, the history read earlier. The history
/// is bounded, so its oldest entries may have rotated out since.
pub(super) fn events_since<'a>(history: &'a [ConnectionEvent], before: &[ConnectionEvent]) -> &'a [ConnectionEvent] {
    let Some(last) = before.last() else {
        return history;
    };
    let same = |event: &ConnectionEvent| {
        event.at == last.at
            && event.peer == last.peer
            && event.event == last.event
            && event.path == last.path
            && event.reason == last.reason
    };
    history
        .iter()
        .rposition(same)
        .and_then(|index| history.get(index + 1..))
        .unwrap_or(history)
}

/// Waits for the laptop to report a connection to Solis that it made after
/// the move: its newest history event is a connection on the reported
/// address's path class. A connection left over from before the move, still
/// reported until it is retired, does not count.
pub(super) fn connected_after_move(
    world: &World,
    before: &[ConnectionEvent],
    limit: Duration,
) -> Result<Option<SocketAddr>, Error> {
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    eventually(limit, || {
        let Some(path) = connection(laptop, solis.node)? else {
            return Ok(None);
        };
        let history = connection_history(laptop)?;
        let made_since = events_since(&history, before)
            .last()
            .is_some_and(|event| event.event == "connected" && event.path == path_class(path));
        Ok(made_since.then_some(path))
    })
}
