//! Moving the laptop between networks, and telling the events recorded after a
//! move from those before it.

use std::time::{Duration, Instant};

use super::{
    super::sim_harness::{Error, connection, eventually},
    LAPTOP, PAIRING, SOLIS, World, connection_history,
};
use crate::{control::ConnectionEvent, simnet::SiteSpec};

/// After a move, the connection over the old network must stop being
/// reported within this bound; the service polls interfaces every five seconds.
pub(super) const STALE_PATH_RETIREMENT: Duration = Duration::from_secs(10);

/// Neither end's history changes for this long once their dials at start,
/// which may cross, are done.
const SETTLED: Duration = Duration::from_secs(3);

/// Waits until neither computer has replaced a connection for [`SETTLED`], so
/// that what a test sees after a move is due to the move.
pub(super) fn settle(world: &World) -> Result<(), Error> {
    let mut last = (String::new(), Instant::now());
    eventually(PAIRING, || {
        let now = world.fleet.histories();
        if now != last.0 {
            last = (now, Instant::now());
        }
        Ok((last.1.elapsed() >= SETTLED).then_some(()))
    })?
    .ok_or_else(|| format!("the home connection never settled; {}", world.fleet.histories()).into())
}

/// Moves the laptop to a new site and waits until its service has noticed:
/// the connection made over the home LAN is no longer reported.
pub(super) fn travel(world: &World, spec: SiteSpec) -> Result<(), Error> {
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
        // A home session over global IPv6 may instead be carried to cellular.
        if super::departed_home::solis_sees_cellular(world)? {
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
    Ok(())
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
