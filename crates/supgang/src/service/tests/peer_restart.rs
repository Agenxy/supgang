//! A peer's service restarting costs seconds, not minutes.
//!
//! Recovery dials one remembered peer per shared retry boundary, round robin,
//! so a peer whose session just ended used to wait its turn behind every
//! switched-off member: minutes with the installed 15 s interval. Both ends
//! now owe it prompt dials, the surviving end because the session ended and
//! the restarted end because it starts, so a tunnel works again within a few
//! seconds whether the peer stopped cleanly or crashed.

use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use super::sim_harness::{Error, Fleet, connection, eventually, expose_echo, tunnel_round_trip, wait_connected};
use crate::simnet::{Nat44, Network, SiteSpec, V4Access};

/// The installed service's shared retry interval.
const RETRY: Duration = Duration::from_secs(super::super::DEFAULT_RETRY_SECONDS);
/// Switched-off members both computers remember. Each is placed before the
/// other computer in the round robin, so that alone would take minutes.
const OFFLINE_MEMBERS: usize = 8;
/// From the restart until a tunnel works again: the service starting, one
/// prompt dial, and, after a crash, the survivor proving the new session.
/// The round robin's turn would come only after every offline member.
const RESTART_BOUND: Duration = Duration::from_secs(15);
const SOLIS: usize = 0;
const LAPTOP: usize = 1;

fn lab_site() -> SiteSpec {
    SiteSpec {
        v4: Some(V4Access::Translated {
            public: Ipv4Addr::new(9, 9, 9, 9),
            lan: Ipv4Addr::new(192, 168, 1, 0),
            nat: Nat44::home_router(),
        }),
        v6: None,
    }
}

fn connected_pair(seed: u64) -> Result<Fleet, Error> {
    let network = Network::new(seed);
    let lab = network.add_site(lab_site())?;
    let mut hosts = Vec::new();
    for _ in 0..2 + OFFLINE_MEMBERS {
        hosts.push(network.add_host(Some(lab))?);
    }
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    fleet.retry_interval = RETRY;
    let (solis, laptop) = (fleet.computer(SOLIS)?.node, fleet.computer(LAPTOP)?.node);
    fleet.dial_last(SOLIS, laptop)?;
    fleet.dial_last(LAPTOP, solis)?;
    fleet.start(SOLIS)?;
    fleet.start(LAPTOP)?;
    wait_connected(&fleet, LAPTOP, SOLIS, RESTART_BOUND)?.ok_or("the pair never connected at start")?;
    wait_connected(&fleet, SOLIS, LAPTOP, RESTART_BOUND)?.ok_or("Solis never listed the laptop at start")?;
    Ok(fleet)
}

/// Waits until a tunnel from the laptop to Solis carries bytes again, and
/// returns how long that took.
fn tunnel_recovery(fleet: &Fleet, restarted: Instant) -> Result<Duration, Error> {
    let solis = fleet.computer(SOLIS)?;
    let laptop = fleet.computer(LAPTOP)?;
    let payload = b"after the restart".to_vec();
    let echo = expose_echo(solis, "site")?;
    let mut errors = Vec::new();
    let recovered = eventually(RESTART_BOUND, || {
        Ok(match tunnel_round_trip(laptop, solis.node, "site", &payload) {
            Ok(returned) => (returned == payload).then(|| restarted.elapsed()),
            Err(error) => {
                errors.push(format!("{:?} {error}", restarted.elapsed()));
                None
            }
        })
    })?;
    let elapsed = recovered.ok_or_else(|| {
        format!(
            "no tunnel within {RESTART_BOUND:?} of the restart; errors {errors:?}; laptop history {:?}; \
             Solis history {:?}",
            history(laptop),
            history(solis),
        )
    })?;
    echo.join().map_err(|_| "echo server panicked")??;
    Ok(elapsed)
}

#[test]
fn a_cleanly_restarted_peer_is_reached_again_within_seconds() -> Result<(), Error> {
    let mut fleet = connected_pair(0x5e57)?;
    fleet.shut_down(LAPTOP)?;
    let restarted = Instant::now();
    // Solis sees the session end at once and does not list the laptop.
    let solis = fleet.computer(SOLIS)?;
    let laptop = fleet.computer(LAPTOP)?.node;
    eventually(Duration::from_secs(5), || {
        Ok(connection(solis, laptop)?.is_none().then_some(()))
    })?
    .ok_or("Solis kept listing a peer that shut down")?;
    fleet.start(LAPTOP)?;
    let elapsed = tunnel_recovery(&fleet, restarted)?;
    assert!(elapsed < RESTART_BOUND, "{elapsed:?}");
    Ok(())
}

#[test]
fn a_crashed_and_restarted_peer_is_reached_again_within_seconds() -> Result<(), Error> {
    let mut fleet = connected_pair(0x5e58)?;
    fleet.stop(LAPTOP)?;
    let restarted = Instant::now();
    fleet.start(LAPTOP)?;
    let elapsed = tunnel_recovery(&fleet, restarted)?;
    assert!(elapsed < RESTART_BOUND, "{elapsed:?}");
    Ok(())
}

/// The computer's recent connection events, for a failure message.
fn history(computer: &super::sim_harness::Computer) -> Vec<String> {
    match crate::control::request(&computer.path, crate::control::ControlRequest::Status) {
        Ok(Some(crate::control::ControlReply::Status { value })) => value
            .recent_connections
            .iter()
            .map(|event| format!("{} {} {} {}", event.at, event.event, event.path, event.reason))
            .collect(),
        _ => Vec::new(),
    }
}
