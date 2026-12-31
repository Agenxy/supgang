//! Two members on one home LAN that also reach each other over global IPv6
//! (issue #83). A working LAN session that carries a tunnel must not be given
//! up for the IPv6 path. When a session on the IPv6 path goes silent while
//! the LAN keeps working, recovery must return to the LAN within one retry
//! round, not keep redialling IPv6.

use std::{
    io::{Read as _, Write as _},
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    super::sim_harness::{Error, Fleet, connection, eventually, open_tunnel},
    HomeGateway, Ipv6Policy, LAPTOP, SOLIS, World, connection_history, home_site,
    moved::events_since,
};
use crate::simnet::{IpFamily, Network};

/// The installed service's retry interval, rather than the harness's second.
pub(super) const INSTALLED_RETRY: Duration = Duration::from_secs(crate::service::DEFAULT_RETRY_SECONDS);
/// Pairing over one family at the installed retry interval.
pub(super) const PAIRED: Duration = Duration::from_mins(1);
/// Silence detection (two keepalives and slack), its probe, one installed
/// retry round and a handshake.
pub(super) const LAN_RECOVERY: Duration = Duration::from_secs(45);
/// How long a recovery that missed its bound is still watched, so that a
/// failure reports how long it took.
const RECOVERY_REPORT: Duration = Duration::from_mins(6);
/// How long a LAN session is watched once the IPv6 path is available too.
const OFFERED_WATCH: Duration = Duration::from_mins(1);

/// Pairs Solis and the laptop on one home LAN with `silent` lost for both,
/// at the installed retry interval, and waits until each holds a session
/// over the other family.
pub(super) fn on_one_lan(seed: u64, silent: IpFamily) -> Result<World, Error> {
    let network = Network::new(seed);
    let home = network.add_site(home_site(HomeGateway {
        ipv4_forward: false,
        ipv6: Ipv6Policy::Open,
    }))?;
    let solis = network.add_host(Some(home))?;
    let laptop = network.add_host(Some(home))?;
    for host in [solis, laptop] {
        network.set_host_family_silent(host, silent, true)?;
    }
    let mut fleet = Fleet::pair(Arc::clone(&network), &[solis, laptop])?;
    fleet.retry_interval = INSTALLED_RETRY;
    fleet.start_all()?;
    let world = World { network, home, fleet };
    let on_v4 = matches!(silent, IpFamily::V6);
    on_family(&world, on_v4, PAIRED)?.ok_or("the computers never connected over the working family")?;
    super::moved::settle(&world)?;
    Ok(world)
}

/// Waits until both computers report their session on IPv4 (`v4`) or IPv6.
pub(super) fn on_family(world: &World, v4: bool, limit: Duration) -> Result<Option<()>, Error> {
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    eventually(limit, || {
        let forward = connection(laptop, solis.node)?.filter(|path| path.is_ipv4() == v4);
        let reverse = connection(solis, laptop.node)?.filter(|path| path.is_ipv4() == v4);
        Ok(forward.and(reverse).map(|_| ()))
    })
}

pub(super) fn set_silent(world: &World, hosts: &[usize], family: IpFamily, silent: bool) -> Result<(), Error> {
    for index in hosts {
        world
            .network
            .set_host_family_silent(world.fleet.computer(*index)?.host, family, silent)?;
    }
    Ok(())
}

/// Requires both computers back on the LAN within [`LAN_RECOVERY`] of the
/// IPv6 path going silent, and says how long it took if not.
pub(super) fn returns_to_the_lan(world: &World) -> Result<(), Error> {
    let laptop = world.fleet.computer(LAPTOP)?;
    let solis = world.fleet.computer(SOLIS)?;
    let before = (connection_history(laptop)?, connection_history(solis)?);
    let started = Instant::now();
    if on_family(world, true, LAN_RECOVERY)?.is_some() {
        return Ok(());
    }
    let late = on_family(world, true, RECOVERY_REPORT)?.map(|()| started.elapsed());
    Err(format!(
        "not back on the LAN {LAN_RECOVERY:?} after the IPv6 path went silent ({}); laptop history since: {:?}; \
         solis history since: {:?}",
        late.map_or_else(
            || format!("not within {RECOVERY_REPORT:?}"),
            |took| format!("took {took:?}")
        ),
        events_since(&connection_history(laptop)?, &before.0),
        events_since(&connection_history(solis)?, &before.1),
    )
    .into())
}

#[test]
fn a_working_lan_session_carrying_a_tunnel_is_not_given_up_for_ipv6() -> Result<(), Error> {
    // Paired over the LAN's IPv4 while IPv6 is lost, as on a quiet LAN.
    let world = on_one_lan(831, IpFamily::V6)?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let echo = super::super::sim_harness::expose_echoes_with_timeout(solis, "ssh", 1, Duration::from_mins(3))?;
    on_family(&world, true, PAIRED)?.ok_or("no LAN session after exposing the service")?;
    let mut held = open_tunnel(laptop, solis.node, "ssh")?;
    held.write_all(b"before")?;
    let before = (connection_history(laptop)?, connection_history(solis)?);

    // The global IPv6 path between them now works too.
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    let left = eventually(OFFERED_WATCH, || {
        let forward = connection(laptop, solis.node)?.filter(|path| !path.is_ipv4());
        let reverse = connection(solis, laptop.node)?.filter(|path| !path.is_ipv4());
        Ok(forward.or(reverse))
    })?;
    assert!(
        left.is_none(),
        "a working LAN session carrying a tunnel was given up for {left:?}; laptop history since: {:?}; solis \
         history since: {:?}",
        events_since(&connection_history(laptop)?, &before.0),
        events_since(&connection_history(solis)?, &before.1),
    );
    held.write_all(b" and after")?;
    held.shutdown(std::net::Shutdown::Write)?;
    let mut returned = Vec::new();
    held.read_to_end(&mut returned)?;
    assert_eq!(returned, b"before and after", "the held tunnel was cut");
    echo.join().map_err(|_| "echo server panicked")??;
    Ok(())
}

#[test]
fn after_the_ipv6_session_goes_silent_both_return_to_the_working_lan_within_a_retry_round() -> Result<(), Error> {
    // Paired over IPv6 while the LAN's IPv4 is lost, then the LAN works again
    // and the session stays where it is, as after the replacement in #83.
    let world = on_one_lan(832, IpFamily::V4)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V4, false)?;
    std::thread::sleep(INSTALLED_RETRY);
    on_family(&world, false, Duration::ZERO)?.ok_or("the session left IPv6 before it went silent")?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}

#[test]
fn after_the_ipv6_path_goes_silent_one_way_both_return_to_the_working_lan_within_a_retry_round() -> Result<(), Error> {
    // As above, but only what Solis sends over IPv6 is lost: Solis still hears
    // the laptop, so it keeps the session that the laptop sees go silent.
    let world = on_one_lan(833, IpFamily::V4)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V4, false)?;
    std::thread::sleep(INSTALLED_RETRY);
    on_family(&world, false, Duration::ZERO)?.ok_or("the session left IPv6 before it went silent")?;
    set_silent(&world, &[SOLIS], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}
