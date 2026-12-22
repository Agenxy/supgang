//! What set off issue #83 beyond a plainly silent path: a LAN whose round
//! trip spikes for a while, a LAN session held in the fallback direction, a
//! peer that keeps its dead session and refuses new ones, and an IPv6 path
//! that admits each new session briefly and then cuts it.

use std::{
    io::{Read as _, Write as _},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use super::{
    super::sim_harness::{Error, Fleet, expose_echoes_with_timeout, open_tunnel},
    HomeGateway, Ipv6Policy, LAPTOP, SOLIS, World, connection_history, home_site,
    lan_path_recovery::{INSTALLED_RETRY, PAIRED, on_family, on_one_lan, returns_to_the_lan, set_silent},
    moved::events_since,
};
use crate::{
    control::ConnectionEvent,
    simnet::{IpFamily, Network},
};

/// Long enough to count as a degraded path: the quality monitor needs its
/// residence, an eight-second sustained bad round trip, and its dial.
const SPIKE: Duration = Duration::from_secs(20);
/// One-way delay added to each computer's LAN IPv4 during a spike.
const SPIKE_DELAY: Duration = Duration::from_millis(400);
/// After a spike ends, both computers must be back on the LAN within this.
const AFTER_SPIKE: Duration = Duration::from_mins(1);
/// The flapping IPv6 path admits a session for this long ...
const ADMITTED: Duration = Duration::from_secs(3);
/// ... then loses everything for this long, and repeats.
const CUT: Duration = Duration::from_secs(17);

/// A held tunnel through Solis's echo service, written to once.
struct Held {
    tunnel: crate::control::tunnel_stream::Tunnel,
    echo: thread::JoinHandle<Result<(), String>>,
}

fn hold_tunnel(world: &World) -> Result<Held, Error> {
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let echo = expose_echoes_with_timeout(solis, "ssh", 1, Duration::from_mins(5))?;
    on_family(world, true, PAIRED)?.ok_or("no LAN session after exposing the service")?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    tunnel.write_all(b"before")?;
    Ok(Held { tunnel, echo })
}

fn still_carries(held: Held) -> Result<(), Error> {
    let Held { mut tunnel, echo } = held;
    let written = tunnel.write_all(b" and after");
    let ended = tunnel.shutdown(std::net::Shutdown::Write);
    let mut returned = Vec::new();
    let read = tunnel.read_to_end(&mut returned);
    assert!(
        written.is_ok() && ended.is_ok() && read.is_ok() && returned == b"before and after",
        "the held tunnel was cut: write {written:?}, read {read:?}, returned {:?}",
        String::from_utf8_lossy(&returned)
    );
    echo.join().map_err(|_| "echo server panicked")??;
    Ok(())
}

/// Adds [`SPIKE_DELAY`] to both computers' LAN IPv4 for [`SPIKE`], then
/// removes it, and returns the histories from before the spike.
fn spike(world: &World) -> Result<(Vec<ConnectionEvent>, Vec<ConnectionEvent>), Error> {
    let laptop = world.fleet.computer(LAPTOP)?;
    let solis = world.fleet.computer(SOLIS)?;
    let before = (connection_history(laptop)?, connection_history(solis)?);
    for one_way in [SPIKE_DELAY, Duration::ZERO] {
        if one_way.is_zero() {
            thread::sleep(SPIKE);
        }
        for computer in [laptop, solis] {
            world
                .network
                .set_host_family_latency(computer.host, IpFamily::V4, one_way)?;
        }
    }
    Ok(before)
}

/// A LAN session carrying a held tunnel, with the global IPv6 path working
/// beside it, then a LAN round-trip spike.
fn spiked_with_a_tunnel(world: &World) -> Result<Held, Error> {
    let held = hold_tunnel(world)?;
    set_silent(world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    spike(world)?;
    Ok(held)
}

/// A LAN session held in the fallback direction on each side: only the
/// higher node ID dials, and a preferred connection replaces a fallback.
fn fallback_direction(seed: u64) -> Result<World, Error> {
    let network = Network::new(seed);
    let home = network.add_site(home_site(HomeGateway {
        ipv4_forward: false,
        ipv6: Ipv6Policy::Open,
    }))?;
    let solis = network.add_host(Some(home))?;
    let laptop = network.add_host(Some(home))?;
    for host in [solis, laptop] {
        network.set_host_family_silent(host, IpFamily::V6, true)?;
    }
    let mut fleet = Fleet::pair(Arc::clone(&network), &[solis, laptop])?;
    fleet.retry_interval = INSTALLED_RETRY;
    let lower = if fleet.computer(SOLIS)?.node < fleet.computer(LAPTOP)?.node {
        SOLIS
    } else {
        LAPTOP
    };
    fleet.hold_dials(lower, true)?;
    fleet.start_all()?;
    let world = World { network, home, fleet };
    on_family(&world, true, PAIRED)?.ok_or("no fallback-direction LAN session")?;
    world.fleet.hold_dials(lower, false)?;
    Ok(world)
}

#[test]
fn a_tunnel_held_over_the_lan_survives_a_timed_round_trip_spike() -> Result<(), Error> {
    let world = on_one_lan(834, IpFamily::V6)?;
    let held = spiked_with_a_tunnel(&world)?;
    still_carries(held)
}

#[test]
fn a_tunnel_held_over_a_fallback_direction_lan_session_survives_a_timed_round_trip_spike() -> Result<(), Error> {
    let world = fallback_direction(835)?;
    let held = spiked_with_a_tunnel(&world)?;
    still_carries(held)
}

/// Requires both computers back on the LAN within [`AFTER_SPIKE`] of a
/// spike ending, with the histories since `before` if not.
fn back_on_the_lan(world: &World, before: &(Vec<ConnectionEvent>, Vec<ConnectionEvent>)) -> Result<(), Error> {
    if on_family(world, true, AFTER_SPIKE)?.is_some() {
        return Ok(());
    }
    Err(format!(
        "not back on the LAN {AFTER_SPIKE:?} after a {SPIKE:?} LAN spike ended; laptop history since: {:?}; solis \
         history since: {:?}",
        events_since(&connection_history(world.fleet.computer(LAPTOP)?)?, &before.0),
        events_since(&connection_history(world.fleet.computer(SOLIS)?)?, &before.1),
    )
    .into())
}

#[test]
fn after_a_timed_lan_spike_ends_both_return_to_the_lan_while_ipv6_still_works() -> Result<(), Error> {
    let world = on_one_lan(838, IpFamily::V6)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    let before = spike(&world)?;
    back_on_the_lan(&world, &before)
}

#[test]
#[ignore = "red on main (#83): a tunnel draining on the replaced LAN connection keeps both on IPv6"]
fn after_a_timed_lan_spike_ends_both_return_to_the_lan_with_a_tunnel_open() -> Result<(), Error> {
    let world = on_one_lan(841, IpFamily::V6)?;
    let _held = hold_tunnel(&world)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    let before = spike(&world)?;
    back_on_the_lan(&world, &before)
}

#[test]
fn after_a_lan_spike_moves_the_session_to_ipv6_and_ipv6_goes_silent_both_return_to_the_lan() -> Result<(), Error> {
    let world = on_one_lan(839, IpFamily::V6)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    spike(&world)?;
    on_family(&world, false, AFTER_SPIKE)?.ok_or("the spike never moved the session to IPv6")?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}

#[test]
#[ignore = "red on main (#83): a tunnel draining on the replaced LAN connection keeps both on IPv6"]
fn after_a_lan_spike_moves_a_tunnel_carrying_session_to_ipv6_and_ipv6_goes_silent_both_return_to_the_lan()
-> Result<(), Error> {
    let world = on_one_lan(842, IpFamily::V6)?;
    let _held = hold_tunnel(&world)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    spike(&world)?;
    on_family(&world, false, AFTER_SPIKE)?.ok_or("the spike never moved the session to IPv6")?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}

#[test]
fn after_a_spike_moves_a_fallback_direction_session_to_ipv6_and_ipv6_goes_silent_both_return_to_the_lan()
-> Result<(), Error> {
    let world = fallback_direction(840)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, false)?;
    spike(&world)?;
    on_family(&world, false, AFTER_SPIKE)?.ok_or("the spike never moved the session to IPv6")?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}

#[test]
fn a_peer_that_keeps_its_silent_ipv6_session_and_refuses_new_ones_still_lets_both_return_to_the_lan()
-> Result<(), Error> {
    let world = on_one_lan(836, IpFamily::V4)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V4, false)?;
    thread::sleep(INSTALLED_RETRY);
    on_family(&world, false, Duration::ZERO)?.ok_or("the session left IPv6 before it went silent")?;
    // Solis still hears the laptop, so it keeps the session, and it refuses
    // any other connection from the laptop while it holds one.
    world.fleet.reject_duplicates(SOLIS)?;
    set_silent(&world, &[SOLIS], IpFamily::V6, true)?;
    returns_to_the_lan(&world)
}

#[test]
fn an_ipv6_path_that_admits_each_session_briefly_then_cuts_it_still_lets_both_return_to_the_lan() -> Result<(), Error> {
    let world = on_one_lan(837, IpFamily::V4)?;
    set_silent(&world, &[SOLIS, LAPTOP], IpFamily::V4, false)?;
    thread::sleep(INSTALLED_RETRY);
    on_family(&world, false, Duration::ZERO)?.ok_or("the session left IPv6 before it went silent")?;
    let stop = Arc::new(AtomicBool::new(false));
    let hosts = [world.fleet.computer(SOLIS)?.host, world.fleet.computer(LAPTOP)?.host];
    let flapping = {
        let (network, stop) = (Arc::clone(&world.network), Arc::clone(&stop));
        thread::spawn(move || -> std::io::Result<()> {
            // Cut first, so the established session is the first to go.
            while !stop.load(Ordering::Relaxed) {
                for (silent, phase) in [(true, CUT), (false, ADMITTED)] {
                    for host in hosts {
                        network.set_host_family_silent(host, IpFamily::V6, silent)?;
                    }
                    let mut waited = Duration::ZERO;
                    while waited < phase && !stop.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(100));
                        waited += Duration::from_millis(100);
                    }
                }
            }
            Ok(())
        })
    };
    let recovered = returns_to_the_lan(&world);
    stop.store(true, Ordering::Relaxed);
    flapping.join().map_err(|_| "flapping thread panicked")??;
    recovered
}
