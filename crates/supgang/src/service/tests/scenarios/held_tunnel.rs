//! A tunnel held across a session replacement must carry a large transfer
//! whole in either direction, or end in an error: never in a clean end with
//! bytes missing (issue #125).
//!
//! The held tunnel stays on the replaced session, which drains until its last
//! tunnel ends. Ending that tunnel when its last bytes are only queued, not
//! yet acknowledged, let the drain close the session under them.
//!
//! Each case runs once by default. `SUPGANG_HELD_TUNNEL_RUNS` sets how many
//! times, each on a fresh simulated network, for a release's repeat table.

use std::{
    io::{Read as _, Write as _},
    net::SocketAddr,
    sync::mpsc,
    thread,
    time::Duration,
};

use sha2::{Digest as _, Sha256};

use super::super::sim_harness::{Computer, Error, connection, eventually, open_tunnel};
use super::{
    HomeGateway, Ipv6Policy, LAPTOP, QUALITY_MIGRATION, ROAMING, SOLIS, World, cellular_site, connection_history,
    paired_at_home, publish_forward,
};
use crate::simnet::IpFamily;

const SIZES: [usize; 2] = [256 * 1024, 1024 * 1024];
const TARGET_TIMEOUT: Duration = Duration::from_mins(2);

#[derive(Clone, Copy, Debug)]
enum Flow {
    /// The target's reply flows back to the caller.
    TargetToCaller,
    /// The caller's upload flows to the target.
    CallerToTarget,
}

/// How one transfer ended, as its receiver saw it.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// Every byte arrived, with the right length and hash.
    Whole,
    /// The tunnel ended in an error: a cut that says it is one.
    Cut(String),
    /// A clean end with the wrong length or hash: the failure #125 is about.
    Incomplete { received: usize },
    /// The caller was told its upload was whole, but the target did not get
    /// all of it: the same failure, seen from the caller.
    ToldWhole { target: String },
}

fn runs() -> usize {
    std::env::var("SUPGANG_HELD_TUNNEL_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|runs| *runs > 0)
        .unwrap_or(1)
}

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|index| u8::try_from(index % 251).unwrap_or(0)).collect()
}

fn judge(received: Result<Vec<u8>, String>, expected: &[u8]) -> Ending {
    match received {
        Err(error) => Ending::Cut(error),
        Ok(bytes) if bytes.len() == expected.len() && Sha256::digest(&bytes) == Sha256::digest(expected) => {
            Ending::Whole
        }
        Ok(bytes) => Ending::Incomplete { received: bytes.len() },
    }
}

/// A loopback target for one connection. For `TargetToCaller` it reads the
/// request to its end, then sends `reply`; for `CallerToTarget` it ends its
/// own direction at once and returns everything it read.
fn expose_target(computer: &Computer, flow: Flow, reply: Vec<u8>) -> Result<Target, Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let target = thread::spawn(move || {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(TARGET_TIMEOUT))
            .map_err(|error| error.to_string())?;
        let mut received = Vec::new();
        match flow {
            Flow::TargetToCaller => {
                stream.read_to_end(&mut received).map_err(|error| error.to_string())?;
                stream.write_all(&reply).map_err(|error| error.to_string())?;
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| error.to_string())?;
            }
            Flow::CallerToTarget => {
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| error.to_string())?;
                let mut chunk = vec![0; 16 * 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(count) => received.extend_from_slice(chunk.get(..count).unwrap_or_default()),
                        Err(error) => return Err(format!("{error} after {} bytes", received.len())),
                    }
                }
            }
        }
        Ok(received)
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    match super::super::sim_harness::request(&computer.path, crate::control::ControlRequest::Expose { name, port })? {
        Some(crate::control::ControlReply::ExposureChanged) => Ok(target),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// The held tunnel, with the world it runs in and its target.
type Held = (World, crate::control::tunnel_stream::Tunnel, Target);
/// A target's thread: what it read, or why it failed.
type Target = thread::JoinHandle<Result<Vec<u8>, String>>;

/// Pairs the computers, holds a tunnel on the laptop's off-network IPv6
/// session, then slows IPv6 until both move to IPv4. The held tunnel is left
/// on the replaced, draining session.
fn held_across_replacement(seed: u64, flow: Flow, reply: Vec<u8>) -> Result<Held, Error> {
    let world = paired_at_home(
        HomeGateway {
            ipv4_forward: true,
            ipv6: Ipv6Policy::Pinhole,
        },
        seed,
    )?;
    publish_forward(&world)?;
    let target = expose_target(world.fleet.computer(SOLIS)?, flow, reply)?;
    let away = world.network.add_site(cellular_site())?;
    world.network.set_family_loss_permille(away, IpFamily::V4, 1_000)?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    world.network.move_host(laptop.host, Some(away))?;
    eventually(ROAMING, || {
        Ok(connection(laptop, solis.node)?.filter(SocketAddr::is_ipv6))
    })?
    .ok_or("the laptop did not establish the initial IPv6 session")?;
    let mut held = open_tunnel(laptop, solis.node, "ssh")?;
    held.write_all(b"held")?;
    world.network.set_family_loss_permille(away, IpFamily::V4, 0)?;
    world
        .network
        .set_family_latency(away, IpFamily::V6, Duration::from_millis(750))?;
    eventually(QUALITY_MIGRATION, || {
        Ok(connection(laptop, solis.node)?.filter(SocketAddr::is_ipv4))
    })?
    .ok_or("the IPv4 alternative did not replace the slowed IPv6 session")?;
    eventually(Duration::from_secs(5), || {
        Ok(connection(solis, laptop.node)?.filter(SocketAddr::is_ipv4))
    })?
    .ok_or("the home computer did not keep the same IPv4 replacement")?;
    Ok((world, held, target))
}

/// Runs one transfer; for any ending but [`Ending::Whole`], also both
/// computers' session histories.
fn transfer(seed: u64, flow: Flow, size: usize) -> Result<(Ending, Option<String>), Error> {
    let data = payload(size);
    let reply = match flow {
        Flow::TargetToCaller => data.clone(),
        Flow::CallerToTarget => Vec::new(),
    };
    let (world, mut held, target) = held_across_replacement(seed, flow, reply)?;
    let ending = match flow {
        Flow::TargetToCaller => {
            held.shutdown(std::net::Shutdown::Write)?;
            let mut received = Vec::new();
            let read = held.read_to_end(&mut received).map(|_| received);
            target.join().map_err(|_| "target panicked")??;
            judge(read.map_err(|error| error.to_string()), &data)
        }
        Flow::CallerToTarget => {
            held.write_all(&data)?;
            held.shutdown(std::net::Shutdown::Write)?;
            let mut reply = Vec::new();
            // The caller must learn the outcome: the reply's end and then the
            // confirmation say the whole upload arrived.
            let caller = held.read_to_end(&mut reply).and_then(|_| held.confirm_upload());
            let arrived = target.join().map_err(|_| "target panicked")?;
            let expected = [b"held".as_slice(), &data].concat();
            match (caller, judge(arrived, &expected)) {
                (Ok(()), Ending::Whole) => Ending::Whole,
                (Err(error), _) => Ending::Cut(error.to_string()),
                // The caller was told it finished, but the target did not
                // get everything: the silent loss.
                (Ok(()), Ending::Cut(target)) => Ending::ToldWhole { target },
                (Ok(()), Ending::Incomplete { received }) => Ending::ToldWhole {
                    target: format!("clean end after {received} bytes"),
                },
                (Ok(()), told) => told,
            }
        }
    };
    let histories = (ending != Ending::Whole)
        .then(|| {
            Ok::<_, Error>(format!(
                "laptop history: {:?}; solis history: {:?}",
                connection_history(world.fleet.computer(LAPTOP)?)?,
                connection_history(world.fleet.computer(SOLIS)?)?
            ))
        })
        .transpose()?;
    Ok((ending, histories))
}

fn every_run_is_whole(flow: Flow) -> Result<(), Error> {
    let mut failures = Vec::new();
    for size in SIZES {
        for run in 0..runs() {
            let seed = 0x0125_0000 + u64::try_from(run)? * 2 + u64::from(matches!(flow, Flow::CallerToTarget));
            let (ending, histories) = transfer(seed, flow, size)?;
            if ending != Ending::Whole {
                failures.push(format!(
                    "{size} bytes, run {run}: {ending:?}; {}",
                    histories.unwrap_or_default()
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{flow:?}: {} of {} transfers not whole:\n{}",
        failures.len(),
        SIZES.len() * runs(),
        failures.join("\n")
    );
    Ok(())
}

/// Every tunnel this computer holds right now, whatever its peer.
pub(super) fn active_tunnels(computer: &Computer) -> Result<Option<usize>, Error> {
    match super::super::sim_harness::request(&computer.path, crate::control::ControlRequest::Exposures)? {
        Some(crate::control::ControlReply::Exposures { value }) => Ok(value.limits.active_tunnels),
        other => Err(format!("no exposures reply: {other:?}").into()),
    }
}

#[test]
fn a_tunnel_held_across_a_replacement_brings_back_a_large_reply_whole() -> Result<(), Error> {
    every_run_is_whole(Flow::TargetToCaller)
}

#[test]
fn a_tunnel_held_across_a_replacement_delivers_a_large_upload_whole() -> Result<(), Error> {
    every_run_is_whole(Flow::CallerToTarget)
}

/// A peer that stops acknowledging cannot keep a finished tunnel's slot
/// beyond the acknowledgement limit, and the tunnel ends as a cut: recorded
/// so, and an error for the caller. When the target's end waits, the caller
/// learns of the cut by the stream reset once the path works again; when
/// the caller's own end waits, it never receives the upload's confirmation.
#[test]
fn a_peer_that_stops_acknowledging_a_reply_gets_a_cut_not_a_clean_end() -> Result<(), Error> {
    stops_acknowledging(Flow::TargetToCaller)
}

#[test]
fn a_peer_that_stops_acknowledging_an_upload_gets_a_cut_not_a_clean_end() -> Result<(), Error> {
    stops_acknowledging(Flow::CallerToTarget)
}

/// The waiting end is the sender of the large transfer: the home computer
/// for a reply, the laptop for an upload. The other one goes silent.
fn stops_acknowledging(flow: Flow) -> Result<(), Error> {
    let world = paired_at_home(
        HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        0x0125_1000 + u64::from(matches!(flow, Flow::CallerToTarget)),
    )?;
    let (waiting, silent) = match flow {
        Flow::TargetToCaller => (SOLIS, LAPTOP),
        Flow::CallerToTarget => (LAPTOP, SOLIS),
    };
    world
        .fleet
        .shorten_acknowledgement_stall(waiting, Duration::from_secs(3))?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (waiter, quiet) = (world.fleet.computer(waiting)?, world.fleet.computer(silent)?);
    let data = payload(512 * 1024);
    let (ready, target_ready) = mpsc::channel();
    let (go, may_reply) = mpsc::channel::<()>();
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let reply = data.clone();
    let target = thread::spawn(move || -> Result<(), String> {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(TARGET_TIMEOUT))
            .map_err(|error| error.to_string())?;
        let mut request = Vec::new();
        match flow {
            Flow::TargetToCaller => {
                stream.read_to_end(&mut request).map_err(|error| error.to_string())?;
                let _told = ready.send(());
                may_reply.recv().map_err(|error| error.to_string())?;
                stream.write_all(&reply).map_err(|error| error.to_string())?;
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| error.to_string())
            }
            Flow::CallerToTarget => {
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| error.to_string())?;
                let _told = ready.send(());
                // The upload cannot arrive whole; how it ends is the caller's
                // concern here.
                let _partial = stream.read_to_end(&mut request);
                Ok(())
            }
        }
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    super::super::sim_harness::request(&solis.path, crate::control::ControlRequest::Expose { name, port })?
        .ok_or("no exposure")?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    tunnel.write_all(b"request")?;
    if matches!(flow, Flow::TargetToCaller) {
        tunnel.shutdown(std::net::Shutdown::Write)?;
    }
    target_ready.recv_timeout(Duration::from_secs(20))?;
    let mut received = Vec::new();
    if matches!(flow, Flow::CallerToTarget) {
        // The target ended its reply at once; that end arrives whole before
        // the target goes silent, so only the upload is left unconfirmed.
        tunnel.read_to_end(&mut received)?;
    }
    // Nothing the silent computer sends, acknowledgements included, arrives.
    world.network.set_host_family_silent(quiet.host, IpFamily::V4, true)?;
    world.network.set_host_family_silent(quiet.host, IpFamily::V6, true)?;
    let silent_at = std::time::Instant::now();
    match flow {
        Flow::TargetToCaller => go.send(())?,
        Flow::CallerToTarget => {
            tunnel.write_all(&data)?;
            tunnel.shutdown(std::net::Shutdown::Write)?;
        }
    }
    let freed = eventually(Duration::from_secs(20), || {
        Ok((active_tunnels(waiter)? == Some(0)).then_some(()))
    })?;
    let held_for = silent_at.elapsed();
    freed.ok_or("a silent peer kept its tunnel slot")?;
    // The session is still up: the service's own silence check (about 15 s)
    // would also cut the tunnel, but the acknowledgement limit did first.
    // Both computers may dial at once when they start, so one session may have
    // replaced another at any point before the silence, or be noted just after
    // it. A replacement leaves a live session; any other end does not count.
    let history = connection_history(waiter)?;
    assert!(
        history.last().is_some_and(|event| event.event == "connected")
            && history
                .iter()
                .all(|event| event.event != "ended" || event.reason == "replaced"),
        "the slot was freed after {held_for:?} by the session's end, not the acknowledgement limit: {history:?}"
    );
    world.network.set_host_family_silent(quiet.host, IpFamily::V4, false)?;
    world.network.set_host_family_silent(quiet.host, IpFamily::V6, false)?;
    match flow {
        Flow::TargetToCaller => {
            let read = tunnel.read_to_end(&mut received);
            assert!(
                read.is_err(),
                "the caller saw a clean end ({} bytes back) of a reply the peer never acknowledged",
                received.len()
            );
        }
        Flow::CallerToTarget => {
            let confirmed = tunnel.confirm_upload();
            assert!(
                confirmed
                    .as_ref()
                    .is_err_and(crate::control::tunnel_stream::is_unconfirmed),
                "the caller was told an upload the peer never acknowledged arrived: {confirmed:?}"
            );
        }
    }
    let cut = eventually(Duration::from_secs(10), || {
        let records = crate::tunnel_log::read(&waiter.path)?.records;
        Ok(records
            .iter()
            .any(|record| {
                record.entry.event == crate::tunnel_log::Event::Closed
                    && record.entry.outcome == Some(crate::tunnel_log::Outcome::Failed)
            })
            .then_some(()))
    })?;
    cut.ok_or("the waiting computer recorded the unacknowledged tunnel as closed cleanly")?;
    target.join().map_err(|_| "target panicked")??;
    Ok(())
}
