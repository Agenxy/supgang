//! A tunnel whose session ends partway must not look finished to either end.
//!
//! A clean end of stream tells a program that everything was sent: a proxy
//! client takes a short reply as the whole answer, and a server commits a
//! short request. When the session ends first, the caller and the exposed
//! server must each read an error instead.

use std::{
    io::{ErrorKind, Read as _, Write as _},
    net::{Ipv4Addr, TcpListener},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

use super::{
    sim_harness::{Error, Fleet, PORT, open_tunnel, request, wait_connected},
    trio::recent_connections,
};
use crate::{
    control::{ControlReply, ControlRequest},
    simnet::{Nat44, Network, SiteSpec, V4Access},
};

const SOLIS: usize = 0;
const LAPTOP: usize = 1;
/// What crosses before the session ends: more than one QUIC packet.
const SENT: usize = 4 * 1024;
/// How long either end may take to learn that the session ended.
const NOTICE: Duration = Duration::from_secs(20);

fn paired(seed: u64) -> Result<Fleet, Error> {
    let network = Network::new(seed);
    let home = network.add_site(SiteSpec {
        v4: Some(V4Access::Translated {
            public: Ipv4Addr::new(9, 9, 9, 9),
            lan: Ipv4Addr::new(192, 168, 1, 0),
            nat: Nat44::home_router(),
        }),
        v6: None,
    })?;
    let hosts = [network.add_host(Some(home))?, network.add_host(Some(home))?];
    network.forward_udp(home, PORT, hosts[0], PORT)?;
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    fleet.start_all()?;
    wait_connected(&fleet, LAPTOP, SOLIS, Duration::from_secs(30))?.ok_or("no connection at home")?;
    Ok(fleet)
}

/// The exposed server, which reports how its connection ended.
type Server = thread::JoinHandle<Result<Ending, String>>;

/// How the exposed server's last read of its connection ended.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    CleanEnd,
    Error(ErrorKind),
    Bytes,
}

/// Exposes a server on `computer` that echoes the first `SENT` bytes, says
/// so on `echoed`, and then reports how its connection ended.
fn expose_partial_echo(fleet: &Fleet, index: usize) -> Result<(mpsc::Receiver<()>, Server), Error> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let (echoed, told) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(NOTICE * 2))
            .map_err(|error| error.to_string())?;
        let mut first = vec![0; SENT];
        stream.read_exact(&mut first).map_err(|error| error.to_string())?;
        stream.write_all(&first).map_err(|error| error.to_string())?;
        echoed.send(()).map_err(|error| error.to_string())?;
        let mut byte = [0];
        Ok(match stream.read(&mut byte) {
            Ok(0) => Ending::CleanEnd,
            Ok(_) => Ending::Bytes,
            Err(error) => Ending::Error(error.kind()),
        })
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("bulk")?);
    match request(&fleet.computer(index)?.path, ControlRequest::Expose { name, port })? {
        Some(ControlReply::ExposureChanged) => Ok((told, server)),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// Opens a tunnel from the laptop, sends the first part of a transfer and
/// reads its echo, so both ends are mid-transfer when this returns.
fn mid_transfer(fleet: &Fleet) -> Result<(crate::control::tunnel_stream::Tunnel, mpsc::Receiver<()>, Server), Error> {
    let (echoed, server) = expose_partial_echo(fleet, SOLIS)?;
    wait_connected(fleet, LAPTOP, SOLIS, Duration::from_secs(30))?.ok_or("no connection after exposure")?;
    let mut tunnel = open_tunnel(fleet.computer(LAPTOP)?, fleet.computer(SOLIS)?.node, "bulk")?;
    tunnel.set_read_timeout(Some(NOTICE))?;
    let payload = (0..SENT)
        .map(|index| u8::try_from(index % 251).unwrap_or(0))
        .collect::<Vec<_>>();
    tunnel.write_all(&payload)?;
    let mut returned = vec![0; SENT];
    tunnel.read_exact(&mut returned)?;
    assert_eq!(returned, payload, "the first part did not cross intact");
    echoed.recv_timeout(NOTICE)?;
    Ok((tunnel, echoed, server))
}

/// A read that only ran out of time learned nothing about the session.
const fn waited_out(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

#[test]
fn a_session_lost_mid_transfer_is_an_error_to_the_caller_not_a_clean_end() -> Result<(), Error> {
    let mut fleet = paired(301)?;
    let (mut tunnel, _echoed, server) = mid_transfer(&fleet)?;
    fleet.stop(SOLIS)?;
    let mut more = [0; 64];
    let read = tunnel.read(&mut more);
    assert!(
        !matches!(read, Ok(0)),
        "the caller read a clean end of stream after the session ended mid-transfer"
    );
    assert!(
        read.as_ref().is_err_and(|error| !waited_out(error.kind())),
        "the caller did not read an error after the session ended: {read:?}; connections {:?}",
        recent_connections(fleet.computer(LAPTOP)?)
    );
    drop(server);
    Ok(())
}

#[test]
fn a_session_lost_mid_transfer_is_an_error_to_the_exposed_server_not_a_clean_end() -> Result<(), Error> {
    let mut fleet = paired(302)?;
    let (_tunnel, _echoed, server) = mid_transfer(&fleet)?;
    fleet.stop(LAPTOP)?;
    let ending = server.join().map_err(|_| "server panicked")??;
    assert!(
        matches!(ending, Ending::Error(kind) if !waited_out(kind)),
        "the exposed server read {ending:?} after the session ended mid-transfer; connections {:?}",
        recent_connections(fleet.computer(SOLIS)?)
    );
    Ok(())
}
