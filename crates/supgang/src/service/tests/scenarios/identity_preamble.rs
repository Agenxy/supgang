//! The caller-identity preamble across a real two-computer tunnel.

use super::{
    super::sim_harness::{Computer, tunnel_round_trip},
    Error, HomeGateway, Ipv6Policy, LAPTOP, ROAMING, SOLIS, paired_at_home, wait_connected,
};
use crate::{
    caller_preamble::{self, CallerKind, PreambleVersion},
    control::{ControlReply, ControlRequest, request},
    record::ServiceName,
    tunnel_policy::{Exposure, ExposureTarget, UnixTarget},
};
use std::{os::unix::fs::PermissionsExt as _, thread, time::Duration};

type Received = thread::JoinHandle<Result<Vec<u8>, String>>;

/// Serves one connection: returns every byte the target received and answers `ok`.
fn serve_once<S: std::io::Read + std::io::Write + Send + 'static>(
    accept: impl FnOnce() -> std::io::Result<S> + Send + 'static,
) -> Received {
    thread::spawn(move || {
        let mut stream = accept().map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
        stream.write_all(b"ok").map_err(|error| error.to_string())?;
        Ok(bytes)
    })
}

/// A served connection whose deadline thread ends when it is dropped.
struct Watched {
    stream: std::os::unix::net::UnixStream,
    _served: std::sync::mpsc::Sender<()>,
}

impl std::io::Read for Watched {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(bytes)
    }
}

impl std::io::Write for Watched {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn expose(computer: &Computer, exposure: Exposure) -> Result<(), Error> {
    match request(&computer.path, ControlRequest::ExposeTarget { exposure })? {
        Some(ControlReply::ExposureChanged) => Ok(()),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

fn round_trip(world: &super::World, name: &str, received: Received) -> Result<Vec<u8>, Error> {
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    // A changed exposure ends sessions; wait for the peers to reconnect.
    wait_connected(&world.fleet, LAPTOP, SOLIS, ROAMING)?.ok_or("no connection after exposure")?;
    let returned = tunnel_round_trip(laptop, solis.node, name, b"caller bytes")?;
    assert_eq!(returned, b"ok");
    Ok(received.join().map_err(|_| "target server panicked")??)
}

#[test]
fn a_unix_socket_target_receives_the_authenticated_caller_before_any_caller_byte() -> Result<(), Error> {
    let world = paired_at_home(
        HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        106,
    )?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let sockets = crate::storage::test_tempdir()?;
    let socket = sockets.path().join("remap.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let received = serve_once(move || {
        let (stream, _) = listener.accept()?;
        // Not a read timeout: on macOS, setting one on an accepted Unix
        // socket while the caller's bytes and half-close arrive can lose the
        // wakeup for the end of stream. Ending the read side later bounds the
        // wait instead.
        let deadline = stream.try_clone()?;
        let (served, done) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            // The clone is dropped as soon as the server is, so it never
            // holds the connection open after the server closes it.
            if done.recv_timeout(Duration::from_secs(20)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                let _ended = deadline.shutdown(std::net::Shutdown::Read);
            }
        });
        Ok(Watched {
            stream,
            _served: served,
        })
    });
    let path = UnixTarget::new(socket.to_str().ok_or("non-UTF8 socket path")?)?;
    expose(
        solis,
        Exposure {
            name: ServiceName::new("remap")?,
            target: ExposureTarget::Unix(path.clone()),
            identity_preamble: Some(PreambleVersion::V1),
            only: None,
        },
    )?;
    let received = round_trip(&world, "remap", received)?;
    let frame = caller_preamble::parse(&received)?;
    assert_eq!(frame.kind, CallerKind::Member);
    assert_eq!(
        frame.node, laptop.node,
        "the frame did not name the authenticated caller"
    );
    assert_eq!(frame.name, "Simulated");
    assert_eq!(received.get(frame.consumed..), Some(b"caller bytes".as_slice()));

    let Some(ControlReply::Exposures { value }) = request(&solis.path, ControlRequest::Exposures)? else {
        return Err("exposures reply missing".into());
    };
    let listed = value.exposures.first().ok_or("exposure not listed")?;
    assert_eq!(listed.unix_socket.as_deref(), Some(path.as_str()));
    assert_eq!(listed.identity_preamble, Some(PreambleVersion::V1));
    Ok(())
}

#[test]
fn turning_the_preamble_off_leaves_only_caller_bytes() -> Result<(), Error> {
    let world = paired_at_home(
        HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        107,
    )?;
    let solis = world.fleet.computer(SOLIS)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let name = ServiceName::new("preview")?;
    let accept = |listener: std::net::TcpListener| {
        move || {
            let (stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(20)))?;
            Ok(stream)
        }
    };

    let received = serve_once(accept(listener.try_clone()?));
    expose(
        solis,
        Exposure {
            identity_preamble: Some(PreambleVersion::V1),
            ..Exposure::loopback(name.clone(), port)
        },
    )?;
    let with_preamble = round_trip(&world, "preview", received)?;
    let frame = caller_preamble::parse(&with_preamble)?;
    assert_eq!(frame.node, laptop.node);
    assert_eq!(with_preamble.get(frame.consumed..), Some(b"caller bytes".as_slice()));

    let received = serve_once(accept(listener));
    expose(solis, Exposure::loopback(name, port))?;
    let without = round_trip(&world, "preview", received)?;
    // Turning the preamble off ends only tunnels under the old setting; the
    // peer session that carried them stays.
    let Some(ControlReply::Status { value }) = request(&solis.path, ControlRequest::Status)? else {
        return Err("status reply missing".into());
    };
    assert!(
        value
            .recent_connections
            .iter()
            .all(|event| event.reason != "local tunnel policy changed"),
        "changing the preamble ended the peer session"
    );
    assert_eq!(
        without, b"caller bytes",
        "a preamble reached a target that turned it off"
    );
    Ok(())
}
