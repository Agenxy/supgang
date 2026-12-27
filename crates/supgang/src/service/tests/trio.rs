//! Three members on one network, each connected to the others, and a loopback
//! server that answers as bytes arrive, so a test can tell a live tunnel from
//! an ended one at any moment.

use std::{
    io::{Read as _, Write as _},
    net::{Ipv4Addr, Shutdown},
    sync::Arc,
    thread,
    time::Duration,
};

use super::sim_harness::{Computer, Error, Fleet, eventually, request, wait_connected};
use crate::{
    control::{ControlReply, ControlRequest, tunnel_stream::Tunnel},
    ids::NodeId,
    simnet::{Network, SiteSpec, V4Access},
};

/// The computer whose owner acts in these tests.
pub(super) const OWNER: usize = 0;
/// The member the owner acts on.
pub(super) const SUBJECT: usize = 1;
/// A member nothing should happen to.
pub(super) const BYSTANDER: usize = 2;

/// Long enough for a first connection on a loaded host.
pub(super) const PAIRING: Duration = Duration::from_secs(30);
/// How long a change that applies at once is given to be observed.
pub(super) const PROMPT: Duration = Duration::from_secs(10);

/// Starts three members on one public network and waits until the owner and
/// both others are connected in both directions.
pub(super) fn connected_trio(seed: u64) -> Result<Fleet, Error> {
    let network = Network::new(seed);
    let site = network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: Ipv4Addr::new(203, 0, 113, 10),
        }),
        v6: None,
    })?;
    let hosts = [
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
    ];
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    fleet.start_all()?;
    for (from, to) in [
        (OWNER, SUBJECT),
        (SUBJECT, OWNER),
        (OWNER, BYSTANDER),
        (BYSTANDER, OWNER),
    ] {
        wait_connected(&fleet, from, to, PAIRING)?.ok_or("the members never connected")?;
    }
    Ok(fleet)
}

/// The stable node identity of one computer.
pub(super) fn node(fleet: &Fleet, index: usize) -> Result<NodeId, Error> {
    Ok(fleet.computer(index)?.node)
}

/// Serves `name` on `computer` with a loopback server that echoes every read
/// at once, for any number of connections, until the test process ends.
pub(super) fn expose_live_echo(computer: &Computer, name: &str) -> Result<(), Error> {
    let port = live_echo_port()?;
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new(name)?);
    match request(&computer.path, ControlRequest::Expose { name, port })? {
        Some(ControlReply::ExposureChanged) => Ok(()),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// The port of a loopback server that echoes every read at once, for any
/// number of connections, until the test process ends.
pub(super) fn live_echo_port() -> Result<u16, Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let _server = thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            thread::spawn(move || {
                let mut bytes = [0_u8; 1024];
                while let Ok(count) = stream.read(&mut bytes) {
                    let Some(read) = bytes.get(..count).filter(|read| !read.is_empty()) else {
                        break;
                    };
                    if stream.write_all(read).is_err() {
                        break;
                    }
                }
                let _ended = stream.shutdown(Shutdown::Both);
            });
        }
    });
    Ok(port)
}

/// Opens a tunnel, retrying while the session settles after startup.
pub(super) fn open_settled(computer: &Computer, target: NodeId, name: &str) -> Result<Tunnel, Error> {
    let mut stream = eventually(PAIRING, || {
        let Ok(mut stream) = super::sim_harness::open_tunnel(computer, target, name) else {
            return Ok(None);
        };
        Ok(echoes(&mut stream).then_some(stream))
    })?
    .ok_or("the exposed service never accepted a tunnel")?;
    if !echoes(&mut stream) {
        return Err("a new tunnel did not carry bytes".into());
    }
    Ok(stream)
}

/// Whether one round trip completes on an open tunnel.
pub(super) fn echoes(stream: &mut Tunnel) -> bool {
    let mut returned = [0_u8; 4];
    stream.set_read_timeout(Some(PROMPT)).is_ok()
        && stream.write_all(b"ping").is_ok()
        && stream.read_exact(&mut returned).is_ok()
        && &returned == b"ping"
}

/// Whether the far end of an open tunnel ends within the prompt bound.
pub(super) fn ends(stream: &mut Tunnel) -> bool {
    let mut byte = [0_u8; 1];
    // macOS refuses to set an option on a socket whose far end already
    // closed; the read then returns at once and needs no timeout.
    let _far_end_open = stream.set_read_timeout(Some(PROMPT));
    match stream.read(&mut byte) {
        Ok(count) => count == 0,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}
