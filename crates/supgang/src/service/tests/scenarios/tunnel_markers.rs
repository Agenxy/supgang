//! A framed tunnel's two end markers (issue #125). The first says the reply
//! ended whole, and comes as soon as it did; the second says that everything
//! the caller sent was acknowledged by the other computer's Supgang. A
//! server that answers and closes must end the caller's tunnel at once, and
//! an upload that was cut or refused must never be confirmed.

use std::{
    io::{Read as _, Write as _},
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};

use super::super::sim_harness::{Computer, Error, eventually, open_tunnel, request};
use super::{HomeGateway, Ipv6Policy, LAPTOP, SOLIS, World, held_tunnel::active_tunnels, paired_at_home};
use crate::{
    control::{ControlReply, ControlRequest, tunnel_stream::is_unconfirmed},
    simnet::IpFamily,
    tunnel_log::{Event, Outcome},
};

/// How soon a reply that ended must reach the caller. Ending it within one
/// round trip takes milliseconds; the fault it guards against waited for an
/// idle limit of hours.
const PROMPT: Duration = Duration::from_secs(5);
const SERVER_TIMEOUT: Duration = Duration::from_secs(90);
/// The large answer a server sends before it stops reading.
const ANSWER: usize = 64 * 1024;
/// An upload far larger than every buffer between caller and server.
const UPLOAD: usize = 4 * 1024 * 1024;

fn world(seed: u64) -> Result<World, Error> {
    paired_at_home(
        HomeGateway {
            ipv4_forward: false,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        seed,
    )
}

/// What the exposed server does once it has read the 7-byte request.
#[derive(Clone, Copy)]
enum Server {
    /// Answers "reply" and closes.
    AnswersAndCloses,
    /// Answers "reply", ends its own direction, and reads the rest; it waits
    /// for a word on its channel before it answers.
    EndsThenReads,
    /// Sends [`ANSWER`] bytes, ends its direction, and closes a second later
    /// without reading anything more.
    AnswersEarly,
    /// Sends [`UPLOAD`] bytes, as many as the caller takes.
    Streams,
}

fn answer() -> Vec<u8> {
    (0..ANSWER)
        .map(|index| u8::try_from(index % 253).unwrap_or(0))
        .collect()
}

type Served = thread::JoinHandle<Result<String, String>>;

/// Exposes `behaviour` as "ssh" on `computer`. It returns how its reading
/// ended; `go` releases an [`Server::EndsThenReads`] answer.
fn expose(computer: &Computer, behaviour: Server) -> Result<(Served, mpsc::Sender<()>), Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (go, released) = mpsc::channel::<()>();
    let served = thread::spawn(move || -> Result<String, String> {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(SERVER_TIMEOUT))
            .map_err(|error| error.to_string())?;
        let mut request = [0; 7];
        stream.read_exact(&mut request).map_err(|error| error.to_string())?;
        match behaviour {
            Server::AnswersAndCloses => {
                stream.write_all(b"reply").map_err(|error| error.to_string())?;
                Ok("closed".to_owned())
            }
            Server::EndsThenReads => {
                released
                    .recv_timeout(SERVER_TIMEOUT)
                    .map_err(|error| error.to_string())?;
                stream.write_all(b"reply").map_err(|error| error.to_string())?;
                stream.shutdown(Shutdown::Write).map_err(|error| error.to_string())?;
                let mut rest = Vec::new();
                stream
                    .read_to_end(&mut rest)
                    .map(|count| format!("{count} bytes then a clean end"))
                    .map_err(|error| format!("{error} after {} bytes", rest.len()))
            }
            Server::AnswersEarly => {
                stream.write_all(&answer()).map_err(|error| error.to_string())?;
                stream.shutdown(Shutdown::Write).map_err(|error| error.to_string())?;
                thread::sleep(Duration::from_secs(1));
                Ok("closed unread".to_owned())
            }
            Server::Streams => {
                let chunk = vec![5; 16 * 1024];
                let mut sent = 0;
                while sent < UPLOAD {
                    if stream.write_all(&chunk).is_err() {
                        return Ok(format!("stopped after {sent} bytes"));
                    }
                    sent += chunk.len();
                }
                Ok(format!("sent {sent} bytes"))
            }
        }
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    match request(&computer.path, ControlRequest::Expose { name, port })? {
        Some(ControlReply::ExposureChanged) => Ok((served, go)),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// The outcome of the first finished tunnel this computer recorded.
fn recorded_end(computer: &Computer) -> Result<Outcome, Error> {
    eventually(Duration::from_secs(20), || {
        Ok(crate::tunnel_log::read(&computer.path)?
            .records
            .iter()
            .find(|record| record.entry.event == Event::Closed)
            .and_then(|record| record.entry.outcome))
    })?
    .ok_or_else(|| "no finished tunnel was recorded".into())
}

/// Both computers recorded the tunnel as ended cleanly, and freed it.
fn recorded_clean_on_both(world: &World) -> Result<(), Error> {
    for index in [LAPTOP, SOLIS] {
        let computer = world.fleet.computer(index)?;
        assert_eq!(
            recorded_end(computer)?,
            Outcome::Closed,
            "computer {index} recorded a cut"
        );
        freed(computer)?;
    }
    Ok(())
}

fn freed(computer: &Computer) -> Result<(), Error> {
    eventually(Duration::from_secs(20), || {
        Ok((active_tunnels(computer)? == Some(0)).then_some(()))
    })?
    .ok_or_else(|| "a finished tunnel kept its slot".into())
}

/// Runs `serve` for `laptop` until the returned sender is used or dropped,
/// and gives its loopback address.
fn forwarding(laptop: &Computer, target: crate::ids::NodeId) -> Result<(std::net::SocketAddr, impl FnOnce()), Error> {
    let runtime = crate::transport::build_runtime()?;
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let address = listener.local_addr()?;
    let directory = laptop.path.clone();
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = thread::spawn(move || {
        runtime.block_on(crate::cli_tunnel::forward::serve(
            listener,
            directory,
            target,
            name,
            async {
                let _stopped = stopped.await;
            },
            |_message| {},
        ));
    });
    Ok((address, move || {
        let _stop = stop.send(());
        let _joined = serving.join();
    }))
}

/// Runs `connect`'s stdio bridge over a fresh tunnel, with `stdin` as its
/// input and `stdout` as its output.
fn connect_bridge(
    laptop: &Computer,
    target: crate::ids::NodeId,
    stdin: UnixStream,
    stdout: UnixStream,
) -> Result<thread::JoinHandle<std::io::Result<()>>, Error> {
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    let (stream, framed) = crate::control::connect_tunnel(&laptop.path, target, name)?.into_parts();
    stream.set_nonblocking(true)?;
    Ok(thread::spawn(move || {
        crate::transport::build_runtime()
            .map_err(|_| std::io::Error::other("runtime setup failed"))?
            .block_on(async move {
                let socket = tokio::net::UnixStream::from_std(stream)?;
                crate::cli_tunnel::stdio::bridge_fds(socket, &stdin, &stdout, framed).await
            })
    }))
}

#[test]
fn a_server_that_answers_and_closes_ends_a_raw_tunnel_at_once_and_cleanly() -> Result<(), Error> {
    let world = world(0x0125_2001)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::AnswersAndCloses)?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    tunnel.set_read_timeout(Some(PROMPT))?;
    // The caller has more it could send: it waits for the server instead.
    tunnel.write_all(b"request")?;
    let started = Instant::now();
    let mut reply = Vec::new();
    let ended = tunnel.read_to_end(&mut reply);
    assert!(
        ended.is_ok(),
        "the reply did not end within {PROMPT:?}: {ended:?} after {} bytes",
        reply.len()
    );
    assert_eq!(reply, b"reply");
    assert!(started.elapsed() < PROMPT);
    drop(tunnel);
    served.join().map_err(|_| "server panicked")??;
    recorded_clean_on_both(&world)
}

#[test]
fn a_server_that_answers_and_closes_ends_connect_at_once_with_success() -> Result<(), Error> {
    let world = world(0x0125_2002)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::AnswersAndCloses)?;
    let (stdin, mut input) = UnixStream::pair()?;
    let (stdout, mut output) = UnixStream::pair()?;
    let bridge = connect_bridge(laptop, solis.node, stdin, stdout)?;
    // Stdin stays open, as an interactive caller's does.
    input.write_all(b"request")?;
    output.set_read_timeout(Some(PROMPT))?;
    let started = Instant::now();
    let mut reply = Vec::new();
    let ended = output.read_to_end(&mut reply);
    assert!(ended.is_ok(), "stdout did not end within {PROMPT:?}: {ended:?}");
    assert_eq!(reply, b"reply");
    let outcome = bridge.join().map_err(|_| "bridge panicked")?;
    assert!(started.elapsed() < PROMPT);
    assert!(outcome.is_ok(), "connect did not exit 0: {outcome:?}");
    drop(input);
    served.join().map_err(|_| "server panicked")??;
    recorded_clean_on_both(&world)
}

#[test]
fn a_server_that_answers_and_closes_ends_a_forwarded_connection_at_once_and_cleanly() -> Result<(), Error> {
    let world = world(0x0125_2003)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::AnswersAndCloses)?;
    let (address, stop) = forwarding(laptop, solis.node)?;
    let mut client = std::net::TcpStream::connect(address)?;
    client.set_read_timeout(Some(PROMPT))?;
    client.write_all(b"request")?;
    let started = Instant::now();
    let mut reply = Vec::new();
    let ended = client.read_to_end(&mut reply);
    assert!(
        ended.is_ok(),
        "the forwarded reply did not end within {PROMPT:?}: {ended:?}"
    );
    assert_eq!(reply, b"reply");
    assert!(started.elapsed() < PROMPT);
    drop(client);
    served.join().map_err(|_| "server panicked")??;
    let recorded = recorded_clean_on_both(&world);
    stop();
    recorded
}

/// How an upload is cut after the server ended its own direction.
#[derive(Clone, Copy, Debug)]
enum Cut {
    SessionLost,
    Unexposed,
    Blocked,
}

/// The server answers and ends its direction, the caller sends more, the
/// tunnel is cut, and only then does the caller finish. The reply is whole,
/// but the upload must not be confirmed.
fn upload_cut_after_the_reply(seed: u64, cut: Cut) -> Result<(), Error> {
    let world = world(seed)?;
    world
        .fleet
        .shorten_acknowledgement_stall(LAPTOP, Duration::from_secs(3))?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, go) = expose(solis, Server::EndsThenReads)?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    tunnel.set_read_timeout(Some(Duration::from_secs(30)))?;
    tunnel.write_all(b"request")?;
    go.send(())?;
    let mut reply = Vec::new();
    tunnel.read_to_end(&mut reply)?;
    assert_eq!(reply, b"reply");
    tunnel.write_all(&[7; 1000])?;
    thread::sleep(Duration::from_secs(1));
    match cut {
        Cut::SessionLost => world.network.move_host(solis.host, None)?,
        Cut::Unexposed => {
            let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
            request(&solis.path, ControlRequest::Expose { name, port: 0 })?;
        }
        Cut::Blocked => {
            request(
                &solis.path,
                ControlRequest::Block {
                    target: laptop.node,
                    blocked: true,
                    lost: crate::settings::LostLimits::Refuse,
                },
            )?;
        }
    }
    // The service may already have ended the tunnel, before the caller
    // finished.
    if let Err(error) = tunnel.shutdown(Shutdown::Write)
        && !matches!(
            error.kind(),
            std::io::ErrorKind::NotConnected | std::io::ErrorKind::InvalidInput
        )
    {
        return Err(error.into());
    }
    let confirmation = tunnel.confirm_upload();
    assert!(
        confirmation.as_ref().is_err_and(is_unconfirmed),
        "{cut:?}: an upload cut short was confirmed: {confirmation:?}"
    );
    drop(tunnel);
    assert_eq!(
        recorded_end(laptop)?,
        Outcome::Failed,
        "{cut:?}: the caller recorded a clean end"
    );
    freed(laptop)?;
    let ending = served.join().map_err(|_| "server panicked")?;
    assert!(
        ending.as_ref().is_err() || matches!(cut, Cut::SessionLost),
        "{cut:?}: the server read a clean end: {ending:?}"
    );
    Ok(())
}

#[test]
fn an_upload_cut_by_session_loss_after_the_reply_is_not_confirmed() -> Result<(), Error> {
    upload_cut_after_the_reply(0x0125_2011, Cut::SessionLost)
}

#[test]
fn an_upload_cut_by_unexpose_after_the_reply_is_not_confirmed() -> Result<(), Error> {
    upload_cut_after_the_reply(0x0125_2012, Cut::Unexposed)
}

#[test]
fn an_upload_cut_by_block_after_the_reply_is_not_confirmed() -> Result<(), Error> {
    upload_cut_after_the_reply(0x0125_2013, Cut::Blocked)
}

/// The caller finishes first, then its computer stops being heard while the
/// server's reply still reaches it whole. Its upload is never acknowledged.
fn unheard_after_finishing(seed: u64) -> Result<(World, Served, mpsc::Sender<()>), Error> {
    let world = world(seed)?;
    world
        .fleet
        .shorten_acknowledgement_stall(LAPTOP, Duration::from_secs(3))?;
    let (served, go) = expose(world.fleet.computer(SOLIS)?, Server::EndsThenReads)?;
    Ok((world, served, go))
}

fn silence(world: &World, host: crate::simnet::HostId, silent: bool) -> Result<(), Error> {
    world.network.set_host_family_silent(host, IpFamily::V4, silent)?;
    world.network.set_host_family_silent(host, IpFamily::V6, silent)?;
    Ok(())
}

#[test]
fn connect_exits_75_when_its_finished_stdin_was_not_confirmed() -> Result<(), Error> {
    let (world, served, go) = unheard_after_finishing(0x0125_2021)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (stdin, mut input) = UnixStream::pair()?;
    let (stdout, mut output) = UnixStream::pair()?;
    let bridge = connect_bridge(laptop, solis.node, stdin, stdout)?;
    input.write_all(b"request")?;
    thread::sleep(Duration::from_secs(1));
    silence(&world, laptop.host, true)?;
    input.write_all(&[7; 1000])?;
    drop(input);
    thread::sleep(Duration::from_millis(500));
    go.send(())?;
    let mut reply = Vec::new();
    output.set_read_timeout(Some(Duration::from_secs(30)))?;
    output.read_to_end(&mut reply)?;
    assert_eq!(reply, b"reply", "the reply did not arrive whole");
    let outcome = bridge.join().map_err(|_| "bridge panicked")?;
    silence(&world, laptop.host, false)?;
    let failure = outcome.err().ok_or("connect exited 0 for an unconfirmed upload")?;
    let reported = crate::cli_tunnel::bridge_failure(&failure);
    assert_eq!(reported.message, crate::control::tunnel_stream::UPLOAD_UNCONFIRMED);
    assert_eq!(
        crate::cli_tunnel::connect_failure_code(&reported),
        std::process::ExitCode::from(75)
    );
    let _server = served.join();
    Ok(())
}

#[test]
fn forward_resets_a_finished_client_whose_upload_was_not_confirmed() -> Result<(), Error> {
    let (world, served, go) = unheard_after_finishing(0x0125_2022)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (address, stop) = forwarding(laptop, solis.node)?;
    let mut client = std::net::TcpStream::connect(address)?;
    client.write_all(b"request")?;
    thread::sleep(Duration::from_secs(1));
    silence(&world, laptop.host, true)?;
    client.write_all(&[7; 1000])?;
    client.shutdown(Shutdown::Write)?;
    thread::sleep(Duration::from_millis(500));
    go.send(())?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut reply = Vec::new();
    let ended = client.read_to_end(&mut reply);
    silence(&world, laptop.host, false)?;
    stop();
    assert_eq!(reply, b"reply", "the reply did not arrive whole");
    assert_eq!(
        ended.map_err(|error| error.kind()).err(),
        Some(std::io::ErrorKind::ConnectionReset),
        "the client read a clean end of an unconfirmed upload"
    );
    let _server = served.join();
    Ok(())
}

#[test]
fn an_early_whole_answer_arrives_whole_and_the_unread_upload_is_not_confirmed() -> Result<(), Error> {
    let world = world(0x0125_2031)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::AnswersEarly)?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    let mut writer = tunnel.writer()?;
    let uploading = thread::spawn(move || {
        let _request = writer.write_all(b"request");
        let chunk = vec![9; 16 * 1024];
        for _ in 0..UPLOAD / chunk.len() {
            if writer.write_all(&chunk).is_err() {
                return;
            }
        }
        let _finished = writer.shutdown(Shutdown::Write);
    });
    tunnel.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut received = Vec::new();
    tunnel.read_to_end(&mut received)?;
    assert_eq!(received.len(), ANSWER);
    assert_eq!(
        Sha256::digest(&received),
        Sha256::digest(answer()),
        "the early answer was not whole"
    );
    let confirmation = tunnel.confirm_upload();
    assert!(
        confirmation.as_ref().is_err_and(is_unconfirmed),
        "an upload the server never read was confirmed: {confirmation:?}"
    );
    drop(tunnel);
    uploading.join().map_err(|_| "upload panicked")?;
    served.join().map_err(|_| "server panicked")??;
    for index in [LAPTOP, SOLIS] {
        let computer = world.fleet.computer(index)?;
        assert_eq!(
            recorded_end(computer)?,
            Outcome::Failed,
            "computer {index} recorded a clean end"
        );
        freed(computer)?;
    }
    Ok(())
}

#[test]
fn a_caller_that_leaves_mid_reply_is_recorded_as_a_cut_and_frees_its_slot() -> Result<(), Error> {
    let world = world(0x0125_2041)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::Streams)?;
    let mut tunnel = open_tunnel(laptop, solis.node, "ssh")?;
    tunnel.write_all(b"request")?;
    tunnel.shutdown(Shutdown::Write)?;
    let mut part = vec![0; 32 * 1024];
    tunnel.read_exact(&mut part)?;
    drop(tunnel);
    for index in [SOLIS, LAPTOP] {
        let computer = world.fleet.computer(index)?;
        assert_eq!(
            recorded_end(computer)?,
            Outcome::Failed,
            "computer {index} recorded a clean end"
        );
        freed(computer)?;
    }
    let sent = served.join().map_err(|_| "server panicked")??;
    assert!(sent.starts_with("stopped"), "the server sent everything: {sent}");
    Ok(())
}

/// Cuts a tunnel by a block while most of a large reply is unread, and then
/// writes once more, so the caller's side meets the closed tunnel first. The
/// failed write must not hide that the reply was cut.
fn cut_under_a_sender(world: &World, writer: &mut dyn std::io::Write) -> Result<(), Error> {
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    thread::sleep(Duration::from_secs(1));
    request(
        &solis.path,
        ControlRequest::Block {
            target: laptop.node,
            blocked: true,
            lost: crate::settings::LostLimits::Refuse,
        },
    )?;
    freed(laptop)?;
    writer.write_all(b"more")?;
    thread::sleep(Duration::from_millis(500));
    Ok(())
}

#[test]
fn forward_resets_a_client_that_was_still_sending_when_its_reply_was_cut() -> Result<(), Error> {
    let world = world(0x0125_2051)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::Streams)?;
    let (address, stop) = forwarding(laptop, solis.node)?;
    let mut client = std::net::TcpStream::connect(address)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.write_all(b"request")?;
    cut_under_a_sender(&world, &mut client)?;
    let mut received = Vec::new();
    let ended = client.read_to_end(&mut received);
    stop();
    assert!(received.len() < UPLOAD, "the reply was not cut");
    assert_eq!(
        ended.map_err(|error| error.kind()).err(),
        Some(std::io::ErrorKind::ConnectionReset),
        "a reply cut after {} of {UPLOAD} bytes read as a clean end",
        received.len()
    );
    let _server = served.join();
    Ok(())
}

#[test]
fn connect_exits_75_when_its_reply_was_cut_while_stdin_was_open() -> Result<(), Error> {
    let world = world(0x0125_2052)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::Streams)?;
    let (stdin, mut input) = UnixStream::pair()?;
    let (stdout, mut output) = UnixStream::pair()?;
    let bridge = connect_bridge(laptop, solis.node, stdin, stdout)?;
    input.write_all(b"request")?;
    cut_under_a_sender(&world, &mut input)?;
    output.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut received = Vec::new();
    output.read_to_end(&mut received)?;
    assert!(received.len() < UPLOAD, "the reply was not cut");
    let failure = bridge
        .join()
        .map_err(|_| "bridge panicked")?
        .err()
        .ok_or("connect exited 0 for a cut reply")?;
    let reported = crate::cli_tunnel::bridge_failure(&failure);
    assert_eq!(reported.message, crate::control::tunnel_stream::TUNNEL_INTERRUPTED);
    assert_eq!(
        crate::cli_tunnel::connect_failure_code(&reported),
        std::process::ExitCode::from(75)
    );
    let _server = served.join();
    Ok(())
}

#[test]
fn stopping_forward_in_the_middle_of_a_reply_resets_its_client() -> Result<(), Error> {
    let world = world(0x0125_2053)?;
    let (solis, laptop) = (world.fleet.computer(SOLIS)?, world.fleet.computer(LAPTOP)?);
    let (served, _go) = expose(solis, Server::Streams)?;
    let (address, stop) = forwarding(laptop, solis.node)?;
    let mut client = std::net::TcpStream::connect(address)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.write_all(b"request")?;
    thread::sleep(Duration::from_secs(1));
    stop();
    let mut received = Vec::new();
    let ended = client.read_to_end(&mut received);
    assert!(received.len() < UPLOAD, "the reply was not cut");
    assert_eq!(
        ended.map_err(|error| error.kind()).err(),
        Some(std::io::ErrorKind::ConnectionReset),
        "a reply cut by stopping forward read as a clean end"
    );
    let _server = served.join();
    Ok(())
}
