//! Loopback echo servers exposed on simulated computers, and the tunnels that
//! reach them.

use std::{
    io::{Read as _, Write as _},
    thread,
    time::Duration,
};

use super::{Computer, Error, request};
use crate::{
    control::{self, ControlReply, ControlRequest},
    ids::NodeId,
};

/// Exposes `name` on `computer`, served by a one-shot loopback echo server.
pub(in crate::service::tests) fn expose_echo(
    computer: &Computer,
    name: &str,
) -> Result<thread::JoinHandle<Result<(), String>>, Error> {
    expose_echo_with_timeout(computer, name, Duration::from_secs(20))
}

pub(in crate::service::tests) fn expose_echo_with_timeout(
    computer: &Computer,
    name: &str,
    read_timeout: Duration,
) -> Result<thread::JoinHandle<Result<(), String>>, Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let echo = thread::spawn(move || {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        stream
            .set_read_timeout(Some(read_timeout))
            .map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
        stream.write_all(&bytes).map_err(|error| error.to_string())?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|error| error.to_string())
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new(name)?);
    match request(&computer.path, ControlRequest::Expose { name, port })? {
        Some(ControlReply::ExposureChanged) => Ok(echo),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// Exposes `name` on `computer`, served by a loopback echo server that
/// answers up to `connections` concurrent connections, each after end of input.
pub(in crate::service::tests) fn expose_echoes(
    computer: &Computer,
    name: &str,
    connections: usize,
) -> Result<thread::JoinHandle<Result<(), String>>, Error> {
    expose_echoes_with_timeout(computer, name, connections, Duration::from_mins(1))
}

pub(in crate::service::tests) fn expose_echoes_with_timeout(
    computer: &Computer,
    name: &str,
    connections: usize,
    read_timeout: Duration,
) -> Result<thread::JoinHandle<Result<(), String>>, Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let echo = thread::spawn(move || {
        let mut handlers = Vec::new();
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
            handlers.push(thread::spawn(move || {
                stream
                    .set_read_timeout(Some(read_timeout))
                    .map_err(|error| error.to_string())?;
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
                stream.write_all(&bytes).map_err(|error| error.to_string())?;
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| error.to_string())
            }));
        }
        for handler in handlers {
            handler.join().map_err(|_| "echo handler panicked".to_owned())??;
        }
        Ok(())
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new(name)?);
    match request(&computer.path, ControlRequest::Expose { name, port })? {
        Some(ControlReply::ExposureChanged) => Ok(echo),
        other => Err(format!("exposure refused: {other:?}").into()),
    }
}

/// Opens a tunnel from `computer` to `target`'s named service.
pub(in crate::service::tests) fn open_tunnel(
    computer: &Computer,
    target: NodeId,
    name: &str,
) -> Result<control::tunnel_stream::Tunnel, Error> {
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new(name)?);
    let stream = control::connect_tunnel(&computer.path, target, name)?;
    stream.set_read_timeout(Some(Duration::from_mins(1)))?;
    Ok(stream)
}

/// Carries `payload` through `supgang connect` from `computer` to `target`'s
/// named service and returns what came back after end of input.
pub(in crate::service::tests) fn tunnel_round_trip(
    computer: &Computer,
    target: NodeId,
    name: &str,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new(name)?);
    let mut stream = control::connect_tunnel(&computer.path, target, name)?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.write_all(payload)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut received = Vec::new();
    stream.read_to_end(&mut received)?;
    Ok(received)
}
