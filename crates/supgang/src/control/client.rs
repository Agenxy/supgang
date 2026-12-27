//! The blocking client side of the local control protocol: owner commands,
//! health probes and tunnel setup, each bounded in how long it waits.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::net::UnixStream as BlockingUnixStream,
    path::Path,
    time::{Duration, Instant},
};

use super::{
    CONTROL_SOCKET_FILE_NAME, ControlError, ControlReply, ControlRequest, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    bounded_length, encode_request, validate_existing_socket_metadata, validate_peer_blocking,
};
use crate::{
    error_class::{CommandError, ErrorClass},
    ids::NodeId,
    storage,
};
use rustix::event::{PollFd, PollFlags, Timespec};

/// How long an owner's command waits for the service. A loaded computer can
/// leave the service's single thread unscheduled for seconds; an owner's
/// command should wait that out rather than fail.
const OWNER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a health or readiness probe waits; its caller retries.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a tunnel request waits for the service to admit the stream.
const TUNNEL_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
pub fn connect_service(
    state_directory: &Path,
    target: NodeId,
    name: [u8; 16],
) -> Result<BlockingUnixStream, CommandError> {
    connect_service_by(state_directory, target, name, Instant::now() + TUNNEL_SETUP_TIMEOUT)
}

/// Opens a tunnel as `connect_service` does, but gives up at `deadline`: every
/// wait for the service is cut to the time left, so a caller's overall bound
/// holds however late its last attempt starts.
///
/// # Errors
///
/// Classes each failure: this computer's service or state, or the coded
/// refusal the service gave for the peer.
#[cfg(test)]
pub fn connect_service_by(
    state_directory: &Path,
    target: NodeId,
    name: [u8; 16],
    deadline: Instant,
) -> Result<BlockingUnixStream, CommandError> {
    open_stream(state_directory, (target, name, false), deadline)
}

/// Opens a tunnel that reports an abnormal end (see [`super::tunnel_stream`]),
/// within [`TUNNEL_SETUP_TIMEOUT`]. The returned socket blocks.
///
/// # Errors
///
/// As [`connect_tunnel_by`].
pub fn connect_tunnel(
    state_directory: &Path,
    target: NodeId,
    name: [u8; 16],
) -> Result<super::tunnel_stream::Tunnel, CommandError> {
    connect_tunnel_by(state_directory, target, name, Instant::now() + TUNNEL_SETUP_TIMEOUT)
}

/// Opens a tunnel that reports an abnormal end, giving up at `deadline` as
/// [`connect_service_by`] does. A local service that predates framing answers
/// that the request is invalid; the tunnel is then opened unframed, and
/// [`super::tunnel_stream::Tunnel::reports_abnormal_end`] says so.
///
/// # Errors
///
/// As [`connect_service_by`].
pub fn connect_tunnel_by(
    state_directory: &Path,
    target: NodeId,
    name: [u8; 16],
    deadline: Instant,
) -> Result<super::tunnel_stream::Tunnel, CommandError> {
    let (stream, framed) = match open_stream(state_directory, (target, name, true), deadline) {
        Err(failure) if failure.class.is_none() && failure.message == super::INVALID_REQUEST_MESSAGE => {
            (open_stream(state_directory, (target, name, false), deadline)?, false)
        }
        opened => (opened?, true),
    };
    stream
        .set_nonblocking(false)
        .map_err(|_| "local tunnel blocking setup failed")?;
    Ok(if framed {
        super::tunnel_stream::Tunnel::framed(stream)
    } else {
        super::tunnel_stream::Tunnel::unframed(stream)
    })
}

fn open_stream(
    state_directory: &Path,
    (target, name, framed): (NodeId, [u8; 16], bool),
    deadline: Instant,
) -> Result<BlockingUnixStream, CommandError> {
    let deadline = deadline.min(Instant::now() + TUNNEL_SETUP_TIMEOUT);
    let allowed = deadline.saturating_duration_since(Instant::now());
    if allowed.is_zero() {
        return Err(ControlError::Unresponsive { seconds: 0 }.into());
    }
    let local = |message: &str| CommandError::new(ErrorClass::LocalStateInvalid, message);
    let unavailable = |message: &str| CommandError::new(ErrorClass::ServiceUnavailable, message);
    let directory = storage::validate_directory(state_directory).map_err(|_| local("local service state is unsafe"))?;
    let path = directory.join(CONTROL_SOCKET_FILE_NAME);
    let metadata =
        fs::symlink_metadata(&path).map_err(|_| unavailable("start the local Supgang service before connecting"))?;
    validate_existing_socket_metadata(&metadata).map_err(|_| local("local service socket is unsafe"))?;
    let mut stream =
        BlockingUnixStream::connect(path).map_err(|_| unavailable("local Supgang service is unavailable"))?;
    validate_peer_blocking(&stream).map_err(|_| local("local service belongs to another user"))?;
    let failed = |error, fallback: &str| match timed_out(error, allowed) {
        unresponsive @ ControlError::Unresponsive { .. } => unresponsive.into(),
        _ => unavailable(fallback),
    };
    stream
        .set_nonblocking(true)
        .map_err(|_| "local tunnel nonblocking setup failed")?;
    let mut bounded = ByDeadline {
        stream: &mut stream,
        deadline,
    };
    write_blocking_frame(
        &mut bounded,
        &encode_request(ControlRequest::Connect { target, name, framed }),
        MAX_REQUEST_BYTES,
    )
    .map_err(|error| failed(error, "local tunnel request failed"))?;
    let bytes = read_blocking_frame(&mut bounded, MAX_RESPONSE_BYTES)
        .map_err(|error| failed(error, "local tunnel setup failed"))?;
    match serde_json::from_slice::<ControlReply>(&bytes).map_err(|_| unavailable("local tunnel reply is invalid"))? {
        ControlReply::Connected => {}
        ControlReply::Error { code, message } => return Err(CommandError::from_reply(code, message)),
        _ => return Err("local runtime does not support service tunnels; refresh its installed artifact".into()),
    }
    Ok(stream)
}

/// Sends a bounded request to a running local service.
///
/// `Ok(None)` means no control socket exists and the caller may safely try
/// direct state access. An existing but invalid socket always fails closed.
///
/// # Errors
///
/// Rejects unsafe socket metadata, foreign peers, malformed responses, timeouts,
/// and I/O failures.
pub fn request(state_directory: &Path, request: ControlRequest) -> Result<Option<ControlReply>, ControlError> {
    request_within(state_directory, request, OWNER_TIMEOUT).map(|reply| reply.map(|(reply, _pid)| reply))
}

/// Sends one root or state-changing operation to a running service.
///
/// An older service cannot decode these requests and answers that the
/// request is invalid; that answer becomes an "update the service" error,
/// since this client only ever sends canonical bytes.
///
/// # Errors
///
/// As [`request`].
pub fn request_root(state_directory: &Path, request: ControlRequest) -> Result<Option<ControlReply>, ControlError> {
    let reply = request_within(state_directory, request, OWNER_TIMEOUT)?.map(|(reply, _pid)| reply);
    Ok(reply.map(|reply| match reply {
        ControlReply::Error { code: None, message } if message == super::INVALID_REQUEST_MESSAGE => {
            ControlReply::error(super::SERVICE_TOO_OLD.to_owned())
        }
        other => other,
    }))
}

/// A remote member signing request may spend bounded time on the peer and enclave.
pub fn request_sign(state_directory: &Path, request: ControlRequest) -> Result<Option<ControlReply>, ControlError> {
    request_within(state_directory, request, Duration::from_secs(20)).map(|reply| reply.map(|(reply, _pid)| reply))
}

/// A first vault key may need a bounded Secure Enclave creation operation.
pub fn request_keygen(state_directory: &Path, request: ControlRequest) -> Result<Option<ControlReply>, ControlError> {
    request_within(state_directory, request, Duration::from_secs(100)).map(|reply| reply.map(|(reply, _pid)| reply))
}

/// Sends a health or readiness request that fails fast so its caller can retry.
///
/// # Errors
///
/// As [`request`], with a shorter wait for the reply.
pub fn probe(state_directory: &Path, request: ControlRequest) -> Result<Option<ControlReply>, ControlError> {
    request_within(state_directory, request, PROBE_TIMEOUT).map(|reply| reply.map(|(reply, _pid)| reply))
}

/// Requests status with the socket peer PID obtained from the operating system.
///
/// # Errors
///
/// As [`request`].
pub fn request_observed(
    state_directory: &Path,
    request: ControlRequest,
) -> Result<Option<(ControlReply, u32)>, ControlError> {
    request_within(state_directory, request, OWNER_TIMEOUT)
}

pub(super) fn request_within(
    state_directory: &Path,
    request: ControlRequest,
    timeout: Duration,
) -> Result<Option<(ControlReply, u32)>, ControlError> {
    let directory = storage::validate_directory(state_directory)?;
    let path = directory.join(CONTROL_SOCKET_FILE_NAME);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    validate_existing_socket_metadata(&metadata)?;
    let mut stream = match BlockingUnixStream::connect(path) {
        Ok(stream) => stream,
        Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound) => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    validate_peer_blocking(&stream)?;
    let pid = peer_pid(&stream)?;
    let bytes = encode_request(request);
    let unresponsive = |error| timed_out(error, timeout);
    write_blocking_frame(&mut stream, &bytes, MAX_REQUEST_BYTES).map_err(unresponsive)?;
    let response = read_blocking_frame(&mut stream, MAX_RESPONSE_BYTES).map_err(unresponsive)?;
    let reply = serde_json::from_slice(&response).map_err(|_| ControlError::InvalidResponse)?;
    Ok(Some((reply, pid)))
}

/// Names a socket timeout as the service not answering, which is what the
/// owner can act on; other failures keep their own meaning.
fn timed_out(error: ControlError, timeout: Duration) -> ControlError {
    match error {
        ControlError::Io(io) if matches!(io.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
            ControlError::Unresponsive {
                seconds: timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0),
            }
        }
        other => other,
    }
}

fn peer_pid(stream: &BlockingUnixStream) -> Result<u32, ControlError> {
    #[cfg(target_os = "macos")]
    let pid =
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::LocalPeerPid).map_err(io::Error::other)?;
    #[cfg(target_os = "linux")]
    let pid = nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
        .map_err(io::Error::other)?
        .pid();
    u32::try_from(pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or(ControlError::WrongPeer)
}

/// A stream whose every read and write gives up at one deadline, so a frame
/// that arrives in pieces cannot stretch the bound one timeout per piece. The
/// socket is nonblocking and waits in `poll`: changing a socket timeout fails
/// on macOS once the peer has closed, even with its reply still unread.
struct ByDeadline<'a> {
    stream: &'a mut BlockingUnixStream,
    deadline: Instant,
}

impl ByDeadline<'_> {
    fn ready(&self, flags: PollFlags) -> io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let timeout = Timespec {
            tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut descriptors = [PollFd::new(&*self.stream, flags)];
        match rustix::event::poll(&mut descriptors, Some(&timeout)) {
            Ok(0) => Err(io::ErrorKind::TimedOut.into()),
            Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

impl Read for ByDeadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.stream.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.ready(PollFlags::IN)?,
                result => return result,
            }
        }
    }
}

impl Write for ByDeadline<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            match self.stream.write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.ready(PollFlags::OUT)?,
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn write_blocking_frame(stream: &mut impl Write, bytes: &[u8], maximum: usize) -> Result<(), ControlError> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(ControlError::InvalidRequest);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| ControlError::InvalidRequest)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(bytes)?;
    Ok(())
}

fn read_blocking_frame(stream: &mut impl Read, maximum: usize) -> Result<Vec<u8>, ControlError> {
    let mut length_bytes = [0_u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = bounded_length(length_bytes, maximum, ControlError::InvalidResponse)?;
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
