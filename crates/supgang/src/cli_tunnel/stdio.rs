//! Nonblocking native stdio: no uncancellable blocking-stdin worker.
//!
//! Each standard stream is duplicated and handed to Tokio as an owned pipe end,
//! so its descriptor cannot be closed while it is registered.

use std::{
    fs::File,
    io,
    os::fd::{AsFd, OwnedFd},
};

use tokio::net::unix::pipe;

use crate::control::tunnel_stream::{self, Reads, Sent, Watched};

/// Restores a stream's original status flags when the bridge ends. A duplicate
/// shares its open file description, so the nonblocking flag set here would
/// otherwise outlive this process's use of the caller's stdio.
struct Restore {
    file: File,
    original: rustix::fs::OFlags,
}

impl Restore {
    /// Makes `fd` nonblocking and returns an owned duplicate for Tokio.
    fn nonblocking(fd: impl AsFd) -> io::Result<(Self, OwnedFd)> {
        let file = File::from(rustix::io::dup(&fd)?);
        let original = rustix::fs::fcntl_getfl(&file)?;
        rustix::fs::fcntl_setfl(&file, original | rustix::fs::OFlags::NONBLOCK)?;
        let owned = rustix::io::dup(&fd)?;
        Ok((Self { file, original }, owned))
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        let _restore = rustix::fs::fcntl_setfl(&self.file, self.original);
    }
}

/// The readable end; fields drop in order, so Tokio releases it before the
/// flags are restored.
struct Input {
    pipe: pipe::Receiver,
    _restore: Restore,
}

impl Input {
    fn new(fd: impl AsFd) -> io::Result<Self> {
        let (restore, owned) = Restore::nonblocking(fd)?;
        Ok(Self {
            pipe: pipe::Receiver::from_owned_fd_unchecked(owned)?,
            _restore: restore,
        })
    }
}

/// The writable end, released before its flags are restored.
struct Output {
    pipe: pipe::Sender,
    _restore: Restore,
}

impl Output {
    fn new(fd: impl AsFd) -> io::Result<Self> {
        let (restore, owned) = Restore::nonblocking(fd)?;
        Ok(Self {
            pipe: pipe::Sender::from_owned_fd_unchecked(owned)?,
            _restore: restore,
        })
    }
}

/// Carries stdin to the tunnel and the peer's bytes to stdout. A framed
/// tunnel cut short, or whose stdin was not confirmed once it ended, is an
/// error of kind [`io::ErrorKind::ConnectionAborted`].
pub(super) async fn bridge(socket: tokio::net::UnixStream, framed: bool) -> io::Result<()> {
    let input = Input::new(std::io::stdin())?;
    let output = Output::new(std::io::stdout())?;
    bridge_io(socket, input, output, framed).await
}

/// [`bridge`], over the given descriptors in place of the process's own.
#[cfg(test)]
pub async fn bridge_fds(
    socket: tokio::net::UnixStream,
    input: impl AsFd,
    output: impl AsFd,
    framed: bool,
) -> io::Result<()> {
    bridge_io(socket, Input::new(input)?, Output::new(output)?, framed).await
}

async fn bridge_io(
    socket: tokio::net::UnixStream,
    mut input: Input,
    mut output: Output,
    framed: bool,
) -> io::Result<()> {
    let (mut receive, to_service) = socket.into_split();
    let reads = Reads::default();
    let outgoing = tunnel_stream::send(Watched::new(&mut input.pipe, &reads), to_service);
    tokio::pin!(outgoing);
    let sent = {
        let incoming = tunnel_stream::deliver(&mut receive, &mut output.pipe, framed);
        tokio::pin!(incoming);
        tokio::select! {
            sent = &mut outgoing => {
                let sent = sent?;
                // The reply decides whether it was cut short, even when the
                // service closed the tunnel under stdin first.
                incoming.await?;
                Some(sent)
            }
            result = &mut incoming => { result?; None }
        }
    };
    let sent = match sent {
        // A program that answers and closes expects the bridge to end while
        // stdin is open and idle. That confirms only the reply. A stdin that
        // goes on sending is carried for as long as the tunnel takes it.
        None if framed => tunnel_stream::unless_idle(outgoing, &reads).await?,
        sent => sent,
    };
    // Once stdin has ended, the exchange is whole only when the service also
    // confirms that everything sent to the peer was acknowledged.
    match sent {
        Some(Sent::Finished) if framed => tunnel_stream::confirmed(&mut receive).await,
        Some(Sent::TunnelClosed) => Err(tunnel_stream::closed_before_the_caller_finished()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
