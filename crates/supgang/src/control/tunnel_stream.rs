//! The bytes a framed `connect` carries, and how its caller tells a whole
//! tunnel from one that was cut short.
//!
//! After the `Connected` reply, the caller writes the peer-bound bytes as
//! they are and half-closes when it has no more. The service sends the bytes
//! from the peer in frames: a big-endian `u32` length of 1 through
//! [`MAX_FRAME_BYTES`], then that many bytes. Two empty frames carry two
//! separate facts:
//!
//! 1. The first says the peer finished its reply, and everything it sent
//!    arrived. The service sends it as soon as that is true, whatever the
//!    caller is still doing.
//! 2. The second says that every byte the caller sent, through its
//!    half-close, was acknowledged by the other computer's Supgang. That
//!    proves the bytes reached that service, not that the program behind it
//!    read them.
//!
//! An end of stream before the first marker means the reply was cut short,
//! and what arrived may be incomplete. An end after the first marker but
//! before the second means the reply is whole but the caller's bytes are not
//! confirmed: they may not all have arrived. The service cannot always say
//! why, since its tunnel task may simply be cancelled, so a missing marker is
//! the signal, not a message.
//!
//! A `connect` without framing carries the peer's bytes as they are, and an
//! abnormal end reads as an ordinary end of stream. It is kept for clients
//! and services that predate framing.

use std::{
    future::Future,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// The largest data frame. The service sends at most one read buffer each.
pub const MAX_FRAME_BYTES: usize = 16 * 1_024;
/// A frame's length prefix.
pub const FRAME_HEADER_BYTES: usize = 4;

/// What a caller is told when its tunnel ended before the peer finished.
pub const TUNNEL_INTERRUPTED: &str = "the tunnel ended before the peer finished sending, so what arrived may be \
                                      incomplete; Supgang reconnects on its own. Retry the whole exchange";

/// What a caller is told when the reply arrived whole but its own bytes
/// were not confirmed.
pub const UPLOAD_UNCONFIRMED: &str = "the reply arrived whole, but the peer did not confirm everything sent to it, so \
                                      it may not all have arrived; Supgang reconnects on its own. Retry the whole \
                                      exchange";

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, TUNNEL_INTERRUPTED)
}

/// The caller's bytes were not confirmed, though the reply was whole.
#[derive(Debug)]
pub struct Unconfirmed;

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(UPLOAD_UNCONFIRMED)
    }
}

impl std::error::Error for Unconfirmed {}

fn unconfirmed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, Unconfirmed)
}

/// Whether `error` says the reply was whole but the caller's bytes were not
/// confirmed, as opposed to a reply cut short.
#[must_use]
pub fn is_unconfirmed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Unconfirmed>)
}

fn confirmation(header: [u8; FRAME_HEADER_BYTES]) -> io::Result<()> {
    if header == [0; FRAME_HEADER_BYTES] {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tunnel sent bytes after the end of its reply",
        ))
    }
}

fn frame_length(header: [u8; FRAME_HEADER_BYTES]) -> io::Result<usize> {
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(|_| io::ErrorKind::InvalidData)?;
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tunnel frame is too long"));
    }
    Ok(length)
}

/// Where a framed reader is in the stream.
#[derive(Debug)]
enum Framing {
    /// `filled` bytes of the next length prefix have arrived.
    Header {
        header: [u8; FRAME_HEADER_BYTES],
        filled: usize,
    },
    /// This many bytes of the current data frame are still to come.
    Data(usize),
    /// The peer finished cleanly.
    Ended,
}

/// An open tunnel from the local service. Reads return the peer's bytes; a
/// framed tunnel that ended abnormally reads as an error of kind
/// [`io::ErrorKind::ConnectionAborted`], never as an end of stream.
#[derive(Debug)]
pub struct Tunnel {
    stream: UnixStream,
    framing: Option<Framing>,
}

impl Tunnel {
    pub(super) const fn framed(stream: UnixStream) -> Self {
        Self {
            stream,
            framing: Some(Framing::Header {
                header: [0; FRAME_HEADER_BYTES],
                filled: 0,
            }),
        }
    }

    pub(super) const fn unframed(stream: UnixStream) -> Self {
        Self { stream, framing: None }
    }

    /// Bounds each blocking read, as [`UnixStream::set_read_timeout`].
    ///
    /// # Errors
    ///
    /// As [`UnixStream::set_read_timeout`].
    #[cfg(test)]
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    /// A second handle on the socket, for writing from another thread while
    /// this one reads.
    ///
    /// # Errors
    ///
    /// As [`UnixStream::try_clone`].
    #[cfg(test)]
    pub fn writer(&self) -> io::Result<UnixStream> {
        self.stream.try_clone()
    }

    /// Ends the caller's direction, as [`UnixStream::shutdown`].
    ///
    /// # Errors
    ///
    /// As [`UnixStream::shutdown`].
    #[cfg(test)]
    pub fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        self.stream.shutdown(how)
    }

    /// After the reply has ended and the caller has half-closed, waits for
    /// the service to confirm that every byte the caller sent was
    /// acknowledged. An unframed tunnel cannot say, so it succeeds.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::ConnectionAborted`], for which [`is_unconfirmed`]
    /// holds, when the confirmation did not come; [`io::ErrorKind::InvalidData`]
    /// when the reply has not ended or the stream is malformed.
    #[cfg(test)]
    pub fn confirm_upload(&mut self) -> io::Result<()> {
        match &self.framing {
            None => Ok(()),
            Some(Framing::Ended) => {
                let mut header = [0; FRAME_HEADER_BYTES];
                self.stream
                    .read_exact(&mut header)
                    .map_err(|error| if ended(&error) { unconfirmed() } else { error })?;
                confirmation(header)
            }
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the reply has not ended yet",
            )),
        }
    }

    /// The socket, and whether it is framed, for an asynchronous relay
    /// through [`deliver`].
    #[must_use]
    pub fn into_parts(self) -> (UnixStream, bool) {
        let framed = self.framing.is_some();
        (self.stream, framed)
    }
}

impl Read for Tunnel {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(framing) = &mut self.framing else {
            return self.stream.read(buffer);
        };
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            match framing {
                Framing::Ended => return Ok(0),
                Framing::Header { header, filled } => {
                    let rest = header.get_mut(*filled..).ok_or(io::ErrorKind::InvalidData)?;
                    let count = self
                        .stream
                        .read(rest)
                        .map_err(|error| if ended(&error) { interrupted() } else { error })?;
                    if count == 0 {
                        return Err(interrupted());
                    }
                    *filled += count;
                    if *filled == FRAME_HEADER_BYTES {
                        *framing = match frame_length(*header)? {
                            0 => Framing::Ended,
                            length => Framing::Data(length),
                        };
                    }
                }
                Framing::Data(remaining) => {
                    let wanted = buffer.len().min(*remaining);
                    let count = self
                        .stream
                        .read(buffer.get_mut(..wanted).ok_or(io::ErrorKind::InvalidData)?)
                        .map_err(|error| if ended(&error) { interrupted() } else { error })?;
                    if count == 0 {
                        return Err(interrupted());
                    }
                    *remaining -= count;
                    if *remaining == 0 {
                        *framing = Framing::Header {
                            header: [0; FRAME_HEADER_BYTES],
                            filled: 0,
                        };
                    }
                    return Ok(count);
                }
            }
        }
    }
}

impl Write for Tunnel {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Waits on a framed tunnel socket's read half, after [`deliver`] returned
/// and the caller half-closed, for the confirmation that every byte the
/// caller sent was acknowledged.
///
/// # Errors
///
/// [`io::ErrorKind::ConnectionAborted`], for which [`is_unconfirmed`] holds,
/// when the stream ended without it; [`io::ErrorKind::InvalidData`] for
/// anything else that arrived.
pub async fn confirmed<R>(mut read: R) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0; FRAME_HEADER_BYTES];
    read.read_exact(&mut header)
        .await
        .map_err(|error| if ended(&error) { unconfirmed() } else { error })?;
    confirmation(header)
}

/// Whether reading the tunnel socket failed because the service closed it. A
/// service that closes with the caller's bytes still unread shows as a reset
/// on some systems, not as an end of stream.
fn ended(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    )
}

/// How sending the caller's bytes to the tunnel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// The caller finished, and the tunnel was half-closed.
    Finished,
    /// The service closed the tunnel first, so not everything was sent. What
    /// it sent before that may still be unread, and only the end of the
    /// reply says whether the reply is whole.
    TunnelClosed,
}

/// Copies the caller's bytes to a tunnel socket's write half, then
/// half-closes it.
///
/// # Errors
///
/// A failure to read the caller's own bytes.
pub async fn send<R, W>(mut read: R, mut write: W) -> io::Result<Sent>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bytes = vec![0; MAX_FRAME_BYTES];
    loop {
        let count = read.read(&mut bytes).await?;
        let sent = if count == 0 {
            write.shutdown().await
        } else {
            write
                .write_all(bytes.get(..count).ok_or(io::ErrorKind::InvalidData)?)
                .await
        };
        if sent.is_err() {
            return Ok(Sent::TunnelClosed);
        }
        if count == 0 {
            return Ok(Sent::Finished);
        }
    }
}

/// How long the caller must send nothing before it counts as idle.
const IDLE: Duration = Duration::from_millis(50);

/// How long the tunnel may take none of the caller's bytes, once the reply
/// has ended, before the rest counts as not sent: the silence after which the
/// service itself gives a peer up.
const STALL: Duration = if cfg!(test) {
    Duration::from_secs(2)
} else {
    Duration::from_secs(crate::transport::MAX_IDLE_SECONDS)
};

/// What reading the caller's bytes last found.
#[derive(Debug, Default)]
pub struct Reads {
    /// How many reads found bytes, or the end.
    found: AtomicU64,
    /// Whether the last one found nothing yet.
    waiting: AtomicBool,
}

/// The caller's bytes, noting in [`Reads`] what each read finds.
pub struct Watched<'a, R> {
    read: R,
    reads: &'a Reads,
}

impl<'a, R> Watched<'a, R> {
    pub const fn new(read: R, reads: &'a Reads) -> Self {
        Self { read, reads }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.read).poll_read(context, buffer);
        self.reads.waiting.store(read.is_pending(), Ordering::Relaxed);
        if read.is_ready() {
            self.reads.found.fetch_add(1, Ordering::Relaxed);
        }
        read
    }
}

/// After the reply ended, goes on sending for as long as the caller has bytes
/// to send, so none of them, and no end that was only waiting for a full
/// tunnel, is mistaken for a caller that is still open. `None` means the
/// caller, read through the [`Watched`] that shares `reads`, is open and sent
/// nothing for [`IDLE`]. A tunnel that takes nothing for [`STALL`] counts as
/// closed.
///
/// # Errors
///
/// As [`send`].
pub async fn unless_idle(
    mut sending: Pin<&mut impl Future<Output = io::Result<Sent>>>,
    reads: &Reads,
) -> io::Result<Option<Sent>> {
    let mut found = reads.found.load(Ordering::Relaxed);
    let mut moved = tokio::time::Instant::now();
    loop {
        if let Ok(sent) = tokio::time::timeout(IDLE, &mut sending).await {
            return sent.map(Some);
        }
        let now = reads.found.load(Ordering::Relaxed);
        if now != found {
            found = now;
            moved = tokio::time::Instant::now();
        } else if reads.waiting.load(Ordering::Relaxed) {
            return Ok(None);
        } else if moved.elapsed() >= STALL {
            return Ok(Some(Sent::TunnelClosed));
        }
    }
}

/// The error for a tunnel that closed before the caller finished, though
/// its reply was whole.
#[must_use]
pub fn closed_before_the_caller_finished() -> io::Error {
    unconfirmed()
}

/// Copies the peer's reply from a tunnel socket's read half to `write`, then
/// ends `write`. A framed tunnel returns at the first end marker, leaving the
/// confirmation of the caller's bytes to [`confirmed`]; one whose reply was
/// cut short returns an error of kind [`io::ErrorKind::ConnectionAborted`]
/// and leaves `write` unended, so its reader can tell.
///
/// # Errors
///
/// An abnormal end, a malformed frame, or a failure of either side.
pub async fn deliver<R, W>(read: R, mut write: W, framed: bool) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    deliver_unended(read, &mut write, framed).await?;
    write.shutdown().await
}

/// As [`deliver`], but leaves ending `write` to the caller.
///
/// # Errors
///
/// As [`deliver`].
pub async fn deliver_unended<R, W>(mut read: R, mut write: W, framed: bool) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bytes = vec![0; MAX_FRAME_BYTES];
    if !framed {
        loop {
            let count = read.read(&mut bytes).await?;
            if count == 0 {
                return Ok(());
            }
            write
                .write_all(bytes.get(..count).ok_or(io::ErrorKind::InvalidData)?)
                .await?;
        }
    }
    loop {
        let mut header = [0; FRAME_HEADER_BYTES];
        read.read_exact(&mut header)
            .await
            .map_err(|error| if ended(&error) { interrupted() } else { error })?;
        let mut remaining = frame_length(header)?;
        if remaining == 0 {
            return Ok(());
        }
        while remaining > 0 {
            let count = read
                .read(bytes.get_mut(..remaining).ok_or(io::ErrorKind::InvalidData)?)
                .await
                .map_err(|error| if ended(&error) { interrupted() } else { error })?;
            if count == 0 {
                return Err(interrupted());
            }
            write
                .write_all(bytes.get(..count).ok_or(io::ErrorKind::InvalidData)?)
                .await?;
            remaining -= count;
        }
    }
}

#[cfg(test)]
mod tests;
