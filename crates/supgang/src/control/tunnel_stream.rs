//! The bytes a framed `connect` carries, and how its caller tells a whole
//! tunnel from one that was cut short.
//!
//! After the `Connected` reply, the caller writes the peer-bound bytes as
//! they are and half-closes when it has no more. The service sends the bytes
//! from the peer in frames: a big-endian `u32` length of 1 through
//! [`MAX_FRAME_BYTES`], then that many bytes. A frame of length 0 says the
//! peer finished cleanly. An end of stream before that frame means the tunnel
//! ended abnormally: the session, the peer, a policy change or an error cut it
//! short, and what arrived may be incomplete. The service cannot always say
//! why, since its tunnel task may simply be cancelled, so an end with no final
//! frame is the signal, not a message.
//!
//! A `connect` without framing carries the peer's bytes as they are, and an
//! abnormal end reads as an ordinary end of stream. It is kept for clients
//! and services that predate framing.

use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The largest data frame. The service sends at most one read buffer each.
pub const MAX_FRAME_BYTES: usize = 16 * 1_024;
/// A frame's length prefix.
pub const FRAME_HEADER_BYTES: usize = 4;

/// What a caller is told when its tunnel ended before the peer finished.
pub const TUNNEL_INTERRUPTED: &str = "the tunnel ended before the peer finished sending, so what arrived may be \
                                      incomplete; Supgang reconnects on its own. Retry the whole exchange";

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, TUNNEL_INTERRUPTED)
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

    /// Ends the caller's direction, as [`UnixStream::shutdown`].
    ///
    /// # Errors
    ///
    /// As [`UnixStream::shutdown`].
    #[cfg(test)]
    pub fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        self.stream.shutdown(how)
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
                    let count = self.stream.read(rest)?;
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
                        .read(buffer.get_mut(..wanted).ok_or(io::ErrorKind::InvalidData)?)?;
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

/// Copies the peer's bytes from a tunnel socket's read half to `write`, then
/// ends `write`. A framed tunnel that ended abnormally returns an error of
/// kind [`io::ErrorKind::ConnectionAborted`] and leaves `write` unended, so
/// its reader can tell.
///
/// # Errors
///
/// An abnormal end, a malformed frame, or a failure of either side.
pub async fn deliver<R, W>(mut read: R, mut write: W, framed: bool) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bytes = vec![0; MAX_FRAME_BYTES];
    if !framed {
        loop {
            let count = read.read(&mut bytes).await?;
            if count == 0 {
                return write.shutdown().await;
            }
            write
                .write_all(bytes.get(..count).ok_or(io::ErrorKind::InvalidData)?)
                .await?;
        }
    }
    loop {
        let mut header = [0; FRAME_HEADER_BYTES];
        read.read_exact(&mut header).await.map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                interrupted()
            } else {
                error
            }
        })?;
        let mut remaining = frame_length(header)?;
        if remaining == 0 {
            return write.shutdown().await;
        }
        while remaining > 0 {
            let count = read
                .read(bytes.get_mut(..remaining).ok_or(io::ErrorKind::InvalidData)?)
                .await?;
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
