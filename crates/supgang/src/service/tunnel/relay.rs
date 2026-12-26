//! Moves a tunnel's bytes, and makes sure an abnormal end looks like one.
//!
//! A QUIC send stream that is dropped unfinished is finished, and a local
//! socket that is closed reads as an ordinary end of stream. Either way a
//! tunnel that the session, a policy change or an error cut short would tell
//! the program at the far end that everything had been sent. So the peer's
//! stream is reset, and a TCP target is reset, unless the tunnel ended
//! cleanly in both directions.
//!
//! Finishing a send stream only queues its last bytes. A tunnel counts as
//! ended only once the peer has acknowledged all of them: until then it keeps
//! its slot, so a draining session is not closed under bytes still in flight,
//! and a framed caller is not told the exchange is complete.

use std::{future::Future, pin::Pin, time::Duration};

use quinn::{Connection, RecvStream, SendStream, StoppedError, VarInt};

use crate::control::tunnel_stream::{FRAME_HEADER_BYTES, MAX_FRAME_BYTES};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};

/// The reset code for a tunnel that ended before both directions finished.
pub(super) const TUNNEL_ABORTED: VarInt = VarInt::from_u32(1);

/// A tunnel's send stream, reset when dropped unless the tunnel ended
/// cleanly. A finished stream is never reset, since that would discard data
/// the peer has not yet acknowledged.
pub(super) struct Resetting {
    send: SendStream,
    clean: bool,
}

impl Resetting {
    pub(super) const fn new(send: SendStream) -> Self {
        Self { send, clean: false }
    }

    pub(super) const fn stream(&mut self) -> &mut SendStream {
        &mut self.send
    }

    /// Records that both directions finished, so the stream is left as is.
    pub(super) const fn ended_cleanly(&mut self) {
        self.clean = true;
    }
}

impl Drop for Resetting {
    fn drop(&mut self) {
        if !self.clean {
            let _reset = self.send.reset(TUNNEL_ABORTED);
        }
    }
}

/// How long a finished send stream may wait with no acknowledgement at all
/// arriving on its connection. A live peer acknowledges at least every
/// keep-alive, so this is the silence after which QUIC itself would give the
/// peer up. A slow path that keeps acknowledging is never cut by it; a peer
/// that stops is, and the tunnel's whole wait stays within its idle limit.
const ACKNOWLEDGEMENT_STALL: Duration = Duration::from_secs(crate::transport::MAX_IDLE_SECONDS);

/// How often a waiting tunnel looks for new acknowledgements.
const ACKNOWLEDGEMENT_CHECK: Duration = Duration::from_millis(500);

/// Relays bytes both ways until each direction has ended. `Ok` means both
/// ended cleanly: the local side reached its end of stream, the peer
/// acknowledged every byte of it, and the peer finished, or stopped, the
/// stream it reads. When `framed`, the peer's bytes reach `write` as
/// [`crate::control::tunnel_stream`] frames, ending with the empty frame only
/// once both directions ended cleanly.
pub(super) async fn bridge<R, W>(
    read: R,
    (mut write, framed): (W, bool),
    (send, receive): (&mut SendStream, &mut RecvStream),
    connection: &Connection,
    idle: Duration,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (activity, mut observed) = watch::channel(tokio::time::Instant::now());
    // The far side ends a tunnel by stopping our stream and finishing its own.
    // An idle local program would never notice the first, and would hold a
    // tunnel slot until it closed. What the far side already sent still arrives.
    let mut stopped = std::pin::pin!(send.stopped());
    let sending = async {
        tokio::select! {
            result = copy(read, &mut *send, &activity) => result?,
            _stopped = &mut stopped => return Ok(()),
        }
        acknowledged(stopped, connection).await
    };
    let transfer = async {
        if framed {
            tokio::try_join!(sending, copy_framed(receive, &mut write, &activity))?;
            // Only now is the outcome known: the caller may treat the
            // exchange as complete.
            write.write_all(&[0; FRAME_HEADER_BYTES]).await?;
            write.shutdown().await
        } else {
            tokio::try_join!(sending, copy(receive, &mut write, &activity))?;
            Ok(())
        }
    };
    let idle_deadline = async {
        loop {
            let deadline = *observed.borrow() + idle;
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => return,
                result = observed.changed() => { if result.is_err() { return; } }
            }
        }
    };
    tokio::select! {
        result = transfer => result,
        () = idle_deadline => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "service tunnel was idle")),
    }
}

/// Waits until the peer has acknowledged every byte of the finished stream,
/// or has stopped reading it. An error means the outcome is unknown: the
/// connection was lost, or nothing was acknowledged for
/// [`ACKNOWLEDGEMENT_STALL`].
async fn acknowledged(
    mut stopped: Pin<&mut impl Future<Output = Result<Option<VarInt>, StoppedError>>>,
    connection: &Connection,
) -> std::io::Result<()> {
    #[cfg(test)]
    let stall = super::super::test_controls::acknowledgement_stall(ACKNOWLEDGEMENT_STALL);
    #[cfg(not(test))]
    let stall = ACKNOWLEDGEMENT_STALL;
    let mut acknowledgements = connection.stats().frame_rx.acks;
    let mut progressed = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result = &mut stopped => {
                return result.map(|_stopped| ()).map_err(|_lost| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "the session ended before the peer acknowledged the tunnel's last bytes",
                    )
                });
            }
            () = tokio::time::sleep(ACKNOWLEDGEMENT_CHECK) => {
                let now = connection.stats().frame_rx.acks;
                if now != acknowledgements {
                    acknowledgements = now;
                    progressed = tokio::time::Instant::now();
                } else if progressed.elapsed() >= stall {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the peer stopped acknowledging the tunnel's last bytes",
                    ));
                }
            }
        }
    }
}

async fn copy<R, W>(mut read: R, mut write: W, activity: &watch::Sender<tokio::time::Instant>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bytes = vec![0; 16 * 1_024];
    loop {
        let count = read.read(&mut bytes).await?;
        if count == 0 {
            return write.shutdown().await;
        }
        activity.send_replace(tokio::time::Instant::now());
        write
            .write_all(
                bytes
                    .get(..count)
                    .ok_or_else(|| std::io::Error::other("copy length invalid"))?,
            )
            .await?;
        activity.send_replace(tokio::time::Instant::now());
    }
}

/// Copies as [`copy`] does, framing each read, until a clean end of `read`.
/// It writes no end frame and leaves `write` open: the caller ends it once
/// the whole tunnel's outcome is known.
async fn copy_framed<R, W>(
    mut read: R,
    write: &mut W,
    activity: &watch::Sender<tokio::time::Instant>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bytes = vec![0; FRAME_HEADER_BYTES + MAX_FRAME_BYTES];
    loop {
        let (header, body) = bytes.split_at_mut(FRAME_HEADER_BYTES);
        let count = read.read(body).await?;
        if count == 0 {
            return Ok(());
        }
        header.copy_from_slice(
            &u32::try_from(count)
                .map_err(|_| std::io::Error::other("frame length invalid"))?
                .to_be_bytes(),
        );
        write
            .write_all(
                bytes
                    .get(..FRAME_HEADER_BYTES + count)
                    .ok_or_else(|| std::io::Error::other("frame length invalid"))?,
            )
            .await?;
        activity.send_replace(tokio::time::Instant::now());
    }
}
