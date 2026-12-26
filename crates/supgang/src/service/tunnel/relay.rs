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
//! and a framed caller is not told that its bytes arrived. An
//! acknowledgement proves that the other computer's Supgang received the
//! bytes, not that the program behind it read them.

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
/// cleanly. A tunnel that ended cleanly was acknowledged whole, so it is left
/// as is; one cut short is reset even after its stream finished, so that the
/// far side never takes bytes it did not get for a whole stream.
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

/// How one direction of a tunnel ended, short of a failure that ends both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// Every byte arrived: the far side acknowledged what this side sent, or
    /// this side delivered all the far side sent.
    Whole,
    /// This direction failed, but the other may still finish: the far side
    /// stopped reading, or the local program stopped reading or writing.
    Unconfirmed,
}

/// Which side of a copy failed.
enum Fault {
    /// The local program's socket.
    Local,
    /// The far side stopped reading what this side sends.
    Stopped,
    /// The QUIC stream or its session, with what it said.
    Peer(std::io::Error),
}

/// What [`SendStream::stopped`] says of this side's direction. Only every
/// byte acknowledged after the finish is whole; a stop, which may come
/// first, leaves the bytes unconfirmed, and a lost session ends both ways.
fn stop_ending(stopped: Result<Option<VarInt>, StoppedError>) -> std::io::Result<Ending> {
    match stopped {
        Ok(None) => Ok(Ending::Whole),
        Ok(Some(_code)) => Ok(Ending::Unconfirmed),
        Err(_lost) => Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "the session ended before the peer acknowledged the tunnel's last bytes",
        )),
    }
}

/// Relays bytes both ways until each direction has ended. `Ok` means both
/// ended whole: the local side reached its end of stream and the peer
/// acknowledged every byte of it, and every byte the peer sent was
/// delivered. One direction failing does not cut the other short: an
/// answer the far side sent whole still arrives whole. A lost session, a
/// peer reset or a silent peer ends both at once.
///
/// When `framed`, the peer's bytes reach `write` as
/// [`crate::control::tunnel_stream`] frames. The first empty frame follows
/// the peer's last byte at once; the second, only when both directions ended
/// whole.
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
    let transfer = async {
        // The far side stops reading when it is done, perhaps before this
        // side's program is: an idle program would never notice, and would
        // hold the tunnel's slot. What the far side sent still arrives.
        let mut stopped = std::pin::pin!(send.stopped());
        let sending = async {
            let copied = tokio::select! {
                result = copy_to_peer(read, &mut *send, &activity) => result,
                early = &mut stopped => return stop_ending(early),
            };
            match copied {
                Ok(()) => acknowledged(stopped, connection).await,
                Err(Fault::Local) => {
                    // The far side must not take a broken read for an end.
                    let _reset = send.reset(TUNNEL_ABORTED);
                    Ok(Ending::Unconfirmed)
                }
                Err(Fault::Stopped) => Ok(Ending::Unconfirmed),
                Err(Fault::Peer(error)) => Err(error),
            }
        };
        let receiving = async {
            match copy_to_local(&mut *receive, &mut write, framed, &activity).await {
                Ok(()) => Ok(Ending::Whole),
                Err(Fault::Peer(error)) => Err(error),
                Err(Fault::Stopped) => Err(std::io::Error::other("a receive stream cannot be stopped")),
                Err(Fault::Local) => {
                    let _stop = receive.stop(TUNNEL_ABORTED);
                    Ok(Ending::Unconfirmed)
                }
            }
        };
        let (upload, reply) = tokio::try_join!(sending, receiving)?;
        if (upload, reply) != (Ending::Whole, Ending::Whole) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "a tunnel direction ended without every byte arriving",
            ));
        }
        if framed {
            // A caller may leave as soon as its reply ended. Everything was
            // acknowledged, so a confirmation it is no longer there to read
            // does not make the tunnel a failed one.
            if write.write_all(&[0; FRAME_HEADER_BYTES]).await.is_ok() {
                let _ended = write.shutdown().await;
            }
        }
        Ok(())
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

/// Waits until the peer has acknowledged every byte of the finished stream.
/// A stop, which may come before everything was acknowledged, leaves those
/// bytes unconfirmed. An error means the outcome is unknown: the connection
/// was lost, or nothing was acknowledged for [`ACKNOWLEDGEMENT_STALL`].
async fn acknowledged(
    mut stopped: Pin<&mut impl Future<Output = Result<Option<VarInt>, StoppedError>>>,
    connection: &Connection,
) -> std::io::Result<Ending> {
    #[cfg(test)]
    let stall = super::super::test_controls::acknowledgement_stall(ACKNOWLEDGEMENT_STALL);
    #[cfg(not(test))]
    let stall = ACKNOWLEDGEMENT_STALL;
    let mut acknowledgements = connection.stats().frame_rx.acks;
    let mut progressed = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result = &mut stopped => return stop_ending(result),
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

/// Copies the local program's bytes to the peer, then finishes the stream.
async fn copy_to_peer<R>(
    mut read: R,
    send: &mut SendStream,
    activity: &watch::Sender<tokio::time::Instant>,
) -> Result<(), Fault>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = vec![0; 16 * 1_024];
    loop {
        let count = read.read(&mut bytes).await.map_err(|_broken| Fault::Local)?;
        if count == 0 {
            return send
                .finish()
                .map_err(|closed| Fault::Peer(std::io::Error::other(closed)));
        }
        activity.send_replace(tokio::time::Instant::now());
        send.write_all(
            bytes
                .get(..count)
                .ok_or_else(|| Fault::Peer(std::io::Error::other("copy length invalid")))?,
        )
        .await
        .map_err(|error| match error {
            quinn::WriteError::Stopped(_code) => Fault::Stopped,
            other => Fault::Peer(other.into()),
        })?;
        activity.send_replace(tokio::time::Instant::now());
    }
}

/// Copies the peer's bytes to the local program until the peer finished,
/// then ends that direction: with the first end marker when `framed`, or by
/// ending the local write side when not.
async fn copy_to_local<W>(
    receive: &mut RecvStream,
    write: &mut W,
    framed: bool,
    activity: &watch::Sender<tokio::time::Instant>,
) -> Result<(), Fault>
where
    W: AsyncWrite + Unpin,
{
    let offset = if framed { FRAME_HEADER_BYTES } else { 0 };
    let mut bytes = vec![0; FRAME_HEADER_BYTES + MAX_FRAME_BYTES];
    loop {
        let body = bytes
            .get_mut(offset..offset + MAX_FRAME_BYTES)
            .ok_or_else(|| Fault::Peer(std::io::Error::other("frame length invalid")))?;
        let Some(count) = receive.read(body).await.map_err(|error| Fault::Peer(error.into()))? else {
            let ended = if framed {
                write.write_all(&[0; FRAME_HEADER_BYTES]).await
            } else {
                write.shutdown().await
            };
            return ended.map_err(|_gone| Fault::Local);
        };
        if framed {
            let header = u32::try_from(count)
                .map_err(|_| Fault::Peer(std::io::Error::other("frame length invalid")))?
                .to_be_bytes();
            bytes
                .get_mut(..FRAME_HEADER_BYTES)
                .ok_or_else(|| Fault::Peer(std::io::Error::other("frame length invalid")))?
                .copy_from_slice(&header);
        }
        activity.send_replace(tokio::time::Instant::now());
        write
            .write_all(
                bytes
                    .get(..offset + count)
                    .ok_or_else(|| Fault::Peer(std::io::Error::other("frame length invalid")))?,
            )
            .await
            .map_err(|_gone| Fault::Local)?;
        activity.send_replace(tokio::time::Instant::now());
    }
}
