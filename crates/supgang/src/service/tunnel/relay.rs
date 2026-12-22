//! Moves a tunnel's bytes, and makes sure an abnormal end looks like one.
//!
//! A QUIC send stream that is dropped unfinished is finished, and a local
//! socket that is closed reads as an ordinary end of stream. Either way a
//! tunnel that the session, a policy change or an error cut short would tell
//! the program at the far end that everything had been sent. So the peer's
//! stream is reset, and a TCP target is reset, unless the tunnel ended
//! cleanly in both directions.

use std::time::Duration;

use quinn::{RecvStream, SendStream, VarInt};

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

/// Relays bytes both ways until each direction has ended. `Ok` means both
/// ended cleanly: the local side reached its end of stream and the peer
/// finished, or stopped, the stream it reads. When `framed`, the peer's bytes
/// reach `write` as [`crate::control::tunnel_stream`] frames, ending with the
/// empty frame only if the peer finished cleanly.
pub(super) async fn bridge<R, W>(
    read: R,
    (write, framed): (W, bool),
    send: &mut SendStream,
    receive: &mut RecvStream,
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
    let stopped = send.stopped();
    let sending = async {
        tokio::select! {
            result = copy(read, &mut *send, &activity) => result,
            _stopped = stopped => Ok(()),
        }
    };
    let transfer = async {
        let receiving = async {
            if framed {
                copy_framed(receive, write, &activity).await
            } else {
                copy(receive, write, &activity).await
            }
        };
        tokio::try_join!(sending, receiving)?;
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

/// Copies as [`copy`] does, framing each read; the empty frame that says the
/// peer finished is written only at a clean end of `read`.
async fn copy_framed<R, W>(
    mut read: R,
    mut write: W,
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
        if count == 0 {
            return write.shutdown().await;
        }
        activity.send_replace(tokio::time::Instant::now());
    }
}
