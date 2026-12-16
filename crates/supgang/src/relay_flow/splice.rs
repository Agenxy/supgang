//! The relay's splice: copies ciphertext between two accepted relay streams
//! under the shared byte-rate bucket, and ends a flow only with a coded
//! stream reset, never a bare close.

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use quinn::{RecvStream, SendStream, VarInt};
use tokio::time::Instant;

use super::{guard::ByteRate, wire::RelayStatus};

/// Copy buffer per direction per flow.
pub const COPY_BUFFER_BYTES: usize = 16 * 1024;
/// A flow with no bytes in either direction for this long is ended.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// One leg of a splice: the two halves of an accepted relay stream.
pub struct Leg {
    /// Bytes toward this leg's member.
    pub send: SendStream,
    /// Bytes from this leg's member.
    pub receive: RecvStream,
}

/// Shared limits for one splice.
#[derive(Clone)]
pub struct SpliceLimits {
    /// The relay's one bucket over all relayed bytes.
    pub rate: Arc<Mutex<ByteRate>>,
    /// Idle bound for this flow.
    pub idle: Duration,
}

/// Copies both directions until both members finish, the flow idles, or
/// `stop` resolves with a status; returns how the flow ended.
pub async fn splice(
    mut left: Leg,
    mut right: Leg,
    limits: SpliceLimits,
    stop: impl std::future::Future<Output = RelayStatus>,
) -> RelayStatus {
    let started = Instant::now();
    let activity = Arc::new(AtomicU64::new(0));
    let ended = {
        let forward = copy(&mut left.receive, &mut right.send, &limits.rate, &activity, started);
        let backward = copy(&mut right.receive, &mut left.send, &limits.rate, &activity, started);
        tokio::select! {
            _ = async { tokio::join!(forward, backward) } => None,
            () = idle(&activity, started, limits.idle) => Some(RelayStatus::Idle),
            status = stop => Some(status),
        }
    };
    ended.map_or(RelayStatus::Accepted, |status| {
        let code = VarInt::from(status as u8);
        for leg in [&mut left, &mut right] {
            let _reset = leg.send.reset(code);
            let _stopped = leg.receive.stop(code);
        }
        status
    })
}

async fn copy(
    receive: &mut RecvStream,
    send: &mut SendStream,
    rate: &Mutex<ByteRate>,
    activity: &AtomicU64,
    started: Instant,
) {
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    loop {
        let Ok(Some(read)) = receive.read(&mut buffer).await else {
            let _finished = send.finish();
            return;
        };
        let mut offset = 0_usize;
        while offset < read {
            let wanted = u64::try_from(read.saturating_sub(offset)).unwrap_or(u64::MAX);
            let (granted, wait) = rate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(wanted, Instant::now());
            if granted == 0 {
                tokio::time::sleep(wait).await;
                continue;
            }
            let end = offset
                .saturating_add(usize::try_from(granted).unwrap_or(usize::MAX))
                .min(read);
            let Some(chunk) = buffer.get(offset..end) else {
                return;
            };
            if send.write_all(chunk).await.is_err() {
                return;
            }
            offset = end;
            let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            activity.store(elapsed, Ordering::Relaxed);
        }
    }
}

async fn idle(activity: &AtomicU64, started: Instant, limit: Duration) {
    loop {
        let last = started + Duration::from_millis(activity.load(Ordering::Relaxed));
        let deadline = last + limit;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}
