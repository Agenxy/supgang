//! Dedicated owner-socket acceptor.
//!
//! One thread with its own single-threaded runtime owns the control socket.
//! It answers read-only requests from the latest published snapshot, so a
//! status or resolve reply never waits for the service loop, even while the
//! loop is blocked in a journal write or awaiting a network reset. Every other
//! request is handed, with its stream, to the loop over a bounded queue and is
//! refused at once when that queue is full. The loop alone mutates state.
//! A root operation (invite, publish, import, name, advertisements) also
//! takes the one root slot, held until the loop replies; a second one while
//! the slot is taken is refused at once with a stable code, never queued.

use std::{io, sync::Arc, time::Duration};

use tokio::{
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};

use super::snapshot::SnapshotReceiver;
use crate::{
    control::{self, ControlError, ControlListener, ControlReply, ControlRequest, ErrorCode},
    service::ServiceError,
};

/// Owner connections read or answered concurrently; further connections wait
/// in the kernel's listen backlog.
pub(in crate::service) const MAX_CONTROL_CLIENTS: usize = 16;
/// Requests accepted for the service loop and not yet taken by it.
pub(in crate::service) const CONTROL_FORWARD_QUEUE: usize = 64;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(2);
const REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
const INVALID_REQUEST: &str = control::INVALID_REQUEST_MESSAGE;
const LOOP_BUSY: &str = "the local Supgang service has too many pending changes; retry shortly";
const LOOP_STOPPING: &str = "the local Supgang service is stopping; retry shortly";
/// Root operations the service runs at once; a further one is refused, not queued.
pub(in crate::service) const MAX_ROOT_OPERATIONS: usize = 1;
const ROOT_BUSY: &str =
    "another root or state-changing operation is in progress on this computer; retry when it finishes";

/// One accepted request that only the service loop may answer.
pub(in crate::service) struct ForwardedControl {
    /// Detached from the acceptor's runtime; the loop registers it with its own.
    pub(super) stream: std::os::unix::net::UnixStream,
    pub(super) request: ControlRequest,
    /// Held until the loop has replied to a root operation.
    pub(super) root_permit: Option<OwnedSemaphorePermit>,
}

/// Running acceptor thread; dropping it stops the thread and removes the socket.
pub(in crate::service) struct ControlAcceptor {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ControlAcceptor {
    /// Moves `listener` onto a dedicated thread and returns once it accepts.
    ///
    /// # Errors
    ///
    /// Returns a control error when the thread or its runtime cannot start or
    /// the socket cannot be registered with it.
    pub(in crate::service) fn start(
        listener: ControlListener,
        snapshots: SnapshotReceiver,
        forward: mpsc::Sender<ForwardedControl>,
    ) -> Result<Self, ServiceError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(ControlError::Io)?;
        let (stop, stopped) = oneshot::channel();
        let (ready_sender, ready) = std::sync::mpsc::sync_channel(1);
        #[cfg(test)]
        let view = crate::network::simulated::current();
        let thread = std::thread::Builder::new()
            .name("supgang-control".to_owned())
            .spawn(move || {
                #[cfg(test)]
                let _view = view.map(crate::network::simulated::install);
                runtime.block_on(async move {
                    match listener.into_current_runtime() {
                        Ok(listener) => {
                            let _sent = ready_sender.send(Ok(()));
                            serve(listener, snapshots, forward, stopped).await;
                        }
                        Err(error) => {
                            let _sent = ready_sender.send(Err(error));
                        }
                    }
                });
            })
            .map_err(ControlError::Io)?;
        let acceptor = Self {
            stop: Some(stop),
            thread: Some(thread),
        };
        match ready.recv() {
            Ok(Ok(())) => Ok(acceptor),
            Ok(Err(error)) => Err(error.into()),
            Err(_) => Err(ControlError::Io(io::Error::other("local control thread stopped")).into()),
        }
    }
}

impl Drop for ControlAcceptor {
    fn drop(&mut self) {
        // Dropping the sender ends `serve` at its next await; the thread then
        // drops its runtime, its client tasks and the listener, in that order.
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

async fn serve(
    listener: ControlListener,
    snapshots: SnapshotReceiver,
    forward: mpsc::Sender<ForwardedControl>,
    mut stopped: oneshot::Receiver<()>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONTROL_CLIENTS));
    let root = Arc::new(Semaphore::new(MAX_ROOT_OPERATIONS));
    let mut clients = tokio::task::JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let Some(permit) = next_permit(&permits, &mut stopped).await else {
            return;
        };
        let accepted = tokio::select! {
            _ = &mut stopped => return,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok(stream) => {
                clients.spawn(answer_client(
                    stream,
                    snapshots.clone(),
                    forward.clone(),
                    Arc::clone(&root),
                    permit,
                ));
            }
            Err(error) => {
                drop(permit);
                if matches!(error, ControlError::Io(_)) {
                    // Descriptor exhaustion and similar failures persist for
                    // a while; pause instead of spinning on them.
                    tokio::select! {
                        _ = &mut stopped => return,
                        () = tokio::time::sleep(ACCEPT_RETRY_DELAY) => {}
                    }
                }
            }
        }
    }
}

/// Waits for a free client slot, or returns `None` once the acceptor stops.
async fn next_permit(permits: &Arc<Semaphore>, stopped: &mut oneshot::Receiver<()>) -> Option<OwnedSemaphorePermit> {
    tokio::select! {
        _ = stopped => None,
        permit = Arc::clone(permits).acquire_owned() => permit.ok(),
    }
}

async fn answer_client(
    mut stream: UnixStream,
    snapshots: SnapshotReceiver,
    forward: mpsc::Sender<ForwardedControl>,
    root: Arc<Semaphore>,
    _permit: OwnedSemaphorePermit,
) {
    let Ok(Ok(request)) = tokio::time::timeout(REQUEST_READ_TIMEOUT, control::read_request(&mut stream)).await else {
        write_reply(stream, &ControlReply::error(INVALID_REQUEST.to_owned())).await;
        return;
    };
    let snapshot = snapshots.borrow().clone();
    if let Some(reply) = snapshot.and_then(|snapshot| snapshot.answer(&request)) {
        write_reply(stream, &reply).await;
        return;
    }
    let root_permit = if request.is_root_operation() {
        if let Ok(permit) = root.try_acquire_owned() {
            Some(permit)
        } else {
            write_reply(stream, &ControlReply::coded(ErrorCode::RootOperationBusy, ROOT_BUSY)).await;
            return;
        }
    } else {
        None
    };
    let refusal = match forward.try_reserve() {
        Ok(slot) => {
            // A stream that cannot be detached is closed; its client sees the
            // connection end without a reply, which it already reports.
            if let Ok(stream) = stream.into_std() {
                slot.send(ForwardedControl {
                    stream,
                    request,
                    root_permit,
                });
            }
            return;
        }
        Err(mpsc::error::TrySendError::Full(())) => (ErrorCode::ServiceBusy, LOOP_BUSY),
        Err(mpsc::error::TrySendError::Closed(())) => (ErrorCode::ServiceStopping, LOOP_STOPPING),
    };
    write_reply(stream, &loop_refusal(&request, refusal)).await;
}

/// A refusal because the loop cannot take the request now. It is coded, so a
/// local consumer can tell this computer's busy service from an answer about
/// a peer, except on a stream request: there a code an older client does not
/// know reads as final, and the uncoded reply it already retries is kept.
fn loop_refusal(request: &ControlRequest, (code, message): (ErrorCode, &str)) -> ControlReply {
    if request.opens_stream() {
        ControlReply::error(message.to_owned())
    } else {
        ControlReply::coded(code, message)
    }
}

async fn write_reply(mut stream: UnixStream, reply: &ControlReply) {
    let _write = tokio::time::timeout(REPLY_WRITE_TIMEOUT, control::write_reply(&mut stream, reply)).await;
}

#[cfg(test)]
mod tests {
    use super::{LOOP_BUSY, loop_refusal};
    use crate::control::{ControlReply, ControlRequest, ErrorCode};

    /// The code a refusal carries, or `Err` when the reply is no refusal.
    fn refusal_code(request: &ControlRequest, code: ErrorCode) -> Result<Option<ErrorCode>, String> {
        match loop_refusal(request, (code, LOOP_BUSY)) {
            ControlReply::Error { code, message } if message == LOOP_BUSY => Ok(code),
            other => Err(format!("not the loop refusal: {other:?}")),
        }
    }

    #[test]
    fn a_full_loop_is_coded_except_where_a_code_would_read_as_final() -> Result<(), String> {
        assert_eq!(
            refusal_code(&ControlRequest::Peers, ErrorCode::ServiceBusy)?,
            Some(ErrorCode::ServiceBusy)
        );
        let stream = ControlRequest::Connect {
            target: crate::ids::NodeId::from_bytes([3; 32]),
            name: [0; 16],
            framed: true,
        };
        assert!(stream.opens_stream());
        // A stream client reads a code it does not know as final, and has
        // always retried this uncoded reply.
        assert_eq!(refusal_code(&stream, ErrorCode::ServiceBusy)?, None);
        assert_eq!(refusal_code(&stream, ErrorCode::ServiceStopping)?, None);
        Ok(())
    }
}
