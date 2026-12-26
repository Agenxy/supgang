//! The owner's record of tunnel use on this computer (ADR 0018).
//!
//! Tunnel tasks and the service loop only add to a bounded queue under a lock
//! that is never held across I/O; one thread of its own writes. A slow or
//! failing disk therefore delays or loses records, which `supgang status`
//! says, and never a tunnel. The record names the peer's authenticated
//! identity and a validated service name: no address, no payload, no text a
//! peer chose freely.

use std::{
    io,
    path::Path,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime},
};

use serde::{Deserialize, Serialize};

mod intake;
mod record;
mod store;

use intake::{Intake, Occurrence};
pub use record::{Direction, Event, Outcome, Record, Scope};
#[cfg(test)]
pub use store::DIRECTORY_NAME;
pub use store::read;

use crate::{ids::NodeId, record::ServiceName};

/// How long the writer waits after a failure before it tries again.
const RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
/// Longest a stopping service waits for the last records.
const CLOSE_LIMIT: Duration = Duration::from_secs(2);

/// Whether the record is being kept, for `supgang status`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Health {
    /// `recording`, or `failing` while records cannot be written.
    pub state: String,
    /// Events lost since the service started.
    pub lost: u64,
    /// When writing began to fail, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<u64>,
    /// The kind of failure, never a path or an address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

#[derive(Default)]
struct State {
    intake: Intake,
    failing: Option<(u64, String)>,
    lost_total: u64,
    open: usize,
    stopping: bool,
    finished: bool,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds to the queue and wakes the writer. No caller waits for the disk.
    fn add<T>(&self, change: impl FnOnce(&mut State, (Instant, u64)) -> T) -> T {
        let result = change(&mut self.lock(), (Instant::now(), unix_now()));
        self.wake.notify_one();
        result
    }
}

/// Stops the writer once the last handle is gone.
struct Owner(Arc<Shared>);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.lock().stopping = true;
        self.0.wake.notify_one();
    }
}

/// A cloneable handle on the record. The default one records nothing.
#[derive(Clone, Default)]
pub struct TunnelLog {
    owner: Option<Arc<Owner>>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl TunnelLog {
    /// Starts recording into `state_directory`. A record that cannot be
    /// opened is reported in [`Self::health`] and tried again; it never keeps
    /// the service from running.
    #[must_use]
    pub fn start(state_directory: &Path) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        });
        let directory = state_directory.to_path_buf();
        let writer = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("supgang-tunnel-log".to_owned())
            .spawn(move || write_loop(&writer, &directory));
        if let Err(error) = spawned {
            let mut state = shared.lock();
            state.failing = Some((unix_now(), error.kind().to_string()));
            state.finished = true;
        }
        Self {
            owner: Some(Arc::new(Owner(shared))),
        }
    }

    fn shared(&self) -> Option<&Shared> {
        self.owner.as_deref().map(|owner| &*owner.0)
    }

    /// Whether records are being written; `None` when nothing is recorded.
    #[must_use]
    pub fn health(&self) -> Option<Health> {
        let state = self.shared()?.lock();
        let failing = state.failing.clone();
        let lost = state.lost_total.saturating_add(state.intake.lost());
        drop(state);
        Some(Health {
            state: if failing.is_some() { "failing" } else { "recording" }.to_owned(),
            lost,
            failing_since: failing.as_ref().map(|(since, _)| *since),
            failure: failing.map(|(_, failure)| failure),
        })
    }

    /// Begins an attempt at one tunnel. It is recorded as failed unless it is
    /// opened or refused before it is dropped.
    #[must_use]
    pub fn attempt(&self, peer: NodeId, direction: Direction, service: Option<ServiceName>) -> Attempt {
        Attempt {
            log: self.clone(),
            what: Some(Occurrence {
                peer,
                direction,
                scope: Scope::Tunnel,
                service,
            }),
        }
    }

    /// Records that a whole session with `peer` was refused.
    pub fn session_refused(&self, peer: NodeId, direction: Direction, outcome: Outcome) {
        let what = Occurrence {
            peer,
            direction,
            scope: Scope::Session,
            service: None,
        };
        self.refuse(&what, outcome);
    }

    fn refuse(&self, what: &Occurrence, outcome: Outcome) {
        if let Some(shared) = self.shared() {
            shared.add(|state, clock| state.intake.refused(clock, what, outcome));
        }
    }

    /// Ends the record with the service: waits, within a bound, for the
    /// tunnels being torn down to close and the last records to be written.
    pub async fn close(&self) {
        let Some(shared) = self.shared() else {
            return;
        };
        let deadline = Instant::now() + CLOSE_LIMIT;
        while shared.lock().open > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shared.lock().stopping = true;
        shared.wake.notify_one();
        while !shared.lock().finished && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// One attempt to open a tunnel, until it is opened, refused or dropped.
pub struct Attempt {
    log: TunnelLog,
    what: Option<Occurrence>,
}

impl Attempt {
    /// Names the service, once the peer's bytes proved to be a valid name.
    pub fn name(&mut self, service: ServiceName) {
        if let Some(what) = &mut self.what {
            what.service = Some(service);
        }
    }

    /// The attempt was refused.
    pub fn refuse(mut self, outcome: Outcome) {
        if let Some(what) = self.what.take() {
            self.log.refuse(&what, outcome);
        }
    }

    /// The tunnel opened; it is recorded as closed when the result is dropped,
    /// as cut short unless [`OpenTunnel::ended_cleanly`] was called.
    #[must_use]
    pub fn open(mut self) -> OpenTunnel {
        let what = self.what.take();
        let tunnel = what.as_ref().zip(self.log.shared()).and_then(|(what, shared)| {
            shared.add(|state, clock| {
                state.open = state.open.saturating_add(1);
                state.intake.opened(clock, what)
            })
        });
        OpenTunnel {
            log: self.log.clone(),
            what,
            tunnel,
            opened: Instant::now(),
            clean: false,
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(what) = self.what.take() {
            self.log.refuse(&what, Outcome::Failed);
        }
    }
}

/// An open tunnel; dropping it records its close and how long it was open.
pub struct OpenTunnel {
    log: TunnelLog,
    what: Option<Occurrence>,
    tunnel: Option<u64>,
    opened: Instant,
    clean: bool,
}

impl OpenTunnel {
    /// Records that both directions ended and every byte was acknowledged.
    /// A tunnel dropped without this was cut short: by an error, a lost or
    /// silent peer, or a deliberate end such as a revocation.
    pub const fn ended_cleanly(&mut self) {
        self.clean = true;
    }
}

impl Drop for OpenTunnel {
    fn drop(&mut self) {
        if let Some((what, shared)) = self.what.as_ref().zip(self.log.shared()) {
            let seconds = self.opened.elapsed().as_secs();
            shared.add(|state, clock| {
                state.open = state.open.saturating_sub(1);
                let outcome = if self.clean { Outcome::Closed } else { Outcome::Failed };
                state.intake.closed(clock, (what, outcome), self.tunnel, seconds);
            });
        }
    }
}

/// Waits until there is something to write, a count is due, or the service
/// stops. While writing fails, waits for the retry instead.
fn next_batch(shared: &Shared, retry_at: Option<Instant>) -> (Vec<record::Entry>, u64, bool) {
    let mut state = shared.lock();
    loop {
        let now = Instant::now();
        let stopping = state.stopping;
        state.intake.collect_counts(now, stopping);
        let ready = retry_at.is_none_or(|retry| now >= retry);
        if stopping || (ready && (state.intake.has_queued() || retry_at.is_some())) {
            let (batch, lost) = state.intake.take(unix_now());
            drop(state);
            return (batch, lost, stopping);
        }
        let wait = retry_at
            .or_else(|| state.intake.next_due())
            .map_or(Duration::from_hours(1), |until| until.saturating_duration_since(now));
        state = shared
            .wake
            .wait_timeout(state, wait.max(Duration::from_millis(1)))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

fn write_batch(store: &mut Option<store::Store>, directory: &Path, batch: &[record::Entry]) -> io::Result<()> {
    let mut writer = match store.take() {
        Some(writer) => writer,
        None => store::Store::open(directory)?,
    };
    writer.append(batch)?;
    *store = Some(writer);
    Ok(())
}

/// Notes how a write went; returns when to try again after a failure.
fn settle(shared: &Shared, written: io::Result<()>, batch: Vec<record::Entry>, lost: u64) -> Option<Instant> {
    let mut state = shared.lock();
    let retry_at = match written {
        Ok(()) => {
            state.failing = None;
            state.lost_total = state.lost_total.saturating_add(lost);
            None
        }
        Err(error) => {
            state.intake.restore(batch, lost);
            if state.failing.is_none() {
                state.failing = Some((unix_now(), error.kind().to_string()));
            }
            Some(Instant::now() + RETRY)
        }
    };
    drop(state);
    retry_at
}

fn write_loop(shared: &Shared, directory: &Path) {
    let mut store = None;
    let mut retry_at = None;
    let started = record::Entry::note(unix_now(), Event::Started, None);
    shared.lock().intake.restore(vec![started], 0);
    loop {
        let (batch, lost, stopping) = next_batch(shared, retry_at);
        let written = write_batch(&mut store, directory, &batch);
        retry_at = settle(shared, written, batch, lost);
        if stopping {
            shared.lock().finished = true;
            return;
        }
    }
}

#[cfg(test)]
mod tests;
