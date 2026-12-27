//! Counts, for each member, the service's own running time in which nothing
//! was heard from it (#120), and saves the counts for local status commands.
//!
//! Time is measured with the monotonic clock between turns of the service
//! loop, which wakes at least once a second. A turn adds at most
//! [`MAX_STEP`], so a loop that stalled, or a clock that kept counting through
//! sleep, adds no more than that; the monotonic clocks Supgang runs on do not
//! advance while the computer sleeps. Nothing is added while this computer has
//! no network, while the member is blocked here, or before the first turn: a
//! service that just started, or came back after being stopped, resumes the
//! saved counts without adding the time it was away. Loopback, link-local and
//! tunnel addresses are no network: a Mac keeps them with every network off.
//! A bridge to local virtual machines still looks like one. The time of day is used only to tell whether a newer record from the
//! member is still unexpired, so changing the clock changes no count.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use tokio::time::Instant;

use super::{AUTOMATIC_INTERFACE_REFRESH_SECONDS, active::ActiveConnection, blocks::Blocks};
use crate::{
    ids::NodeId,
    member_silence::{self, Ledger, Unheard},
    network::{self, InterfaceNetwork},
    peer_directory::PeerDirectory,
    state::MAX_HIVE_MEMBERS,
};

/// Most one turn of the loop adds to a count.
pub(super) const MAX_STEP: Duration = Duration::from_secs(10);
/// How often changed counts are saved: a status command may show a count up
/// to this much behind.
#[cfg(not(test))]
const SAVE_INTERVAL: Duration = Duration::from_mins(5);
#[cfg(test)]
const SAVE_INTERVAL: Duration = Duration::from_secs(1);
/// How soon a member heard again after silence is saved.
#[cfg(not(test))]
const PROMPT_SAVE: Duration = Duration::from_secs(10);
#[cfg(test)]
const PROMPT_SAVE: Duration = Duration::ZERO;

/// One member as the loop sees it in one turn.
#[derive(Clone, Copy, Debug)]
pub(super) struct Member {
    pub node: NodeId,
    pub generation: u64,
    pub sequence: u64,
    /// The member's current record has not expired.
    pub fresh: bool,
    /// An authenticated session with the member is open.
    pub connected: bool,
    pub blocked: bool,
}

#[derive(Clone, Copy, Debug)]
struct Count {
    unheard: Duration,
    generation: u64,
    sequence: u64,
}

#[derive(Debug, Default)]
pub(super) struct UnheardWatch {
    /// Where the counts are saved, also when the service stops; none in tests
    /// of the counting alone.
    state_directory: Option<PathBuf>,
    counts: BTreeMap<NodeId, Count>,
    last_turn: Option<Instant>,
    /// Whether this computer had a network when last checked, and when.
    network_check: Option<(Instant, bool)>,
    saved_at: Option<Instant>,
    changed: bool,
    /// A member was heard again after a count that was saved; say so soon.
    heard_again: bool,
    writer: Arc<Writer>,
    /// The last write was to say that a member was heard again.
    wrote_heard_again: bool,
    /// The write in progress beside the service loop, at most one.
    writing: Option<tokio::task::JoinHandle<()>>,
    writes: u64,
}

/// Writes the counts to disk. A write waits for the disk, which can take
/// seconds on a slow or busy one, so the loop hands it to a blocking thread.
#[derive(Debug, Default)]
struct Writer {
    /// The latest write on disk, so an earlier one still waiting for its turn
    /// never replaces the counts saved when the service stops.
    latest: Mutex<u64>,
    failed: AtomicBool,
}

impl Writer {
    fn write(&self, state_directory: &Path, ledger: &Ledger, number: u64) {
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        if *latest >= number {
            return;
        }
        let saved = member_silence::save_ledger(state_directory, ledger).is_ok();
        if saved {
            *latest = number;
        }
        drop(latest);
        if !saved {
            self.failed.store(true, Ordering::Release);
        }
    }
}

impl UnheardWatch {
    /// Resumes the saved counts; starts from none if they are missing or
    /// unusable, which never stops the service.
    pub(super) fn load(state_directory: &Path) -> Self {
        let ledger = member_silence::load_ledger(state_directory)
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut watch = Self::from_ledger(&ledger);
        watch.state_directory = Some(state_directory.to_path_buf());
        watch
    }

    pub(super) fn from_ledger(ledger: &Ledger) -> Self {
        let counts = ledger
            .members
            .iter()
            .take(MAX_HIVE_MEMBERS)
            .map(|(node, unheard)| {
                let count = Count {
                    unheard: Duration::from_secs(unheard.seconds),
                    generation: unheard.generation,
                    sequence: unheard.sequence,
                };
                (*node, count)
            })
            .collect();
        let mut watch = Self::default();
        watch.counts = counts;
        watch
    }

    /// One turn of the service loop: counts, then saves if it is time.
    pub(super) fn observe_service(
        &mut self,
        active: &BTreeMap<NodeId, ActiveConnection>,
        directory: &PeerDirectory,
        blocks: &Blocks,
        now: Instant,
    ) {
        // Without a time of day no record counts as fresh; sessions still do.
        let unix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(u64::MAX, |since| since.as_secs());
        let members = directory
            .entries()
            .iter()
            .filter(|(node, _entry)| !directory.is_revoked(node))
            .map(|(node, entry)| {
                let record = &entry.current().endpoint.record;
                Member {
                    node: *node,
                    generation: record.generation,
                    sequence: record.sequence,
                    fresh: unix < record.expires_at,
                    connected: active.contains_key(node),
                    blocked: blocks.contains(node),
                }
            });
        let networked = self.networked(now);
        self.observe(now, networked, members);
        if self.save_due(now) {
            self.save(now);
        }
    }

    /// Whether this computer has a network, read again at the interval at
    /// which the service looks for interface changes.
    fn networked(&mut self, now: Instant) -> bool {
        const RECHECK: Duration = Duration::from_secs(AUTOMATIC_INTERFACE_REFRESH_SECONDS);
        if let Some((checked, networked)) = self.network_check
            && now.saturating_duration_since(checked) < RECHECK
        {
            return networked;
        }
        let networked = network::automatic_interface_networks().is_ok_and(|networks| has_network(&networks));
        self.network_check = Some((now, networked));
        networked
    }

    /// Counts one turn. `networked` is whether this computer has an address
    /// a member could reach it at.
    pub(super) fn observe(&mut self, now: Instant, networked: bool, members: impl Iterator<Item = Member>) {
        let step = self
            .last_turn
            .map_or(Duration::ZERO, |last| now.saturating_duration_since(last).min(MAX_STEP));
        self.last_turn = Some(now);
        let step = if networked { step } else { Duration::ZERO };
        let mut present = BTreeSet::new();
        for member in members.take(MAX_HIVE_MEMBERS) {
            present.insert(member.node);
            let count = self.counts.entry(member.node).or_insert_with(|| {
                self.changed = true;
                Count {
                    unheard: Duration::ZERO,
                    generation: member.generation,
                    sequence: member.sequence,
                }
            });
            let newer = (member.generation, member.sequence) > (count.generation, count.sequence);
            if newer {
                count.generation = member.generation;
                count.sequence = member.sequence;
                self.changed = true;
            }
            if member.connected || (newer && member.fresh) {
                if count.unheard >= Duration::from_secs(1) {
                    self.heard_again = true;
                    self.changed = true;
                }
                count.unheard = Duration::ZERO;
            } else if !member.blocked && !step.is_zero() {
                count.unheard = count.unheard.saturating_add(step);
                self.changed = true;
            }
        }
        let before = self.counts.len();
        self.counts.retain(|node, _count| present.contains(node));
        self.changed |= self.counts.len() != before;
    }

    fn save_due(&mut self, now: Instant) -> bool {
        if self.is_writing() {
            return false;
        }
        if self.writer.failed.swap(false, Ordering::AcqRel) {
            self.changed = true;
            self.heard_again |= self.wrote_heard_again;
        }
        let wait = if self.heard_again { PROMPT_SAVE } else { SAVE_INTERVAL };
        self.changed
            && self
                .saved_at
                .is_none_or(|saved| now.saturating_duration_since(saved) >= wait)
    }

    fn is_writing(&self) -> bool {
        self.writing.as_ref().is_some_and(|write| !write.is_finished())
    }

    /// Saves the counts beside the loop. A failed save is retried at the next
    /// interval; only local status commands read the file.
    fn save(&mut self, now: Instant) {
        self.saved_at = Some(now);
        self.changed = false;
        self.wrote_heard_again = std::mem::take(&mut self.heard_again);
        let Some(state_directory) = self.state_directory.clone() else {
            return;
        };
        self.writes = self.writes.saturating_add(1);
        let (writer, ledger, number) = (Arc::clone(&self.writer), self.ledger(), self.writes);
        self.writing = Some(tokio::task::spawn_blocking(move || {
            writer.write(&state_directory, &ledger, number);
        }));
    }

    pub(super) fn ledger(&self) -> Ledger {
        Ledger {
            members: self
                .counts
                .iter()
                .map(|(node, count)| {
                    let unheard = Unheard {
                        seconds: count.unheard.as_secs(),
                        generation: count.generation,
                        sequence: count.sequence,
                    };
                    (*node, unheard)
                })
                .collect(),
        }
    }
}

/// Whether any of these addresses is one another computer could reach over a
/// network: not loopback, and not link-local, which an interface gives itself.
fn has_network(networks: &[InterfaceNetwork]) -> bool {
    networks.iter().any(|network| match network.address().to_canonical() {
        IpAddr::V4(address) => !address.is_loopback() && !address.is_link_local(),
        IpAddr::V6(address) => !address.is_loopback() && !address.is_unicast_link_local(),
    })
}

/// The service saves what it counted when it stops, however it stops, after
/// any write still in progress.
impl Drop for UnheardWatch {
    fn drop(&mut self) {
        if (self.changed || self.is_writing() || self.writer.failed.load(Ordering::Acquire))
            && let Some(state_directory) = &self.state_directory
        {
            self.writer
                .write(state_directory, &self.ledger(), self.writes.saturating_add(1));
        }
    }
}

#[cfg(test)]
mod tests;
