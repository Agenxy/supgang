//! Bounds what one peer can put into the tunnel record.
//!
//! Each peer has a small budget of individually recorded events per
//! direction. Beyond it, and for every refusal already recorded in the current
//! interval, like events are counted together and written as one line per
//! interval. However hard a peer tries, it adds a fixed number of lines a day,
//! so it cannot push older evidence out by flooding.

use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

use super::record::{Direction, Entry, Event, Outcome, Scope};
use crate::{ids::NodeId, record::ServiceName, state::MAX_HIVE_MEMBERS};

/// Individually recorded events a quiet peer may use at once.
pub(super) const EVENT_BURST: u32 = 64;
/// How often one more individually recorded event is allowed.
pub(super) const EVENT_REFILL: Duration = Duration::from_mins(2);
/// How often counted events are written.
pub(super) const REPEAT_INTERVAL: Duration = Duration::from_mins(15);
/// Different service names counted separately per peer and direction; events
/// naming any other service are counted together without a name.
pub(super) const MAX_NAMED_COUNTS: usize = 8;
/// Entries waiting for the writer; more are dropped and counted.
pub(super) const MAX_QUEUED: usize = 1024;
/// Peers tracked at once, in both directions.
const MAX_TRACKED: usize = 2 * MAX_HIVE_MEMBERS;

/// What makes two events alike.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Kind {
    service: Option<ServiceName>,
    scope: Scope,
    outcome: Outcome,
}

struct Counted {
    count: u64,
    first_at: u64,
    last_at: u64,
    longest: Option<u64>,
    due: Instant,
}

struct PeerIntake {
    allowance: u32,
    refilled: Instant,
    counts: BTreeMap<Kind, Counted>,
}

impl PeerIntake {
    const fn new(now: Instant) -> Self {
        Self {
            allowance: EVENT_BURST,
            refilled: now,
            counts: BTreeMap::new(),
        }
    }

    fn refill(&mut self, now: Instant) {
        while self.allowance < EVENT_BURST && now.saturating_duration_since(self.refilled) >= EVENT_REFILL {
            self.allowance += 1;
            self.refilled += EVENT_REFILL;
        }
        if self.allowance >= EVENT_BURST {
            self.refilled = now;
        }
    }

    fn spend(&mut self, now: Instant) -> bool {
        self.refill(now);
        let spent = self.allowance > 0;
        self.allowance = self.allowance.saturating_sub(1);
        spent
    }

    /// Bounds the distinct names a peer can make this computer remember.
    fn bounded(&self, mut kind: Kind) -> Kind {
        let named = self.counts.keys().filter(|known| known.service.is_some()).count();
        if named >= MAX_NAMED_COUNTS && !self.counts.contains_key(&kind) {
            kind.service = None;
        }
        kind
    }

    fn count(&mut self, kind: Kind, (now, at): (Instant, u64), happened: u64, longest: Option<u64>) {
        let counted = self.counts.entry(kind).or_insert(Counted {
            count: 0,
            first_at: at,
            last_at: at,
            longest: None,
            due: now + REPEAT_INTERVAL,
        });
        if counted.count == 0 {
            counted.first_at = at;
            counted.longest = None;
        }
        counted.count = counted.count.saturating_add(happened);
        counted.last_at = at;
        counted.longest = counted.longest.max(longest);
    }
}

/// One event about a peer.
pub(super) struct Occurrence {
    pub(super) peer: NodeId,
    pub(super) direction: Direction,
    pub(super) scope: Scope,
    pub(super) service: Option<ServiceName>,
}

impl Occurrence {
    fn kind(&self, outcome: Outcome) -> Kind {
        Kind {
            service: self.service.clone(),
            scope: self.scope,
            outcome,
        }
    }

    fn entry(&self, at: u64, event: Event, outcome: Outcome) -> Entry {
        Entry {
            scope: Some(self.scope),
            direction: Some(self.direction),
            peer: Some(self.peer),
            service: self.service.clone(),
            outcome: Some(outcome),
            ..Entry::note(at, event, None)
        }
    }
}

/// Entries waiting to be written, and the counts that are not due yet.
#[derive(Default)]
pub(super) struct Intake {
    peers: BTreeMap<(NodeId, Direction), PeerIntake>,
    queue: VecDeque<Entry>,
    /// Events lost since the writer last recorded a loss.
    lost: u64,
    next_tunnel: u64,
}

impl Intake {
    fn push(&mut self, entry: Entry) {
        if self.queue.len() < MAX_QUEUED {
            self.queue.push_back(entry);
        } else {
            self.lost = self.lost.saturating_add(entry.count.unwrap_or(1));
        }
    }

    fn peer(&mut self, key: (NodeId, Direction), now: Instant) -> Option<&mut PeerIntake> {
        if self.peers.len() >= MAX_TRACKED && !self.peers.contains_key(&key) {
            self.lost = self.lost.saturating_add(1);
            return None;
        }
        Some(self.peers.entry(key).or_insert_with(|| PeerIntake::new(now)))
    }

    /// Records or counts a refusal. The first of each kind in an interval is
    /// recorded at once, within the peer's budget.
    pub(super) fn refused(&mut self, clock: (Instant, u64), what: &Occurrence, outcome: Outcome) {
        let Some(peer) = self.peer((what.peer, what.direction), clock.0) else {
            return;
        };
        let kind = peer.bounded(what.kind(outcome));
        if peer.counts.contains_key(&kind) || !peer.spend(clock.0) {
            peer.count(kind, clock, 1, None);
            return;
        }
        // The interval starts with the recorded event, and counts the rest.
        peer.count(kind, clock, 0, None);
        self.push(what.entry(clock.1, Event::Refused, outcome));
    }

    /// Records or counts an opened tunnel; returns its number if recorded.
    pub(super) fn opened(&mut self, clock: (Instant, u64), what: &Occurrence) -> Option<u64> {
        let peer = self.peer((what.peer, what.direction), clock.0)?;
        if !peer.spend(clock.0) {
            let kind = peer.bounded(what.kind(Outcome::Opened));
            peer.count(kind, clock, 1, None);
            return None;
        }
        self.next_tunnel = self.next_tunnel.wrapping_add(1);
        let tunnel = self.next_tunnel;
        let mut entry = what.entry(clock.1, Event::Opened, Outcome::Opened);
        entry.tunnel = Some(tunnel);
        self.push(entry);
        Some(tunnel)
    }

    /// Records the close of a recorded tunnel, or counts that of a counted one.
    pub(super) fn closed(
        &mut self,
        clock: (Instant, u64),
        (what, outcome): (&Occurrence, Outcome),
        tunnel: Option<u64>,
        duration_seconds: u64,
    ) {
        if tunnel.is_some() {
            let mut entry = what.entry(clock.1, Event::Closed, outcome);
            entry.tunnel = tunnel;
            entry.duration_seconds = Some(duration_seconds);
            self.push(entry);
            return;
        }
        if let Some(peer) = self.peer((what.peer, what.direction), clock.0) {
            let kind = peer.bounded(what.kind(outcome));
            peer.count(kind, clock, 1, Some(duration_seconds));
        }
    }

    /// Queues every count that is due, or all of them when `all` is set, and
    /// forgets peers that used nothing of their budget lately.
    pub(super) fn collect_counts(&mut self, now: Instant, all: bool) {
        let mut due = Vec::new();
        for ((node, direction), peer) in &mut self.peers {
            peer.refill(now);
            peer.counts.retain(|kind, counted| {
                if !all && now < counted.due {
                    return true;
                }
                if counted.count == 0 {
                    return false;
                }
                due.push(Entry {
                    scope: Some(kind.scope),
                    direction: Some(*direction),
                    peer: Some(*node),
                    service: kind.service.clone(),
                    outcome: Some(kind.outcome),
                    duration_seconds: counted.longest,
                    first_at: Some(counted.first_at),
                    ..Entry::note(counted.last_at, Event::Repeated, Some(counted.count))
                });
                counted.count = 0;
                counted.due = now + REPEAT_INTERVAL;
                true
            });
        }
        for entry in due {
            self.push(entry);
        }
        self.peers
            .retain(|_, peer| !peer.counts.is_empty() || peer.allowance < EVENT_BURST);
    }

    /// When the next count is due.
    pub(super) fn next_due(&self) -> Option<Instant> {
        self.peers
            .values()
            .flat_map(|peer| peer.counts.values().map(|counted| counted.due))
            .min()
    }

    pub(super) fn has_queued(&self) -> bool {
        !self.queue.is_empty() || self.lost > 0
    }

    /// Takes what is queued, with a line saying how much was lost, if any was.
    pub(super) fn take(&mut self, at: u64) -> (Vec<Entry>, u64) {
        let mut batch = Vec::from(std::mem::take(&mut self.queue));
        let lost = std::mem::take(&mut self.lost);
        if lost > 0 {
            batch.push(Entry::note(at, Event::Lost, Some(lost)));
        }
        (batch, lost)
    }

    /// Puts back a batch that could not be written, ahead of newer entries.
    pub(super) fn restore(&mut self, batch: Vec<Entry>, lost: u64) {
        self.lost = self.lost.saturating_add(lost);
        let newer = std::mem::replace(
            &mut self.queue,
            batch.into_iter().filter(|entry| entry.event != Event::Lost).collect(),
        );
        for entry in newer {
            self.push(entry);
        }
    }

    pub(super) const fn lost(&self) -> u64 {
        self.lost
    }
}

#[cfg(test)]
mod tests;
