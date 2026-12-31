//! At most one bounded old tunnel-bearing connection per peer during handover,
//! and the superseded connections awaiting the snapshot that replaces them and
//! the peer's own switch to their successor.

use std::{collections::BTreeMap, time::Duration};

use tokio::time::Instant;

use super::{MAX_ANCHOR_PEERS, active::ActiveConnection, silence::SilenceWatch};
use crate::{ids::NodeId, revocation::SignedRevocationList};

const DRAIN_LIMIT: Duration = Duration::from_mins(10);
const REAP_INTERVAL: Duration = Duration::from_secs(1);

struct Drain {
    connection: ActiveConnection,
    started: Instant,
}

/// Superseded connections held at once; beyond this a superseded connection
/// is closed immediately, as before publication existed.
const MAX_SUPERSEDED: usize = MAX_ANCHOR_PEERS;
/// Longest a replaced connection waits for the peer to switch: the most the
/// peer can still spend completing the successor's handshake and session
/// exchange before it either admits that connection or abandons it.
const HANDOVER_LIMIT: Duration = Duration::from_secs(super::CONNECT_TIMEOUT_SECONDS + super::SESSION_TIMEOUT_SECONDS);

/// How long a replaced connection stays open once the peer was seen using its
/// successor. The first exchange there can still be the peer proving the
/// successor (`replacement_proof`), just before it registers it and publishes
/// that; closing at once made the peer report a disconnection in between.
pub(super) const SWITCH_GRACE: Duration = Duration::from_secs(2);

struct Superseded {
    peer: NodeId,
    connection: ActiveConnection,
    reason: &'static [u8],
    /// The successor's stable ID, which the peer must be seen using before
    /// this connection closes.
    awaiting: usize,
    /// Whether a snapshot no longer listing this connection was published.
    published: bool,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct DrainingConnections {
    slots: BTreeMap<NodeId, Drain>,
    superseded: Vec<Superseded>,
    /// Notices a peer that vanished while its tunnels were still draining.
    /// Without it they would hang until QUIC's much longer idle timeout.
    silence: SilenceWatch,
}

impl DrainingConnections {
    pub(super) fn contains(&self, peer: NodeId) -> bool {
        self.slots.contains_key(&peer)
    }

    /// Retires `connection`, which the loop just replaced with `successor`.
    /// Its tunnels drain; without any it is held like a replaced fallback,
    /// since the peer may not have switched yet and may still open tunnels
    /// on it.
    pub(super) fn begin(&mut self, peer: NodeId, connection: ActiveConnection, successor: usize, now: Instant) {
        if connection.close_reason().is_some() {
            // Its tunnels ended with it; an older drain may still be alive.
            return;
        }
        if !connection.has_tunnels() {
            self.supersede_until_switch(peer, connection, b"superseded path has no tunnels", successor, now);
            return;
        }
        if let Some(previous) = self.slots.remove(&peer) {
            previous.connection.invalidate(b"newer tunnel drain replaced old drain");
        }
        self.drain(peer, connection, now);
    }

    /// Moves a connection with tunnels into the peer's drain slot. The caller
    /// has made sure the slot is free.
    fn drain(&mut self, peer: NodeId, connection: ActiveConnection, now: Instant) {
        connection.begin_draining();
        if self.slots.len() >= MAX_ANCHOR_PEERS
            && let Some(oldest) = self
                .slots
                .iter()
                .min_by_key(|(_, drain)| drain.started)
                .map(|(peer, _)| *peer)
            && let Some(evicted) = self.slots.remove(&oldest)
        {
            evicted.connection.invalidate(b"tunnel drain capacity reached");
        }
        self.slots.insert(
            peer,
            Drain {
                connection,
                started: now,
            },
        );
    }

    /// Holds a fallback connection that the preferred connection `successor`
    /// replaced here, until the peer is seen using `successor` (see
    /// [`Self::successor_in_use`]) or [`HANDOVER_LIMIT`] passes.
    ///
    /// Both ends dial at startup and both replace the fallback once they admit
    /// the preferred connection, but not at the same moment. Closing it as soon
    /// as this end switches ends the peer's only registered connection before
    /// the peer has admitted the preferred one: its owner briefly sees no
    /// connection, and a path lost in that window leaves it with none. The
    /// fallback is out of the active set meanwhile, so nothing new uses it here,
    /// but the peer may still open tunnels on it until it switches.
    pub(super) fn supersede_fallback(
        &mut self,
        peer: NodeId,
        connection: ActiveConnection,
        successor: usize,
        now: Instant,
    ) {
        self.supersede_until_switch(
            peer,
            connection,
            b"preferred connection replaced fallback",
            successor,
            now,
        );
    }

    /// Holds a connection replaced by `successor` until a snapshot without it
    /// is published and the peer is seen using `successor`, or until
    /// [`HANDOVER_LIMIT`] passes. Closing it before publication would make the
    /// published snapshot, which still lists it, report the peer disconnected;
    /// closing it before the peer switches would do the same on the peer.
    fn supersede_until_switch(
        &mut self,
        peer: NodeId,
        connection: ActiveConnection,
        reason: &'static [u8],
        successor: usize,
        now: Instant,
    ) {
        // One handover per peer: a newer one ends the older, whose tunnels
        // still drain if the slot is free.
        self.release_where(now, |held| held.peer == peer);
        self.hold(peer, connection, reason, successor, now);
    }

    /// Ends a held connection. A tunnel the peer opened on it before it
    /// switched moves to the drain slot and completes, bounded like any
    /// other drain, unless the peer already has one.
    fn release(&mut self, held: Superseded, now: Instant) {
        if held.connection.has_tunnels() && !self.slots.contains_key(&held.peer) {
            self.drain(held.peer, held.connection, now);
        } else {
            held.connection.invalidate(held.reason);
        }
    }

    /// Removes and ends every held connection `done` selects.
    fn release_where(&mut self, now: Instant, mut done: impl FnMut(&mut Superseded) -> bool) {
        let mut index = 0;
        while let Some(held) = self.superseded.get_mut(index) {
            if done(held) {
                let held = self.superseded.swap_remove(index);
                self.release(held, now);
            } else {
                index += 1;
            }
        }
    }

    fn hold(
        &mut self,
        peer: NodeId,
        connection: ActiveConnection,
        reason: &'static [u8],
        awaiting: usize,
        now: Instant,
    ) {
        if self.superseded.len() >= MAX_SUPERSEDED {
            connection.invalidate(reason);
            return;
        }
        self.superseded.push(Superseded {
            peer,
            connection,
            reason,
            awaiting,
            published: false,
            deadline: now + HANDOVER_LIMIT,
        });
    }

    /// Records that a snapshot no longer listing the superseded connections
    /// was published, and closes each one that no longer needs to stay open.
    /// Call only after publishing.
    pub(super) fn close_superseded(&mut self) {
        let now = Instant::now();
        self.release_where(now, |held| {
            held.published = true;
            now >= held.deadline
        });
    }

    /// The peer sent on its connection `connection_id`, which it does only
    /// when it has admitted that connection or is about to: a connection this
    /// end replaced with it ends [`SWITCH_GRACE`] later.
    pub(super) fn successor_in_use(&mut self, peer: NodeId, connection_id: usize) {
        let soon = Instant::now() + SWITCH_GRACE;
        for held in &mut self.superseded {
            if held.peer == peer && held.awaiting == connection_id {
                held.deadline = held.deadline.min(soon);
            }
        }
    }

    pub(super) fn reap(&mut self, revocations: &SignedRevocationList, now: Instant) {
        self.release_where(now, |held| held.published && now >= held.deadline);
        for (peer, id, reason) in self.silence.take_gone() {
            if self
                .slots
                .get(&peer)
                .is_some_and(|drain| drain.connection.stable_id() == id)
                && let Some(drain) = self.slots.remove(&peer)
            {
                drain.connection.invalidate(reason);
            }
        }
        self.silence
            .observe(self.slots.iter().map(|(peer, drain)| (peer, &drain.connection)));
        self.slots.retain(|peer, drain| {
            let reason = if revocations.contains(peer) {
                Some(b"peer revoked".as_slice())
            } else if !drain.connection.has_tunnels() {
                Some(b"last tunnel drained".as_slice())
            } else if now.saturating_duration_since(drain.started) >= {
                #[cfg(test)]
                {
                    super::test_controls::drain_limit(DRAIN_LIMIT)
                }
                #[cfg(not(test))]
                {
                    DRAIN_LIMIT
                }
            } {
                Some(b"tunnel drain deadline".as_slice())
            } else if drain.connection.close_reason().is_some() {
                Some(b"draining connection closed".as_slice())
            } else {
                None
            };
            if let Some(reason) = reason {
                drain.connection.invalidate(reason);
                false
            } else {
                true
            }
        });
    }

    pub(super) fn invalidate_revoked(&mut self, revocations: &SignedRevocationList) {
        self.superseded.retain(|held| {
            if revocations.contains(&held.peer) {
                held.connection.invalidate(b"peer revoked");
                false
            } else {
                true
            }
        });
        self.slots.retain(|peer, drain| {
            if revocations.contains(peer) {
                drain.connection.invalidate(b"peer revoked");
                false
            } else {
                true
            }
        });
    }

    /// Ends every connection still held for a member the owner just blocked.
    pub(super) fn end_blocked(&mut self, peer: NodeId) {
        self.superseded.retain(|held| {
            let blocked = held.peer == peer;
            if blocked {
                held.connection.end_blocked();
            }
            !blocked
        });
        if let Some(drain) = self.slots.remove(&peer) {
            drain.connection.end_blocked();
        }
    }

    pub(super) fn bound_wait(&self, wait: Duration) -> Duration {
        if self.slots.is_empty() && self.superseded.is_empty() {
            wait
        } else {
            wait.min(REAP_INTERVAL)
        }
    }
}
