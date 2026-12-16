//! At most one bounded old tunnel-bearing connection per peer during handover,
//! and the superseded connections awaiting the snapshot that replaces them or,
//! for a replaced fallback, the peer's own switch to the preferred connection.

use std::{collections::BTreeMap, time::Duration};

use tokio::time::Instant;

use super::{MAX_ANCHOR_PEERS, active::ActiveConnection};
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
/// Longest a replaced fallback waits for the peer to switch: the most the peer
/// can still spend completing the preferred connection's handshake and session
/// exchange before it either admits that connection or abandons it.
const FALLBACK_HANDOVER_LIMIT: Duration =
    Duration::from_secs(super::CONNECT_TIMEOUT_SECONDS + super::SESSION_TIMEOUT_SECONDS);

struct Superseded {
    peer: NodeId,
    connection: ActiveConnection,
    reason: &'static [u8],
    /// For a replaced fallback: the preferred connection's stable ID, which
    /// the peer must be seen using before the fallback closes.
    awaiting: Option<usize>,
    /// Whether a snapshot no longer listing this connection was published.
    published: bool,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct DrainingConnections {
    slots: BTreeMap<NodeId, Drain>,
    superseded: Vec<Superseded>,
}

impl DrainingConnections {
    pub(super) fn contains(&self, peer: NodeId) -> bool {
        self.slots.contains_key(&peer)
    }

    pub(super) fn begin(&mut self, peer: NodeId, connection: ActiveConnection, now: Instant) {
        connection.begin_draining();
        if let Some(previous) = self.slots.remove(&peer) {
            previous.connection.invalidate(b"newer tunnel drain replaced old drain");
        }
        if !connection.has_tunnels() {
            self.supersede(peer, connection, b"superseded path has no tunnels");
            return;
        }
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

    /// Holds a connection the loop has just replaced in its active set until
    /// [`Self::close_superseded`] runs after the next snapshot is published.
    ///
    /// Closing it at once would make the published snapshot, which still
    /// lists it, report the peer disconnected while its successor is not yet
    /// published: a read in that window sees neither connection. The loop
    /// publishes before it next awaits, so the connection stays open only for
    /// the rest of the current turn.
    pub(super) fn supersede(&mut self, peer: NodeId, connection: ActiveConnection, reason: &'static [u8]) {
        self.hold(peer, connection, reason, None, Instant::now());
    }

    /// Holds a fallback connection that the preferred connection `successor`
    /// replaced here, until the peer is seen using `successor` (see
    /// [`Self::successor_in_use`]) or [`FALLBACK_HANDOVER_LIMIT`] passes.
    ///
    /// Both ends dial at startup and both replace the fallback once they admit
    /// the preferred connection, but not at the same moment. Closing it as soon
    /// as this end switches ends the peer's only registered connection before
    /// the peer has admitted the preferred one: its owner briefly sees no
    /// connection, and a path lost in that window leaves it with none. The
    /// fallback is out of the active set meanwhile, so nothing new uses it here.
    pub(super) fn supersede_fallback(
        &mut self,
        peer: NodeId,
        connection: ActiveConnection,
        successor: usize,
        now: Instant,
    ) {
        // One handover per peer: a newer one replaces the older outright.
        self.superseded.retain(|held| {
            let older = held.peer == peer && held.awaiting.is_some();
            if older {
                held.connection.invalidate(held.reason);
            }
            !older
        });
        self.hold(
            peer,
            connection,
            b"preferred connection replaced fallback",
            Some(successor),
            now,
        );
    }

    fn hold(
        &mut self,
        peer: NodeId,
        connection: ActiveConnection,
        reason: &'static [u8],
        awaiting: Option<usize>,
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
            deadline: now + FALLBACK_HANDOVER_LIMIT,
        });
    }

    /// Records that a snapshot no longer listing the superseded connections
    /// was published, and closes each one that no longer needs to stay open.
    /// Call only after publishing.
    pub(super) fn close_superseded(&mut self) {
        let now = Instant::now();
        self.superseded.retain_mut(|held| {
            held.published = true;
            let done = held.awaiting.is_none() || now >= held.deadline;
            if done {
                held.connection.invalidate(held.reason);
            }
            !done
        });
    }

    /// The peer sent on its connection `connection_id`, which its actor does
    /// only once it has admitted that connection: a fallback this end replaced
    /// with it is no longer the peer's connection and closes, once published.
    pub(super) fn successor_in_use(&mut self, peer: NodeId, connection_id: usize) {
        self.superseded.retain(|held| {
            let done = held.published && held.peer == peer && held.awaiting == Some(connection_id);
            if done {
                held.connection.invalidate(held.reason);
            }
            !done
        });
    }

    pub(super) fn reap(&mut self, revocations: &SignedRevocationList, now: Instant) {
        self.superseded.retain(|held| {
            let done = held.published && now >= held.deadline;
            if done {
                held.connection.invalidate(held.reason);
            }
            !done
        });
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

    /// Ends every tunnel drain. Superseded connections are already ending:
    /// they close after the next publication, with their own reason.
    pub(super) fn invalidate_all(&mut self, reason: &'static [u8]) {
        for drain in self.slots.values() {
            drain.connection.invalidate(reason);
        }
        self.slots.clear();
    }

    pub(super) fn bound_wait(&self, wait: Duration) -> Duration {
        if self.slots.is_empty() && self.superseded.is_empty() {
            wait
        } else {
            wait.min(REAP_INTERVAL)
        }
    }
}
