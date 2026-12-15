//! At most one bounded old tunnel-bearing connection per peer during handover,
//! and the superseded connections awaiting the snapshot that replaces them.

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

/// Superseded connections held for publication at once; beyond this a
/// superseded connection is closed immediately, as before publication existed.
const MAX_SUPERSEDED: usize = MAX_ANCHOR_PEERS;

#[derive(Default)]
pub(super) struct DrainingConnections {
    slots: BTreeMap<NodeId, Drain>,
    superseded: Vec<(NodeId, ActiveConnection, &'static [u8])>,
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
        if self.superseded.len() >= MAX_SUPERSEDED {
            connection.invalidate(reason);
            return;
        }
        self.superseded.push((peer, connection, reason));
    }

    /// Closes every superseded connection. Call only after publishing a
    /// snapshot that no longer lists them.
    pub(super) fn close_superseded(&mut self) {
        for (_peer, connection, reason) in self.superseded.drain(..) {
            connection.invalidate(reason);
        }
    }

    pub(super) fn reap(&mut self, revocations: &SignedRevocationList, now: Instant) {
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
        self.superseded.retain(|(peer, connection, _reason)| {
            if revocations.contains(peer) {
                connection.invalidate(b"peer revoked");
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
        if self.slots.is_empty() {
            wait
        } else {
            wait.min(REAP_INTERVAL)
        }
    }
}
