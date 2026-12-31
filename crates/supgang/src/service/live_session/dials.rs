//! The direct dials this computer has in flight, so it never dials one peer
//! twice at once.
//!
//! A peer admits only one or two handshakes per source address in each
//! admission window (see [`crate::service::admission`]). Two overlapping
//! dials to one peer, say a prompt redial and the round robin's turn, spend
//! that allowance on a duplicate session, and the peer then refuses a later
//! dial that matters, such as the on-link path when a roaming computer comes
//! home, until the window ends.

use std::collections::BTreeSet;

use crate::ids::NodeId;

#[derive(Debug, Default)]
pub(in crate::service) struct OutboundDials {
    /// Whether the round robin's one dial per retry boundary is in flight.
    round: bool,
    /// Peers with a direct dial in flight. Bounded by the pending outbound
    /// session pool, since each entry belongs to one pending task.
    peers: BTreeSet<NodeId>,
}

impl OutboundDials {
    pub(in crate::service) const fn round_in_flight(&self) -> bool {
        self.round
    }

    pub(super) fn dialing(&self, peer: &NodeId) -> bool {
        self.peers.contains(peer)
    }

    pub(super) fn start(&mut self, peer: NodeId, claims_round: bool) {
        self.peers.insert(peer);
        self.round |= claims_round;
    }

    pub(super) fn finish(&mut self, peer: Option<NodeId>, claimed_round: bool) {
        if let Some(peer) = peer {
            self.peers.remove(&peer);
        }
        if claimed_round {
            self.round = false;
        }
    }

    /// Forgets every dial after their tasks were cancelled.
    pub(super) fn clear(&mut self) {
        self.peers.clear();
        self.round = false;
    }
}

#[cfg(test)]
mod tests {
    use super::OutboundDials;
    use crate::ids::NodeId;

    #[test]
    fn a_peer_is_dialling_until_its_dial_finishes() {
        let mut dials = OutboundDials::default();
        let peer = NodeId::from_bytes([3; 32]);
        dials.start(peer, true);
        assert!(dials.dialing(&peer) && dials.round_in_flight());
        dials.finish(Some(peer), true);
        assert!(!dials.dialing(&peer) && !dials.round_in_flight());
        dials.start(peer, false);
        dials.clear();
        assert!(!dials.dialing(&peer));
    }
}
