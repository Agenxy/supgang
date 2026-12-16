//! Prompt first dials for peers that become known or authorized while the
//! service runs (issue #85).
//!
//! Recovery dials one remembered peer per shared retry boundary, round robin.
//! A peer imported, admitted or learned by gossip while the service runs is
//! owed a dial at the next boundary instead of waiting its turn behind every
//! unreachable remembered peer. Directory changes and root operations notify
//! this scheduler; the owed set is bounded by the hive's member ceiling, and a
//! peer leaves it once dialled or connected.

use std::collections::{BTreeMap, BTreeSet};

use crate::{ids::NodeId, peer_directory::PeerDirectory, state::MAX_HIVE_MEMBERS};

pub(super) struct FreshPeers {
    /// Peers the directory held at the last observed revision.
    known: BTreeSet<NodeId>,
    revision: u64,
    /// Peers owed a prompt dial, oldest notification first by identity order.
    owed: BTreeSet<NodeId>,
}

impl FreshPeers {
    pub(super) fn new(directory: &PeerDirectory) -> Self {
        Self {
            known: directory.entries().keys().copied().collect(),
            revision: directory.revision(),
            owed: BTreeSet::new(),
        }
    }

    /// Owes a dial to `peer`; a full set keeps its earlier notifications.
    pub(super) fn notify(&mut self, peer: NodeId) {
        if self.owed.len() < MAX_HIVE_MEMBERS {
            self.owed.insert(peer);
        }
    }

    /// Notes every peer the directory gained since the last observation.
    pub(super) fn observe<T>(&mut self, directory: &PeerDirectory, active: &BTreeMap<NodeId, T>) {
        self.owed.retain(|peer| !active.contains_key(peer));
        if directory.revision() == self.revision {
            return;
        }
        self.revision = directory.revision();
        let current = directory.entries().keys().copied().collect::<BTreeSet<_>>();
        let known = std::mem::replace(&mut self.known, current);
        let gained = self
            .known
            .difference(&known)
            .filter(|peer| !active.contains_key(peer))
            .copied()
            .collect::<Vec<_>>();
        for peer in gained {
            self.notify(peer);
        }
    }

    /// Takes the first owed peer among those eligible for a dial now.
    pub(super) fn take<T>(&mut self, eligible: &BTreeMap<NodeId, T>) -> Option<NodeId> {
        let peer = self.owed.iter().copied().find(|peer| eligible.contains_key(peer))?;
        self.owed.remove(&peer);
        Some(peer)
    }

    #[cfg(test)]
    pub(super) fn is_owed(&self, peer: &NodeId) -> bool {
        self.owed.contains(peer)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::FreshPeers;
    use crate::ids::NodeId;

    fn empty() -> FreshPeers {
        FreshPeers {
            known: std::collections::BTreeSet::new(),
            revision: 0,
            owed: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn an_owed_peer_is_preferred_once_and_only_while_eligible() {
        let mut fresh = empty();
        let new = NodeId::from_bytes([7; 32]);
        let other = NodeId::from_bytes([1; 32]);
        fresh.notify(new);
        let mut eligible = BTreeMap::from([(other, 0_u8)]);
        assert_eq!(fresh.take(&eligible), None);
        assert!(fresh.is_owed(&new));
        eligible.insert(new, 1);
        assert_eq!(fresh.take(&eligible), Some(new));
        assert_eq!(fresh.take(&eligible), None);
    }

    #[test]
    fn the_owed_set_is_bounded_by_the_hive_ceiling() {
        let mut fresh = empty();
        for index in 0..=u16::try_from(crate::state::MAX_HIVE_MEMBERS).unwrap_or(u16::MAX) {
            let mut bytes = [0_u8; 32];
            let [high, low] = index.to_be_bytes();
            bytes[0] = high;
            bytes[1] = low;
            fresh.notify(NodeId::from_bytes(bytes));
        }
        assert_eq!(fresh.owed.len(), crate::state::MAX_HIVE_MEMBERS);
    }

    #[test]
    fn a_connected_peer_is_no_longer_owed() -> Result<(), Box<dyn std::error::Error>> {
        let mut fresh = empty();
        let peer = NodeId::from_bytes([3; 32]);
        fresh.notify(peer);
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        let state = crate::state::initialize(&path)?;
        let directory = crate::peer_directory::PeerDirectory::open(
            &path,
            state.identity().root_verifying_key,
            state.identity().device.node_id(),
            state.revocations(),
        )?;
        fresh.observe(&directory, &BTreeMap::from([(peer, 0_u8)]));
        assert!(!fresh.is_owed(&peer));
        Ok(())
    }
}
