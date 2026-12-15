//! Detached read-only copies for answering local queries off the state owner.

use super::PeerDirectory;

impl PeerDirectory {
    /// Counter that advances on every mutating call; equal values mean an
    /// earlier [`Self::read_only_view`] still holds the same peer state.
    #[must_use]
    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }

    /// Copies the verified in-memory state without any journal, so the copy
    /// can answer reads on another thread and can never persist anything.
    #[must_use]
    pub(crate) fn read_only_view(&self) -> Self {
        Self {
            root_key: self.root_key,
            local_node: self.local_node,
            entries: self.entries.clone(),
            revocations: self.revocations.clone(),
            reachability: self.reachability.clone(),
            routes: self.routes.read_only_copy(),
            history_address_limit: self.history_address_limit,
            journal: None,
            revision: self.revision,
        }
    }
}
