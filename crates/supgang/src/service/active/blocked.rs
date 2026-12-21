//! Ending the session of a member the owner blocked on this computer.

use super::ActiveConnection;
use crate::ids::NodeId;

impl ActiveConnection {
    /// Ends the session at once. This computer's own history names the block;
    /// the member is told only that its authorization ended, as for any other
    /// lapse.
    pub(in crate::service) fn end_blocked(&self) {
        let _first = self.retired.set(b"member blocked on this computer");
        self.authorization.invalidate();
        self.connection.close(3_u8.into(), b"peer authorization ended");
    }

    /// The member relaying this session, when it runs through one.
    pub(in crate::service) const fn relay(&self) -> Option<NodeId> {
        self.relay
    }
}
