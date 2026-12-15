//! Root-signed gang names in authoritative state.

use super::{
    LocalState, StateError,
    event::{StateEvent, encode_event},
};
use crate::gang_name::{GangNameMap, GangNameUpdate, SignedGangNameMap};

impl LocalState {
    /// Returns the latest verified root-signed gang-name map, if the owner
    /// has ever assigned a gang name.
    #[must_use]
    pub const fn gang_names(&self) -> Option<&SignedGangNameMap> {
        self.gang_names.as_ref()
    }

    /// Root-signs one owner change to the gang-name map and persists it.
    ///
    /// Returns the current map and whether this call changed it. Repeating a
    /// change already in effect is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects binding a name to a non-member or revoked member, the
    /// conflicts [`GangNameMap::next`] refuses, unavailable root authority, and
    /// persistence or signing failures.
    pub fn update_gang_names(
        &mut self,
        update: &GangNameUpdate,
        issued_at: u64,
    ) -> Result<(Option<SignedGangNameMap>, bool), StateError> {
        if let GangNameUpdate::Set { node_id, .. } = update {
            if self.revocations.contains(node_id) {
                return Err(StateError::RevokedMember);
            }
            if !self.memberships.contains_key(node_id) {
                return Err(StateError::GangNameNonMember);
            }
        }
        let root = self.identity.root.as_ref().ok_or(StateError::AdmissionUnavailable)?;
        let current = self.gang_names.as_ref().map(|signed| &signed.map);
        let Some(next) = GangNameMap::next(current, self.identity.hive_id, update, issued_at)? else {
            return Ok((self.gang_names.clone(), false));
        };
        let signed = SignedGangNameMap::sign(next, root)?;
        self.persist_gang_names(signed.clone())?;
        Ok((Some(signed), true))
    }

    /// Verifies and persists a newer root-signed gang-name map learned from an
    /// authenticated peer.
    ///
    /// # Errors
    ///
    /// Rejects invalid signatures, same-serial equivocation, issue-time
    /// rollback, or persistence failure. An older serial is ignored.
    pub fn merge_gang_names(&mut self, incoming: SignedGangNameMap) -> Result<bool, StateError> {
        incoming.verify(&self.identity.root_verifying_key)?;
        if let Some(current) = &self.gang_names {
            match incoming.map.serial.cmp(&current.map.serial) {
                core::cmp::Ordering::Less => return Ok(false),
                core::cmp::Ordering::Equal => {
                    if &incoming == current {
                        return Ok(false);
                    }
                    return Err(StateError::GangNameEquivocation);
                }
                core::cmp::Ordering::Greater => {}
            }
            if incoming.map.issued_at < current.map.issued_at {
                return Err(StateError::GangNameRollback);
            }
        }
        self.persist_gang_names(incoming)?;
        Ok(true)
    }

    fn persist_gang_names(&mut self, signed: SignedGangNameMap) -> Result<(), StateError> {
        let encoded = encode_event(&StateEvent::GangNames(signed.clone()))?;
        self.append_authoritative(&encoded)?;
        self.gang_names = Some(signed);
        self.event_count = self.event_count.saturating_add(1);
        Ok(())
    }
}
