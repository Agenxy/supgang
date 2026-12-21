//! The live block list every part of the service consults (ADR 0018).

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::sync::watch;

use super::ServiceError;
use crate::{
    ids::NodeId,
    member_block::{self, BlockedMembers},
    tunnel_log::{Direction, Outcome, TunnelLog},
};

/// Cloneable handle on the members this computer blocks. The service loop is
/// its only writer; sessions, streams and relayed flows read it live, so a
/// block needs no new session to take effect.
#[derive(Clone)]
pub(super) struct Blocks {
    list: watch::Sender<BlockedMembers>,
    /// Whether a block took effect that is not in the saved list yet.
    unsaved: Arc<AtomicBool>,
    log: TunnelLog,
}

/// Why a block is not fully in place.
#[derive(Debug)]
pub(super) enum BlockError {
    /// The member is not blocked.
    Refused(String),
    /// The member is blocked in this run of the service only.
    NotSaved(String),
}

impl Default for Blocks {
    fn default() -> Self {
        Self {
            list: watch::channel(BlockedMembers::default()).0,
            unsaved: Arc::default(),
            log: TunnelLog::default(),
        }
    }
}

impl Blocks {
    /// Loads the saved list, or fails: a service that cannot tell who is
    /// blocked must not admit anyone.
    ///
    /// What it refuses is recorded in `log`.
    pub(super) fn load(state_directory: &Path, log: TunnelLog) -> Result<Self, ServiceError> {
        let blocked = member_block::load(state_directory).map_err(ServiceError::BlockedMembers)?;
        Ok(Self {
            list: watch::channel(blocked).0,
            unsaved: Arc::default(),
            log,
        })
    }

    pub(super) fn contains(&self, node: &NodeId) -> bool {
        self.list.borrow().contains(node)
    }

    /// Whether `node`, which proved that identity, is refused; records it if so.
    pub(super) fn refuses(&self, node: NodeId, direction: Direction) -> bool {
        let blocked = self.contains(&node);
        if blocked {
            self.log.session_refused(node, direction, Outcome::Blocked);
        }
        blocked
    }

    /// A copy of the list as it is now.
    pub(super) fn current(&self) -> BlockedMembers {
        self.list.borrow().clone()
    }

    /// Blocks `node` at once, then saves the list. Containing the member comes
    /// first: a failed save leaves it blocked until the service stops, and the
    /// next block tries the save again. Returns whether anything changed,
    /// which includes saving an earlier block.
    pub(super) fn block(&self, state_directory: &Path, node: NodeId, now: u64) -> Result<bool, BlockError> {
        let mut list = self.current();
        if list.block(node, now).map_err(BlockError::Refused)? {
            self.unsaved.store(true, Ordering::Release);
            self.list.send_replace(list.clone());
        }
        if !self.unsaved.load(Ordering::Acquire) {
            return Ok(false);
        }
        member_block::save(state_directory, &list).map_err(BlockError::NotSaved)?;
        self.unsaved.store(false, Ordering::Release);
        Ok(true)
    }

    /// Saves the removal of a block, then applies it. Returns whether `node`
    /// was blocked; a failed save leaves it blocked.
    pub(super) fn unblock(&self, state_directory: &Path, node: &NodeId) -> Result<bool, String> {
        let mut list = self.current();
        if !list.unblock(node) {
            return Ok(false);
        }
        // A failed save may still have replaced the file, so until one
        // succeeds the next block saves the list again.
        self.unsaved.store(true, Ordering::Release);
        member_block::save(state_directory, &list)?;
        self.unsaved.store(false, Ordering::Release);
        self.list.send_replace(list);
        Ok(true)
    }

    /// Returns once `node` is blocked.
    pub(super) async fn until_blocked(&self, node: &NodeId) {
        let mut list = self.list.subscribe();
        while !list.borrow_and_update().contains(node) {
            if list.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
