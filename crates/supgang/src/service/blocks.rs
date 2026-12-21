//! The live block list every part of the service consults (ADR 0018).

use std::path::Path;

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
    log: TunnelLog,
}

impl Default for Blocks {
    fn default() -> Self {
        Self {
            list: watch::channel(BlockedMembers::default()).0,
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

    /// Saves a block or its removal, then applies it. Returns whether
    /// anything changed; a failed save changes nothing.
    pub(super) fn change(&self, state_directory: &Path, node: NodeId, blocked: bool, now: u64) -> Result<bool, String> {
        let mut list = self.current();
        let changed = if blocked {
            list.block(node, now)?
        } else {
            list.unblock(&node)
        };
        if changed {
            member_block::save(state_directory, &list)?;
            self.list.send_replace(list);
        }
        Ok(changed)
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
