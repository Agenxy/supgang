//! The owner's block and unblock of one member (ADR 0018).

use std::collections::BTreeMap;

use super::ControlView;
use crate::{
    control::{BLOCK_SELF, ControlReply, ControlRequest, ErrorCode, PEER_BLOCKED},
    ids::NodeId,
    service::{active::ActiveConnection, blocks::BlockError, unix_time},
    settings::LostLimits,
    state::LocalState,
    tunnel_log::{Direction, Outcome},
};

/// Refuses a request that would use a blocked member, whatever kind it is.
pub(super) fn refusal(request: &ControlRequest, view: &ControlView<'_>) -> Option<ControlReply> {
    let (ControlRequest::Connect { target, .. }
    | ControlRequest::AgentSign { target, .. }
    | ControlRequest::AgentKeygen { target, .. }
    | ControlRequest::Update { target, .. }) = request
    else {
        return None;
    };
    if !view.blocks.contains(target) {
        return None;
    }
    if let ControlRequest::Connect { name, .. } = request {
        let name = crate::tunnel_policy::decoded_name(*name).ok();
        view.tunnels
            .log
            .attempt(*target, Direction::Outbound, name)
            .refuse(Outcome::Blocked);
    }
    Some(ControlReply::coded(ErrorCode::PeerBlocked, PEER_BLOCKED))
}

fn not_saved(failure: &str) -> ControlReply {
    ControlReply::coded(
        ErrorCode::BlockNotSaved,
        &format!(
            "blocked now, but not saved: it will be admitted again when Supgang restarts. Fix the cause, then run \
             `supgang block` again. Cause: {failure}"
        ),
    )
}

/// Applies and saves a block or its removal.
///
/// A block ends every connection that carries this member before the reply:
/// its own sessions, active or draining, and other members' sessions that run
/// through it as their relay, which reconnect without it. Nothing else ends.
pub(super) fn change(
    node: NodeId,
    (blocked, lost): (bool, LostLimits),
    local_state: &LocalState,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    view: &mut ControlView<'_>,
) -> ControlReply {
    if node == local_state.identity().device.node_id() {
        return ControlReply::error(BLOCK_SELF.to_owned());
    }
    let changed = if blocked {
        // The time is only shown; a clock that cannot be read must not keep
        // the member connected.
        let result = view
            .blocks
            .block(view.state_directory, node, unix_time().unwrap_or(0), lost);
        if !matches!(result, Err(BlockError::Refused(_))) {
            end_sessions(node, active);
            view.draining.end_blocked(node);
        }
        match result {
            Ok(changed) => changed,
            Err(BlockError::Refused(message)) => return ControlReply::error(message),
            Err(BlockError::NotSaved(failure)) => return not_saved(&failure),
        }
    } else {
        match view.blocks.unblock(view.state_directory, &node, lost) {
            Ok(changed) => changed,
            Err(message) => return ControlReply::error(message),
        }
    };
    if !blocked && changed {
        view.fresh_peers.notify(node);
    }
    ControlReply::BlockChanged {
        node_id: node.to_string(),
        blocked,
        changed,
    }
}

fn end_sessions(node: NodeId, active: &mut BTreeMap<NodeId, ActiveConnection>) {
    active.retain(|peer, connection| {
        if *peer == node {
            connection.end_blocked();
            return false;
        }
        if connection.relay() == Some(node) {
            connection.invalidate(b"its relay was blocked on this computer");
            return false;
        }
        true
    });
}
