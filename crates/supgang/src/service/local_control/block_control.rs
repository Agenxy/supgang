//! The owner's block and unblock of one member (ADR 0018).

use std::collections::BTreeMap;

use super::ControlView;
use crate::{
    control::{BLOCK_SELF, ControlReply, ControlRequest, ErrorCode, PEER_BLOCKED},
    ids::NodeId,
    service::{active::ActiveConnection, unix_time},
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

/// Saves and applies a block or its removal.
///
/// A block ends every connection that carries this member before the reply:
/// its own sessions, active or draining, and other members' sessions that run
/// through it as their relay, which reconnect without it. Nothing else ends.
pub(super) fn change(
    node: NodeId,
    blocked: bool,
    local_state: &LocalState,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    view: &mut ControlView<'_>,
) -> ControlReply {
    if node == local_state.identity().device.node_id() {
        return ControlReply::error(BLOCK_SELF.to_owned());
    }
    let changed = match unix_time()
        .map_err(|error| error.to_string())
        .and_then(|now| view.blocks.change(view.state_directory, node, blocked, now))
    {
        Ok(changed) => changed,
        Err(message) => return ControlReply::error(message),
    };
    if blocked {
        end_sessions(node, active);
        view.draining.end_blocked(node);
    } else if changed {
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
