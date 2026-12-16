//! The requester role: when to try a relay, which one, and opening a flow.

use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use quinn::Connection;
use tokio::time::Instant;

use super::{RelayPath, SETUP_TIMEOUT, lock};
use crate::{
    ids::NodeId,
    peer_stream::{self, StreamKind},
    relay_flow::wire::{self, Preface, REPLY_BYTES, RelayStatus, Reply},
    service::active::ActiveConnection,
};

/// Consecutive failed retry rounds for a peer before one relayed attempt.
pub(in crate::service) const ROUNDS_BEFORE_RELAY: u8 = 2;
/// Longest a relayed attempt can run: setup, handshake and session proof.
const ATTEMPT_WINDOW: Duration = Duration::from_secs(30);
/// Peers whose failed rounds are remembered; more are forgotten, not kept.
const MAX_TRACKED_PEERS: usize = 256;
/// Relayed attempts in flight at once.
const MAX_ATTEMPTS: usize = 2;

#[derive(Default)]
pub(super) struct Selection {
    failed_rounds: BTreeMap<NodeId, u8>,
    attempts: BTreeMap<NodeId, Instant>,
    rotation: usize,
}

/// Why a relayed flow did not open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum FlowRefused {
    /// The relay, or the target through it, answered with a code.
    Refused(Reply),
    /// The relay stream failed or timed out before any answer.
    Transport,
    /// This computer already carries its bound of relayed flows.
    LocalCapacity,
}

impl FlowRefused {
    /// The stable code for logs and status; names no address.
    pub(in crate::service) const fn code(self) -> &'static str {
        match self {
            Self::Refused(Reply {
                status: RelayStatus::TargetRefused,
                detail,
            }) => detail.code(),
            Self::Refused(reply) => reply.status.code(),
            Self::Transport => "relay_unreachable",
            Self::LocalCapacity => "relay_at_capacity",
        }
    }
}

impl RelayPath {
    /// Records one retry round scheduled for `target`. When
    /// [`ROUNDS_BEFORE_RELAY`] rounds have failed in a row and the peer is
    /// still unconnected, returns one relay to try: a directly connected
    /// member that holds a current grant and accepts relay streams, chosen by
    /// rotation. Being connected or reachable alone never makes a relay.
    pub(in crate::service) fn select_relay(
        &self,
        target: NodeId,
        active: &BTreeMap<NodeId, ActiveConnection>,
        now: u64,
    ) -> Option<(NodeId, Connection)> {
        if active.contains_key(&target) {
            lock(&self.shared.selection).failed_rounds.remove(&target);
            return None;
        }
        // Candidates are read before the selection lock is taken.
        let relays = active
            .iter()
            .filter(|(node, connection)| {
                **node != target
                    && !connection.is_relayed()
                    && connection.relay_capable()
                    && connection.close_reason().is_none()
                    && connection.authorization().is_current(now)
                    && self.grant_of(node, now).is_some()
            })
            .map(|(node, connection)| (*node, connection.connection().clone()))
            .collect::<Vec<_>>();
        let instant = Instant::now();
        let mut selection = lock(&self.shared.selection);
        selection
            .attempts
            .retain(|_, started| instant < *started + ATTEMPT_WINDOW);
        if selection.failed_rounds.len() >= MAX_TRACKED_PEERS && !selection.failed_rounds.contains_key(&target) {
            selection.failed_rounds.clear();
        }
        let failed = selection.failed_rounds.entry(target).or_default();
        if *failed < ROUNDS_BEFORE_RELAY {
            *failed = failed.saturating_add(1);
            return None;
        }
        if selection.attempts.contains_key(&target) || selection.attempts.len() >= MAX_ATTEMPTS {
            return None;
        }
        let index = selection.rotation % relays.len().max(1);
        let chosen = relays.into_iter().nth(index)?;
        selection.rotation = selection.rotation.wrapping_add(1);
        selection.failed_rounds.insert(target, 0);
        selection.attempts.insert(target, instant);
        drop(selection);
        Some(chosen)
    }

    /// Marks a relayed attempt for `target` finished, whatever its outcome.
    pub(in crate::service) fn attempt_finished(&self, target: NodeId) {
        lock(&self.shared.selection).attempts.remove(&target);
    }

    /// Opens a flow to `target` through `relay` and attaches it to the
    /// virtual socket; returns the flow's synthetic address for the dial.
    pub(in crate::service) async fn open_flow(
        &self,
        relay: NodeId,
        relay_connection: &Connection,
        target: NodeId,
    ) -> Result<SocketAddr, FlowRefused> {
        if self.shared.socket.flows() >= crate::relay_flow::socket::MAX_SOCKET_FLOWS {
            return Err(FlowRefused::LocalCapacity);
        }
        let flow_id = self.next_flow_id();
        let opened = tokio::time::timeout(SETUP_TIMEOUT, async {
            let (mut send, mut receive) = peer_stream::open(relay_connection, StreamKind::Relay).await.ok()?;
            send.write_all(&wire::encode_preface(&Preface::Open { target, flow_id }))
                .await
                .ok()?;
            let mut bytes = [0_u8; REPLY_BYTES];
            receive.read_exact(&mut bytes).await.ok()?;
            Some((send, receive, wire::decode_reply(bytes)))
        })
        .await;
        let (send, receive) = match opened {
            Ok(Some((
                send,
                receive,
                Ok(Reply {
                    status: RelayStatus::Accepted,
                    ..
                }),
            ))) => (send, receive),
            Ok(Some((_, _, Ok(reply)))) => return Err(FlowRefused::Refused(reply)),
            Ok(Some((_, _, Err(status)))) => {
                return Err(FlowRefused::Refused(Reply {
                    status,
                    detail: RelayStatus::Accepted,
                }));
            }
            Ok(None) | Err(_) => return Err(FlowRefused::Transport),
        };
        self.shared
            .socket
            .attach(receive, send, relay, ())
            .map_err(|_| FlowRefused::LocalCapacity)
    }
}
