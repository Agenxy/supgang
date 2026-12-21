//! The relay and target roles on an accepted kind-7 stream.

use std::sync::Arc;

use quinn::{Connection, RecvStream, SendStream, VarInt};

use super::{RelayPath, SETUP_TIMEOUT, unix_now};
use crate::{
    ids::NodeId,
    peer_stream::{self, StreamKind},
    relay_flow::{
        splice::{self, IDLE_TIMEOUT, Leg, SpliceLimits},
        wire::{self, FlowId, PREFACE_BYTES, Preface, REPLY_BYTES, RelayStatus, Reply},
    },
    service::{active::SessionAuthorization, peer_actor::PeerUpdateContext},
};

/// Relay streams one peer session may hold in setup or splicing at once.
const MAX_SESSION_RELAY_TASKS: usize = 8;

/// Handles one kind-7 stream a peer opened on its authenticated session:
/// as relay for an `open`, or as target for an `incoming`. Never blocks the
/// peer actor; a busy session or a runtime without relay support refuses
/// with a code.
pub(in crate::service) fn dispatch(
    update: Option<&PeerUpdateContext>,
    tasks: &mut tokio::task::JoinSet<()>,
    (connection, peer, authorization): (&Connection, NodeId, &SessionAuthorization),
    send: SendStream,
    receive: RecvStream,
) {
    let Some(path) = update.and_then(|context| context.relay.clone()) else {
        refuse_now(send, receive, RelayStatus::NotGranted);
        return;
    };
    if tasks.len() >= MAX_SESSION_RELAY_TASKS {
        path.count_refusal(RelayStatus::AtCapacity);
        refuse_now(send, receive, RelayStatus::AtCapacity);
        return;
    }
    let peer_connection = connection.clone();
    let authorization = authorization.clone();
    tasks.spawn(async move {
        path.serve(peer, &peer_connection, &authorization, Leg { send, receive })
            .await;
    });
}

/// Refuses without waiting: the reply is written by a short task.
fn refuse_now(send: SendStream, receive: RecvStream, status: RelayStatus) {
    tokio::spawn(async move {
        let mut leg = Leg { send, receive };
        let _sent = tokio::time::timeout(SETUP_TIMEOUT, reply(&mut leg, status, RelayStatus::Accepted)).await;
    });
}

async fn reply(leg: &mut Leg, status: RelayStatus, detail: RelayStatus) {
    let bytes = wire::encode_reply(Reply { status, detail });
    if leg.send.write_all(&bytes).await.is_ok() && status != RelayStatus::Accepted {
        let _finished = leg.send.finish();
        let _stopped = leg.receive.stop(VarInt::from(status as u8));
    }
}

impl RelayPath {
    pub(super) async fn serve(
        &self,
        peer: NodeId,
        connection: &Connection,
        authorization: &SessionAuthorization,
        mut leg: Leg,
    ) {
        let mut preface = [0_u8; PREFACE_BYTES];
        let Ok(Ok(())) = tokio::time::timeout(SETUP_TIMEOUT, leg.receive.read_exact(&mut preface)).await else {
            return;
        };
        if !authorization.is_current(unix_now()) || connection.close_reason().is_some() {
            return;
        }
        match wire::decode_preface(&preface) {
            Ok(Preface::Open { target, flow_id }) => self.relay(peer, target, flow_id, leg).await,
            Ok(Preface::Incoming { source, .. }) => self.accept_incoming(peer, source, leg).await,
            Err(status) => self.refuse(&mut leg, status, RelayStatus::Accepted).await,
        }
    }

    async fn refuse(&self, leg: &mut Leg, status: RelayStatus, detail: RelayStatus) {
        self.count_refusal(status);
        let _sent = tokio::time::timeout(SETUP_TIMEOUT, reply(leg, status, detail)).await;
    }

    /// The relay role: checks, opens the target leg, then splices.
    async fn relay(&self, requester: NodeId, target: NodeId, flow_id: FlowId, mut requester_leg: Leg) {
        let now = unix_now();
        let local = self.shared.local_node;
        let checked = if !self.serving_enabled() {
            Err(RelayStatus::DisabledLocally)
        } else if target == requester || target == local {
            Err(RelayStatus::InvalidTarget)
        } else if self.shared.blocks.contains(&target) || self.shared.blocks.contains(&requester) {
            // Says nothing about the block to a member it does not concern.
            Err(RelayStatus::TargetNotConnected)
        } else if !self.is_member(&target, now) {
            Err(RelayStatus::NotMember)
        } else {
            self.grant_of(&local, now)
                .ok_or(RelayStatus::NotGranted)
                .and_then(|grant| {
                    let route = self.route(&target).ok_or(RelayStatus::TargetNotConnected)?;
                    Ok((route, self.admit_relay(requester, &grant)?))
                })
        };
        let (route, permit) = match checked {
            Ok(admitted) => admitted,
            Err(status) => return self.refuse(&mut requester_leg, status, RelayStatus::Accepted).await,
        };
        let opened = tokio::time::timeout(SETUP_TIMEOUT, open_target_leg(route.connection(), requester, flow_id)).await;
        let mut target_leg = match opened {
            Ok(Some((
                leg,
                Ok(Reply {
                    status: RelayStatus::Accepted,
                    ..
                }),
            ))) => leg,
            Ok(Some((mut leg, Ok(refused)))) => {
                let _finished = leg.send.finish();
                return self
                    .refuse(&mut requester_leg, RelayStatus::TargetRefused, refused.status)
                    .await;
            }
            Ok(Some((_, Err(status)))) => {
                return self
                    .refuse(&mut requester_leg, RelayStatus::TargetRefused, status)
                    .await;
            }
            Ok(None) | Err(_) => {
                return self
                    .refuse(
                        &mut requester_leg,
                        RelayStatus::TargetNotConnected,
                        RelayStatus::Accepted,
                    )
                    .await;
            }
        };
        let accepted = wire::encode_reply(Reply {
            status: RelayStatus::Accepted,
            detail: RelayStatus::Accepted,
        });
        if requester_leg.send.write_all(&accepted).await.is_err() {
            let _reset = target_leg
                .send
                .reset(VarInt::from(RelayStatus::TargetNotConnected as u8));
            return;
        }
        let (id, stop) = self.register_flow();
        let limits = SpliceLimits {
            rate: Arc::clone(&self.shared.rate),
            idle: IDLE_TIMEOUT,
        };
        let stopped = async move {
            match stop.await {
                Ok(status) => status,
                Err(_) => std::future::pending().await,
            }
        };
        let ended = splice::splice(requester_leg, target_leg, limits, stopped).await;
        self.finish_flow(id);
        if ended != RelayStatus::Accepted {
            self.count_refusal(ended);
        }
        drop(permit);
    }

    /// The target role: checks the relay's grant and the source, then hands
    /// the stream to the virtual socket, where the inner session arrives.
    async fn accept_incoming(&self, relay: NodeId, source: NodeId, mut leg: Leg) {
        let now = unix_now();
        let checked = if self.grant_of(&relay, now).is_none() {
            Err(RelayStatus::NotGranted)
        } else if source == self.shared.local_node || source == relay {
            Err(RelayStatus::InvalidTarget)
        } else if !self.is_member(&source, now) {
            Err(RelayStatus::NotMember)
        } else {
            self.admit_inbound(source)
        };
        let permit = match checked {
            Ok(permit) => permit,
            Err(status) => return self.refuse(&mut leg, status, RelayStatus::Accepted).await,
        };
        reply(&mut leg, RelayStatus::Accepted, RelayStatus::Accepted).await;
        let Leg { send, receive } = leg;
        // The permit lives exactly as long as the flow's pumps.
        if self.shared.socket.attach(receive, send, relay, permit).is_err() {
            self.count_refusal(RelayStatus::AtCapacity);
        }
    }
}

/// Opens the relay-to-target leg and reads the target's reply.
async fn open_target_leg(
    connection: &Connection,
    source: NodeId,
    flow_id: FlowId,
) -> Option<(Leg, Result<Reply, RelayStatus>)> {
    let (mut send, mut receive) = peer_stream::open(connection, StreamKind::Relay).await.ok()?;
    send.write_all(&wire::encode_preface(&Preface::Incoming { source, flow_id }))
        .await
        .ok()?;
    let mut bytes = [0_u8; REPLY_BYTES];
    receive.read_exact(&mut bytes).await.ok()?;
    Some((Leg { send, receive }, wire::decode_reply(bytes)))
}
