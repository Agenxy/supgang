//! Canonical long-lived connection selection and bounded background reconciliation.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use quinn::Connection;

use crate::{
    ids::{HiveId, NodeId},
    peer_stream::{self, StreamKind},
    sync::SyncPage,
    tunnel_log::Direction,
    update_wire::{self, UpdateWireError},
};

use super::{
    ConnectionOrigin, PeerEvent, SESSION_TIMEOUT_SECONDS,
    active::{ActiveConnection, SessionAuthorization},
    rendezvous,
    replacement_proof::DeferredStream,
    revocation_listener, sync,
};

mod admission;
use admission::{ConnectionAdmission, CurrentConnection, OfferedConnection, connection_admission, offered_connection};
pub(super) use admission::{is_preferred, preferred_over_pending};

const CLOSED_EVENT_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) struct PeerActorRegistry<'a> {
    pub(super) local: NodeId,
    pub(super) active: &'a mut BTreeMap<NodeId, ActiveConnection>,
    pub(super) noncanonical_outbound: &'a mut BTreeSet<NodeId>,
    pub(super) known_networks: &'a [crate::network::InterfaceNetwork],
    pub(super) pages: &'a tokio::sync::watch::Sender<SyncPage>,
    pub(super) events: &'a tokio::sync::mpsc::Sender<PeerEvent>,
    pub(super) tasks: &'a mut tokio::task::JoinSet<()>,
    pub(super) interval: Duration,
    pub(super) max_active_peers: usize,
    pub(super) update: Option<PeerUpdateContext>,
    pub(super) local_release: crate::release::ReleaseIdentity,
}

struct PeerActorContext {
    connection: Connection,
    /// The authenticated peer, which incoming service streams name as caller.
    caller: crate::caller_preamble::CallerIdentity,
    initiator: bool,
    pages: tokio::sync::watch::Receiver<SyncPage>,
    events: tokio::sync::mpsc::Sender<PeerEvent>,
    interval: Duration,
    update: Option<PeerUpdateContext>,
    tunnel_admission: Arc<tokio::sync::Semaphore>,
    draining: tokio::sync::watch::Receiver<bool>,
    authorization: SessionAuthorization,
    /// Why this session ended, shared with the registered connection so the
    /// connection history can say.
    ended: Arc<std::sync::OnceLock<&'static [u8]>>,
    deferred: VecDeque<DeferredStream>,
    local_release: crate::release::ReleaseIdentity,
    /// Set when the peer announces relay-grant support (ADR 0016).
    relay_capable: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone)]
pub(super) struct PeerUpdateContext {
    pub(super) state_directory: Arc<PathBuf>,
    pub(super) root_key: ed25519_dalek::VerifyingKey,
    pub(super) hive_id: HiveId,
    pub(super) local_node: NodeId,
    pub(super) admission: Arc<tokio::sync::Semaphore>,
    pub(super) sign_admission: Arc<tokio::sync::Semaphore>,
    pub(super) authority_commit: Arc<std::sync::Mutex<()>>,
    pub(super) tunnels: Option<super::tunnel::TunnelRuntime>,
    pub(super) relay_grants: Option<tokio::sync::watch::Receiver<super::relay_grants::HeldGrants>>,
    pub(super) relay: Option<super::relay_path::RelayPath>,
    /// This member's current root-signed gang-name map, announced and served
    /// on every session.
    pub(super) gang_names: Option<Arc<tokio::sync::watch::Sender<super::gang_names::GangNameShare>>>,
    /// Members the owner refuses on this computer (ADR 0018).
    pub(super) blocks: super::blocks::Blocks,
}

impl PeerUpdateContext {
    /// Fails if this computer cannot tell which members its owner blocked, or
    /// which requests from members its owner refuses.
    pub(super) fn new(
        state_directory: &std::path::Path,
        identity: &crate::storage::LocalIdentity,
        tunnels: &super::tunnel::TunnelRuntime,
    ) -> Result<Self, super::ServiceError> {
        crate::settings::load_for_start(state_directory).map_err(super::ServiceError::OwnerLimits)?;
        let blocks = super::blocks::Blocks::load(state_directory, tunnels.log.clone())?;
        Ok(Self {
            state_directory: Arc::new(state_directory.to_path_buf()),
            root_key: identity.root_verifying_key,
            hive_id: identity.hive_id,
            local_node: identity.device.node_id(),
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
            sign_admission: Arc::new(tokio::sync::Semaphore::new(4)),
            authority_commit: Arc::new(std::sync::Mutex::new(())),
            tunnels: Some(tunnels.clone()),
            relay_grants: None,
            relay: None,
            gang_names: None,
            blocks,
        })
    }
}

/// Registers an authenticated connection and starts its actor.
///
/// Returns the fallback connection this one replaced, still open: the caller
/// must hand it to [`super::draining::DrainingConnections::supersede_fallback`], so it
/// closes only once a snapshot listing its successor is published.
#[must_use = "a replaced fallback must be superseded, or it stays open"]
pub(super) fn register_connection(
    connection: Connection,
    authorization: SessionAuthorization,
    capabilities: crate::record::Capabilities,
    caller: crate::caller_preamble::CallerIdentity,
    origin: ConnectionOrigin,
    deferred: VecDeque<DeferredStream>,
    registry: &mut PeerActorRegistry<'_>,
) -> Option<ActiveConnection> {
    let peer = caller.node();
    let offered = offered_connection(registry.local, peer, origin);
    let preferred = offered == OfferedConnection::Preferred;
    let current = if !registry.active.contains_key(&peer) {
        CurrentConnection::None
    } else if registry.noncanonical_outbound.contains(&peer) {
        CurrentConnection::Fallback
    } else {
        CurrentConnection::Preferred
    };
    let decision = connection_admission(offered, current, registry.active.len() >= registry.max_active_peers);
    #[cfg(test)]
    let decision = if current != CurrentConnection::None && super::test_controls::reject_duplicate() {
        ConnectionAdmission::Reject
    } else {
        decision
    };
    let replaced = if decision == ConnectionAdmission::ReplaceFallback {
        registry.noncanonical_outbound.remove(&peer);
        registry.active.remove(&peer)
    } else if decision == ConnectionAdmission::Reject {
        connection.close(2_u8.into(), b"duplicate or neighbor limit");
        return None;
    } else {
        None
    };
    // Size the per-peer budget at the hard ceiling and enforce the owner's
    // live per-peer limit at admission, so a changed limit applies to this
    // already-established session instead of only after it reconnects.
    let limit = crate::tunnel_policy::MAX_PER_PEER;
    let tunnel_admission = Arc::new(tokio::sync::Semaphore::new(limit));
    let registered = ActiveConnection::new_with_known_networks(
        connection.clone(),
        authorization.clone(),
        capabilities,
        registry.known_networks,
    )
    .with_tunnel_admission(tunnel_admission.clone(), limit);
    let ended = registered.retired_slot();
    let relay_capable = registered.relay_capable_flag();
    let draining = registered.drain_signal();
    registry.active.insert(peer, registered);
    if preferred {
        registry.noncanonical_outbound.remove(&peer);
    } else {
        registry.noncanonical_outbound.insert(peer);
    }
    registry.tasks.spawn(supervise_connection(PeerActorContext {
        connection,
        caller,
        initiator: registry.local < peer,
        pages: registry.pages.subscribe(),
        events: registry.events.clone(),
        interval: registry.interval,
        update: registry.update.clone(),
        authorization,
        tunnel_admission,
        draining,
        ended,
        deferred,
        local_release: registry.local_release.clone(),
        relay_capable,
    }));
    replaced
}

pub(super) fn reap_ready_tasks(tasks: &mut tokio::task::JoinSet<()>) -> Result<(), super::ServiceError> {
    while let Some(result) = tasks.try_join_next() {
        result?;
    }
    Ok(())
}

/// Consecutive failed contact exchanges a live session tolerates. One slow
/// exchange on a lossy or loaded path is not evidence the peer is gone, and
/// ending the session would end every tunnel on it. A dead path is retired by
/// the silence probe and QUIC's idle timeout.
const MAX_SYNC_FAILURES: u32 = 3;

/// Drops the results of finished stream tasks without waiting.
fn reap_finished<T, S>(
    tunnels: &mut tokio::task::JoinSet<T>,
    sign_tasks: &mut tokio::task::JoinSet<S>,
    relay_tasks: &mut tokio::task::JoinSet<()>,
) where
    T: 'static,
    S: 'static,
{
    while tunnels.try_join_next().is_some() {}
    while sign_tasks.try_join_next().is_some() {}
    while relay_tasks.try_join_next().is_some() {}
}

/// Runs one peer's authenticated session until it ends, and says why.
async fn peer_actor(context: PeerActorContext) -> &'static [u8] {
    let PeerActorContext {
        connection,
        caller,
        initiator,
        pages,
        events,
        interval,
        update,
        authorization,
        tunnel_admission,
        mut draining,
        ended: _,
        mut deferred,
        local_release: _,
        relay_capable: _,
    } = context;
    let peer = caller.node();
    let connection_id = connection.stable_id();
    let mut tunnels = tokio::task::JoinSet::new();
    let mut tunnel_refusals = tokio::task::JoinSet::new();
    let mut sign_tasks = tokio::task::JoinSet::new();
    let mut relay_tasks = tokio::task::JoinSet::new();
    let mut sync_failures = 0_u32;
    // The initiator syncs as soon as the session starts. A peer that still
    // holds an older session waits for exactly this exchange as its proof
    // that this one was admitted (`replacement_proof::prove`), and defers
    // this session's tunnel streams until it completes. The next deadline
    // is kept across loop turns, so accepted streams cannot postpone it.
    let mut next_sync = tokio::time::Instant::now();
    loop {
        reap_finished(&mut tunnels, &mut sign_tasks, &mut relay_tasks);
        if *draining.borrow() {
            // The connection remains authorized for already admitted tunnel
            // tasks, but does no further sync or stream admission while it
            // drains. The supervisor's authorization wait ends this actor.
            std::future::pending::<()>().await;
            return b"drain ended";
        }
        let exchanged = tokio::select! {
            result = draining.changed() => {
                if result.is_err() { return b"drain signal ended"; }
                continue;
            }
            () = tokio::time::sleep_until(next_sync), if initiator => {
                let page = pages.borrow().clone();
                let exchanged = exchange_outbound(&connection, &page).await;
                next_sync = tokio::time::Instant::now() + interval;
                exchanged
            }
            accepted = async {
                // No suspension follows the pop: a losing select branch
                // cannot discard an already accepted peer stream.
                if let Some(stream) = deferred.pop_front() {
                    Ok(stream)
                } else {
                    peer_stream::accept(&connection).await
                }
            } => {
                let Ok((kind, mut send, mut receive)) = accepted else {
                    return b"peer stream acceptance ended";
                };
                // Blocking a member ends its session; this holds for every
                // stream kind even if one was accepted just before.
                if update.as_ref().is_some_and(|context| context.blocks.refuses(peer, Direction::Inbound)) {
                    return b"session authorization lapsed";
                }
                match kind {
                    StreamKind::Sync if !initiator => {
                        let page = pages.borrow().clone();
                        tokio::time::timeout(
                            Duration::from_secs(SESSION_TIMEOUT_SECONDS),
                            sync::exchange_inbound_stream(&mut send, &mut receive, &page),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                    }
                    StreamKind::Sync => return b"peer opened a sync stream out of turn",
                    StreamKind::Service => {
                        let Some(runtime) = update.as_ref().and_then(|context| context.tunnels.clone()) else {
                            continue;
                        };
                        super::tunnel::dispatch_incoming(
                            send,
                            receive,
                            runtime,
                            super::tunnel::IncomingSession {
                                authorization: authorization.clone(),
                                caller: caller.clone(),
                                connection: connection.clone(),
                            },
                            &tunnel_admission,
                            &mut tunnels,
                            &mut tunnel_refusals,
                        );
                        continue;
                    }
                    StreamKind::AgentSign => {
                        super::agent_sign::spawn(&mut sign_tasks, update.as_ref(), &connection, send, receive, peer, &authorization);
                        continue;
                    }
                    StreamKind::RelayGrants => {
                        let held = update
                            .as_ref()
                            .and_then(|context| context.relay_grants.as_ref())
                            .and_then(|held| held.borrow().clone());
                        super::relay_grants::serve(send, receive, held).await;
                        continue;
                    }
                    StreamKind::Relay => {
                        super::relay_path::dispatch(update.as_ref(), &mut relay_tasks, (&connection, peer, &authorization), send, receive);
                        continue;
                    }
                    StreamKind::GangNames => {
                        super::gang_names::spawn_serve(&mut sign_tasks, send, update.as_ref().and_then(|context| context.gang_names.as_deref()));
                        continue;
                    }
                    StreamKind::AgentKeygen => {
                        super::agent_keygen::spawn(&mut sign_tasks, update.as_ref(), &connection, (send, receive), peer, &authorization, &events);
                        continue;
                    }
                    StreamKind::Update => {
                        let Some(update) = update.as_ref() else {
                            return b"peer offered an update this computer cannot receive";
                        };
                        let received = update_wire::receive(
                            send,
                            receive,
                            update_wire::ReceiveContext {
                                state_directory: &update.state_directory,
                                root_key: &update.root_key,
                                hive_id: update.hive_id,
                                local_node: update.local_node,
                                authenticated_peer: peer,
                                authorization: &authorization,
                                admission: &update.admission,
                            },
                        )
                        .await;
                        if matches!(
                            received,
                            Err(UpdateWireError::InvalidPreface | UpdateWireError::Rejected | UpdateWireError::Failed)
                        ) {
                            return b"peer update delivery failed";
                        }
                        continue;
                    }
                }
            }
        };
        match exchanged {
            Some(page) => {
                sync_failures = 0;
                if send_contacts(&events, peer, connection_id, page).await.is_err() {
                    return b"service stopped";
                }
            }
            None if connection.close_reason().is_some() => return b"connection closed during sync",
            None => {
                sync_failures = sync_failures.saturating_add(1);
                if sync_failures >= MAX_SYNC_FAILURES {
                    return b"contact sync failed repeatedly";
                }
            }
        }
    }
}

/// One bounded outbound contact exchange; `None` if it did not complete.
async fn exchange_outbound(connection: &Connection, page: &SyncPage) -> Option<SyncPage> {
    let (mut send, mut receive) = tokio::time::timeout(
        Duration::from_secs(SESSION_TIMEOUT_SECONDS),
        peer_stream::open(connection, StreamKind::Sync),
    )
    .await
    .ok()?
    .ok()?;
    tokio::time::timeout(
        Duration::from_secs(SESSION_TIMEOUT_SECONDS),
        sync::exchange_outbound_stream(&mut send, &mut receive, page),
    )
    .await
    .ok()?
    .ok()
}

async fn send_contacts(
    events: &tokio::sync::mpsc::Sender<PeerEvent>,
    peer: NodeId,
    connection_id: usize,
    page: SyncPage,
) -> Result<(), ()> {
    events
        .send(PeerEvent::Contacts {
            peer,
            connection_id,
            page,
        })
        .await
        .map_err(|_| ())
}

async fn supervise_connection(context: PeerActorContext) {
    let connection = context.connection.clone();
    let peer = context.caller.node();
    let events = context.events.clone();
    let authorization = context.authorization.clone();
    let connection_id = connection.stable_id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs());
    let ended = Arc::clone(&context.ended);
    let local_release = context.local_release.clone();
    let relay_held = context.update.as_ref().and_then(|update| update.relay_grants.clone());
    let relay_capable = Arc::clone(&context.relay_capable);
    let (announcements, announced) = tokio::sync::mpsc::channel(1);
    let gang_share = context
        .update
        .as_ref()
        .and_then(|update| update.gang_names.as_ref())
        .map(|share| share.subscribe());
    let reason: &'static [u8] = tokio::select! {
        reason = peer_actor(context) => reason,
        () = revocation_listener(connection.clone(), peer, events.clone()) => b"revocation stream ended",
        () = rendezvous::listener(connection.clone(), peer, events.clone(), announcements) => b"rendezvous stream ended",
        () = super::relay_grants::sync_if_held(connection.clone(), peer, relay_held, announced, (events.clone(), relay_capable)) => b"relay grant sync ended",
        () = super::release_awareness::announce_loop(connection.clone(), local_release) => b"release gossip ended",
        () = super::gang_names::announce_loop(connection.clone(), gang_share) => b"gang-name gossip ended",
        () = authorization.wait_until_invalid(now) => b"session authorization lapsed",
    };
    let _first = ended.set(reason);
    authorization.invalidate();
    connection.close(1_u8.into(), reason);
    let _closed = send_closed_event(&events, PeerEvent::Closed { peer, connection_id }, CLOSED_EVENT_TIMEOUT).await;
    drop(events);
}

async fn send_closed_event(events: &tokio::sync::mpsc::Sender<PeerEvent>, event: PeerEvent, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, events.send(event))
        .await
        .is_ok_and(|result| result.is_ok())
}

#[cfg(test)]
mod tests;
