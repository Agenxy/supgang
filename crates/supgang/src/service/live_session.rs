use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use ed25519_dalek::VerifyingKey;
use quinn::{Connection, Endpoint, Incoming};

use crate::{
    contact::PeerContact, identity::DeviceIdentity, ids::NodeId, network, peer_directory::PeerDirectory,
    revocation::SignedRevocationList, state::LocalState, sync::SyncPage,
};

use super::{
    AuthenticatedExchange, CONNECT_TIMEOUT_SECONDS, ConnectionOrigin, PeerActorRegistry, PeerEvent, PeerUpdateContext,
    SESSION_TIMEOUT_SECONDS, ServiceConfig, ServiceError, SessionAuthentication,
    active::{ActiveConnection, SessionAuthorization},
    dial_observed_peer, gossip_page, import_received, import_received_reachability, inbound_session,
    merge_received_revocations, register_connection,
    rendezvous::RendezvousOfferEvent,
    unix_time,
};

#[cfg(test)]
use super::make_local_contact;

mod completion;
mod crossed;
mod dials;
mod direct;
mod finishing;
mod owed;
pub(super) mod path_class;
mod recovery;
mod relayed;
mod session_tasks;
pub(super) use completion::{
    cancel_departed_replacements, cancel_pending_replacements, finish_ready_replacements, finish_ready_sessions,
};
pub(super) use dials::OutboundDials;
pub(super) use finishing::{Finishing, incoming_or_finished};
pub(super) use owed::schedule_owed_peers;
#[cfg(test)]
use recovery::eligible_hints;
#[cfg(test)]
use recovery::recovery_candidates;
pub(super) use relayed::schedule_remembered_peer;
use session_tasks::Footing;
pub(super) use session_tasks::SessionTasks;

pub(super) struct LiveSessionState<'a> {
    pub(super) update: Option<&'a PeerUpdateContext>,
    pub(super) local_node: NodeId,
    pub(super) local_state: &'a mut LocalState,
    pub(super) directory: &'a mut PeerDirectory,
    pub(super) config: &'a mut ServiceConfig,
    pub(super) local_contact: &'a mut PeerContact,
    pub(super) active: &'a mut BTreeMap<NodeId, ActiveConnection>,
    pub(super) draining: &'a mut super::draining::DrainingConnections,
    pub(super) replacements: &'a mut BTreeMap<NodeId, PendingReplacement>,
    pub(super) replacement_tasks: &'a mut Finishing<ReplacementResult>,
    pub(super) quality: &'a mut super::path_quality::PathQualityWatch,
    pub(super) noncanonical_outbound: &'a mut BTreeSet<NodeId>,
    pub(super) known_networks: &'a [network::InterfaceNetwork],
    pub(super) page_sender: &'a tokio::sync::watch::Sender<SyncPage>,
    pub(super) event_sender: &'a tokio::sync::mpsc::Sender<PeerEvent>,
    pub(super) actor_tasks: &'a mut tokio::task::JoinSet<()>,
    pub(super) gossip_cursor: &'a mut usize,
}

struct SessionSnapshot {
    device: Arc<DeviceIdentity>,
    root_key: VerifyingKey,
    revocations: SignedRevocationList,
    local_contact: PeerContact,
    page: SyncPage,
    blocks: super::blocks::Blocks,
    /// The connection registered for each peer when the session began, so an
    /// authenticated replacement over a new path can test whether it is gone.
    registered: BTreeMap<NodeId, Connection>,
    recent_admissions: BTreeMap<NodeId, usize>,
    /// The connection still proving itself for each peer, for the same test.
    proving: BTreeMap<NodeId, Connection>,
}

pub(super) struct SessionTaskResult {
    origin: ConnectionOrigin,
    claimed_outbound_slot: bool,
    /// The peer a tracked direct dial was for, whether or not it connected.
    dialed: Option<NodeId>,
    authenticated: Option<(AuthenticatedExchange, Connection)>,
    /// The prior admission and whether it was still registered at task start.
    registered_old: Option<(usize, bool)>,
    /// The registered connection this authenticated path may replace.
    superseded: Option<super::liveness::Superseded>,
    /// A connection to the same peer that was still proving itself and no
    /// longer answers.
    silent_proof: Option<super::liveness::Silent>,
}

/// One candidate per peer. The old connection stays active while this
/// candidate proves the remote application accepted it after authentication.
pub(super) struct PendingReplacement {
    pub(super) connection: Connection,
    old_id: usize,
    origin: ConnectionOrigin,
    /// The networks this computer was on when the candidate was dialled or
    /// accepted.
    footing: Footing,
}

pub(super) struct ReplacementResult {
    connection: Connection,
    exchange: AuthenticatedExchange,
    origin: ConnectionOrigin,
    old_id: usize,
    deferred: Option<VecDeque<super::replacement_proof::DeferredStream>>,
}

/// Finishes a session task: a connection authenticated over another path can
/// replace a silent, on-link-inferior, or materially slower registered path.
async fn completed(
    origin: ConnectionOrigin,
    claimed_outbound_slot: bool,
    authenticated: Option<(AuthenticatedExchange, Connection)>,
    snapshot: &SessionSnapshot,
) -> SessionTaskResult {
    #[cfg(test)]
    if claimed_outbound_slot {
        super::test_controls::note_recovery_event(if authenticated.is_some() {
            super::test_controls::RecoveryEvent::Authenticated
        } else {
            super::test_controls::RecoveryEvent::AuthenticationFailed
        });
    }
    let registered_old = authenticated
        .as_ref()
        .and_then(|(exchange, _)| snapshot.registered.get(&exchange.peer))
        .map(|connection| (connection.stable_id(), true))
        .or_else(|| {
            authenticated
                .as_ref()
                .and_then(|(exchange, _)| snapshot.recent_admissions.get(&exchange.peer).map(|id| (*id, false)))
        });
    let (superseded, silent_proof) = match &authenticated {
        Some((exchange, connection)) => tokio::join!(
            super::liveness::superseded(&snapshot.registered, exchange.peer, connection),
            super::liveness::silent(snapshot.proving.get(&exchange.peer)),
        ),
        None => (None, None),
    };
    SessionTaskResult {
        origin,
        claimed_outbound_slot,
        dialed: None,
        authenticated,
        registered_old,
        superseded,
        silent_proof,
    }
}

pub(super) struct RememberedPeerSchedule {
    pub(super) target: NodeId,
}

impl LiveSessionState<'_> {
    fn blocks(&self) -> super::blocks::Blocks {
        self.update
            .map_or_else(super::blocks::Blocks::default, |update| update.blocks.clone())
    }

    /// Whether the peer may have no session here, and why it is told so.
    fn refused(&self, peer: &NodeId) -> Option<&'static [u8]> {
        if self.local_state.revocations().contains(peer) {
            return Some(b"peer revoked");
        }
        // A blocked member hears what any failed authentication says.
        self.blocks().contains(peer).then_some(b"authentication failed")
    }

    /// Whether replacing the peer's session would need its one drain slot
    /// while that still holds the tunnels of an earlier one. A session
    /// without tunnels needs no slot.
    fn needs_taken_drain_slot(&self, peer: NodeId) -> bool {
        self.draining.contains(peer) && self.active.get(&peer).is_some_and(ActiveConnection::has_tunnels)
    }

    fn snapshot(&self, device: &Arc<DeviceIdentity>) -> SessionSnapshot {
        SessionSnapshot {
            device: Arc::clone(device),
            root_key: self.local_state.identity().root_verifying_key,
            revocations: self.local_state.revocations().clone(),
            local_contact: self.local_contact.clone(),
            page: self.page_sender.borrow().clone(),
            blocks: self.blocks(),
            registered: self
                .active
                .iter()
                .map(|(peer, active)| (*peer, active.connection().clone()))
                .collect(),
            recent_admissions: self.quality.recent_admissions(tokio::time::Instant::now()),
            proving: self
                .replacements
                .iter()
                .map(|(peer, pending)| (*peer, pending.connection.clone()))
                .collect(),
        }
    }

    fn finish_authenticated(
        &mut self,
        connection: Connection,
        exchange: AuthenticatedExchange,
        (origin, footing): (ConnectionOrigin, Footing),
        superseded: Option<super::liveness::Superseded>,
        registered_old: Option<(usize, bool)>,
        silent_proof: Option<super::liveness::Silent>,
    ) -> Result<(), ServiceError> {
        if let Some(reason) = self.refused(&exchange.peer) {
            connection.close(3_u8.into(), reason);
            return Ok(());
        }
        let now = unix_time()?;
        if SessionAuthorization::new(exchange.authorization_expires_at, now).is_none() {
            connection.close(3_u8.into(), b"peer authorization expired");
            return Ok(());
        }
        let current = self.active.get(&exchange.peer);
        let live = |current: &ActiveConnection| super::liveness::Superseded {
            id: current.stable_id(),
            old_live: current.close_reason().is_none(),
        };
        let preferred = super::peer_actor::is_preferred(self.local_node, exchange.peer, origin);
        let fallback = self.noncanonical_outbound.contains(&exchange.peer);
        let kept = current.and_then(|current| {
            crossed::kept(
                (current.remote_address(), !fallback),
                (connection.remote_address(), preferred),
            )
        });
        // This attempt began before the current session existed, so nothing
        // compared the two yet: the dials crossed. Each end may already hold
        // either one, so both keep the same one by `crossed::kept`, and the
        // old one lasts until the peer is known to have the new one.
        let unseen = current.filter(|current| registered_old.is_none_or(|(old, _)| old != current.stable_id()));
        let crossed = unseen
            .filter(|current| current.close_reason().is_some() || kept == Some(crossed::Kept::Offered))
            .map(live);
        let raced = unseen.filter(|_| crossed.is_none()).and_then(|current| {
            let (_, was_active) = registered_old?;
            Some((was_active, current))
        });
        if unseen.is_some() && crossed.is_none() && kept == Some(crossed::Kept::Existing)
            || raced.is_some_and(|(was_active, current)| {
                was_active
                    || crate::candidate::canonical_socket_address(current.remote_address())
                        != crate::candidate::canonical_socket_address(connection.remote_address())
            })
        {
            #[cfg(test)]
            super::test_controls::note_recovery_event(super::test_controls::RecoveryEvent::AdmissionRejected);
            connection.close(2_u8.into(), b"stale candidate lost admission race");
            return Ok(());
        }
        // The peer may have dialled this one before it saw the fallback this
        // end already held. This end did compare the two, so a worse path
        // is refused while the fallback lives.
        let preferred_over_fallback = current
            .filter(|current| {
                fallback
                    && preferred
                    && (current.close_reason().is_some()
                        || !super::liveness::is_worse_path(current.remote_address(), connection.remote_address()))
            })
            .map(live);
        if current.is_some() && unseen.is_none() && superseded.is_none() && preferred_over_fallback.is_none() {
            #[cfg(test)]
            super::test_controls::note_recovery_event(super::test_controls::RecoveryEvent::AdmissionRejected);
            connection.close(2_u8.into(), b"established path kept over duplicate");
            return Ok(());
        }
        let selected_old = crossed
            .or(superseded)
            .or_else(|| raced.map(|(_, current)| live(current)))
            .or(preferred_over_fallback)
            .filter(|stale| {
                self.active
                    .get(&exchange.peer)
                    .is_some_and(|active| active.stable_id() == stale.id)
            });
        let old = selected_old.or_else(|| {
            if self.active.contains_key(&exchange.peer) {
                None
            } else {
                registered_old.map(|(id, _)| super::liveness::Superseded { id, old_live: true })
            }
        });
        let Some(old) = old else {
            return self.admit_authenticated(connection, exchange, origin, None, VecDeque::new());
        };
        if !old.old_live {
            return self.admit_authenticated(connection, exchange, origin, Some(old.id), VecDeque::new());
        }
        if (crossed.is_none() && self.needs_taken_drain_slot(exchange.peer))
            || (self.replacements.len() >= self.config.max_active_peers
                && !self.replacements.contains_key(&exchange.peer))
        {
            connection.close(2_u8.into(), b"replacement already in progress");
            return Ok(());
        }
        let peer = exchange.peer;
        if let Some(pending) = self.replacements.get(&peer) {
            // A candidate whose computer left can never be proved. It must not
            // refuse that computer's next connection until the proof times out.
            let gone = silent_proof.is_some_and(|silent| silent.still(&pending.connection));
            if !gone
                && (!crossed::beats_pending(
                    self.local_node,
                    peer,
                    (pending.connection.remote_address(), pending.origin),
                    (connection.remote_address(), origin),
                ) || pending.old_id != old.id)
            {
                connection.close(2_u8.into(), b"replacement already in progress");
                return Ok(());
            }
            // Otherwise prefer the same connection on both peers when
            // simultaneous dials start proof on different paths.
            if let Some(fallback) = self.replacements.remove(&peer) {
                fallback.connection.close(2_u8.into(), b"candidate gave way to another");
            }
        }
        self.replacements.insert(
            peer,
            PendingReplacement {
                connection: connection.clone(),
                old_id: old.id,
                origin,
                footing,
            },
        );
        #[cfg(test)]
        super::test_controls::note_recovery_event(super::test_controls::RecoveryEvent::ProofStarted);
        let page = self.page_sender.borrow().clone();
        let root = self.local_state.identity().root_verifying_key;
        let local = self.local_node;
        let retry_interval = self.config.retry_interval;
        let blocks = self.blocks();
        #[cfg(test)]
        let held = super::test_controls::proofs_held();
        self.replacement_tasks.spawn(async move {
            #[cfg(test)]
            if held {
                connection.closed().await;
            }
            let deferred = tokio::select! {
                proved = super::replacement_proof::prove(&connection, local, peer, &page, &root, retry_interval) => proved,
                () = blocks.until_blocked(&peer) => None,
            };
            ReplacementResult {
                connection,
                exchange,
                origin,
                old_id: old.id,
                deferred,
            }
        });
        Ok(())
    }

    fn admit_authenticated(
        &mut self,
        connection: Connection,
        exchange: AuthenticatedExchange,
        origin: ConnectionOrigin,
        superseded: Option<usize>,
        deferred: VecDeque<super::replacement_proof::DeferredStream>,
    ) -> Result<(), ServiceError> {
        if let Some(reason) = self.refused(&exchange.peer) {
            connection.close(3_u8.into(), reason);
            return Ok(());
        }
        let now = unix_time()?;
        let Some(authorization) = SessionAuthorization::new(exchange.authorization_expires_at, now) else {
            connection.close(3_u8.into(), b"peer authorization expired");
            return Ok(());
        };
        let mut authorization = authorization;
        if let Some(update) = self.update {
            authorization = authorization.with_commit_lock(std::sync::Arc::clone(&update.authority_commit));
        }
        let selected_old = superseded.filter(|stale| {
            self.active
                .get(&exchange.peer)
                .is_some_and(|active| active.stable_id() == *stale)
        });
        // The peer already has this session, so closing it to spare an older
        // drain would leave the pair with none.
        // Only the exact connection compared before authentication can move
        // to the drain slot. Keep it until the replacement is admitted.
        let old = selected_old.and_then(|_| self.active.remove(&exchange.peer));
        let connection_id = connection.stable_id();
        let route = (connection.remote_address(), connection.local_ip());
        let relay = self.update.and_then(|update| update.relay.as_ref()?.relay_for(route.0));
        let authenticated_contact = exchange
            .contacts
            .last()
            .filter(|contact| contact.endpoint.record.node_id == exchange.peer)
            .cloned();
        // Only members authenticate here; the name is the one the peer's
        // device signed into the contact this session verified.
        let caller = crate::caller_preamble::CallerIdentity::member(
            exchange.peer,
            authenticated_contact
                .as_ref()
                .and_then(|contact| contact.endpoint.record.display_name.clone()),
        );
        let replaced_fallback = register_connection(
            connection,
            authorization,
            exchange.capabilities,
            caller,
            origin,
            deferred,
            &mut PeerActorRegistry {
                local: self.local_node,
                active: self.active,
                noncanonical_outbound: self.noncanonical_outbound,
                known_networks: self.known_networks,
                pages: self.page_sender,
                events: self.event_sender,
                tasks: self.actor_tasks,
                interval: self.config.retry_interval,
                max_active_peers: self.config.max_active_peers,
                update: self.update.cloned(),
                local_release: self.config.release_identity.clone(),
            },
        );
        if let Some(replaced) = replaced_fallback {
            if let Some(active) = self.active.get_mut(&exchange.peer) {
                active.inherit_peer_release(&replaced);
            }
            self.draining
                .supersede_fallback(exchange.peer, replaced, connection_id, tokio::time::Instant::now());
        }
        let admitted = self
            .active
            .get(&exchange.peer)
            .is_some_and(|active| active.stable_id() == connection_id);
        if !admitted {
            if old.is_some() || self.active.contains_key(&exchange.peer) {
                self.quality.backoff(exchange.peer, tokio::time::Instant::now());
            }
            if let Some(old) = old {
                self.active.insert(exchange.peer, old);
            }
            return Ok(());
        }
        self.quality
            .note_admitted(exchange.peer, connection_id, tokio::time::Instant::now());
        if let Some(old) = old {
            if let Some(active) = self.active.get_mut(&exchange.peer) {
                active.inherit_peer_release(&old);
            }
            self.draining
                .begin(exchange.peer, old, connection_id, tokio::time::Instant::now());
        }
        if let Some(active) = self.active.get_mut(&exchange.peer) {
            if let Some(contact) = authenticated_contact.as_ref() {
                active.bind_authority_record(&contact.endpoint.record);
            }
            if let Some(relay) = relay {
                active.set_relay(relay);
            }
        }
        merge_received_revocations(
            self.local_state,
            self.directory,
            self.active,
            self.draining,
            exchange.revocations,
        )?;
        if self.local_state.revocations().contains(&exchange.peer) {
            if let Some(active) = self.active.get(&exchange.peer) {
                active.close(3_u8.into(), b"peer revoked");
            }
            return Ok(());
        }
        let _directory_changed = import_received(self.directory, exchange.contacts, now)?;
        // A relayed session's flow address is neither a route nor an observation.
        let relayed = crate::relay_flow::socket::is_flow_address(route.0);
        if let Some(contact) = authenticated_contact.filter(|_| !relayed) {
            self.directory.remember_authenticated_route(
                &self.local_state.identity().device,
                &contact,
                route.0,
                route.1,
                now,
            )?;
        }
        let mut reachability = exchange.reachability;
        if !relayed {
            reachability.push(exchange.local_reachability);
        }
        let _claims_changed = import_received_reachability(self.directory, reachability, now);
        let page = gossip_page(
            self.local_contact,
            self.directory,
            self.local_state.revocations(),
            unix_time()?,
            self.gossip_cursor,
        );
        self.page_sender.send_replace(page);
        Ok(())
    }
}

#[cfg(test)]
mod recovery_tests;

pub(super) fn reset_network_recovery(
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    noncanonical: &mut BTreeSet<NodeId>,
    pending: [&mut SessionTasks; 3],
    dials: &mut OutboundDials,
    known_networks: &mut Vec<network::InterfaceNetwork>,
) {
    let networks = network::interface_networks();
    // Attempts begun before the change captured the old local contact and
    // route selection. The rest already run on the networks as they are now.
    dials.clear();
    for tasks in pending {
        tasks.end_obsolete(networks.as_deref().unwrap_or_default(), dials);
    }
    if let Ok(networks) = networks {
        super::active::retire_unroutable(active, &networks);
        noncanonical.retain(|peer| active.contains_key(peer));
        *known_networks = networks;
    }
}

pub(super) fn schedule_incoming_peer(
    incoming: Incoming,
    capped_server_config: Option<Arc<quinn::ServerConfig>>,
    device: &Arc<DeviceIdentity>,
    tasks: &mut SessionTasks,
    live: &LiveSessionState<'_>,
) {
    let snapshot = live.snapshot(device);
    // This reads the interfaces once per accepted handshake, which inbound
    // admission bounds per source and the pending pools bound in total.
    let footing = Footing::now([incoming.remote_address().ip()]);
    tasks.spawn(footing, None, async move {
        let connecting = match capped_server_config {
            Some(config) => incoming.accept_with(config),
            None => incoming.accept(),
        };
        let handshake = async move {
            match connecting {
                Ok(connecting) => connecting.await,
                Err(error) => Err(error),
            }
        };
        let authenticated = match tokio::time::timeout(Duration::from_secs(CONNECT_TIMEOUT_SECONDS), handshake).await {
            Ok(Ok(connection)) => {
                let exchange = tokio::time::timeout(
                    Duration::from_secs(SESSION_TIMEOUT_SECONDS),
                    inbound_session(
                        &connection,
                        &SessionAuthentication {
                            local_contact: &snapshot.local_contact,
                            device: &snapshot.device,
                            root_key: &snapshot.root_key,
                            revocations: &snapshot.revocations,
                            page: &snapshot.page,
                            blocks: &snapshot.blocks,
                        },
                    ),
                )
                .await;
                if let Ok(Ok(exchange)) = exchange {
                    Some((exchange, connection))
                } else {
                    connection.close(1_u8.into(), b"authentication failed");
                    None
                }
            }
            _ => None,
        };
        completed(ConnectionOrigin::Inbound, false, authenticated, &snapshot).await
    });
}

pub(super) fn schedule_rendezvous_offers(
    endpoint: &Endpoint,
    offers: Vec<RendezvousOfferEvent>,
    device: &Arc<DeviceIdentity>,
    tasks: &mut SessionTasks,
    live: &LiveSessionState<'_>,
) {
    let mut scheduled = std::collections::BTreeSet::new();
    for offer in offers {
        if tasks.len() >= super::MAX_PENDING_SESSIONS
            || offer.target == live.local_node
            || live.active.contains_key(&offer.target)
            || live.blocks().contains(&offer.target)
            || !live.active.contains_key(&offer.introducer)
            || !scheduled.insert((offer.target, offer.rendezvous_id))
        {
            continue;
        }
        let Some(expected) = live.directory.recovery_authority(&offer.target).cloned() else {
            continue;
        };
        let endpoint = endpoint.clone();
        let snapshot = live.snapshot(device);
        tasks.spawn(Footing::now([offer.address.ip()]), None, async move {
            let authenticated = dial_observed_peer(
                &endpoint,
                &SessionAuthentication {
                    local_contact: &snapshot.local_contact,
                    device: &snapshot.device,
                    root_key: &snapshot.root_key,
                    revocations: &snapshot.revocations,
                    page: &snapshot.page,
                    blocks: &snapshot.blocks,
                },
                &expected,
                offer.address,
            )
            .await;
            completed(ConnectionOrigin::Outbound, false, authenticated, &snapshot).await
        });
    }
}

#[cfg(test)]
pub(super) mod session_tests;
