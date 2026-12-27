//! Private control, revocation, peer-event, and shutdown handling.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    time::Duration,
};

use quinn::Connection;

use super::{
    PeerEvent, ServiceError,
    active::{ActiveConnection, deauthorize_revoked, prune_unauthorized, source_is_authorized},
    gossip_page, rendezvous, unix_time,
};
use crate::{
    contact::PeerContact,
    control::{self, ControlReply, ControlRequest},
    ids::NodeId,
    peer_directory::PeerDirectory,
    router_mapping::RouterMappingStatus,
    state::LocalState,
    sync::{MAX_SYNC_CONTACTS, SyncPage},
};

mod acceptor;
mod agent_keygen_control;
mod agent_sign_control;
mod block_control;
mod snapshot;
pub(super) use acceptor::{CONTROL_FORWARD_QUEUE, ControlAcceptor, ForwardedControl};
pub(super) use snapshot::{ControlPublisher, ControlSnapshot, SnapshotSource};
mod reachability;
mod root_control;
mod update_control;
use update_control::queue_update;
mod tunnel_control;
use reachability::internet_reachability;

const REVOCATION_INTAKE_INTERVAL: Duration = Duration::from_millis(50);
const SYNC_MUTATION_INTERVAL: Duration = Duration::from_millis(250);
const PEER_SYNC_MUTATION_INTERVAL: Duration = Duration::from_secs(2);

pub(super) struct SyncMutationBudget {
    last_global: Option<tokio::time::Instant>,
    last_peer: BTreeMap<NodeId, tokio::time::Instant>,
}

impl SyncMutationBudget {
    pub(super) const fn new() -> Self {
        Self {
            last_global: None,
            last_peer: BTreeMap::new(),
        }
    }

    fn allow(&mut self, peer: NodeId, now: tokio::time::Instant) -> bool {
        if self
            .last_global
            .is_some_and(|last| now.saturating_duration_since(last) < SYNC_MUTATION_INTERVAL)
            || self
                .last_peer
                .get(&peer)
                .is_some_and(|last| now.saturating_duration_since(*last) < PEER_SYNC_MUTATION_INTERVAL)
        {
            return false;
        }
        self.last_global = Some(now);
        self.last_peer.insert(peer, now);
        true
    }
}

pub(super) fn publish_gossip_if(
    changed: bool,
    sender: &tokio::sync::watch::Sender<SyncPage>,
    local_contact: &PeerContact,
    directory: &PeerDirectory,
    local_state: &LocalState,
    cursor: &mut usize,
) -> Result<(), ServiceError> {
    if changed {
        sender.send_replace(gossip_page(
            local_contact,
            directory,
            local_state.revocations(),
            unix_time()?,
            cursor,
        ));
    }
    Ok(())
}

pub(super) fn import_received(
    directory: &mut PeerDirectory,
    contacts: Vec<PeerContact>,
    now: u64,
) -> Result<bool, ServiceError> {
    directory
        .import_page(
            contacts.into_iter().take(MAX_SYNC_CONTACTS.saturating_add(1)).collect(),
            now,
        )
        .map_err(Into::into)
}

pub(super) fn import_received_reachability(
    directory: &mut PeerDirectory,
    claims: Vec<crate::reachability::ReachabilityClaim>,
    now: u64,
) -> bool {
    let mut changed = false;
    for claim in claims
        .into_iter()
        .take(crate::reachability::MAX_REACHABILITY_CLAIMS.saturating_add(1))
    {
        // A relayed flow's synthetic address is never reachability evidence.
        if crate::relay_flow::socket::is_flow_address(claim.address) {
            continue;
        }
        changed |= directory.import_reachability(claim, now).unwrap_or(false);
    }
    changed
}

pub(super) fn apply_received_revocations(
    local_state: &mut LocalState,
    incoming: crate::revocation::SignedRevocationList,
) -> Result<bool, ServiceError> {
    let changed = local_state.merge_revocations(incoming)?;
    if local_state
        .revocations()
        .contains(&local_state.identity().device.node_id())
    {
        return Err(ServiceError::LocalRevoked);
    }
    Ok(changed)
}

pub(super) fn merge_received_revocations(
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    draining: &mut super::draining::DrainingConnections,
    incoming: crate::revocation::SignedRevocationList,
) -> Result<bool, ServiceError> {
    let changed = apply_received_revocations(local_state, incoming)?;
    if changed {
        deauthorize_revoked(active, local_state.revocations());
        draining.invalidate_revoked(local_state.revocations());
        directory.set_revocations(local_state.revocations())?;
    }
    Ok(changed)
}

pub(super) async fn revocation_listener(
    connection: Connection,
    peer: NodeId,
    events: tokio::sync::mpsc::Sender<PeerEvent>,
) {
    let connection_id = connection.stable_id();
    loop {
        let received = crate::sync::receive_revocation_notice(&connection).await;
        tokio::time::sleep(REVOCATION_INTAKE_INTERVAL).await;
        if let Ok(revocations) = received {
            if events
                .send(PeerEvent::Revocations {
                    peer,
                    connection_id,
                    revocations,
                })
                .await
                .is_err()
            {
                return;
            }
        } else {
            return;
        }
    }
}

mod peer_events;
pub(super) use peer_events::{PeerEventState, process_peer_events};

fn is_current_connection(active: &BTreeMap<NodeId, ActiveConnection>, peer: NodeId, connection_id: usize) -> bool {
    connection_event_is_current(active.get(&peer).map(|active| active.stable_id()), connection_id)
}

pub(super) fn connection_event_is_current(current_id: Option<usize>, event_id: usize) -> bool {
    current_id == Some(event_id)
}

fn close_if_revoked(active: &mut BTreeMap<NodeId, ActiveConnection>, local_state: &LocalState, peer: NodeId) -> bool {
    if !local_state.revocations().contains(&peer) {
        return false;
    }
    if let Some(connection) = active.remove(&peer) {
        connection.invalidate(b"peer revoked");
    }
    true
}

pub(super) struct ControlView<'a> {
    pub(super) draining: &'a mut super::draining::DrainingConnections,
    pub instance_id: &'a str,
    pub restart_requested: &'a mut bool,
    pub state_directory: &'a std::path::Path,
    pub update_delivery: &'a mut super::update_delivery::UpdateDeliveryQueue,
    pub listen: SocketAddr,
    pub local_contact: &'a mut crate::contact::PeerContact,
    pub config: &'a mut super::ServiceConfig,
    pub transport_identity: &'a crate::transport::TransportIdentity,
    pub router_mapping: RouterMappingStatus,
    pub anchor_mode: bool,
    pub blocks: &'a super::blocks::Blocks,
    pub tunnels: &'a super::tunnel::TunnelRuntime,
    pub relay_grants: &'a super::relay_grants::RelayGrantRuntime,
    pub relay_path: Option<&'a super::relay_path::RelayPath>,
    pub tunnel_tasks: &'a mut tokio::task::JoinSet<()>,
    pub sign_tasks: &'a mut tokio::task::JoinSet<()>,
    pub recent_connections: Vec<crate::control::ConnectionEvent>,
    pub publisher: &'a ControlPublisher,
    /// Peers that became known or authorized and are owed a prompt dial.
    pub fresh_peers: &'a mut super::fresh_peers::FreshPeers,
    /// Peers connected at least once since this service started.
    pub connected_before: &'a BTreeSet<NodeId>,
}

impl ControlView<'_> {
    /// Publishes the current state, then closes the connections it no longer
    /// lists. Until this publication, readers still see a superseded
    /// connection open, so no read finds a peer between two connections.
    fn publish(
        &mut self,
        local_state: &LocalState,
        directory: &PeerDirectory,
        active: &BTreeMap<NodeId, ActiveConnection>,
    ) -> std::sync::Arc<ControlSnapshot> {
        let snapshot = self.publisher.publish(SnapshotSource {
            local_state,
            directory,
            active,
            local_contact: self.local_contact,
            release_identity: &self.config.release_identity,
            instance_id: self.instance_id,
            listen: self.listen,
            anchor_mode: self.anchor_mode,
            router_mapping: self.router_mapping,
            blocked: self.blocks.current(),
            exposures: self.tunnels.exposure_view(),
            recent_connections: self.recent_connections.clone(),
            relay_path: self.relay_path,
        });
        self.draining.close_superseded();
        snapshot
    }
}

pub(super) enum ControlActivity<T> {
    Control(bool),
    Incoming(T),
}

/// Publishes the loop's current state for read-only replies, then waits for
/// a forwarded request, an inbound QUIC attempt, or the wait deadline.
pub(super) async fn poll_control_or_incoming<T>(
    forwarded: &mut tokio::sync::mpsc::Receiver<ForwardedControl>,
    incoming: impl std::future::Future<Output = T>,
    wait: Duration,
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    mut view: ControlView<'_>,
) -> Result<ControlActivity<T>, ServiceError> {
    let _published = view.publish(local_state, directory, active);
    // Only taking a forwarded request is cancellation-safe: a request left in
    // the queue is taken on a later turn. Once taken, the request/reply
    // transaction must finish even if an inbound QUIC attempt arrives.
    // Otherwise that traffic can drop commands, including a reply to an owner
    // mutation that has already been committed.
    let received = tokio::select! {
        received = tokio::time::timeout(wait, forwarded.recv()) => received,
        value = incoming => return Ok(ControlActivity::Incoming(value)),
    };
    match received {
        Err(_elapsed) => Ok(ControlActivity::Control(false)),
        Ok(None) => Err(control::ControlError::Io(std::io::Error::other("local control acceptor stopped")).into()),
        Ok(Some(ForwardedControl {
            stream,
            request,
            root_permit,
        })) => {
            let Ok(stream) = tokio::net::UnixStream::from_std(stream) else {
                return Ok(ControlActivity::Control(false));
            };
            let changed = handle_control(stream, (request, root_permit), local_state, directory, active, view).await?;
            #[cfg(test)]
            super::test_controls::linger_after_control();
            Ok(ControlActivity::Control(changed))
        }
    }
}

async fn handle_control(
    mut stream: tokio::net::UnixStream,
    (request, root_permit): (ControlRequest, Option<tokio::sync::OwnedSemaphorePermit>),
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    mut view: ControlView<'_>,
) -> Result<bool, ServiceError> {
    if let Some(refused) = block_control::refusal(&request, &view) {
        let _write = tokio::time::timeout(Duration::from_secs(2), control::write_reply(&mut stream, &refused)).await;
        return Ok(false);
    }
    match &request {
        ControlRequest::Connect { target, name, framed } => {
            tunnel_control::connect(
                (stream, *framed),
                (*target, *name, view.connected_before.contains(target)),
                local_state,
                active,
                view.tunnels,
                view.tunnel_tasks,
            )
            .await;
            return Ok(false);
        }
        ControlRequest::AgentSign {
            target,
            request: payload,
            length,
        } => {
            agent_sign_control::handle(
                stream,
                *target,
                payload.clone(),
                *length,
                local_state,
                active,
                view.sign_tasks,
            )
            .await;
            return Ok(false);
        }
        ControlRequest::AgentKeygen {
            target,
            request: payload,
            length,
        } => {
            agent_keygen_control::handle(
                stream,
                *target,
                payload.clone(),
                *length,
                local_state,
                active,
                view.sign_tasks,
            )
            .await;
            return Ok(false);
        }
        _ => {}
    }
    let (reply, changed) = match &request {
        ControlRequest::Invite { .. }
        | ControlRequest::Publish { .. }
        | ControlRequest::Import { .. }
        | ControlRequest::NameSet { .. }
        | ControlRequest::Advertise { .. }
        | ControlRequest::Unadvertise { .. } => {
            let (reply, effect) = root_operation(&request, local_state, directory, &mut view)?;
            if let Some(peer) = effect.fresh_peer {
                view.fresh_peers.notify(peer);
            }
            (Some(reply), effect.gossip)
        }
        ControlRequest::AddMapped { address } => {
            let result = tunnel_control::add_mapped_endpoint(
                view.tunnels,
                view.state_directory,
                (*address).into(),
                view.config,
                local_state,
                view.transport_identity,
                view.local_contact,
            );
            match result {
                Ok(changed) => (Some(ControlReply::EndpointChanged), changed),
                Err(tunnel_control::PublicationError::Policy(message)) => (Some(ControlReply::error(message)), false),
                Err(tunnel_control::PublicationError::Authority(error)) => return Err(error),
            }
        }
        ControlRequest::TunnelLimits {
            per_peer,
            total,
            idle_seconds,
        } => Some(
            match view.tunnels.save_limits(
                view.state_directory,
                usize::from(*per_peer),
                usize::from(*total),
                u64::from(*idle_seconds),
            ) {
                Ok(()) => ControlReply::LimitsSaved,
                Err(message) => ControlReply::error(message),
            },
        )
        .into_unchanged(),
        ControlRequest::Expose { .. } | ControlRequest::ExposeTarget { .. } | ControlRequest::ExposeAccess { .. } => {
            Some(tunnel_control::expose(
                view.tunnels,
                view.state_directory,
                local_state.revocations(),
                &request,
            ))
            .into_unchanged()
        }
        ControlRequest::Restart => {
            Some(restart_reply(view.instance_id, view.restart_requested, is_supervised())).into_unchanged()
        }
        ControlRequest::GangNameSet { name, target, replace } => {
            let update = crate::gang_name::GangNameUpdate::Set {
                name: name.clone(),
                node_id: *target,
                replace: *replace,
            };
            let (reply, changed) = gang_name_from_control(local_state, &update)?;
            (Some(reply), changed)
        }
        ControlRequest::GangNameRemove(name) => {
            let update = crate::gang_name::GangNameUpdate::Remove { name: name.clone() };
            let (reply, changed) = gang_name_from_control(local_state, &update)?;
            (Some(reply), changed)
        }
        ControlRequest::Revoke(node_id) => {
            let (reply, changed) = revoke_from_control(local_state, directory, active, view.draining, *node_id)?;
            (Some(reply), changed)
        }
        ControlRequest::Block { target, blocked, lost } => Some(block_control::change(
            *target,
            (*blocked, *lost),
            local_state,
            active,
            &mut view,
        ))
        .into_unchanged(),
        // A grant change is an owner mutation of signed relay state, so it
        // runs on the service loop like any other change.
        ControlRequest::Relay(change) => Some(unix_time().map_or_else(
            |error| ControlReply::error(error.to_string()),
            |now| {
                view.relay_grants
                    .change_from_control(view.state_directory, local_state, change.into_change(now), now)
            },
        ))
        .into_unchanged(),
        ControlRequest::Update { target, digest } => {
            let (reply, changed) = queue_update(
                view.state_directory,
                view.update_delivery,
                local_state,
                *target,
                *digest,
            );
            (Some(reply), changed)
        }
        // Read-only requests reach the loop only before its first snapshot;
        // they are answered from the snapshot published below.
        ControlRequest::Status
        | ControlRequest::Peers
        | ControlRequest::Resolve(_)
        | ControlRequest::Exposures
        | ControlRequest::RelayStatus
        | ControlRequest::GangNames
        | ControlRequest::BlockedMembers
        | ControlRequest::Connect { .. }
        | ControlRequest::AgentSign { .. }
        | ControlRequest::AgentKeygen { .. } => None.into_unchanged(),
    };
    // Publish before replying, so no reader sees state older than a change
    // this reply acknowledges.
    let snapshot = view.publish(local_state, directory, active);
    let reply = reply
        .or_else(|| snapshot.answer(&request))
        .unwrap_or_else(unreachable_connect_reply);
    // The root operation's work, its re-sign and the snapshot are complete.
    // Free the slot before replying, so a client that sends its next root
    // operation the moment this reply arrives never finds the slot held.
    drop(root_permit);
    let _write = tokio::time::timeout(Duration::from_secs(2), control::write_reply(&mut stream, &reply)).await;
    Ok(changed)
}

fn root_operation(
    request: &ControlRequest,
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    view: &mut ControlView<'_>,
) -> Result<(ControlReply, root_control::RootEffect), ServiceError> {
    let mut context = root_control::RootContext {
        state_directory: view.state_directory,
        local_state,
        directory,
        config: view.config,
        transport_identity: view.transport_identity,
        local_contact: view.local_contact,
    };
    match request {
        ControlRequest::Invite {
            expected_node,
            days,
            introducer,
            request,
        } => root_control::invite(&mut context, *expected_node, *days, *introducer, request),
        ControlRequest::Publish { hours, port } => root_control::publish(&mut context, *hours, *port),
        ControlRequest::Import { contact } => root_control::import(&mut context, contact),
        ControlRequest::NameSet { name } => root_control::name_set(&mut context, name),
        ControlRequest::Advertise { advert } => root_control::advertise(&mut context, Ok(advert.clone())),
        ControlRequest::Unadvertise { name } => root_control::advertise(&mut context, Err(name.clone())),
        _ => Ok((
            ControlReply::error("not a root operation".to_owned()),
            root_control::RootEffect::default(),
        )),
    }
}

fn unreachable_connect_reply() -> ControlReply {
    ControlReply::Error {
        code: None,
        message: "local tunnel request was not admitted".to_owned(),
    }
}

fn is_supervised() -> bool {
    std::env::var_os("SUPGANG_SUPERVISED").is_some_and(|value| value == "1")
}

fn restart_reply(instance_id: &str, requested: &mut bool, supervised: bool) -> ControlReply {
    if !supervised {
        return ControlReply::Error {
            code: None,
            message: "this foreground process has no background supervisor to restart it".to_owned(),
        };
    }
    *requested = true;
    ControlReply::Restarting {
        instance_id: instance_id.to_owned(),
    }
}

trait UnchangedReply {
    fn into_unchanged(self) -> (Option<ControlReply>, bool);
}

impl UnchangedReply for Option<ControlReply> {
    fn into_unchanged(self) -> (Option<ControlReply>, bool) {
        (self, false)
    }
}

fn revoke_from_control(
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    draining: &mut super::draining::DrainingConnections,
    node_id: NodeId,
) -> Result<(ControlReply, bool), ServiceError> {
    let before = local_state.revocations().list.serial;
    let result = unix_time().and_then(|now| local_state.revoke(node_id, now).map_err(ServiceError::from));
    let revocations = match result {
        Ok(revocations) => revocations,
        Err(error) if authoritative_persistence_failed(&error) => return Err(error),
        Err(error) => {
            return Ok((
                ControlReply::Error {
                    code: None,
                    message: error.to_string(),
                },
                false,
            ));
        }
    };
    let changed = revocations.list.serial > before;
    if changed {
        deauthorize_revoked(active, &revocations);
        draining.invalidate_revoked(&revocations);
    }
    if changed {
        directory.set_revocations(&revocations)?;
    }
    Ok((
        ControlReply::Revoked {
            node_id: node_id.to_string(),
            serial: revocations.list.serial,
            changed,
        },
        changed,
    ))
}

/// Applies one root gang-name change. Propagation to other members follows
/// from the service loop publishing the new map to every session.
fn gang_name_from_control(
    local_state: &mut LocalState,
    update: &crate::gang_name::GangNameUpdate,
) -> Result<(ControlReply, bool), ServiceError> {
    let result = unix_time().and_then(|now| local_state.update_gang_names(update, now).map_err(ServiceError::from));
    match result {
        Ok((signed, changed)) => Ok((gang_name_reply(signed.as_ref(), update, changed), false)),
        Err(error) if authoritative_persistence_failed(&error) => Err(error),
        Err(error) => Ok((
            ControlReply::Error {
                code: None,
                message: error.to_string(),
            },
            false,
        )),
    }
}

/// The reply both the running service and the offline CLI path give.
fn gang_name_reply(
    signed: Option<&crate::gang_name::SignedGangNameMap>,
    update: &crate::gang_name::GangNameUpdate,
    changed: bool,
) -> ControlReply {
    let name = match update {
        crate::gang_name::GangNameUpdate::Set { name, .. } | crate::gang_name::GangNameUpdate::Remove { name } => name,
    };
    ControlReply::GangNameChanged {
        name: name.to_string(),
        node_id: signed
            .and_then(|signed| signed.map.get(name))
            .and_then(|entry| entry.node_id)
            .map(|node_id| node_id.to_string()),
        serial: signed.map_or(0, |signed| signed.map.serial),
        changed,
    }
}

const fn authoritative_persistence_failed(error: &ServiceError) -> bool {
    matches!(
        error,
        ServiceError::State(
            crate::state::StateError::Journal(_)
                | crate::state::StateError::Storage(_)
                | crate::state::StateError::ReadOnlySnapshot
        )
    )
}

#[cfg(test)]
mod tests;
