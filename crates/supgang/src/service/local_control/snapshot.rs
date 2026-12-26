//! Immutable service state published for read-only local-control replies.
//!
//! The service loop is the only writer. It publishes a snapshot before it
//! waits for work and before it replies to a mutation, so a reply never shows
//! state older than an acknowledged change. A connection the loop replaces
//! closes only after the snapshot listing its successor is published: a
//! snapshot reads connection liveness live, so closing it earlier would show
//! the peer disconnected while it holds a working connection. Every answer re-checks record
//! expiry against the clock at answer time, so a snapshot can never serve a
//! signed record past its expiry.

use std::{collections::BTreeMap, net::SocketAddr, str::FromStr, sync::Arc};

use ed25519_dalek::VerifyingKey;
use tokio::sync::watch;

use super::{internet_reachability, is_supervised};
use crate::{
    cli_peer,
    contact::PeerContact,
    control::{ConnectionEvent, ControlReply, ControlRequest, ControlStatus},
    error_class::{CommandError, ErrorClass},
    gang_name::GangNameBook,
    ids::NodeId,
    member_block::BlockedMembers,
    peer_directory::PeerDirectory,
    release::ReleaseIdentity,
    router_mapping::RouterMappingStatus,
    service::{
        active::{ActiveConnection, ConnectionView},
        relay_path::RelayPath,
        release_awareness::current_update_notice,
        tunnel::ExposureView,
        unix_time,
    },
    state::LocalState,
};

/// Latest published snapshot; `None` until the loop first publishes one.
pub(in crate::service) type SnapshotReceiver = watch::Receiver<Option<Arc<ControlSnapshot>>>;

/// What every read-only request needs, captured from the single state owner.
pub(in crate::service) struct ControlSnapshot {
    release_identity: ReleaseIdentity,
    instance_id: String,
    listen: SocketAddr,
    anchor_mode: bool,
    router_mapping: RouterMappingStatus,
    hive_id: String,
    node_id: NodeId,
    root_key: VerifyingKey,
    member_count: usize,
    event_count: usize,
    local_contact: PeerContact,
    directory: Arc<PeerDirectory>,
    connections: BTreeMap<NodeId, ConnectionView>,
    recent_connections: Vec<ConnectionEvent>,
    exposures: ExposureView,
    blocked: BlockedMembers,
    relay_path: Option<RelayPath>,
    gang_names: Arc<GangNameBook>,
    revocation_serial: u64,
}

/// Borrowed loop state from which a snapshot is captured.
pub(in crate::service) struct SnapshotSource<'a> {
    pub(in crate::service) local_state: &'a LocalState,
    pub(in crate::service) directory: &'a PeerDirectory,
    pub(in crate::service) active: &'a BTreeMap<NodeId, ActiveConnection>,
    pub(in crate::service) local_contact: &'a PeerContact,
    pub(in crate::service) release_identity: &'a ReleaseIdentity,
    pub(in crate::service) instance_id: &'a str,
    pub(in crate::service) listen: SocketAddr,
    pub(in crate::service) anchor_mode: bool,
    pub(in crate::service) router_mapping: RouterMappingStatus,
    pub(in crate::service) exposures: ExposureView,
    pub(in crate::service) blocked: BlockedMembers,
    pub(in crate::service) recent_connections: Vec<ConnectionEvent>,
    pub(in crate::service) relay_path: Option<&'a RelayPath>,
}

/// The loop's single publishing handle.
pub(in crate::service) struct ControlPublisher {
    sender: watch::Sender<Option<Arc<ControlSnapshot>>>,
}

impl ControlPublisher {
    pub(in crate::service) fn new() -> (Self, SnapshotReceiver) {
        let (sender, receiver) = watch::channel(None);
        (Self { sender }, receiver)
    }

    /// Captures and publishes the current state, reusing the previous
    /// directory copy when the directory has not changed since.
    pub(in crate::service) fn publish(&self, source: SnapshotSource<'_>) -> Arc<ControlSnapshot> {
        let reusable = self
            .sender
            .borrow()
            .as_ref()
            .map(|previous| Arc::clone(&previous.directory))
            .filter(|previous| previous.revision() == source.directory.revision());
        let directory = reusable.unwrap_or_else(|| Arc::new(source.directory.read_only_view()));
        let gang_names = self.reusable_gang_names(source.local_state);
        let identity = source.local_state.identity();
        let snapshot = Arc::new(ControlSnapshot {
            release_identity: source.release_identity.clone(),
            instance_id: source.instance_id.to_owned(),
            listen: source.listen,
            anchor_mode: source.anchor_mode,
            router_mapping: source.router_mapping,
            hive_id: identity.hive_id.to_string(),
            node_id: identity.device.node_id(),
            root_key: identity.root_verifying_key,
            member_count: source.local_state.member_count(),
            event_count: source.local_state.event_count(),
            local_contact: source.local_contact.clone(),
            directory,
            connections: source
                .active
                .iter()
                .map(|(node, connection)| (*node, connection.control_view()))
                .collect(),
            recent_connections: source.recent_connections,
            exposures: source.exposures,
            blocked: source.blocked,
            relay_path: source.relay_path.cloned(),
            gang_names,
            revocation_serial: source.local_state.revocations().list.serial,
        });
        self.sender.send_replace(Some(Arc::clone(&snapshot)));
        snapshot
    }
}

impl ControlPublisher {
    /// The previous book while neither the gang-name map nor the revocation
    /// list changed, so publishing stays cheap on every loop turn.
    fn reusable_gang_names(&self, local_state: &LocalState) -> Arc<GangNameBook> {
        let current = (
            local_state.gang_names().map(|signed| signed.map.serial),
            local_state.revocations().list.serial,
        );
        self.sender
            .borrow()
            .as_ref()
            .filter(|previous| previous.gang_names_key() == current)
            .map_or_else(
                || Arc::new(cli_peer::book_from_state(local_state)),
                |previous| Arc::clone(&previous.gang_names),
            )
    }
}

impl ControlSnapshot {
    fn gang_names_key(&self) -> (Option<u64>, u64) {
        (self.gang_names.map().map(|map| map.serial), self.revocation_serial)
    }

    /// Answers a read-only request, or returns `None` for any other request.
    pub(in crate::service) fn answer(&self, request: &ControlRequest) -> Option<ControlReply> {
        let reply = match request {
            ControlRequest::Exposures => self.exposures.reply(),
            ControlRequest::GangNames => ControlReply::GangNames {
                value: cli_peer::gang_names_output(&self.gang_names),
            },
            ControlRequest::BlockedMembers => ControlReply::BlockedMembers {
                members: self.blocked.entries(),
            },
            ControlRequest::Status => self.status(),
            ControlRequest::Peers => self.peers(),
            ControlRequest::Resolve(node_id) => self.resolve(*node_id),
            // Relay counters live behind the relay runtime's own locks, not in
            // loop-owned state, so they are read live rather than copied in.
            ControlRequest::RelayStatus => self.relay_path.as_ref().map_or_else(
                || ControlReply::error("this service has no relay runtime".to_owned()),
                |path| ControlReply::RelayRuntime {
                    value: path.runtime_status(),
                },
            ),
            _ => return None,
        };
        Some(reply)
    }

    fn status(&self) -> ControlReply {
        let now = unix_time().unwrap_or(0);
        ControlReply::Status {
            value: ControlStatus {
                version: self.release_identity.version().to_owned(),
                commit: self.release_identity.commit_str().to_owned(),
                process_id: std::process::id(),
                startup_id: crate::control::startup_id(),
                instance_id: self.instance_id.clone(),
                restart_supported: is_supervised(),
                name: self
                    .local_contact
                    .endpoint
                    .record
                    .display_name
                    .as_ref()
                    .map_or_else(|| "computer".to_owned(), ToString::to_string),
                hive_id: self.hive_id.clone(),
                node_id: self.node_id.to_string(),
                listen: self.listen.to_string(),
                active_peers: self.connections.len(),
                known_peers: self.directory.entries().len(),
                router_mapping: self.router_mapping.name().to_owned(),
                internet_reachability: internet_reachability(
                    &self.local_contact,
                    self.router_mapping,
                    &self.directory,
                    self.node_id,
                    now,
                )
                .to_owned(),
                connection_recovery: "automatic-multi-path".to_owned(),
                mode: if self.anchor_mode { "anchor" } else { "device" }.to_owned(),
                member_count: self.member_count,
                event_count: self.event_count,
                recent_connections: self.recent_connections.clone(),
                blocked_members: self.blocked.node_ids(),
                obeys_remote_signing: true,
                tunnel_log: self.exposures.log_health(),
                limited_exposures: self.exposures.limited(),
                update_notice: current_update_notice(&self.release_identity, &self.connections, &self.directory, now),
            },
        }
    }

    fn peers(&self) -> ControlReply {
        let now = match unix_time() {
            Ok(now) => now,
            Err(error) => return ControlReply::error(error.to_string()),
        };
        let directory = &*self.directory;
        let mut value = cli_peer::peers_from_directory(
            directory,
            &self.root_key,
            now,
            cli_peer::running_local_row(&self.local_contact, directory, now),
        );
        if let Some(this_computer) = value.this_computer.as_mut() {
            this_computer.release = Some(crate::release::ReleaseInfo::from(&self.release_identity));
        }
        let tunnel_limit = self.exposures.per_peer_limit();
        let names = value
            .peers
            .iter()
            .map(|peer| (peer.node_id.clone(), peer.name.clone()))
            .collect::<BTreeMap<_, _>>();
        for peer in &mut value.peers {
            let connection = NodeId::from_str(&peer.node_id)
                .ok()
                .and_then(|node| self.connections.get(&node))
                .filter(|connection| connection.is_live(now));
            peer.connected = Some(connection.is_some());
            peer.release = connection
                .and_then(ConnectionView::peer_release)
                .map(crate::release::ReleaseInfo::from);
            peer.connection = connection.map(|connection| {
                let statistics = connection.connection().stats();
                let route = connection.route();
                crate::cli_peer_types::PeerConnection {
                    // A relayed session's flow address is local bookkeeping: never shown.
                    remote_address: (route == crate::cli_peer_types::RouteRelay::Direct).then(|| {
                        crate::candidate::canonical_socket_address(connection.connection().remote_address()).to_string()
                    }),
                    route: Some(crate::cli_peer_types::PeerRoute::of(route, &names)),
                    received_datagrams: statistics.udp_rx.datagrams,
                    sent_datagrams: statistics.udp_tx.datagrams,
                    path: Some((&statistics.path).into()),
                    active_tunnels: Some(connection.active_tunnels()),
                    tunnel_limit: Some(tunnel_limit),
                }
            });
        }
        value.update_notice = current_update_notice(&self.release_identity, &self.connections, directory, now);
        cli_peer::apply_blocks(&self.blocked, &mut value);
        cli_peer::apply_gang_names(&self.gang_names, &mut value);
        ControlReply::Peers { value }
    }

    fn resolve(&self, node_id: NodeId) -> ControlReply {
        let mut reply = self.resolve_record(node_id);
        if let ControlReply::Resolve { value } = &mut reply {
            cli_peer::apply_gang_name_to_resolve(&self.gang_names, value);
        }
        reply
    }

    fn resolve_record(&self, node_id: NodeId) -> ControlReply {
        let now = match unix_time() {
            Ok(now) => now,
            Err(error) => return ControlReply::error(error.to_string()),
        };
        if node_id != self.node_id {
            return cli_peer::resolve_from_directory(&self.directory, node_id, now)
                .map_or_else(CommandError::into_reply, |value| ControlReply::Resolve { value });
        }
        // This computer answers for itself from the record it signs, as any
        // member would answer for it: checked now against the root, its
        // membership, the record's validity and the revocations known here, so
        // a record this service holds but could no longer prove is refused.
        if self.directory.is_revoked(&node_id) {
            return CommandError::new(ErrorClass::PeerRevoked, "this computer's identity is revoked").into_reply();
        }
        match self.local_contact.verify(&self.root_key, now) {
            Ok(()) => ControlReply::Resolve {
                value: cli_peer::resolve_local_live(&self.local_contact, &self.directory, now),
            },
            Err(error) => CommandError::new(
                ErrorClass::PeerRecordUnavailable,
                format!("this computer's signed record is not currently valid: {error}"),
            )
            .into_reply(),
        }
    }
}
