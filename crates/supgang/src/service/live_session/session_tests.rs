use std::{collections::BTreeMap, collections::BTreeSet, fs, net::SocketAddr, time::Duration};

use quinn::{Connection, Endpoint};

use super::super::replacement_proof::prove as prove_replacement;
use super::{
    ActiveConnection, AuthenticatedExchange, ConnectionOrigin, LiveSessionState, ServiceConfig, SessionAuthorization,
    make_local_contact, unix_time,
};
use crate::{
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    contact::PeerContact,
    identity::DeviceIdentity,
    ids::NodeId,
    membership::{MAX_MEMBERSHIP_LIFETIME_SECONDS, MembershipRoles},
    peer_directory::{PEER_DIRECTORY_FILE_NAME, PeerDirectory},
    peer_stream::{self, StreamKind},
    profile::PeerName,
    reachability::{ReachabilityClaim, ReachabilitySource},
    record::{Capabilities, ENDPOINT_RECORD_VERSION, EndpointRecord, SignedEndpointRecord},
    revocation::{REVOCATION_VERSION, RevocationList, SignedRevocationList},
    state,
    sync::SyncPage,
    transport::{self, TransportIdentity},
};

#[test]
fn simultaneous_replacement_proofs_choose_the_same_preferred_connection() {
    let lower = NodeId::from_bytes([1; 32]);
    let higher = NodeId::from_bytes([2; 32]);
    assert!(super::super::peer_actor::preferred_over_pending(
        lower,
        higher,
        ConnectionOrigin::Inbound,
        ConnectionOrigin::Outbound,
    ));
    assert!(super::super::peer_actor::preferred_over_pending(
        higher,
        lower,
        ConnectionOrigin::Outbound,
        ConnectionOrigin::Inbound,
    ));
    assert!(!super::super::peer_actor::preferred_over_pending(
        lower,
        higher,
        ConnectionOrigin::Outbound,
        ConnectionOrigin::Inbound,
    ));
}

#[test]
fn network_change_drains_obsolete_handshakes_in_every_lane() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let mut tasks = super::SessionTasks::default();
        tasks.spawn(
            super::Footing::default(),
            None,
            std::future::pending::<super::SessionTaskResult>(),
        );
        let mut inbound = super::SessionTasks::default();
        inbound.spawn(
            super::Footing::default(),
            None,
            std::future::pending::<super::SessionTaskResult>(),
        );
        let mut priority = super::SessionTasks::default();
        priority.spawn(
            super::Footing::default(),
            None,
            std::future::pending::<super::SessionTaskResult>(),
        );
        let mut active = BTreeMap::new();
        let mut noncanonical = BTreeSet::new();
        let mut in_flight = super::OutboundDials::default();
        in_flight.start(crate::ids::NodeId::from_bytes([5; 32]), true);
        let mut known_networks = Vec::new();
        super::reset_network_recovery(
            &mut active,
            &mut noncanonical,
            [&mut tasks, &mut inbound, &mut priority],
            &mut in_flight,
            &mut known_networks,
        );
        assert!(!in_flight.round_in_flight());
        assert!(!in_flight.dialing(&crate::ids::NodeId::from_bytes([5; 32])));
        assert_eq!(tasks.len(), 0);
        assert!(tasks.try_join_next().is_none());
        assert!(inbound.try_join_next().is_none());
        assert!(priority.try_join_next().is_none());
    });
    Ok(())
}

#[test]
fn network_change_keeps_only_replacements_begun_on_a_network_still_attached() -> Result<(), Box<dyn std::error::Error>>
{
    transport::build_runtime()?.block_on(async {
        let identity = TransportIdentity::generate()?;
        let server = Endpoint::server(identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client = Endpoint::server(identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let network =
            |address: [u8; 4]| crate::network::InterfaceNetwork::new(address.into(), [255, 255, 255, 0].into());
        let home = network([192, 168, 1, 2]);
        let hotel = network([10, 0, 0, 2]);
        let mut replacements = BTreeMap::new();
        let mut held = Vec::new();
        for (node, on) in [(1, home), (2, hotel)] {
            let (connection, incoming) = connection_pair(&server, &client, identity.key_id()).await?;
            held.push((connection.clone(), incoming));
            replacements.insert(
                NodeId::from_bytes([node; 32]),
                super::PendingReplacement {
                    connection,
                    old_id: 0,
                    origin: ConnectionOrigin::Outbound,
                    footing: super::Footing::on(vec![on], []),
                },
            );
        }
        super::cancel_departed_replacements(&mut replacements, &[home]);
        assert_eq!(
            replacements.keys().copied().collect::<Vec<_>>(),
            [NodeId::from_bytes([1; 32])]
        );
        let open = held
            .iter()
            .map(|(connection, _)| connection.close_reason().is_none())
            .collect::<Vec<_>>();
        assert_eq!(open, [true, false]);
        Ok(())
    })
}

pub(in crate::service) async fn connection_pair(
    server: &Endpoint,
    client: &Endpoint,
    server_key: crate::ids::TransportKeyId,
) -> Result<(Connection, Connection), Box<dyn std::error::Error>> {
    let accepting = server.clone();
    let accepted = tokio::spawn(async move {
        accepting
            .accept()
            .await
            .ok_or("server endpoint closed")?
            .await
            .map_err(|error| error.to_string())
    });
    let outgoing = tokio::time::timeout(
        Duration::from_secs(5),
        client.connect_with(
            transport::pinned_client_config(server_key)?,
            server.local_addr()?,
            "supgang.invalid",
        )?,
    )
    .await??;
    let incoming = accepted.await??;
    Ok((outgoing, incoming))
}

#[test]
fn follow_up_sync_proves_either_canonical_direction_and_rejects_close() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let local = state::initialize(temporary.path().join("state"))?;
        let root = local.identity().root_verifying_key;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: local.revocations().clone(),
        };
        let server_identity = TransportIdentity::generate()?;
        let server = Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = TransportIdentity::generate()?;
        let client = Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let lower = NodeId::from_bytes([1; 32]);
        let higher = NodeId::from_bytes([2; 32]);
        for (client_node, server_node) in [(lower, higher), (higher, lower)] {
            let (client_connection, server_connection) =
                connection_pair(&server, &client, server_identity.key_id()).await?;
            let (client_proved, server_proved) = tokio::join!(
                prove_replacement(
                    &client_connection,
                    client_node,
                    server_node,
                    &page,
                    &root,
                    Duration::from_secs(1)
                ),
                prove_replacement(
                    &server_connection,
                    server_node,
                    client_node,
                    &page,
                    &root,
                    Duration::from_secs(1)
                ),
            );
            assert!(
                client_proved.is_some() && server_proved.is_some(),
                "both peers must complete the follow-up sync"
            );
            client_connection.close(0_u8.into(), b"test complete");
        }
        let (client_connection, server_connection) =
            connection_pair(&server, &client, server_identity.key_id()).await?;
        server_connection.close(2_u8.into(), b"candidate rejected");
        assert!(
            prove_replacement(&client_connection, lower, higher, &page, &root, Duration::from_secs(1))
                .await
                .is_none()
        );
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

#[test]
fn replacement_proof_preserves_service_and_update_streams_before_sync() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let local = state::initialize(temporary.path().join("state"))?;
        let root = local.identity().root_verifying_key;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: local.revocations().clone(),
        };
        let server_identity = TransportIdentity::generate()?;
        let server = Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = TransportIdentity::generate()?;
        let client = Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let (higher_connection, lower_connection) = connection_pair(&server, &client, server_identity.key_id()).await?;
        for (kind, payload) in [
            (StreamKind::Service, b"service".as_slice()),
            (StreamKind::Update, b"update".as_slice()),
        ] {
            let (mut send, _response) = peer_stream::open(&lower_connection, kind).await?;
            send.write_all(payload).await?;
            send.finish()?;
        }
        let lower = NodeId::from_bytes([1; 32]);
        let higher = NodeId::from_bytes([2; 32]);
        let (higher_proof, lower_proof) = tokio::join!(
            prove_replacement(&higher_connection, higher, lower, &page, &root, Duration::from_secs(1)),
            prove_replacement(&lower_connection, lower, higher, &page, &root, Duration::from_secs(1)),
        );
        assert!(lower_proof.is_some(), "the canonical initiator must prove Sync");
        let mut deferred = higher_proof.ok_or("the higher-id peer must prove Sync after earlier streams")?;
        assert_eq!(deferred.len(), 2);
        for (expected_kind, payload) in [
            (StreamKind::Service, b"service".as_slice()),
            (StreamKind::Update, b"update".as_slice()),
        ] {
            let (kind, _send, mut receive) = deferred.pop_front().ok_or("missing deferred stream")?;
            assert_eq!(kind, expected_kind);
            let mut bytes = vec![0; payload.len()];
            receive.read_exact(&mut bytes).await?;
            assert_eq!(bytes, payload);
        }
        higher_connection.close(0_u8.into(), b"test complete");
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

struct RejectedDurableSnapshot {
    events: usize,
    sequence: u64,
    revocations: SignedRevocationList,
    candidates: Vec<EndpointCandidate>,
    local_contact: PeerContact,
    peer_journal_bytes: u64,
}

impl RejectedDurableSnapshot {
    fn capture(
        local_state: &state::LocalState,
        config: &ServiceConfig,
        local_contact: &PeerContact,
        peer_journal: &std::path::Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            events: local_state.event_count(),
            sequence: local_state.sequence(),
            revocations: local_state.revocations().clone(),
            candidates: config.candidates.clone(),
            local_contact: local_contact.clone(),
            peer_journal_bytes: fs::metadata(peer_journal)?.len(),
        })
    }

    fn assert_unchanged(
        &self,
        local_state: &state::LocalState,
        directory: &PeerDirectory,
        config: &ServiceConfig,
        local_contact: &PeerContact,
        peer_journal: &std::path::Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(local_state.event_count(), self.events);
        assert_eq!(local_state.sequence(), self.sequence);
        assert_eq!(local_state.revocations(), &self.revocations);
        assert!(directory.entries().is_empty());
        assert_eq!(config.candidates, self.candidates);
        assert_eq!(local_contact, &self.local_contact);
        assert_eq!(fs::metadata(peer_journal)?.len(), self.peer_journal_bytes);
        Ok(())
    }
}

#[test]
fn rejected_and_unproved_sessions_keep_the_live_one_and_have_no_durable_effect()
-> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        let mut local_state = state::initialize(&state_path)?;
        let local_transport = TransportIdentity::generate()?;
        let listen = SocketAddr::from(([0, 0, 0, 0], 44_330));
        let mut config = ServiceConfig::new(
            PeerName::new("Test Computer")?,
            listen,
            &[SocketAddr::from(([127, 0, 0, 1], 44_330))],
            &[],
        )?;
        let mut local_contact = make_local_contact(&mut local_state, &local_transport, &config)?;
        let peer = DeviceIdentity::generate()?;
        let revoked_peer = DeviceIdentity::generate()?;
        let now = unix_time()?;
        let expires_at = now.saturating_add(MAX_MEMBERSHIP_LIFETIME_SECONDS);
        let membership = local_state.issue_membership(
            &peer.verifying_key(),
            MembershipRoles::DEVICE,
            [51; 32],
            now,
            expires_at,
        )?;
        local_state.issue_membership(
            &revoked_peer.verifying_key(),
            MembershipRoles::DEVICE,
            [52; 32],
            now,
            expires_at,
        )?;
        let received_contact = PeerContact {
            membership,
            endpoint: SignedEndpointRecord::sign(
                EndpointRecord {
                    protocol_version: ENDPOINT_RECORD_VERSION,
                    hive_id: local_state.identity().hive_id,
                    node_id: peer.node_id(),
                    display_name: Some(PeerName::new("Rejected Peer")?),
                    transport_key_id: crate::ids::TransportKeyId::from_public_material(b"rejected-peer"),
                    generation: 0,
                    sequence: 1,
                    issued_at: now,
                    expires_at: now.saturating_add(3_600),
                    candidates: vec![EndpointCandidate::new(
                        CandidateKind::Local,
                        CandidateTransport::QuicV1,
                        SocketAddr::from(([127, 0, 0, 1], 44_331)),
                    )?],
                    capabilities: Capabilities::NONE,
                    services: Vec::new(),
                },
                &peer,
            )?,
        };
        let incoming_revocations = SignedRevocationList::sign(
            RevocationList {
                version: REVOCATION_VERSION,
                hive_id: local_state.identity().hive_id,
                serial: local_state.revocations().list.serial.saturating_add(1),
                issued_at: now.max(local_state.revocations().list.issued_at),
                revoked_nodes: vec![revoked_peer.node_id()],
            },
            local_state.identity().root.as_ref().ok_or("root identity missing")?,
        )?;
        let mut directory = PeerDirectory::open(
            &state_path,
            local_state.identity().root_verifying_key,
            local_state.identity().device.node_id(),
            local_state.revocations(),
        )?;
        let peer_journal = state_path.join(PEER_DIRECTORY_FILE_NAME);
        let before = RejectedDurableSnapshot::capture(&local_state, &config, &local_contact, &peer_journal)?;
        let page = SyncPage {
            contacts: vec![local_contact.clone()],
            reachability: Vec::new(),
            revocations: before.revocations.clone(),
        };
        let (page_sender, _page_receiver) = tokio::sync::watch::channel(page);
        let (event_sender, _event_receiver) = tokio::sync::mpsc::channel(4);
        let mut active = BTreeMap::new();
        let mut noncanonical_outbound = BTreeSet::new();
        let mut actor_tasks = tokio::task::JoinSet::new();
        let mut gossip_cursor = 0_usize;

        let server_identity = TransportIdentity::generate()?;
        let server = Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = TransportIdentity::generate()?;
        let client = Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let (existing, _existing_remote) = connection_pair(&server, &client, server_identity.key_id()).await?;
        let (stale, _stale_remote) = connection_pair(&server, &client, server_identity.key_id()).await?;
        let (duplicate, _duplicate_remote) = connection_pair(&server, &client, server_identity.key_id()).await?;
        let (capacity, _capacity_remote) = connection_pair(&server, &client, server_identity.key_id()).await?;
        let existing_id = existing.stable_id();
        let now = unix_time()?;
        active.insert(
            peer.node_id(),
            ActiveConnection::new(
                existing,
                SessionAuthorization::new(now.saturating_add(60), now).ok_or("authorization expired")?,
                Capabilities::NONE,
            ),
        );

        let local_reachability = ReachabilityClaim::sign(
            received_contact.membership.clone(),
            &peer,
            local_state.identity().device.node_id(),
            SocketAddr::from(([8, 8, 8, 8], 50_000)),
            ReachabilitySource::PeerObserved,
            now,
        )?;

        let exchange = || AuthenticatedExchange {
            peer: peer.node_id(),
            contacts: vec![received_contact.clone()],
            revocations: incoming_revocations.clone(),
            authorization_expires_at: now.saturating_add(60),
            capabilities: Capabilities::NONE,
            reachability: Vec::new(),
            local_reachability: local_reachability.clone(),
        };
        let mut draining = super::super::draining::DrainingConnections::default();
        let mut replacements = BTreeMap::new();
        let mut replacement_tasks = super::Finishing::default();
        let mut quality = super::super::path_quality::PathQualityWatch::default();
        noncanonical_outbound.insert(peer.node_id());
        let preferred_origin = if local_state.identity().device.node_id() < peer.node_id() {
            ConnectionOrigin::Outbound
        } else {
            ConnectionOrigin::Inbound
        };
        LiveSessionState {
            update: None,
            local_node: local_state.identity().device.node_id(),
            local_state: &mut local_state,
            directory: &mut directory,
            config: &mut config,
            local_contact: &mut local_contact,
            active: &mut active,
            draining: &mut draining,
            replacements: &mut replacements,
            replacement_tasks: &mut replacement_tasks,
            quality: &mut quality,
            noncanonical_outbound: &mut noncanonical_outbound,
            known_networks: &[],
            page_sender: &page_sender,
            event_sender: &event_sender,
            actor_tasks: &mut actor_tasks,
            gossip_cursor: &mut gossip_cursor,
        }
        .finish_authenticated(
            stale,
            exchange(),
            (preferred_origin, super::Footing::default()),
            None,
            Some((existing_id.wrapping_add(1), true)),
        )?;
        assert_eq!(
            active.get(&peer.node_id()).map(|active| active.stable_id()),
            Some(existing_id)
        );
        before.assert_unchanged(&local_state, &directory, &config, &local_contact, &peer_journal)?;
        // Dials crossed: whether or not this end already held the fallback
        // when the preferred connection began, it keeps the fallback until
        // the peer proves it has the preferred one too, and closes neither.
        for registered_old in [None, Some((existing_id, true))] {
            let (preferred, _remote) = connection_pair(&server, &client, server_identity.key_id()).await?;
            LiveSessionState {
                update: None,
                local_node: local_state.identity().device.node_id(),
                local_state: &mut local_state,
                directory: &mut directory,
                config: &mut config,
                local_contact: &mut local_contact,
                active: &mut active,
                draining: &mut draining,
                replacements: &mut replacements,
                replacement_tasks: &mut replacement_tasks,
                quality: &mut quality,
                noncanonical_outbound: &mut noncanonical_outbound,
                known_networks: &[],
                page_sender: &page_sender,
                event_sender: &event_sender,
                actor_tasks: &mut actor_tasks,
                gossip_cursor: &mut gossip_cursor,
            }
            .finish_authenticated(
                preferred.clone(),
                exchange(),
                (preferred_origin, super::Footing::default()),
                None,
                registered_old,
            )?;
            let held = active.get(&peer.node_id()).ok_or("fallback dropped before proof")?;
            assert_eq!(held.stable_id(), existing_id);
            assert!(held.close_reason().is_none() && preferred.close_reason().is_none());
            assert!(replacements.remove(&peer.node_id()).is_some());
            replacement_tasks.shutdown().await;
            before.assert_unchanged(&local_state, &directory, &config, &local_contact, &peer_journal)?;
        }
        noncanonical_outbound.remove(&peer.node_id());
        LiveSessionState {
            update: None,
            local_node: local_state.identity().device.node_id(),
            local_state: &mut local_state,
            directory: &mut directory,
            config: &mut config,
            local_contact: &mut local_contact,
            active: &mut active,
            draining: &mut draining,
            replacements: &mut replacements,
            replacement_tasks: &mut replacement_tasks,
            quality: &mut quality,
            noncanonical_outbound: &mut noncanonical_outbound,
            known_networks: &[],
            page_sender: &page_sender,
            event_sender: &event_sender,
            actor_tasks: &mut actor_tasks,
            gossip_cursor: &mut gossip_cursor,
        }
        .finish_authenticated(
            duplicate,
            exchange(),
            (ConnectionOrigin::Outbound, super::Footing::default()),
            None,
            None,
        )?;
        assert_eq!(
            active.get(&peer.node_id()).map(|active| active.stable_id()),
            Some(existing_id)
        );
        before.assert_unchanged(&local_state, &directory, &config, &local_contact, &peer_journal)?;

        let _existing = active.remove(&peer.node_id()).ok_or("existing connection missing")?;
        config.max_active_peers = 0;
        LiveSessionState {
            update: None,
            local_node: local_state.identity().device.node_id(),
            local_state: &mut local_state,
            directory: &mut directory,
            config: &mut config,
            local_contact: &mut local_contact,
            active: &mut active,
            draining: &mut draining,
            replacements: &mut replacements,
            replacement_tasks: &mut replacement_tasks,
            quality: &mut quality,
            noncanonical_outbound: &mut noncanonical_outbound,
            known_networks: &[],
            page_sender: &page_sender,
            event_sender: &event_sender,
            actor_tasks: &mut actor_tasks,
            gossip_cursor: &mut gossip_cursor,
        }
        .finish_authenticated(
            capacity,
            exchange(),
            (ConnectionOrigin::Outbound, super::Footing::default()),
            None,
            None,
        )?;
        assert!(active.is_empty());
        before.assert_unchanged(&local_state, &directory, &config, &local_contact, &peer_journal)?;

        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
