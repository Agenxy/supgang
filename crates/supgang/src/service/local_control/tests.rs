use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
};

/// One service's loop-owned state, enough to dispatch control requests.
struct LoopState {
    path: std::path::PathBuf,
    local_state: state::LocalState,
    directory: PeerDirectory,
    contact: PeerContact,
    peer: DeviceIdentity,
    draining: super::super::draining::DrainingConnections,
    updates: UpdateDeliveryQueue,
    tunnels: super::super::tunnel::TunnelRuntime,
    relay_grants: super::super::relay_grants::RelayGrantRuntime,
    blocks: super::super::blocks::Blocks,
    config: super::super::ServiceConfig,
    transport_identity: crate::transport::TransportIdentity,
    tunnel_tasks: tokio::task::JoinSet<()>,
    sign_tasks: tokio::task::JoinSet<()>,
    restart: bool,
    fresh_peers: super::super::fresh_peers::FreshPeers,
}

impl LoopState {
    fn new(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let mut local_state = state::initialize(path)?;
        let device = DeviceIdentity::generate()?;
        let contact = signed_contact(&mut local_state, &device, 44_330)?;
        let peer = DeviceIdentity::generate()?;
        let peer_contact = signed_contact(&mut local_state, &peer, 44_331)?;
        let mut directory = PeerDirectory::open(
            path,
            local_state.identity().root_verifying_key,
            local_state.identity().device.node_id(),
            local_state.revocations(),
        )?;
        directory.import(peer_contact, 50)?;
        let fresh_peers = super::super::fresh_peers::FreshPeers::new(&directory);
        let relay_grants =
            super::super::relay_grants::RelayGrantRuntime::load(path, &local_state.identity().root_verifying_key);
        Ok(Self {
            path: path.to_path_buf(),
            local_state,
            directory,
            contact,
            peer,
            draining: super::super::draining::DrainingConnections::default(),
            updates: UpdateDeliveryQueue::open(path, 50)?,
            tunnels: super::super::tunnel::TunnelRuntime::new(path)?,
            relay_grants,
            blocks: super::super::blocks::Blocks::default(),
            config: super::super::ServiceConfig::new(
                PeerName::new("Test")?,
                "127.0.0.1:44330".parse()?,
                &["127.0.0.1:44330".parse()?],
                &[],
            )?,
            transport_identity: crate::transport::TransportIdentity::generate()?,
            tunnel_tasks: tokio::task::JoinSet::new(),
            sign_tasks: tokio::task::JoinSet::new(),
            fresh_peers,
            restart: false,
        })
    }

    async fn poll<T>(
        &mut self,
        forwarded: &mut tokio::sync::mpsc::Receiver<super::ForwardedControl>,
        incoming: impl std::future::Future<Output = T>,
        publisher: &super::ControlPublisher,
    ) -> Result<super::ControlActivity<T>, super::ServiceError> {
        self.poll_active(forwarded, incoming, publisher, &mut std::collections::BTreeMap::new())
            .await
    }

    /// As [`Self::poll`], with the loop's active connections.
    async fn poll_active<T>(
        &mut self,
        forwarded: &mut tokio::sync::mpsc::Receiver<super::ForwardedControl>,
        incoming: impl std::future::Future<Output = T>,
        publisher: &super::ControlPublisher,
        active: &mut std::collections::BTreeMap<crate::ids::NodeId, super::ActiveConnection>,
    ) -> Result<super::ControlActivity<T>, super::ServiceError> {
        super::poll_control_or_incoming(
            forwarded,
            incoming,
            std::time::Duration::from_secs(1),
            &mut self.local_state,
            &mut self.directory,
            active,
            super::ControlView {
                draining: &mut self.draining,
                instance_id: "test",
                restart_requested: &mut self.restart,
                state_directory: &self.path,
                update_delivery: &mut self.updates,
                listen: SocketAddr::from(([127, 0, 0, 1], 44_330)),
                local_contact: &mut self.contact,
                router_mapping: RouterMappingStatus::Disabled,
                anchor_mode: false,
                blocks: &self.blocks,
                tunnels: &self.tunnels,
                relay_grants: &self.relay_grants,
                relay_path: None,
                tunnel_tasks: &mut self.tunnel_tasks,
                sign_tasks: &mut self.sign_tasks,
                recent_connections: Vec::new(),
                config: &mut self.config,
                transport_identity: &self.transport_identity,
                publisher,
                fresh_peers: &mut self.fresh_peers,
                connected_before: &std::collections::BTreeSet::new(),
            },
        )
        .await
    }
}

fn forwarded_pair(
    request: crate::control::ControlRequest,
) -> Result<(super::ForwardedControl, tokio::net::UnixStream), Box<dyn std::error::Error>> {
    let (service, client) = std::os::unix::net::UnixStream::pair()?;
    service.set_nonblocking(true)?;
    client.set_nonblocking(true)?;
    Ok((
        super::ForwardedControl {
            stream: service,
            request,
            root_permit: None,
        },
        tokio::net::UnixStream::from_std(client)?,
    ))
}

#[tokio::test]
async fn forwarded_mutation_survives_incoming_network_activity_and_replies() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let mut service = LoopState::new(&temporary.path().join("state"))?;
    let target = service.peer.node_id();
    let (publisher, snapshots) = super::ControlPublisher::new();
    let (sender, mut forwarded) = tokio::sync::mpsc::channel(1);
    let (request, mut client) = forwarded_pair(crate::control::ControlRequest::Revoke(target))?;
    sender.try_send(request).map_err(|_| "forward queue refused")?;
    // Network activity is ready on the same turn, and the loop may pick
    // either branch. If the network wins, taking the request was cancelled
    // before it began, so the request must still be queued, not dropped.
    let applied = match service.poll(&mut forwarded, std::future::ready(()), &publisher).await? {
        super::ControlActivity::Control(changed) => changed,
        super::ControlActivity::Incoming(()) => {
            assert_eq!(forwarded.len(), 1, "network activity dropped the queued mutation");
            // Once the network is quiet, the next turn must take and apply it.
            matches!(
                service
                    .poll(&mut forwarded, std::future::pending::<()>(), &publisher)
                    .await?,
                super::ControlActivity::Control(true)
            )
        }
    };
    assert!(applied, "the forwarded revocation was not applied");
    assert!(service.directory.is_revoked(&target));
    assert!(matches!(
        read_reply(&mut client).await?,
        ControlReply::Revoked { changed: true, .. }
    ));
    // The snapshot was published before the reply, so it already shows the change.
    let snapshot = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    let Some(ControlReply::Peers { value }) = snapshot.answer(&crate::control::ControlRequest::Peers) else {
        return Err("snapshot did not answer peers".into());
    };
    assert!(value.peers.iter().any(|peer| peer.status == "revoked"));
    Ok(())
}

#[tokio::test]
async fn a_socket_and_preamble_exposure_is_a_forwarded_mutation_the_snapshot_then_lists()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        caller_preamble::PreambleVersion,
        record::ServiceName,
        tunnel_policy::{Exposure, ExposureTarget, UnixTarget},
    };
    let temporary = crate::storage::test_tempdir()?;
    let mut service = LoopState::new(&temporary.path().join("state"))?;
    let socket = temporary.path().join("remap.sock");
    let socket = socket.to_str().ok_or("non-UTF8 test socket")?;
    let request = crate::control::ControlRequest::ExposeTarget {
        exposure: Exposure {
            name: ServiceName::new("remap")?,
            target: ExposureTarget::Unix(UnixTarget::new(socket)?),
            identity_preamble: Some(PreambleVersion::V1),
            only: None,
        },
    };
    let (publisher, snapshots) = super::ControlPublisher::new();
    let (sender, mut forwarded) = tokio::sync::mpsc::channel(1);
    let _idle = service
        .poll(&mut forwarded, std::future::pending::<()>(), &publisher)
        .await;
    let before = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    // A snapshot never answers it, so the acceptor forwards it to the loop.
    assert!(before.answer(&request).is_none());
    let (queued, mut client) = forwarded_pair(request)?;
    sender.try_send(queued).map_err(|_| "forward queue refused")?;
    let _applied = service
        .poll(&mut forwarded, std::future::pending::<()>(), &publisher)
        .await?;
    assert!(matches!(read_reply(&mut client).await?, ControlReply::ExposureChanged));
    // Published before the reply, the snapshot already lists the new target.
    let snapshot = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    let Some(ControlReply::Exposures { value }) = snapshot.answer(&crate::control::ControlRequest::Exposures) else {
        return Err("snapshot did not answer exposures".into());
    };
    let listed = value.exposures.first().ok_or("exposure not listed")?;
    assert_eq!(listed.name, "remap");
    assert_eq!(listed.unix_socket.as_deref(), Some(socket));
    assert_eq!(listed.loopback_port, None);
    assert_eq!(listed.identity_preamble, Some(PreambleVersion::V1));
    Ok(())
}

#[tokio::test]
async fn acceptor_answers_reads_and_rejects_bad_requests_without_the_loop() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;
    let temporary = crate::storage::test_tempdir()?;
    let mut service = LoopState::new(&temporary.path().join("state"))?;
    let (publisher, snapshots) = super::ControlPublisher::new();
    let (sender, mut forwarded) = tokio::sync::mpsc::channel(1);
    // Publish once, as the loop does before it waits; the loop is then never
    // polled again in this test.
    let _idle = service.poll(&mut forwarded, std::future::ready(()), &publisher).await?;
    let listener = crate::control::ControlListener::bind(&service.path)?;
    let acceptor = super::ControlAcceptor::start(listener, snapshots, sender)?;
    let socket = service.path.join(crate::control::CONTROL_SOCKET_FILE_NAME);

    let ask = |request| {
        let path = service.path.clone();
        tokio::task::spawn_blocking(move || crate::control::request(&path, request))
    };
    let status = ask(crate::control::ControlRequest::Status).await??;
    assert!(matches!(status, Some(ControlReply::Status { .. })), "{status:?}");
    let exposures = ask(crate::control::ControlRequest::Exposures).await??;
    assert!(
        matches!(exposures, Some(ControlReply::Exposures { .. })),
        "{exposures:?}"
    );
    // The test record expired long ago by the wall clock. The snapshot holds
    // it, but expiry is checked when answering, so it is refused.
    let resolve = ask(crate::control::ControlRequest::Resolve(service.peer.node_id())).await??;
    assert!(
        matches!(&resolve, Some(ControlReply::Error { message, .. }) if message.contains("no fresh")),
        "{resolve:?}"
    );
    // A stalled request (length prefix only) times out, and a malformed one is
    // refused; neither reaches the loop.
    let mut stalled = tokio::net::UnixStream::connect(&socket).await?;
    stalled.write_all(&9_u32.to_be_bytes()).await?;
    let mut malformed = tokio::net::UnixStream::connect(&socket).await?;
    malformed.write_all(&9_u32.to_be_bytes()).await?;
    malformed.write_all(b"BADFRAME!").await?;
    assert!(matches!(read_reply(&mut malformed).await?, ControlReply::Error { .. }));
    assert!(matches!(
        tokio::time::timeout(std::time::Duration::from_secs(4), read_reply(&mut stalled)).await??,
        ControlReply::Error { .. }
    ));
    assert!(forwarded.try_recv().is_err(), "no request should reach the loop");

    // A mutation is forwarded with its stream; once the bounded queue is full,
    // the next one is refused at once instead of waiting.
    let path = service.path.clone();
    let queued =
        tokio::task::spawn_blocking(move || crate::control::request(&path, crate::control::ControlRequest::Restart));
    let first = tokio::time::timeout(std::time::Duration::from_secs(3), forwarded.recv())
        .await?
        .ok_or("the mutation was not forwarded")?;
    assert_eq!(first.request, crate::control::ControlRequest::Restart);
    let path = service.path.clone();
    let filler =
        tokio::task::spawn_blocking(move || crate::control::request(&path, crate::control::ControlRequest::Restart));
    let queue_full = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while forwarded.capacity() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(queue_full.is_ok(), "the second mutation did not fill the queue");
    let path = service.path.clone();
    let refused =
        tokio::task::spawn_blocking(move || crate::control::request(&path, crate::control::ControlRequest::Restart))
            .await??;
    assert!(matches!(refused, Some(ControlReply::Error { .. })), "{refused:?}");
    drop(first);
    drop(forwarded);
    let _closed = queued.await?;
    let _closed = filler.await?;
    drop(acceptor);
    assert!(!socket.exists(), "stopping the acceptor removes its socket");
    Ok(())
}

async fn read_reply(client: &mut tokio::net::UnixStream) -> Result<ControlReply, Box<dyn std::error::Error>> {
    use tokio::io::AsyncReadExt;
    let length = client.read_u32().await?;
    assert!(length > 0 && length <= 64 * 1024);
    let mut reply = vec![0_u8; length as usize];
    client.read_exact(&mut reply).await?;
    Ok(serde_json::from_slice::<ControlReply>(&reply)?)
}

#[test]
fn restart_is_owner_local_and_requires_a_supervisor() {
    let mut requested = false;
    assert!(matches!(
        super::restart_reply("instance", &mut requested, false),
        ControlReply::Error { .. }
    ));
    assert!(!requested);
    assert!(matches!(
        super::restart_reply("instance", &mut requested, true),
        ControlReply::Restarting { .. }
    ));
    assert!(requested);
}

#[test]
fn owner_revocation_requests_gossip_only_when_state_changes() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    let mut local_state = state::initialize(&path)?;
    let device = DeviceIdentity::generate()?;
    let contact = signed_contact(&mut local_state, &device, 44_330)?;
    let mut directory = PeerDirectory::open(
        &path,
        local_state.identity().root_verifying_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )?;
    directory.import(contact, 50)?;
    let mut active = std::collections::BTreeMap::new();
    let mut draining = super::super::draining::DrainingConnections::default();
    let (reply, changed) = super::revoke_from_control(
        &mut local_state,
        &mut directory,
        &mut active,
        &mut draining,
        device.node_id(),
    )?;
    assert!(changed);
    assert!(matches!(reply, ControlReply::Revoked { changed: true, .. }));
    assert!(directory.is_revoked(&device.node_id()));
    let (reply, changed) = super::revoke_from_control(
        &mut local_state,
        &mut directory,
        &mut active,
        &mut draining,
        device.node_id(),
    )?;
    assert!(!changed);
    assert!(matches!(reply, ControlReply::Revoked { changed: false, .. }));
    Ok(())
}

/// Whether the published snapshot reports `peer` connected right now.
fn snapshot_reports_connected(
    snapshots: &super::snapshot::SnapshotReceiver,
    peer: crate::ids::NodeId,
) -> Result<bool, Box<dyn std::error::Error>> {
    let snapshot = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    let Some(ControlReply::Peers { value }) = snapshot.answer(&crate::control::ControlRequest::Peers) else {
        return Err("snapshot did not answer peers".into());
    };
    let peer = peer.to_string();
    let row = value
        .peers
        .iter()
        .find(|row| row.node_id == peer)
        .ok_or("peer row missing")?;
    Ok(row.connected == Some(true) && row.connection.is_some())
}

/// A peer whose fallback connection is replaced by the preferred one holds a
/// working connection throughout. A read from the acceptor between the
/// replacement and the loop's next publication must still see it connected:
/// the snapshot reads liveness from the connections it lists, so closing the
/// replaced one before publishing its successor reported the peer
/// disconnected, and a travel check took that as the departed path retiring.
#[test]
fn a_replaced_fallback_is_never_read_as_a_disconnection() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        time::Duration,
    };

    use crate::service::{
        ConnectionOrigin,
        peer_actor::{PeerActorRegistry, register_connection},
    };
    crate::transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let mut service = LoopState::new(&temporary.path().join("state"))?;
        let local = service.local_state.identity().device.node_id();
        let peer = service.peer.node_id();
        let server_identity = crate::transport::TransportIdentity::generate()?;
        let server = quinn::Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = crate::transport::TransportIdentity::generate()?;
        let client = quinn::Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let accepting = server.clone();
        let accepted = tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..2 {
                let incoming = accepting.accept().await.ok_or("server endpoint closed")?;
                held.push(incoming.await.map_err(|error| error.to_string())?);
            }
            Ok::<_, String>(held)
        });
        let connect = || -> Result<_, Box<dyn std::error::Error>> {
            Ok(client.connect_with(
                crate::transport::pinned_client_config(server_identity.key_id())?,
                server.local_addr()?,
                "supgang.invalid",
            )?)
        };
        let fallback = tokio::time::timeout(Duration::from_secs(5), connect()?).await??;
        let preferred = tokio::time::timeout(Duration::from_secs(5), connect()?).await??;
        let _server_side = accepted.await??;

        let now = super::unix_time()?;
        let root = crate::identity::RootIdentity::generate()?;
        let (pages, _page_receiver) = tokio::sync::watch::channel(crate::sync::SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: crate::revocation::SignedRevocationList::empty(&root, 1)?,
        });
        let (events, _event_receiver) = tokio::sync::mpsc::channel(4);
        let mut active = BTreeMap::new();
        let mut fallbacks = BTreeSet::new();
        let mut tasks = tokio::task::JoinSet::new();
        // The fallback direction is the one this pair ranks lower.
        let (fallback_origin, preferred_origin) = if local < peer {
            (ConnectionOrigin::Inbound, ConnectionOrigin::Outbound)
        } else {
            (ConnectionOrigin::Outbound, ConnectionOrigin::Inbound)
        };
        let mut register = |connection: quinn::Connection, origin, active: &mut BTreeMap<_, _>| {
            let authorization = super::super::active::SessionAuthorization::new(now.saturating_add(60), now)
                .ok_or("fresh test authorization missing")?;
            Ok::<_, Box<dyn std::error::Error>>(register_connection(
                connection,
                authorization,
                Capabilities::NONE,
                crate::caller_preamble::CallerIdentity::member(peer, None),
                origin,
                VecDeque::new(),
                &mut PeerActorRegistry {
                    local,
                    active,
                    noncanonical_outbound: &mut fallbacks,
                    known_networks: &[],
                    pages: &pages,
                    events: &events,
                    tasks: &mut tasks,
                    interval: Duration::from_secs(30),
                    max_active_peers: 8,
                    update: None,
                    local_release: crate::release::ReleaseIdentity::local(),
                },
            ))
        };

        let (publisher, snapshots) = super::ControlPublisher::new();
        let (_sender, mut forwarded) = tokio::sync::mpsc::channel(1);
        assert!(register(fallback.clone(), fallback_origin, &mut active)?.is_none());
        let _idle = service
            .poll_active(&mut forwarded, std::future::ready(()), &publisher, &mut active)
            .await?;
        assert!(snapshot_reports_connected(&snapshots, peer)?);

        // The preferred connection replaces the fallback in the loop's state.
        let replaced = register(preferred.clone(), preferred_origin, &mut active)?
            .ok_or("the preferred connection did not replace the fallback")?;
        assert_eq!(replaced.stable_id(), fallback.stable_id());
        service
            .draining
            .supersede_fallback(peer, replaced, preferred.stable_id(), tokio::time::Instant::now());
        // Not yet published: a read now still finds the peer connected.
        assert!(
            snapshot_reports_connected(&snapshots, peer)?,
            "a read between the replacement and its publication saw no connection"
        );
        assert!(fallback.close_reason().is_none());

        // The next publication lists the successor. The fallback stays open
        // until the peer is seen on the preferred connection, then closes.
        let _idle = service
            .poll_active(&mut forwarded, std::future::ready(()), &publisher, &mut active)
            .await?;
        assert!(snapshot_reports_connected(&snapshots, peer)?);
        assert!(
            fallback.close_reason().is_none(),
            "the fallback closed before the peer switched"
        );
        // A relay-grant list pulled over the replaced fallback is not the
        // peer acting on the preferred connection: it neither counts as
        // that connection's activity nor releases the fallback.
        let grants = |connection: &quinn::Connection| -> Result<_, Box<dyn std::error::Error>> {
            let list = crate::relay_grant::issue(
                None,
                &root,
                crate::relay_grant::GrantChange::Grant(crate::relay_grant::RelayGrant {
                    node_id: peer,
                    not_after: now.saturating_add(86_400),
                    max_flows: 4,
                    max_bytes_per_second: 1_000_000,
                }),
                now,
            )?
            .signed
            .ok_or("grant issued no list")?;
            Ok(crate::service::PeerEvent::RelayGrants {
                peer,
                connection_id: connection.stable_id(),
                grants: Box::new(list),
            })
        };
        let local_state = &service.local_state;
        let draining = &mut service.draining;
        assert!(!super::peer_events::accept_source(
            &grants(&fallback)?,
            &mut active,
            local_state,
            draining
        ));
        assert!(
            fallback.close_reason().is_none(),
            "a grant event on the fallback released it"
        );
        // The same event on the preferred connection is the causal signal.
        assert!(super::peer_events::accept_source(
            &grants(&preferred)?,
            &mut active,
            local_state,
            draining
        ));
        // It ends the fallback a grace period later: the peer may still be
        // proving the preferred connection, not yet using it.
        let now = tokio::time::Instant::now();
        draining.reap(local_state.revocations(), now);
        assert!(
            fallback.close_reason().is_none(),
            "the fallback closed while the peer may still be proving the preferred connection"
        );
        draining.reap(local_state.revocations(), now + crate::service::draining::SWITCH_GRACE);
        assert!(fallback.close_reason().is_some(), "the replaced fallback was left open");
        assert!(preferred.close_reason().is_none());
        assert!(snapshot_reports_connected(&snapshots, peer)?);

        tasks.shutdown().await;
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok(())
    })
}

use super::{import_received, queue_update, reachability::internet_reachability_from_candidates};
use crate::{
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    contact::PeerContact,
    control::ControlReply,
    identity::DeviceIdentity,
    ids::TransportKeyId,
    membership::MembershipRoles,
    peer_directory::PeerDirectory,
    profile::PeerName,
    record::{Capabilities, ENDPOINT_RECORD_VERSION, EndpointRecord, SignedEndpointRecord},
    router_mapping::RouterMappingStatus,
    service::update_delivery::UpdateDeliveryQueue,
    state,
};

fn signed_contact(
    local_state: &mut state::LocalState,
    device: &DeviceIdentity,
    port: u16,
) -> Result<PeerContact, Box<dyn std::error::Error>> {
    let membership = if let Some(existing) = local_state.membership(&device.node_id()) {
        existing.clone()
    } else {
        local_state.issue_membership(&device.verifying_key(), MembershipRoles::DEVICE, [7; 32], 10, 100)?
    };
    Ok(PeerContact {
        membership,
        endpoint: SignedEndpointRecord::sign(
            EndpointRecord {
                protocol_version: ENDPOINT_RECORD_VERSION,
                hive_id: local_state.identity().hive_id,
                node_id: device.node_id(),
                display_name: Some(PeerName::new("Test Peer")?),
                transport_key_id: TransportKeyId::from_public_material(b"test-transport"),
                generation: 0,
                sequence: 1,
                issued_at: 20,
                expires_at: 100,
                candidates: vec![EndpointCandidate::new(
                    CandidateKind::Local,
                    CandidateTransport::QuicV1,
                    SocketAddr::from(([127, 0, 0, 1], port)),
                )?],
                capabilities: Capabilities::NONE,
                services: Vec::new(),
            },
            device,
        )?,
    })
}

#[test]
fn unverified_address_sources_are_never_reported_as_confirmed() -> Result<(), Box<dyn std::error::Error>> {
    let reflexive = EndpointCandidate::new(
        CandidateKind::Reflexive,
        CandidateTransport::QuicV1,
        SocketAddr::from(([8, 8, 8, 8], 44_330)),
    )?;
    let mapping = RouterMappingStatus::Mapped(SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 44_330));
    let owner_mapped = EndpointCandidate::new(
        CandidateKind::Mapped,
        CandidateTransport::QuicV1,
        SocketAddr::from(([9, 9, 9, 9], 44_330)),
    )?;
    assert_eq!(
        internet_reachability_from_candidates(&[owner_mapped], RouterMappingStatus::Disabled, false),
        "owner-mapped-address-unverified"
    );
    assert_eq!(
        internet_reachability_from_candidates(&[reflexive], mapping, false),
        "device-claimed-address"
    );
    assert_eq!(
        internet_reachability_from_candidates(&[], mapping, false),
        "gateway-reported-address"
    );
    assert_eq!(
        internet_reachability_from_candidates(&[], RouterMappingStatus::Unavailable, true),
        "peer-reported-address"
    );
    Ok(())
}

#[test]
fn first_equivocation_refreshes_gossip_and_repeats_do_not() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let mut local_state = state::initialize(&state_path)?;
    let peer = DeviceIdentity::generate()?;
    let first = signed_contact(&mut local_state, &peer, 44_330)?;
    let conflict = signed_contact(&mut local_state, &peer, 44_331)?;
    let mut directory = PeerDirectory::open(
        &state_path,
        local_state.identity().root_verifying_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )?;

    assert!(import_received(&mut directory, vec![first], 50)?);
    assert!(import_received(&mut directory, vec![conflict.clone()], 50)?);
    assert!(!import_received(&mut directory, vec![conflict], 50)?);
    assert!(
        directory
            .entries()
            .get(&peer.node_id())
            .is_some_and(crate::peer_directory::PeerEntry::is_conflicted)
    );
    Ok(())
}

#[test]
fn disconnected_peer_update_is_durable_instead_of_timing_dependent() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let local_state = state::initialize(&state_path)?;
    let peer = DeviceIdentity::generate()?.node_id();
    let source = temporary.path().join("release.bundle");
    fs::write(&source, b"bounded queued release")?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600))?;
    let digest = crate::update::prepare_outbound(&state_path, &source)?;
    let mut queue = UpdateDeliveryQueue::open(&state_path, 100)?;
    let (reply, changed) = queue_update(&state_path, &mut queue, &local_state, peer, digest);
    assert!(!changed);
    assert!(matches!(reply, ControlReply::UpdateQueued { .. }));
    drop(queue);
    assert_eq!(crate::update::status(&state_path)?.queued_peer_deliveries, 1);
    assert_eq!(
        crate::update::load_peer_deliveries(&state_path, 101)?.deliveries.len(),
        1
    );
    Ok(())
}

mod gang_names;
