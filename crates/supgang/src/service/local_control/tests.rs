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
    config: super::super::ServiceConfig,
    transport_identity: crate::transport::TransportIdentity,
    tunnel_tasks: tokio::task::JoinSet<()>,
    sign_tasks: tokio::task::JoinSet<()>,
    restart: bool,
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
        Ok(Self {
            path: path.to_path_buf(),
            local_state,
            directory,
            contact,
            peer,
            draining: super::super::draining::DrainingConnections::default(),
            updates: UpdateDeliveryQueue::open(path, 50)?,
            tunnels: super::super::tunnel::TunnelRuntime::new(path)?,
            config: super::super::ServiceConfig::new(
                PeerName::new("Test")?,
                "127.0.0.1:44330".parse()?,
                &["127.0.0.1:44330".parse()?],
                &[],
            )?,
            transport_identity: crate::transport::TransportIdentity::generate()?,
            tunnel_tasks: tokio::task::JoinSet::new(),
            sign_tasks: tokio::task::JoinSet::new(),
            restart: false,
        })
    }

    async fn poll<T>(
        &mut self,
        forwarded: &mut tokio::sync::mpsc::Receiver<super::ForwardedControl>,
        incoming: impl std::future::Future<Output = T>,
        publisher: &super::ControlPublisher,
    ) -> Result<super::ControlActivity<T>, super::ServiceError> {
        let mut active = std::collections::BTreeMap::new();
        super::poll_control_or_incoming(
            forwarded,
            incoming,
            std::time::Duration::from_secs(1),
            &mut self.local_state,
            &mut self.directory,
            &mut active,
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
                tunnels: &self.tunnels,
                tunnel_tasks: &mut self.tunnel_tasks,
                sign_tasks: &mut self.sign_tasks,
                recent_connections: Vec::new(),
                config: &mut self.config,
                transport_identity: &self.transport_identity,
                publisher,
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
    // Network activity is ready at the same time. Whichever branch wins, the
    // queued mutation is never dropped: it is taken on this turn or the next.
    let mut network = std::future::ready(());
    let mut applied = false;
    for _turn in 0..2 {
        if matches!(
            service.poll(&mut forwarded, &mut network, &publisher).await?,
            super::ControlActivity::Control(true)
        ) {
            applied = true;
            break;
        }
        network = std::future::ready(());
    }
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

#[tokio::test]
async fn snapshot_peers_resolve_and_gang_names_carry_the_assigned_gang_name() -> Result<(), Box<dyn std::error::Error>>
{
    let temporary = crate::storage::test_tempdir()?;
    let mut service = LoopState::new(&temporary.path().join("state"))?;
    // A peer whose record is fresh by the wall clock, so resolve answers.
    let now = super::unix_time()?;
    let fresh = DeviceIdentity::generate()?;
    let membership = service.local_state.issue_membership(
        &fresh.verifying_key(),
        MembershipRoles::DEVICE,
        [9; 32],
        now.saturating_sub(10),
        now.saturating_add(3_600),
    )?;
    let record = SignedEndpointRecord::sign(
        EndpointRecord {
            protocol_version: ENDPOINT_RECORD_VERSION,
            hive_id: service.local_state.identity().hive_id,
            node_id: fresh.node_id(),
            display_name: Some(PeerName::new("Basement")?),
            transport_key_id: TransportKeyId::from_public_material(b"fresh-transport"),
            generation: 0,
            sequence: 1,
            issued_at: now.saturating_sub(5),
            expires_at: now.saturating_add(600),
            candidates: vec![EndpointCandidate::new(
                CandidateKind::Local,
                CandidateTransport::QuicV1,
                SocketAddr::from(([127, 0, 0, 1], 44_332)),
            )?],
            capabilities: Capabilities::NONE,
            services: Vec::new(),
        },
        &fresh,
    )?;
    service.directory.import(
        PeerContact {
            membership,
            endpoint: record,
        },
        now,
    )?;
    let (publisher, snapshots) = super::ControlPublisher::new();
    let (sender, mut forwarded) = tokio::sync::mpsc::channel(1);
    let (request, mut client) = forwarded_pair(crate::control::ControlRequest::GangNameSet {
        name: crate::gang_name::GangName::parse("nas")?,
        target: fresh.node_id(),
        replace: false,
    })?;
    sender.try_send(request).map_err(|_| "forward queue refused")?;
    let _turn = service
        .poll(&mut forwarded, std::future::pending::<()>(), &publisher)
        .await?;
    assert!(matches!(
        read_reply(&mut client).await?,
        ControlReply::GangNameChanged { changed: true, .. }
    ));

    // The snapshot published before that reply already carries the name.
    let snapshot = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    let Some(ControlReply::Peers { value }) = snapshot.answer(&crate::control::ControlRequest::Peers) else {
        return Err("snapshot did not answer peers".into());
    };
    assert_eq!(value.schema, crate::cli_peer::PEERS_SCHEMA);
    let named = value
        .peers
        .iter()
        .find(|peer| peer.node_id == fresh.node_id().to_string())
        .ok_or("the named peer is missing")?;
    assert_eq!(named.gang_name.as_deref(), Some("nas"));
    assert!(
        value
            .peers
            .iter()
            .filter(|peer| peer.node_id != fresh.node_id().to_string())
            .all(|peer| peer.gang_name.is_none())
    );
    let Some(ControlReply::Resolve { value }) =
        snapshot.answer(&crate::control::ControlRequest::Resolve(fresh.node_id()))
    else {
        return Err("snapshot did not resolve the named peer".into());
    };
    assert_eq!(value.gang_name.as_deref(), Some("nas"));
    let Some(ControlReply::GangNames { value }) = snapshot.answer(&crate::control::ControlRequest::GangNames) else {
        return Err("snapshot did not list gang names".into());
    };
    assert_eq!(value.serial, 1);
    assert_eq!(value.names.len(), 1);
    assert_eq!(value.names.first().map(|row| row.status.as_str()), Some("bound"));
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
