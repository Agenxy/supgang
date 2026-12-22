//! Exercise the production scheduler, directory, admission and actor registry.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use super::super::{ServiceConfig, ServiceError, make_local_contact, service_loop, unix_time};
use crate::{
    contact::PeerContact,
    control::{self, ControlListener, ControlReply, ControlRequest},
    ids::NodeId,
    invitation::JoinBundle,
    membership::MembershipRoles,
    peer_directory::PeerDirectory,
    profile::PeerName,
    state::{self, LocalState},
    transport::TransportIdentity,
    transport_storage,
};

struct Peer {
    path: PathBuf,
    state: LocalState,
    directory: PeerDirectory,
    identity: TransportIdentity,
    endpoint: quinn::Endpoint,
    config: ServiceConfig,
    contact: PeerContact,
}

impl Peer {
    fn new(
        path: &Path,
        mut state: LocalState,
        listen: std::net::SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let identity = transport_storage::load_or_create(path)?;
        let endpoint = quinn::Endpoint::server(identity.server_config()?, listen)?;
        let listen = endpoint.local_addr()?;
        let advertised = if listen.ip().is_unspecified() {
            std::net::SocketAddr::from(([127, 0, 0, 1], listen.port()))
        } else {
            listen
        };
        let config = ServiceConfig::new(PeerName::new("Production Test")?, listen, &[advertised], &[])?
            .with_intervals(Duration::from_secs(1), Duration::from_hours(1))?;
        let contact = make_local_contact(&mut state, &identity, &config)?;
        let directory = PeerDirectory::open(
            path,
            state.identity().root_verifying_key,
            state.identity().device.node_id(),
            state.revocations(),
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            state,
            directory,
            identity,
            endpoint,
            config,
            contact,
        })
    }

    fn start(mut self) -> Result<tokio::task::JoinHandle<Result<(), ServiceError>>, control::ControlError> {
        // Match production readiness: bind and protect the socket before clients poll it.
        let control = ControlListener::bind(&self.path)?;
        Ok(tokio::spawn(async move {
            service_loop(
                self.endpoint,
                self.identity,
                control,
                &self.path,
                &mut self.state,
                &mut self.directory,
                self.config,
            )
            .await
        }))
    }
}

async fn connected(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let path = path.to_path_buf();
    let reply = tokio::task::spawn_blocking(move || control::request(&path, ControlRequest::Peers)).await??;
    Ok(
        matches!(reply, Some(ControlReply::Peers { value }) if value.peers.len() == 1
        && value.peers.iter().all(|peer| peer.status == "fresh" && peer.connected == Some(true)
            && peer.connection.as_ref().is_some_and(|connection| connection.received_datagrams > 0))),
    )
}

async fn wait_connected(paths: &[&Path]) -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            let mut ready = true;
            for path in paths {
                ready &= connected(path).await?;
            }
            if ready {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn named_tunnel_is_default_deny_and_preserves_bytes_and_half_close() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let temporary = crate::storage::test_tempdir()?;
    let left_path = temporary.path().join("left");
    let right_path = temporary.path().join("right");
    let mut founder = state::initialize(&left_path)?;
    let request = state::create_join_request(&right_path)?;
    let now = unix_time()?;
    let member = founder.authorize_join_request(
        &request,
        NodeId::from_verifying_key(&request.device_verifying_key),
        MembershipRoles::DEVICE,
        now,
        now + 86_400,
    )?;
    let bundle = JoinBundle::new(
        founder.identity().root.as_ref().ok_or("root missing")?,
        member,
        founder.revocations().clone(),
        now,
    )?;
    let joined = state::install_join_bundle(&right_path, &bundle, founder.identity().hive_id)?;
    let target = joined.identity().device.node_id();
    let mut left = Peer::new(&left_path, founder, "127.0.0.1:0".parse()?)?;
    let mut right = Peer::new(&right_path, joined, "0.0.0.0:0".parse()?)?;
    left.directory.import(right.contact.clone(), now)?;
    right.directory.import(left.contact.clone(), now)?;
    let left_task = left.start()?;
    let right_task = right.start()?;
    let outcome = async {
        wait_connected(&[&left_path, &right_path]).await?;
        let path = right_path.clone();
        let mapped: std::net::SocketAddrV4 = "9.9.9.9:44330".parse()?;
        assert!(matches!(tokio::task::spawn_blocking(move || control::request(&path,
            ControlRequest::AddMapped { address: mapped })).await??, Some(ControlReply::EndpointChanged)));
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let path = left_path.clone();
                let reply = tokio::task::spawn_blocking(move || control::request(&path, ControlRequest::Resolve(target))).await??;
                if matches!(reply, Some(ControlReply::Resolve { value }) if value.candidates.iter().any(|candidate| candidate.address == mapped.to_string())) {
                    return Ok::<(), Box<dyn std::error::Error>>(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }).await??;
        let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
        let path = left_path.clone();
        assert!(
            tokio::task::spawn_blocking(move || control::connect_service(&path, target, name))
                .await?
                .is_err()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let path = right_path.clone();
        assert!(matches!(
            tokio::task::spawn_blocking(move || { control::request(&path, ControlRequest::Expose { name, port }) })
                .await??,
            Some(ControlReply::ExposureChanged)
        ));
        wait_connected(&[&left_path, &right_path]).await?;
        let path = left_path.clone();
        let local = tokio::task::spawn_blocking(move || control::connect_service(&path, target, name)).await??;
        let mut local = tokio::net::UnixStream::from_std(local)?;
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
        // Exceed a QUIC stream window to exercise backpressure. Reply only
        // after EOF so a premature full-close loses the response and fails.
        let payload = vec![0xa5; 96 * 1_024];
        let expected = payload.clone();
        let echo = tokio::spawn(async move {
            let mut bytes = Vec::new();
            (&mut socket).take(128 * 1_024).read_to_end(&mut bytes).await?;
            assert_eq!(bytes, expected);
            socket.write_all(&bytes).await?;
            socket.shutdown().await
        });
        local.write_all(&payload).await?;
        local.shutdown().await?;
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            (&mut local).take(128 * 1_024).read_to_end(&mut received),
        )
        .await??;
        assert_eq!(received, payload);
        echo.await??;
        let mut held = Vec::new();
        let mut targets = Vec::new();
        for _ in 0..4 {
            let path = left_path.clone();
            let socket = tokio::task::spawn_blocking(move || control::connect_service(&path, target, name)).await??;
            held.push(tokio::net::UnixStream::from_std(socket)?);
            targets.push(
                tokio::time::timeout(Duration::from_secs(2), listener.accept())
                    .await??
                    .0,
            );
        }
        let path = left_path.clone();
        assert!(
            tokio::task::spawn_blocking(move || control::connect_service(&path, target, name))
                .await?
                .is_err()
        );
        let path = right_path.clone();
        assert!(matches!(
            tokio::task::spawn_blocking(move || { control::request(&path, ControlRequest::Expose { name, port: 0 }) })
                .await??,
            Some(ControlReply::ExposureChanged)
        ));
        for socket in &mut held {
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte)).await??,
                0
            );
        }
        // The exposure's removal cut these tunnels short, so their servers
        // read a reset, never an end that could pass for a finished request.
        for socket in &mut targets {
            let mut byte = [0];
            let read = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte)).await?;
            assert_eq!(read.map_err(|error| error.kind()).err(), Some(std::io::ErrorKind::ConnectionReset));
        }
        wait_connected(&[&left_path, &right_path]).await?;
        let path = left_path.clone();
        assert!(
            tokio::task::spawn_blocking(move || control::connect_service(&path, target, name))
                .await?
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        let path = right_path.clone();
        assert!(matches!(
            tokio::task::spawn_blocking(move || control::request(&path, ControlRequest::Expose { name, port }))
                .await??,
            Some(ControlReply::ExposureChanged)
        ));
        wait_connected(&[&left_path, &right_path]).await?;
        let path = left_path.clone();
        let socket = tokio::task::spawn_blocking(move || control::connect_service(&path, target, name)).await??;
        let mut socket = tokio::net::UnixStream::from_std(socket)?;
        let (mut served, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
        let path = left_path.clone();
        assert!(matches!(
            tokio::task::spawn_blocking(move || control::request(&path, ControlRequest::Revoke(target))).await??,
            Some(ControlReply::Revoked { .. })
        ));
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte)).await??,
            0
        );
        let read = tokio::time::timeout(Duration::from_secs(2), served.read(&mut byte)).await?;
        assert_eq!(read.map_err(|error| error.kind()).err(), Some(std::io::ErrorKind::ConnectionReset));
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    left_task.abort();
    right_task.abort();
    outcome
}

#[tokio::test]
async fn pending_activation_does_not_starve_control_or_peer_restart() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let left_path = temporary.path().join("left");
    let right_path = temporary.path().join("right");
    let mut founder = state::initialize(&left_path)?;
    let request = state::create_join_request(&right_path)?;
    let now = unix_time()?;
    let member = founder.authorize_join_request(
        &request,
        NodeId::from_verifying_key(&request.device_verifying_key),
        MembershipRoles::DEVICE,
        now,
        now + 86_400,
    )?;
    let bundle = JoinBundle::new(
        founder.identity().root.as_ref().ok_or("root")?,
        member,
        founder.revocations().clone(),
        now,
    )?;
    let joined = state::install_join_bundle(&right_path, &bundle, founder.identity().hive_id)?;
    let target = joined.identity().device.node_id();
    let executable = temporary.path().join("test-supgang");
    // A small signed platform executable keeps the update probe realistic
    // without making test-binary hashing dominate this timing regression.
    std::fs::copy("/usr/bin/true", &executable)?;
    std::fs::set_permissions(&executable, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    crate::update::initialize_installed(&left_path, &executable)?;
    // Keep a valid pending marker while exercising the service without its supervisor.
    std::fs::copy(
        left_path.join("updates/active.json"),
        left_path.join("updates/pending.json"),
    )?;
    let mut left = Peer::new(&left_path, founder, "127.0.0.1:0".parse()?)?;
    let mut right = Peer::new(&right_path, joined, "127.0.0.1:0".parse()?)?;
    left.directory.import(right.contact.clone(), now)?;
    right.directory.import(left.contact.clone(), now)?;
    let listen = left.endpoint.local_addr()?;
    let left_endpoint = left.endpoint.clone();
    let left_task = left.start()?;
    let right_task = right.start()?;
    let status_path = left_path.clone();
    let status = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || control::probe(&status_path, ControlRequest::Status)),
    )
    .await???;
    assert!(matches!(status, Some(ControlReply::Status { .. })));
    let initial = wait_connected(&[&left_path, &right_path]).await;
    if initial.is_err() {
        left_task.abort();
        right_task.abort();
        return initial;
    }
    left_endpoint.close(0_u8.into(), b"test service restart");
    left_task.abort();
    assert!(left_task.await.is_err_and(|error| error.is_cancelled()));
    tokio::time::timeout(Duration::from_secs(5), left_endpoint.wait_idle()).await?;
    drop(left_endpoint);
    tokio::task::yield_now().await;
    let bundle_source = temporary.path().join("queued-update");
    std::fs::write(&bundle_source, b"queued while activation is pending")?;
    std::fs::set_permissions(&bundle_source, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let digest = crate::update::prepare_outbound(&left_path, &bundle_source)?;
    let _queued = crate::update::queue_peer_delivery(&left_path, target, digest, unix_time()?)?;
    let restarted = Peer::new(&left_path, state::open(&left_path)?, listen)?.start()?;
    let status_path = left_path.clone();
    let status = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || control::probe(&status_path, ControlRequest::Status)),
    )
    .await???;
    assert!(matches!(status, Some(ControlReply::Status { .. })));
    let recovered = wait_connected(&[&left_path, &right_path]).await;
    assert_eq!(
        crate::update::load_peer_deliveries(&left_path, unix_time()?)?
            .deliveries
            .len(),
        1
    );
    restarted.abort();
    right_task.abort();
    let _left = restarted.await;
    let _right = right_task.await;
    recovered
}

type SendError = Box<dyn std::error::Error + Send + Sync>;

/// A running founder whose directory holds one fresh member record, with the
/// test controls installed on the thread that runs its service loop.
struct StallableService {
    path: PathBuf,
    member: NodeId,
    controls: std::sync::Arc<super::super::test_controls::SimControls>,
    _controls_guard: super::super::test_controls::Guard,
    task: tokio::task::JoinHandle<Result<(), ServiceError>>,
    _temporary: tempfile::TempDir,
}

impl StallableService {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("founder");
        let member_path = temporary.path().join("member");
        let mut founder = state::initialize(&path)?;
        let request = state::create_join_request(&member_path)?;
        let now = unix_time()?;
        let member = founder.authorize_join_request(
            &request,
            NodeId::from_verifying_key(&request.device_verifying_key),
            MembershipRoles::DEVICE,
            now,
            now + 86_400,
        )?;
        let bundle = JoinBundle::new(
            founder.identity().root.as_ref().ok_or("root missing")?,
            member,
            founder.revocations().clone(),
            now,
        )?;
        let joined = state::install_join_bundle(&member_path, &bundle, founder.identity().hive_id)?;
        let member = joined.identity().device.node_id();
        let member_contact = Peer::new(&member_path, joined, "127.0.0.1:0".parse()?)?.contact;
        let mut founder = Peer::new(&path, founder, "127.0.0.1:0".parse()?)?;
        founder.directory.import(member_contact, now)?;
        let controls = std::sync::Arc::new(super::super::test_controls::SimControls::default());
        let controls_guard = super::super::test_controls::install(std::sync::Arc::clone(&controls));
        let task = founder.start()?;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status_path = path.clone();
                let reply = tokio::task::spawn_blocking(move || control::request(&status_path, ControlRequest::Status))
                    .await??;
                if matches!(reply, Some(ControlReply::Status { .. })) {
                    return Ok::<(), Box<dyn std::error::Error>>(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await??;
        Ok(Self {
            path,
            member,
            controls,
            _controls_guard: controls_guard,
            task,
            _temporary: temporary,
        })
    }

    /// Asks the loop to block its thread for `stall` and returns once it has.
    fn stall_blocking(controls: &super::super::test_controls::SimControls, stall: Duration) -> Result<(), SendError> {
        use std::sync::atomic::Ordering;
        controls
            .stall_loop_millis
            .store(u64::try_from(stall.as_millis())?, Ordering::Release);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !controls.loop_stalled.load(Ordering::Acquire) {
            if std::time::Instant::now() > deadline {
                return Err("the service loop never reached the stall".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

impl Drop for StallableService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The loop thread is blocked, as by a slow journal write; read-only requests
/// are still answered promptly from the published snapshot.
#[tokio::test]
async fn read_only_requests_are_answered_while_the_service_loop_is_stalled() -> Result<(), Box<dyn std::error::Error>> {
    let service = StallableService::start().await?;
    let (path, member, controls) = (
        service.path.clone(),
        service.member,
        std::sync::Arc::clone(&service.controls),
    );
    let measured = tokio::task::spawn_blocking(move || {
        StallableService::stall_blocking(&controls, Duration::from_secs(4))?;
        let started = std::time::Instant::now();
        let resolve = control::request(&path, ControlRequest::Resolve(member))?;
        let resolve_elapsed = started.elapsed();
        let started = std::time::Instant::now();
        let status = control::request(&path, ControlRequest::Status)?;
        let status_elapsed = started.elapsed();
        let still_stalled = controls.loop_stalled.load(std::sync::atomic::Ordering::Acquire);
        Ok::<_, SendError>((resolve, resolve_elapsed, status, status_elapsed, still_stalled))
    })
    .await?
    .map_err(|error| error.to_string())?;
    let (resolve, resolve_elapsed, status, status_elapsed, still_stalled) = measured;
    assert!(
        still_stalled,
        "the loop finished its stall before the replies were checked"
    );
    let member = member.to_string();
    assert!(
        matches!(&resolve, Some(ControlReply::Resolve { value }) if value.node_id == member),
        "{resolve:?}"
    );
    assert!(matches!(status, Some(ControlReply::Status { .. })), "{status:?}");
    assert!(
        resolve_elapsed < Duration::from_secs(1),
        "resolve took {resolve_elapsed:?}"
    );
    assert!(
        status_elapsed < Duration::from_secs(1),
        "status took {status_elapsed:?}"
    );
    Ok(())
}

/// A mutation still goes through the single state owner: sent while the loop
/// is stalled, it is applied once the loop resumes, its reply arrives, and the
/// next read already shows the change.
#[tokio::test]
async fn mutating_request_is_applied_by_the_loop_and_replied_to() -> Result<(), Box<dyn std::error::Error>> {
    let service = StallableService::start().await?;
    let (path, member, controls) = (
        service.path.clone(),
        service.member,
        std::sync::Arc::clone(&service.controls),
    );
    let (revoked, peers) = tokio::task::spawn_blocking(move || {
        StallableService::stall_blocking(&controls, Duration::from_secs(1))?;
        let revoked = control::request(&path, ControlRequest::Revoke(member))?;
        let peers = control::request(&path, ControlRequest::Peers)?;
        Ok::<_, SendError>((revoked, peers))
    })
    .await?
    .map_err(|error| error.to_string())?;
    let member_text = member.to_string();
    assert!(
        matches!(&revoked, Some(ControlReply::Revoked { node_id, changed: true, .. }) if *node_id == member_text),
        "{revoked:?}"
    );
    assert!(
        matches!(&peers, Some(ControlReply::Peers { value })
            if value.peers.iter().any(|peer| peer.node_id == member_text && peer.status == "revoked")),
        "{peers:?}"
    );
    Ok(())
}
