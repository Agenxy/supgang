use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::SocketAddr,
    time::Duration,
};

use super::super::draining::SWITCH_GRACE;
use super::{
    ConnectionAdmission, CurrentConnection, OfferedConnection, PeerActorContext, PeerActorRegistry,
    connection_admission, offered_connection, register_connection, send_closed_event, supervise_connection,
};
use crate::{
    identity::RootIdentity,
    ids::NodeId,
    record::Capabilities,
    revocation::SignedRevocationList,
    service::{ConnectionOrigin, active::SessionAuthorization},
    sync::SyncPage,
};

fn authorization() -> Result<SessionAuthorization, Box<dyn std::error::Error>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_err(|_| "test clock is before the Unix epoch")?
        .as_secs();
    SessionAuthorization::new(now.saturating_add(60), now).ok_or_else(|| "fresh test authorization missing".into())
}

#[test]
fn a_preferred_path_replaces_only_an_outbound_fallback() {
    assert_eq!(
        connection_admission(OfferedConnection::Preferred, CurrentConnection::Fallback, false),
        ConnectionAdmission::ReplaceFallback
    );
    assert_eq!(
        connection_admission(OfferedConnection::Preferred, CurrentConnection::Preferred, false),
        ConnectionAdmission::Reject
    );
}

#[test]
fn both_ends_classify_the_same_reverse_direction_connection_as_fallback() {
    let lower = NodeId::from_bytes([1; 32]);
    let higher = NodeId::from_bytes([2; 32]);
    assert_eq!(
        offered_connection(lower, higher, ConnectionOrigin::Outbound),
        OfferedConnection::Preferred
    );
    assert_eq!(
        offered_connection(higher, lower, ConnectionOrigin::Inbound),
        OfferedConnection::Preferred
    );
    assert_eq!(
        offered_connection(higher, lower, ConnectionOrigin::Outbound),
        OfferedConnection::Fallback
    );
    assert_eq!(
        offered_connection(lower, higher, ConnectionOrigin::Inbound),
        OfferedConnection::Fallback
    );
    assert_eq!(
        connection_admission(OfferedConnection::Fallback, CurrentConnection::None, false),
        ConnectionAdmission::Accept
    );
}

#[test]
fn connection_preference_is_symmetric_and_independent_of_roles() {
    let lower = NodeId::from_bytes([1; 32]);
    let higher = NodeId::from_bytes([2; 32]);
    assert_eq!(
        offered_connection(lower, higher, ConnectionOrigin::Outbound),
        offered_connection(higher, lower, ConnectionOrigin::Inbound),
    );
    assert_eq!(
        offered_connection(lower, higher, ConnectionOrigin::Inbound),
        offered_connection(higher, lower, ConnectionOrigin::Outbound),
    );
}

#[test]
fn capacity_is_enforced_without_changing_connection_preference() {
    let local = NodeId::from_bytes([1; 32]);
    let peer = NodeId::from_bytes([2; 32]);
    assert_eq!(
        offered_connection(local, peer, ConnectionOrigin::Inbound),
        OfferedConnection::Fallback
    );
    assert_eq!(
        offered_connection(local, peer, ConnectionOrigin::Outbound),
        OfferedConnection::Preferred
    );
    assert_eq!(
        connection_admission(OfferedConnection::Fallback, CurrentConnection::None, true),
        ConnectionAdmission::Reject
    );
}

#[test]
fn both_ends_retain_a_live_reverse_direction_connection() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let server_identity = crate::transport::TransportIdentity::generate()?;
        let server = quinn::Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = crate::transport::TransportIdentity::generate()?;
        let client = quinn::Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let accepting = server.clone();
        let accepted = tokio::spawn(async move {
            accepting
                .accept()
                .await
                .ok_or("server endpoint closed")?
                .await
                .map_err(|error| error.to_string())
        });
        let client_connection = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect_with(
                crate::transport::pinned_client_config(server_identity.key_id())?,
                server.local_addr()?,
                "supgang.invalid",
            )?,
        )
        .await??;
        let server_connection = accepted.await??;
        let root = RootIdentity::generate()?;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: SignedRevocationList::empty(&root, 1)?,
        };
        let lower = NodeId::from_bytes([1; 32]);
        let higher = NodeId::from_bytes([2; 32]);
        let (lower_pages, _lower_page_receiver) = tokio::sync::watch::channel(page.clone());
        let (higher_pages, _higher_page_receiver) = tokio::sync::watch::channel(page);
        let (lower_events, _lower_event_receiver) = tokio::sync::mpsc::channel(4);
        let (higher_events, _higher_event_receiver) = tokio::sync::mpsc::channel(4);
        let mut lower_active = BTreeMap::new();
        let mut higher_active = BTreeMap::new();
        let mut lower_fallbacks = BTreeSet::new();
        let mut higher_fallbacks = BTreeSet::new();
        let mut lower_tasks = tokio::task::JoinSet::new();
        let mut higher_tasks = tokio::task::JoinSet::new();

        let _none = register_connection(
            server_connection.clone(),
            authorization()?,
            Capabilities::NONE,
            crate::caller_preamble::CallerIdentity::member(higher, None),
            ConnectionOrigin::Inbound,
            VecDeque::new(),
            &mut PeerActorRegistry {
                local: lower,
                active: &mut lower_active,
                noncanonical_outbound: &mut lower_fallbacks,
                known_networks: &[],
                pages: &lower_pages,
                events: &lower_events,
                tasks: &mut lower_tasks,
                interval: Duration::from_secs(30),
                max_active_peers: 8,
                update: None,
                local_release: crate::release::ReleaseIdentity::local(),
            },
        );
        let _none = register_connection(
            client_connection.clone(),
            authorization()?,
            Capabilities::NONE,
            crate::caller_preamble::CallerIdentity::member(lower, None),
            ConnectionOrigin::Outbound,
            VecDeque::new(),
            &mut PeerActorRegistry {
                local: higher,
                active: &mut higher_active,
                noncanonical_outbound: &mut higher_fallbacks,
                known_networks: &[],
                pages: &higher_pages,
                events: &higher_events,
                tasks: &mut higher_tasks,
                interval: Duration::from_secs(30),
                max_active_peers: 8,
                update: None,
                local_release: crate::release::ReleaseIdentity::local(),
            },
        );

        assert!(lower_active.contains_key(&higher));
        assert!(higher_active.contains_key(&lower));
        assert!(lower_fallbacks.contains(&higher));
        assert!(higher_fallbacks.contains(&lower));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(server_connection.close_reason().is_none());
        assert!(client_connection.close_reason().is_none());

        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        lower_tasks.shutdown().await;
        higher_tasks.shutdown().await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

#[test]
fn reconciliation_failure_closes_the_transport_and_all_sibling_listeners() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let server_identity = crate::transport::TransportIdentity::generate()?;
        let server = quinn::Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = crate::transport::TransportIdentity::generate()?;
        let client = quinn::Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let accepting = server.clone();
        let accepted = tokio::spawn(async move {
            accepting
                .accept()
                .await
                .ok_or("server endpoint closed")?
                .await
                .map_err(|error| error.to_string())
        });
        let client_connection = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect_with(
                crate::transport::pinned_client_config(server_identity.key_id())?,
                server.local_addr()?,
                "supgang.invalid",
            )?,
        )
        .await??;
        let server_connection = accepted.await??;
        let server_connection_id = server_connection.stable_id();
        let root = RootIdentity::generate()?;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: SignedRevocationList::empty(&root, 1)?,
        };
        let (_page_sender, page_receiver) = tokio::sync::watch::channel(page);
        let (_drain_sender, drain_receiver) = tokio::sync::watch::channel(false);
        let (event_sender, mut event_receiver) = tokio::sync::mpsc::channel(4);
        let peer = NodeId::from_bytes([9; 32]);
        let mut actor_tasks = tokio::task::JoinSet::new();
        actor_tasks.spawn(supervise_connection(PeerActorContext {
            connection: server_connection,
            caller: crate::caller_preamble::CallerIdentity::member(peer, None),
            initiator: false,
            pages: page_receiver,
            events: event_sender,
            interval: Duration::from_secs(30),
            update: None,
            authorization: authorization()?,
            tunnel_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            draining: drain_receiver,
            ended: std::sync::Arc::new(std::sync::OnceLock::new()),
            deferred: VecDeque::new(),
            local_release: crate::release::ReleaseIdentity::local(),
            relay_capable: std::sync::Arc::default(),
        }));

        let (mut malformed, _receive) = client_connection.open_bi().await?;
        malformed.write_all(&0_u32.to_be_bytes()).await?;
        malformed.finish()?;
        tokio::time::timeout(Duration::from_secs(2), client_connection.closed()).await?;
        let closed_event = tokio::time::timeout(Duration::from_secs(2), event_receiver.recv())
            .await?
            .ok_or("closed event missing")?;
        assert!(matches!(
            closed_event,
            super::PeerEvent::Closed { peer: closed_peer, connection_id }
                if closed_peer == peer && connection_id == server_connection_id
        ));
        drop(closed_event);
        tokio::time::timeout(Duration::from_secs(2), actor_tasks.join_next())
            .await?
            .ok_or("tracked connection task missing")??;
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

#[test]
fn a_saturated_event_queue_cannot_retain_a_closed_connection_task() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let (events, _receiver) = tokio::sync::mpsc::channel(1);
        let peer = NodeId::from_bytes([5; 32]);
        assert!(
            events
                .try_send(super::PeerEvent::Closed { peer, connection_id: 1 })
                .is_ok()
        );
        assert!(
            !send_closed_event(
                &events,
                super::PeerEvent::Closed { peer, connection_id: 2 },
                Duration::from_millis(10),
            )
            .await
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

/// One end of a two-computer handover: its node, endpoint and registry state.
struct HandoverEnd {
    node: NodeId,
    identity: crate::transport::TransportIdentity,
    endpoint: quinn::Endpoint,
    pages: tokio::sync::watch::Sender<SyncPage>,
    events: tokio::sync::mpsc::Sender<super::PeerEvent>,
    event_receiver: tokio::sync::mpsc::Receiver<super::PeerEvent>,
    active: BTreeMap<NodeId, super::ActiveConnection>,
    fallbacks: BTreeSet<NodeId>,
    tasks: tokio::task::JoinSet<()>,
    draining: crate::service::draining::DrainingConnections,
}

impl HandoverEnd {
    fn new(node: NodeId, page: SyncPage) -> Result<Self, Box<dyn std::error::Error>> {
        let identity = crate::transport::TransportIdentity::generate()?;
        let endpoint = quinn::Endpoint::server(identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let (pages, _initial) = tokio::sync::watch::channel(page);
        let (events, event_receiver) = tokio::sync::mpsc::channel(16);
        Ok(Self {
            node,
            identity,
            endpoint,
            pages,
            events,
            event_receiver,
            active: BTreeMap::new(),
            fallbacks: BTreeSet::new(),
            tasks: tokio::task::JoinSet::new(),
            draining: crate::service::draining::DrainingConnections::default(),
        })
    }

    /// Dials `to` and returns both ends' handles: (this end's, `to`'s).
    async fn dial(&self, to: &Self) -> Result<(quinn::Connection, quinn::Connection), Box<dyn std::error::Error>> {
        let accepting = to.endpoint.clone();
        let accepted = tokio::spawn(async move {
            accepting
                .accept()
                .await
                .ok_or("endpoint closed")?
                .await
                .map_err(|error| error.to_string())
        });
        let outbound = tokio::time::timeout(
            Duration::from_secs(5),
            self.endpoint.connect_with(
                crate::transport::pinned_client_config(to.identity.key_id())?,
                to.endpoint.local_addr()?,
                "supgang.invalid",
            )?,
        )
        .await??;
        Ok((outbound, accepted.await??))
    }

    fn register(
        &mut self,
        connection: quinn::Connection,
        peer: NodeId,
        origin: ConnectionOrigin,
    ) -> Result<Option<super::ActiveConnection>, Box<dyn std::error::Error>> {
        Ok(register_connection(
            connection,
            authorization()?,
            Capabilities::NONE,
            crate::caller_preamble::CallerIdentity::member(peer, None),
            origin,
            VecDeque::new(),
            &mut PeerActorRegistry {
                local: self.node,
                active: &mut self.active,
                noncanonical_outbound: &mut self.fallbacks,
                known_networks: &[],
                pages: &self.pages,
                events: &self.events,
                tasks: &mut self.tasks,
                interval: Duration::from_secs(30),
                max_active_peers: 8,
                update: None,
                local_release: crate::release::ReleaseIdentity::local(),
            },
        ))
    }

    /// Admits the preferred connection, holds the replaced fallback as the
    /// service loop does, and publishes.
    fn switch_to(
        &mut self,
        preferred: quinn::Connection,
        peer: NodeId,
        origin: ConnectionOrigin,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let successor = preferred.stable_id();
        let replaced = self
            .register(preferred, peer, origin)?
            .ok_or("the preferred connection did not replace the fallback")?;
        self.draining
            .supersede_fallback(peer, replaced, successor, tokio::time::Instant::now());
        self.draining.close_superseded();
        Ok(())
    }

    /// Feeds peer events to the handover, as `process_peer_events` does,
    /// until one from `peer` on `connection_id` arrives.
    async fn await_peer_activity(
        &mut self,
        peer: NodeId,
        connection_id: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(event) = self.event_receiver.recv().await {
                if let Some((source, id)) = event.source() {
                    self.draining.successor_in_use(source, id);
                    if (source, id) == (peer, connection_id) {
                        return Ok(());
                    }
                }
            }
            Err::<(), Box<dyn std::error::Error>>("peer events ended".into())
        })
        .await?
    }
}

/// Both computers dial at startup and agree which connection is preferred,
/// but each admits it in its own time. The end that admits it first must not
/// close the fallback while the other end still has only the fallback: that
/// end would report no connection, and if the path failed then it would keep
/// none. The fallback closes once the peer is seen acting on the preferred one.
#[test]
fn the_first_end_to_switch_keeps_the_fallback_until_the_peer_switches() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let revocations = SignedRevocationList::empty(&root, 1)?;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: revocations.clone(),
        };
        // Lower dials the preferred connection; higher dials the fallback.
        let mut lower = HandoverEnd::new(NodeId::from_bytes([1; 32]), page.clone())?;
        let mut higher = HandoverEnd::new(NodeId::from_bytes([2; 32]), page)?;
        let (preferred_lower, preferred_higher) = lower.dial(&higher).await?;
        let (fallback_higher, fallback_lower) = higher.dial(&lower).await?;
        assert!(
            lower
                .register(fallback_lower.clone(), higher.node, ConnectionOrigin::Inbound)?
                .is_none()
        );
        assert!(
            higher
                .register(fallback_higher.clone(), lower.node, ConnectionOrigin::Outbound)?
                .is_none()
        );
        assert!(lower.fallbacks.contains(&higher.node) && higher.fallbacks.contains(&lower.node));

        // The lower end admits the preferred connection first; the higher end
        // is stalled before admitting it and still holds only the fallback.
        lower.switch_to(preferred_lower.clone(), higher.node, ConnectionOrigin::Outbound)?;
        assert!(
            tokio::time::timeout(Duration::from_millis(500), fallback_higher.closed())
                .await
                .is_err(),
            "the higher end lost its only registered connection before it switched"
        );
        assert!(
            higher
                .active
                .get(&lower.node)
                .is_some_and(|connection| connection.close_reason().is_none()
                    && connection.stable_id() == fallback_higher.stable_id())
        );

        // Once the higher end admits the preferred connection, its actor acts
        // on it; the lower end sees that and closes the fallback.
        higher.switch_to(preferred_higher.clone(), lower.node, ConnectionOrigin::Inbound)?;
        lower
            .await_peer_activity(higher.node, preferred_lower.stable_id())
            .await?;
        // That exchange may have been the peer's proof, just before it
        // publishes its switch, so the fallback outlives it for a moment.
        let now = tokio::time::Instant::now();
        lower.draining.reap(&revocations, now);
        assert!(fallback_lower.close_reason().is_none());
        lower.draining.reap(&revocations, now + SWITCH_GRACE);
        tokio::time::timeout(Duration::from_secs(5), fallback_higher.closed())
            .await
            .map_err(|_| "the fallback stayed open after both ends switched")?;
        assert!(fallback_lower.close_reason().is_some());
        assert!(preferred_lower.close_reason().is_none());
        assert!(preferred_higher.close_reason().is_none());

        lower.tasks.shutdown().await;
        higher.tasks.shutdown().await;
        lower.endpoint.close(0_u8.into(), b"test complete");
        higher.endpoint.close(0_u8.into(), b"test complete");
        drop(lower);
        drop(higher);
        Ok(())
    })
}

/// A tunnel the peer opens on the fallback before it switches is not cut off
/// when it does: the held fallback moves to the drain slot, refuses further
/// tunnels, and closes once the tunnel ends.
#[test]
fn a_tunnel_opened_on_a_held_fallback_completes_after_the_peer_switches() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let revocations = SignedRevocationList::empty(&root, 1)?;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: revocations.clone(),
        };
        let mut lower = HandoverEnd::new(NodeId::from_bytes([1; 32]), page.clone())?;
        let mut higher = HandoverEnd::new(NodeId::from_bytes([2; 32]), page)?;
        let (preferred_lower, preferred_higher) = lower.dial(&higher).await?;
        let (fallback_higher, fallback_lower) = higher.dial(&lower).await?;
        assert!(
            lower
                .register(fallback_lower.clone(), higher.node, ConnectionOrigin::Inbound)?
                .is_none()
        );
        assert!(
            higher
                .register(fallback_higher.clone(), lower.node, ConnectionOrigin::Outbound)?
                .is_none()
        );
        let admission = std::sync::Arc::clone(
            &lower
                .active
                .get(&higher.node)
                .ok_or("the fallback was not registered")?
                .tunnel_admission,
        );
        lower.switch_to(preferred_lower.clone(), higher.node, ConnectionOrigin::Outbound)?;

        // The higher end, still on the fallback, opens a tunnel over it; the
        // lower end admits it on the held connection.
        let tunnel = std::sync::Arc::clone(&admission).try_acquire_owned()?;
        higher.switch_to(preferred_higher.clone(), lower.node, ConnectionOrigin::Inbound)?;
        lower
            .await_peer_activity(higher.node, preferred_lower.stable_id())
            .await?;
        lower
            .draining
            .reap(&revocations, tokio::time::Instant::now() + SWITCH_GRACE);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), fallback_higher.closed())
                .await
                .is_err(),
            "the tunnel opened on the fallback was cut off when the peer switched"
        );
        assert!(lower.draining.contains(higher.node));
        assert!(
            std::sync::Arc::clone(&admission).try_acquire_owned().is_err(),
            "the draining fallback admitted another tunnel"
        );

        // Once the tunnel ends, the next reap closes the fallback.
        drop(tunnel);
        lower.draining.reap(&revocations, tokio::time::Instant::now());
        tokio::time::timeout(Duration::from_secs(5), fallback_higher.closed())
            .await
            .map_err(|_| "the drained fallback stayed open")?;
        assert!(!lower.draining.contains(higher.node));
        assert!(preferred_lower.close_reason().is_none());

        lower.tasks.shutdown().await;
        higher.tasks.shutdown().await;
        lower.endpoint.close(0_u8.into(), b"test complete");
        higher.endpoint.close(0_u8.into(), b"test complete");
        drop(lower);
        drop(higher);
        Ok(())
    })
}

/// After a peer restarts, the computer that still holds the old session
/// admits the new one only once the peer's actor syncs on it, and holds the
/// new session's tunnel streams until then. The actor syncs as soon as it
/// starts, not a retry interval later, so a tunnel opened right after the
/// restart is answered within its setup deadline.
#[test]
fn a_new_session_proves_itself_to_a_peer_holding_an_old_one_without_waiting_a_retry_interval()
-> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let page = SyncPage {
            contacts: Vec::new(),
            reachability: Vec::new(),
            revocations: SignedRevocationList::empty(&root, 1)?,
        };
        // The restarted computer is the lower node, so it initiates syncs; the
        // registry's retry interval is 30 s.
        let mut restarted = HandoverEnd::new(NodeId::from_bytes([1; 32]), page.clone())?;
        let holder = HandoverEnd::new(NodeId::from_bytes([2; 32]), page.clone())?;
        let (at_restarted, at_holder) = restarted.dial(&holder).await?;

        // It admits the new session at once and opens a tunnel stream on it.
        let (_tunnel_send, _tunnel_receive) =
            crate::peer_stream::open(&at_restarted, crate::peer_stream::StreamKind::Service).await?;
        assert!(
            restarted
                .register(at_restarted.clone(), holder.node, ConnectionOrigin::Outbound)?
                .is_none()
        );

        // The holder proves the new session before retiring its old one.
        let deferred = tokio::time::timeout(
            Duration::from_secs(5),
            crate::service::replacement_proof::prove(
                &at_holder,
                holder.node,
                restarted.node,
                &page,
                &root.verifying_key(),
                Duration::from_secs(30),
            ),
        )
        .await
        .map_err(|_| "the replacement proof waited for the peer's next periodic sync")?
        .ok_or("the replacement proof failed")?;
        assert_eq!(
            deferred.iter().map(|(kind, _, _)| *kind).collect::<Vec<_>>(),
            vec![crate::peer_stream::StreamKind::Service],
            "the tunnel stream opened before the proof was not kept for admission"
        );

        restarted.tasks.shutdown().await;
        restarted.endpoint.close(0_u8.into(), b"test complete");
        holder.endpoint.close(0_u8.into(), b"test complete");
        drop(restarted);
        drop(holder);
        Ok(())
    })
}
