//! Central authority retained with every live peer connection.

use std::{
    collections::BTreeMap,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use quinn::Connection;

use crate::{ids::NodeId, record::Capabilities, revocation::SignedRevocationList, state::LocalState};

/// Cloneable cancellation and expiry state shared by a connection's actors.
#[derive(Clone, Debug)]
pub struct SessionAuthorization {
    expires_at: Arc<AtomicU64>,
    invalidated: Arc<AtomicBool>,
    changed: Arc<tokio::sync::Notify>,
    commit_lock: Option<Arc<std::sync::Mutex<()>>>,
}

impl SessionAuthorization {
    pub fn new(expires_at: u64, now: u64) -> Option<Self> {
        (expires_at >= now).then(|| Self {
            expires_at: Arc::new(AtomicU64::new(expires_at)),
            invalidated: Arc::new(AtomicBool::new(false)),
            changed: Arc::new(tokio::sync::Notify::new()),
            commit_lock: None,
        })
    }

    pub fn is_current(&self, now: u64) -> bool {
        !self.invalidated.load(Ordering::Acquire) && self.expires_at.load(Ordering::Acquire) >= now
    }

    pub fn invalidate(&self) {
        let _commit_guard = self
            .commit_lock
            .as_ref()
            .map(|lock| lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        if !self.invalidated.swap(true, Ordering::AcqRel) {
            self.changed.notify_waiters();
        }
    }

    pub(super) fn with_commit_lock(mut self, lock: Arc<std::sync::Mutex<()>>) -> Self {
        self.commit_lock = Some(lock);
        self
    }

    fn renew(&self, expires_at: u64, now: u64) {
        if self.is_current(now) && expires_at > self.expires_at.fetch_max(expires_at, Ordering::AcqRel) {
            self.changed.notify_waiters();
        }
    }

    pub async fn wait_until_invalid(&self, now: u64) {
        if !self.is_current(now) {
            return;
        }
        let started = tokio::time::Instant::now();
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let current = now.saturating_add(started.elapsed().as_secs());
            if !self.is_current(current) {
                return;
            }
            let expiry = tokio::time::sleep(Duration::from_secs(
                self.expires_at
                    .load(Ordering::Acquire)
                    .saturating_sub(current)
                    .saturating_add(1),
            ));
            tokio::select! {
                () = expiry => {}
                () = changed => {}
            }
        }
    }
}

/// A QUIC connection that cannot outlive its authenticated authorization.
#[derive(Clone)]
pub(super) struct ActiveConnection {
    connection: Connection,
    authorization: SessionAuthorization,
    capabilities: Capabilities,
    authority_record: Option<(crate::ids::TransportKeyId, u64)>,
    /// The directly attached network the remote was on when this connection
    /// was made, if any: the LAN the path depends on.
    link: Option<crate::network::InterfaceNetwork>,
    pub(super) tunnel_admission: Arc<tokio::sync::Semaphore>,
    tunnel_limit: usize,
    draining: tokio::sync::watch::Sender<bool>,
    /// Why this service ended the connection, for the connection history.
    retired: Arc<std::sync::OnceLock<&'static [u8]>>,
    /// Peer-reported release identity, held in memory only for this live session.
    peer_release: Option<crate::release::ReleaseIdentity>,
    /// The member relaying this session, when it runs through one (ADR 0016).
    relay: Option<NodeId>,
    /// Set once the peer announces relay-grant support on this session, which
    /// marks a runtime that accepts relay streams.
    relay_capable: Arc<AtomicBool>,
}

impl ActiveConnection {
    #[cfg(test)]
    pub(super) fn new(connection: Connection, authorization: SessionAuthorization, capabilities: Capabilities) -> Self {
        Self::new_with_known_networks(connection, authorization, capabilities, &[])
    }

    pub(super) fn new_with_known_networks(
        connection: Connection,
        authorization: SessionAuthorization,
        capabilities: Capabilities,
        known_networks: &[crate::network::InterfaceNetwork],
    ) -> Self {
        let remote = connection.remote_address().ip().to_canonical();
        let current_networks = crate::network::interface_networks().unwrap_or_default();
        let link = connection_link(remote, connection.local_ip(), &current_networks, known_networks);
        let (draining, _) = tokio::sync::watch::channel(false);
        Self {
            connection,
            authorization,
            capabilities,
            authority_record: None,
            link,
            tunnel_admission: Arc::new(tokio::sync::Semaphore::new(4)),
            tunnel_limit: 4,
            draining,
            retired: Arc::new(std::sync::OnceLock::new()),
            peer_release: None,
            relay: None,
            relay_capable: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn set_peer_release(&mut self, identity: crate::release::ReleaseIdentity) {
        self.peer_release = Some(identity);
    }

    pub(super) const fn peer_release(&self) -> Option<&crate::release::ReleaseIdentity> {
        self.peer_release.as_ref()
    }

    pub(super) const fn bind_authority_record(&mut self, record: &crate::record::EndpointRecord) {
        self.authority_record = Some((record.transport_key_id, record.generation));
    }

    pub(super) fn renew_verified_record(&self, peer: NodeId, record: &crate::record::EndpointRecord, now: u64) {
        if record.node_id == peer && self.authority_record == Some((record.transport_key_id, record.generation)) {
            self.authorization.renew(record.expires_at, now);
        }
    }

    pub(super) fn with_tunnel_admission(mut self, admission: Arc<tokio::sync::Semaphore>, limit: usize) -> Self {
        self.tunnel_admission = admission;
        self.tunnel_limit = limit;
        self
    }

    pub(super) fn begin_draining(&self) {
        self.tunnel_admission.close();
        self.draining.send_replace(true);
    }

    pub(super) fn drain_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.draining.subscribe()
    }

    pub(super) fn has_tunnels(&self) -> bool {
        self.active_tunnels() > 0
    }

    pub(super) fn active_tunnels(&self) -> usize {
        self.tunnel_limit
            .saturating_sub(self.tunnel_admission.available_permits())
    }

    pub(super) const fn authorization(&self) -> &SessionAuthorization {
        &self.authorization
    }

    pub(super) fn invalidate(&self, reason: &'static [u8]) {
        let _first = self.retired.set(reason);
        self.authorization.invalidate();
        self.connection.close(3_u8.into(), reason);
    }

    /// The reason this service gave when it ended the connection, if it did.
    pub(super) fn retired_reason(&self) -> Option<&'static [u8]> {
        self.retired.get().copied()
    }

    /// The shared slot for why this connection ended, for its session task.
    pub(super) fn retired_slot(&self) -> Arc<std::sync::OnceLock<&'static [u8]>> {
        Arc::clone(&self.retired)
    }

    pub(super) const fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Whether this session runs inside a relayed flow rather than over a
    /// network path of its own.
    pub(super) fn is_relayed(&self) -> bool {
        crate::relay_flow::socket::is_flow_address(self.connection.remote_address())
    }

    /// Records the relay carrying this session, shown by node ID, never by address.
    pub(super) const fn set_relay(&mut self, relay: NodeId) {
        self.relay = Some(relay);
    }

    /// Whether the peer runs a release that accepts relay streams.
    pub(super) fn relay_capable(&self) -> bool {
        self.relay_capable.load(Ordering::Acquire)
    }

    /// The shared flag the session's grant sync sets on the first announcement.
    pub(super) fn relay_capable_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.relay_capable)
    }

    pub(super) const fn can_introduce(&self) -> bool {
        self.capabilities.contains(Capabilities::INTRODUCER)
    }
}

/// What a read-only control reply needs from one live connection. It holds no
/// drain sender, so a published copy never keeps a peer actor alive; the QUIC
/// handle reports live close state and path statistics at answer time.
#[derive(Clone)]
pub(super) struct ConnectionView {
    connection: Connection,
    authorization: SessionAuthorization,
    tunnel_admission: Arc<tokio::sync::Semaphore>,
    tunnel_limit: usize,
    peer_release: Option<crate::release::ReleaseIdentity>,
    route: crate::cli_peer_types::RouteRelay,
}

impl ConnectionView {
    /// Whether the session is direct or relayed, and through which member.
    pub(super) const fn route(&self) -> crate::cli_peer_types::RouteRelay {
        self.route
    }

    /// Whether the connection is open and its authorization is current at `now`.
    pub(super) fn is_live(&self, now: u64) -> bool {
        self.connection.close_reason().is_none() && self.authorization.is_current(now)
    }

    pub(super) const fn connection(&self) -> &Connection {
        &self.connection
    }

    pub(super) const fn peer_release(&self) -> Option<&crate::release::ReleaseIdentity> {
        self.peer_release.as_ref()
    }

    pub(super) fn active_tunnels(&self) -> usize {
        self.tunnel_limit
            .saturating_sub(self.tunnel_admission.available_permits())
    }
}

impl ActiveConnection {
    pub(super) fn control_view(&self) -> ConnectionView {
        ConnectionView {
            connection: self.connection.clone(),
            authorization: self.authorization.clone(),
            tunnel_admission: Arc::clone(&self.tunnel_admission),
            tunnel_limit: self.tunnel_limit,
            peer_release: self.peer_release.clone(),
            route: match (self.is_relayed(), self.relay) {
                (false, _) => crate::cli_peer_types::RouteRelay::Direct,
                (true, Some(relay)) => crate::cli_peer_types::RouteRelay::Via(relay),
                (true, None) => crate::cli_peer_types::RouteRelay::Detached,
            },
        }
    }
}

impl Deref for ActiveConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

pub(super) fn deauthorize_revoked(active: &mut BTreeMap<NodeId, ActiveConnection>, revocations: &SignedRevocationList) {
    let revoked = active
        .keys()
        .copied()
        .filter(|node_id| revocations.contains(node_id))
        .collect::<Vec<_>>();
    for node_id in revoked {
        if let Some(connection) = active.remove(&node_id) {
            connection.invalidate(b"peer revoked");
        }
    }
}

pub(super) fn source_is_authorized(
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    local_state: &LocalState,
    peer: NodeId,
    connection_id: usize,
    now: u64,
) -> bool {
    let current = active.get(&peer).is_some_and(|connection| {
        connection.stable_id() == connection_id
            && connection.close_reason().is_none()
            && connection.authorization().is_current(now)
            && !local_state.revocations().contains(&peer)
    });
    if current {
        return true;
    }
    let must_remove = active
        .get(&peer)
        .is_some_and(|connection| connection.stable_id() == connection_id);
    if must_remove && let Some(connection) = active.remove(&peer) {
        connection.invalidate(b"peer authorization ended");
    }
    false
}

pub(super) fn prune_unauthorized(active: &mut BTreeMap<NodeId, ActiveConnection>, local_state: &LocalState, now: u64) {
    let ended = active
        .iter()
        .filter(|(peer, connection)| {
            connection.close_reason().is_some()
                || !connection.authorization().is_current(now)
                || local_state.revocations().contains(peer)
        })
        .map(|(peer, _)| *peer)
        .collect::<Vec<_>>();
    for peer in ended {
        if let Some(connection) = active.remove(&peer) {
            connection.invalidate(b"peer authorization ended");
        }
    }
}

/// Identifies the directly attached local network a connection was made on.
///
/// Checks both current OS interfaces and the service's pre-refresh interface
/// snapshot so an on-link connection that finishes admission right after the
/// host leaves its LAN (before the next periodic interface refresh) still
/// records its departed link and is retired by [`retire_unroutable`]. When the
/// socket reports its local IP, the matched prefix must contain both endpoints
/// so a newly formed off-link connection to a peer's global prefix is never
/// misclassified against a stale home-LAN snapshot.
fn connection_link(
    remote: std::net::IpAddr,
    local_ip: Option<std::net::IpAddr>,
    current_networks: &[crate::network::InterfaceNetwork],
    known_networks: &[crate::network::InterfaceNetwork],
) -> Option<crate::network::InterfaceNetwork> {
    let local = local_ip
        .map(|address| address.to_canonical())
        .filter(|address| !address.is_unspecified());
    if let Some(local) = local {
        return current_networks
            .iter()
            .chain(known_networks.iter())
            .copied()
            .find(|network| network.contains(local) && network.contains(remote));
    }
    current_networks
        .iter()
        .chain(known_networks.iter())
        .copied()
        .find(|network| network.contains(remote))
}

pub(super) fn retire_unroutable(
    active: &mut BTreeMap<NodeId, ActiveConnection>,
    networks: &[crate::network::InterfaceNetwork],
) {
    active.retain(|_, connection| {
        // A relayed session has no network path of its own; it ends with the
        // relay's session, which this same check retires.
        if connection.is_relayed() {
            return true;
        }
        let compatible = crate::network::address_is_route_compatible(connection.remote_address(), networks);
        if !compatible {
            connection.invalidate(b"network route changed");
            return false;
        }
        // A private remote stays routable through any default route, so a
        // connection made across a LAN this computer has left would otherwise
        // be reported live, and suppress redialing, until QUIC's idle timeout.
        // The LAN it was made on being gone is exact evidence. Paths through
        // a router or VPN were never on-link and are left to QUIC.
        let departed = connection.link.is_some_and(|link| !networks.contains(&link));
        if departed {
            connection.invalidate(b"local network left this computer");
        }
        !departed
    });
}

mod blocked;
#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

    use super::{ActiveConnection, SessionAuthorization, deauthorize_revoked, source_is_authorized};
    use crate::{
        identity::DeviceIdentity, membership::MembershipRoles, record::Capabilities, state,
        transport::TransportIdentity,
    };

    #[test]
    fn session_authority_requires_both_time_and_live_cancellation_state() -> Result<(), Box<dyn std::error::Error>> {
        let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
        assert!(authorization.is_current(100));
        assert!(!authorization.is_current(101));
        authorization.invalidate();
        assert!(!authorization.is_current(99));
        assert!(SessionAuthorization::new(99, 100).is_none());
        Ok(())
    }

    #[test]
    fn renewal_extends_shared_authority_without_shortening_or_reviving_it() -> Result<(), Box<dyn std::error::Error>> {
        let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
        let retained = authorization.clone();
        authorization.renew(200, 100);
        assert!(retained.is_current(200));
        authorization.renew(150, 101);
        assert!(retained.is_current(200));
        authorization.renew(300, 201);
        assert!(!retained.is_current(201));
        let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
        authorization.invalidate();
        authorization.renew(300, 99);
        assert!(!authorization.is_current(99));
        Ok(())
    }

    #[tokio::test]
    async fn renewal_keeps_waiter_alive_past_original_expiry_then_revocation_wakes_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let authorization = SessionAuthorization::new(100, 100).ok_or("fresh authorization missing")?;
        let retained = authorization.clone();
        let waiter = tokio::spawn(async move { retained.wait_until_invalid(100).await });
        tokio::task::yield_now().await;
        authorization.renew(200, 100);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert!(!waiter.is_finished());
        authorization.invalidate();
        tokio::time::timeout(Duration::from_secs(1), waiter).await??;
        Ok(())
    }

    #[test]
    fn revocation_removes_authority_before_the_connection_can_emit_more_work() -> Result<(), Box<dyn std::error::Error>>
    {
        crate::transport::build_runtime()?.block_on(async {
            let temporary = crate::storage::test_tempdir()?;
            let mut local_state = state::initialize(temporary.path().join("state"))?;
            let peer = DeviceIdentity::generate()?;
            let issued_at = local_state.revocations().list.issued_at;
            local_state.issue_membership(
                &peer.verifying_key(),
                MembershipRoles::DEVICE,
                [7; 32],
                issued_at,
                issued_at.saturating_add(60),
            )?;

            let server_identity = TransportIdentity::generate()?;
            let server =
                quinn::Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
            let client_identity = TransportIdentity::generate()?;
            let client =
                quinn::Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
            let accepting = server.clone();
            let accepted = tokio::spawn(async move {
                accepting
                    .accept()
                    .await
                    .ok_or("server closed")?
                    .await
                    .map_err(|error| error.to_string())
            });
            let client_connection = client
                .connect_with(
                    crate::transport::pinned_client_config(server_identity.key_id())?,
                    server.local_addr()?,
                    "supgang.invalid",
                )?
                .await?;
            let connection = accepted.await??;
            let connection_id = connection.stable_id();
            let authorization = SessionAuthorization::new(issued_at.saturating_add(60), issued_at)
                .ok_or("fresh authorization missing")?;
            let retained_authorization = authorization.clone();
            let mut admitted = ActiveConnection::new(connection, authorization, Capabilities::NONE);
            let mut record = crate::record::EndpointRecord {
                protocol_version: crate::record::ENDPOINT_RECORD_VERSION,
                hive_id: local_state.identity().hive_id,
                node_id: peer.node_id(),
                display_name: Some(crate::profile::PeerName::new("peer")?),
                transport_key_id: client_identity.key_id(),
                generation: 1,
                sequence: 1,
                issued_at,
                expires_at: issued_at.saturating_add(60),
                candidates: Vec::new(),
                capabilities: Capabilities::NONE,
                services: Vec::new(),
            };
            admitted.bind_authority_record(&record);
            record.expires_at = issued_at.saturating_add(120);
            record.generation = 2;
            admitted.renew_verified_record(peer.node_id(), &record, issued_at);
            assert!(!retained_authorization.is_current(record.expires_at));
            record.generation = 1;
            record.transport_key_id = server_identity.key_id();
            admitted.renew_verified_record(peer.node_id(), &record, issued_at);
            assert!(!retained_authorization.is_current(record.expires_at));
            record.transport_key_id = client_identity.key_id();
            admitted.renew_verified_record(local_state.identity().device.node_id(), &record, issued_at);
            assert!(!retained_authorization.is_current(record.expires_at));
            admitted.renew_verified_record(peer.node_id(), &record, issued_at);
            assert!(retained_authorization.is_current(record.expires_at));
            let mut active = BTreeMap::from([(peer.node_id(), admitted)]);
            assert!(source_is_authorized(
                &mut active,
                &local_state,
                peer.node_id(),
                connection_id,
                issued_at,
            ));

            let revocations = local_state.revoke(peer.node_id(), issued_at.saturating_add(1))?;
            deauthorize_revoked(&mut active, &revocations);
            assert!(active.is_empty());
            assert!(!retained_authorization.is_current(issued_at));
            tokio::time::timeout(Duration::from_secs(2), client_connection.closed()).await?;
            server.close(0_u8.into(), b"test complete");
            client.close(0_u8.into(), b"test complete");
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn on_link_connection_admitted_after_network_move_still_records_departed_link()
    -> Result<(), Box<dyn std::error::Error>> {
        let home_v4 = crate::network::InterfaceNetwork::new("192.168.1.2".parse()?, "255.255.255.0".parse()?);
        let home_v6 =
            crate::network::InterfaceNetwork::new("2600:1:2:3::12".parse()?, "ffff:ffff:ffff:ffff::".parse()?);
        let cell_v4 = crate::network::InterfaceNetwork::new("10.30.0.1".parse()?, "255.255.255.0".parse()?);
        let cell_v6 =
            crate::network::InterfaceNetwork::new("2607:4:5:6::11".parse()?, "ffff:ffff:ffff:ffff::".parse()?);
        let home = [home_v4, home_v6];
        let cellular = [cell_v4, cell_v6];

        // Home-LAN IPv4 connection finishing admission after the OS already
        // switched to cellular (before interface refresh updated known_networks).
        assert_eq!(
            super::connection_link("192.168.1.1".parse()?, Some("192.168.1.2".parse()?), &cellular, &home),
            Some(home_v4)
        );
        // Home-LAN IPv6 connection finishing admission after moving to cellular.
        assert_eq!(
            super::connection_link(
                "2600:1:2:3::11".parse()?,
                Some("2600:1:2:3::12".parse()?),
                &cellular,
                &home,
            ),
            Some(home_v6)
        );
        // New cellular IPv6 connection to Solis's global IPv6 address must not
        // be misclassified as on-link against the pre-refresh home snapshot.
        assert_eq!(
            super::connection_link(
                "2600:1:2:3::11".parse()?,
                Some("2607:4:5:6::11".parse()?),
                &cellular,
                &home,
            ),
            None
        );
        // Routed connection through a gateway stays unlinked (left to QUIC).
        assert_eq!(
            super::connection_link("9.9.9.9".parse()?, Some("192.168.1.2".parse()?), &home, &home),
            None
        );
        Ok(())
    }

    #[test]
    fn departed_home_lan_connection_admitted_after_move_is_retired_on_refresh() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::simnet::{Firewall6, Nat44, Network, SiteSpec, V4Access, V6Access};
        let network = Network::new(22);
        let home = network.add_site(SiteSpec {
            v4: Some(V4Access::Translated {
                public: "9.9.9.9".parse()?,
                lan: "192.168.1.0".parse()?,
                nat: Nat44::home_router(),
            }),
            v6: Some(V6Access {
                prefix: "2600:1:2:3::".parse()?,
                firewall: Firewall6::default_deny(),
            }),
        })?;
        let away = network.add_site(SiteSpec {
            v4: Some(V4Access::Translated {
                public: "8.8.4.4".parse()?,
                lan: "10.30.0.0".parse()?,
                nat: Nat44::symmetric(),
            }),
            v6: Some(V6Access {
                prefix: "2607:4:5:6::".parse()?,
                firewall: Firewall6::default_deny(),
            }),
        })?;
        let solis = network.add_host(Some(home))?;
        let laptop = network.add_host(Some(home))?;
        let _view = crate::network::simulated::install(std::sync::Arc::new(crate::simnet::HostView::new(
            std::sync::Arc::clone(&network),
            laptop,
        )));
        let known_networks = crate::network::interface_networks()?;

        crate::transport::build_runtime()?.block_on(async {
            let solis_id = TransportIdentity::generate()?;
            let laptop_id = TransportIdentity::generate()?;
            let solis_endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(solis_id.server_config()?),
                network.bind(solis, 44_330)?,
                std::sync::Arc::new(quinn::TokioRuntime),
            )?;
            let laptop_endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(laptop_id.server_config()?),
                network.bind(laptop, 44_330)?,
                std::sync::Arc::new(quinn::TokioRuntime),
            )?;
            let accepting = solis_endpoint.clone();
            let accepted = tokio::spawn(async move {
                accepting
                    .accept()
                    .await
                    .ok_or("solis closed")?
                    .await
                    .map_err(|error| error.to_string())
            });
            let laptop_connection = laptop_endpoint
                .connect_with(
                    crate::transport::pinned_client_config(solis_id.key_id())?,
                    SocketAddr::from(([192, 168, 1, 1], 44_330)),
                    "supgang.invalid",
                )?
                .await?;
            let _solis_connection = accepted.await??;

            // Host moves to cellular before ActiveConnection is admitted.
            network.move_host(laptop, Some(away))?;
            let cellular = crate::network::interface_networks()?;
            let peer = DeviceIdentity::generate()?.node_id();
            let now = 1_700_000_000;
            let authorization = SessionAuthorization::new(now + 60, now).ok_or("fresh authorization missing")?;
            let admitted = ActiveConnection::new_with_known_networks(
                laptop_connection.clone(),
                authorization.clone(),
                Capabilities::NONE,
                &known_networks,
            );
            let mut active = BTreeMap::from([(peer, admitted)]);
            super::retire_unroutable(&mut active, &cellular);
            assert!(
                active.is_empty(),
                "home-LAN connection admitted across network move was not retired"
            );
            assert!(!authorization.is_current(now));
            assert!(laptop_connection.close_reason().is_some());
            solis_endpoint.close(0_u8.into(), b"test complete");
            laptop_endpoint.close(0_u8.into(), b"test complete");
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }
}
