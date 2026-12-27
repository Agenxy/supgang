//! Single-owner Supgang peer service with bounded retry and contact gossip.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::SocketAddr,
    num::NonZeroU16,
    path::Path,
    sync::Arc,
    time::Duration,
};

use quinn::Endpoint;
use thiserror::Error;

use crate::{
    candidate::EndpointCandidate,
    control::{self, ControlListener},
    ids::NodeId,
    peer_directory::{PeerDirectory, PeerDirectoryError},
    profile::PeerName,
    record::ServiceAdvert,
    router_mapping::{RouterMapping, RouterMappingStatus, shutdown as shutdown_router_mapping},
    settings::{DEFAULT_ADDRESS_HISTORY, MAX_ADDRESS_HISTORY, MIN_ADDRESS_HISTORY},
    state::{self, LocalState, StateError},
    sync::{self, SyncPage},
    transport::{self, TransportError, TransportIdentity},
    transport_storage::{self, TransportStorageError},
};
mod active;
mod admission;
mod agent_keygen;
mod agent_sign;
mod blocks;
mod config;
mod connection;
mod contact_state;
mod draining;
mod events;
mod fresh_peers;
mod gang_names;
mod gateway_reachability;
mod history;
mod interface_refresh;
mod live_session;
pub(crate) mod liveness;
mod local_control;
mod path_quality;
mod peer_actor;
mod relay_grants;
mod relay_path;
mod release_awareness;
mod rendezvous;
mod replacement_proof;
mod retry_schedule;
mod silence;
#[cfg(test)]
mod test_controls;
mod tunnel;
mod unheard;
mod update_delivery;

use active::ActiveConnection;
pub(crate) use active::SessionAuthorization;
use admission::InboundAdmission;
#[cfg(test)]
use connection::candidate_race_delay;
use connection::{AuthenticatedExchange, SessionAuthentication, dial_observed_peer, dial_peer, inbound_session};
use contact_state::{gossip_page, make_local_contact};
use events::{PeerEvent, shutdown_receiver, stop_if_requested};
use gateway_reachability::replace_gateway_reachability;
#[cfg(test)]
use interface_refresh::replace_interface_candidates;
use interface_refresh::{
    InterfaceRefreshHealth, RouterMappingUpdateBudget, bounded_automatic_interfaces, interface_addresses,
    refresh_service_candidates,
};
use live_session::{
    LiveSessionState, OutboundDials, PendingReplacement, ReplacementResult, finish_ready_replacements,
    finish_ready_sessions, schedule_owed_peers, schedule_remembered_peer, schedule_rendezvous_offers,
};
use local_control::{
    ControlActivity, ControlView, PeerEventState, import_received, import_received_reachability,
    merge_received_revocations, poll_control_or_incoming, process_peer_events, publish_gossip_if, revocation_listener,
};
use peer_actor::{PeerActorRegistry, PeerUpdateContext, reap_ready_tasks, register_connection};
#[cfg(test)]
use retry_schedule::should_attempt_peer;
use retry_schedule::{aligned_retry_delay, next_service_wait, retry_epoch};
use update_delivery::UpdateDeliveryQueue;
/// Full-handshake deadline for one address candidate.
pub const CONNECT_TIMEOUT_SECONDS: u64 = 4;
/// Mutual-authentication and one-page reconciliation deadline.
pub const SESSION_TIMEOUT_SECONDS: u64 = 12;
/// Default delay between peer retry rounds.
pub const DEFAULT_RETRY_SECONDS: u64 = 15;
/// Default signed endpoint lifetime.
pub const DEFAULT_RECORD_LIFETIME_SECONDS: u64 = 6 * 60 * 60;
/// Maximum long-lived authenticated neighbors retained by one service.
pub const MAX_ACTIVE_PEERS: usize = 8;
/// Maximum authenticated neighbors retained by an explicit always-on anchor.
pub const MAX_ANCHOR_PEERS: usize = 64;
/// Maximum pending peer-actor events waiting for the single state owner.
pub const PEER_EVENT_QUEUE: usize = 32;
/// Compatibility ceiling across the independently bounded session pools.
pub const MAX_PENDING_SESSIONS: usize = 18;
/// Maximum unauthenticated inbound handshakes allowed to run concurrently.
pub const MAX_PENDING_INBOUND_SESSIONS: usize = 8;
/// Reserved inbound lane for source networks already bound to verified peer history.
pub const MAX_PENDING_PRIORITY_INBOUND_SESSIONS: usize = 2;
/// Maximum authenticated-recovery handshakes allowed to run concurrently.
pub const MAX_PENDING_OUTBOUND_SESSIONS: usize = 8;
/// Stagger between ranked connection candidates in one bounded race.
pub const CANDIDATE_RACE_DELAY_MILLIS: u64 = 125;
/// Interval for detecting automatic local interface changes without polling a public service.
pub const AUTOMATIC_INTERFACE_REFRESH_SECONDS: u64 = 5;
/// Explicit service network policy. Nothing is discovered through a public dependency.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Device-signed human label advertised with every endpoint refresh.
    pub display_name: PeerName,
    /// Local UDP socket on which QUIC accepts connections.
    pub listen: SocketAddr,
    /// Addresses intentionally published in this device's signed record.
    pub candidates: Vec<EndpointCandidate>,
    /// Services this computer advertises in that record, read from the
    /// profile when the service starts, as the name is.
    pub services: Vec<ServiceAdvert>,
    /// Delay between bounded attempts to one remembered peer.
    pub retry_interval: Duration,
    /// Lifetime of each locally signed endpoint record.
    pub record_lifetime: Duration,
    /// Number of historically signed peer addresses retained for recovery.
    pub address_history: usize,
    /// Whether active interface candidates are re-enumerated after network changes.
    pub automatic_interface_refresh: bool,
    /// Whether the local gateway maintains a renewable UDP mapping.
    pub automatic_router_mapping: bool,
    /// Maximum authenticated neighbors retained by this process.
    pub max_active_peers: usize,
    pub(crate) release_identity: crate::release::ReleaseIdentity,
}

/// A fatal service initialization or authoritative-state failure.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// Service policy contains an unsafe or unsupported value.
    #[error("service configuration is invalid")]
    InvalidConfiguration,
    /// Protected authoritative state failed to open or update.
    #[error("service authoritative state failed validation")]
    State(#[from] StateError),
    /// Protected transport identity failed to load or initialize.
    #[error("service transport identity failed validation")]
    TransportStorage(#[from] TransportStorageError),
    /// QUIC/TLS configuration, runtime, or socket setup failed.
    #[error("service secure transport initialization failed")]
    Transport(#[from] TransportError),
    /// The durable peer cache failed to open.
    #[error("service peer directory failed validation")]
    PeerDirectory(#[from] PeerDirectoryError),
    /// A file holding the owner's limits, on members or on requests, is unusable.
    #[error("{0}")]
    OwnerLimits(String),
    /// The private local-control socket failed validation or setup.
    #[error("service local control failed validation")]
    Control(#[from] control::ControlError),
    /// The platform clock is invalid.
    #[error("system clock is before the UNIX epoch")]
    InvalidSystemTime,
    /// Operating-system termination handlers could not be installed.
    #[error("service shutdown signal handling failed")]
    Signal(#[source] io::Error),
    /// This device's stable identity is present in the current root revocation set.
    #[error("local device identity is revoked")]
    LocalRevoked,
    /// Owner renewal is required before this device can advertise again.
    #[error("this computer's membership has expired; renew it with the hive owner")]
    MembershipExpired,
    /// The caller's readiness notification failed after the socket bound.
    #[error("service readiness notification failed")]
    Readiness(#[source] io::Error),
    /// A bounded network-session worker panicked or was canceled unexpectedly.
    #[error("service network-session worker failed")]
    SessionTask(#[from] tokio::task::JoinError),
    /// Protected peer-update delivery state failed validation.
    #[error("service update-delivery state failed validation")]
    Update(#[from] crate::update::UpdateError),
}

/// Runs the service until the process receives an operating-system termination.
///
/// Per-peer network failures are expected and remain local retry state. Fatal
/// protected-state or configuration failures return to the caller.
///
/// # Errors
///
/// Returns only for fatal startup, clock, protected-state, or transport errors.
pub fn run(state_directory: impl AsRef<Path>, config: ServiceConfig) -> Result<(), ServiceError> {
    run_with_ready(state_directory, config, || Ok(()))
}

/// Runs the service and invokes `ready` only after protected state validates
/// and the UDP socket successfully binds.
///
/// # Errors
///
/// Returns fatal startup and service errors, including a failed readiness hook.
pub fn run_with_ready(
    state_directory: impl AsRef<Path>,
    config: ServiceConfig,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<(), ServiceError> {
    config.validate()?;
    let mut local_state = state::open(state_directory.as_ref())?;
    let policy =
        crate::tunnel_policy::load(state_directory.as_ref()).map_err(|_| ServiceError::InvalidConfiguration)?;
    config.clone().with_mapped_addresses(&policy.mapped)?;
    crate::member_block::load(state_directory.as_ref()).map_err(ServiceError::OwnerLimits)?;
    crate::settings::load_for_start(state_directory.as_ref()).map_err(ServiceError::OwnerLimits)?;
    crate::settings::warn_of_changed_limit_files(state_directory.as_ref());
    if local_state
        .revocations()
        .contains(&local_state.identity().device.node_id())
    {
        return Err(ServiceError::LocalRevoked);
    }
    let transport_identity = transport_storage::load_or_create(state_directory.as_ref())?;
    let root_key = local_state.identity().root_verifying_key;
    let mut directory = PeerDirectory::open_with_history_limit(
        state_directory.as_ref(),
        root_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
        config.address_history,
    )?;
    let runtime = transport::build_runtime()?;
    let control_listener = {
        let _runtime_guard = runtime.enter();
        ControlListener::bind(state_directory.as_ref())?
    };
    runtime.block_on(async {
        let endpoint =
            Endpoint::server(transport_identity.server_config()?, config.listen).map_err(TransportError::Endpoint)?;
        ready().map_err(ServiceError::Readiness)?;
        service_loop(
            endpoint,
            transport_identity,
            control_listener,
            state_directory.as_ref(),
            &mut local_state,
            &mut directory,
            config,
        )
        .await
    })
}

async fn service_loop(
    endpoint: Endpoint,
    transport_identity: TransportIdentity,
    control_listener: ControlListener,
    state_directory: &Path,
    local_state: &mut LocalState,
    directory: &mut PeerDirectory,
    mut config: ServiceConfig,
) -> Result<(), ServiceError> {
    let capped_server_config = Arc::new(transport_identity.server_config_with_mtu_cap(true)?);
    let initial_tunnel_policy =
        crate::tunnel_policy::load(state_directory).map_err(|_| ServiceError::InvalidConfiguration)?;
    if !initial_tunnel_policy.mapped.is_empty() {
        config = config.with_mapped_addresses(&initial_tunnel_policy.mapped)?;
    }
    let mut local_contact = make_local_contact(local_state, &transport_identity, &config)?;
    if local_state
        .revocations()
        .contains(&local_state.identity().device.node_id())
    {
        return Err(ServiceError::LocalRevoked);
    }
    let mut dial_cursor = 0_usize;
    let mut gossip_cursor = 0_usize;
    let local_node = local_state.identity().device.node_id();
    let hive_id = local_state.identity().hive_id;
    let initial_page = gossip_page(
        &local_contact,
        directory,
        local_state.revocations(),
        unix_time()?,
        &mut gossip_cursor,
    );
    let (page_sender, _unused_page_receiver) = tokio::sync::watch::channel(initial_page);
    let (event_sender, mut event_receiver) = tokio::sync::mpsc::channel(PEER_EVENT_QUEUE);
    let mut active = BTreeMap::<NodeId, ActiveConnection>::new();
    let mut draining = draining::DrainingConnections::default();
    let mut replacements = BTreeMap::<NodeId, PendingReplacement>::new();
    let mut replacement_tasks = live_session::Finishing::<ReplacementResult>::default();
    let mut noncanonical_outbound = BTreeSet::<NodeId>::new();
    let mut rendezvous_intents = rendezvous::RendezvousIntents::new();
    let mut sync_mutation_budget = local_control::SyncMutationBudget::new();
    let network_identity = Arc::new(local_state.identity().device.duplicate_for_network_actor());
    let mut inbound_tasks = live_session::SessionTasks::default();
    let mut priority_inbound_tasks = live_session::SessionTasks::default();
    let mut outbound_tasks = live_session::SessionTasks::default();
    let mut actor_tasks = tokio::task::JoinSet::new();
    let mut inbound_admission = InboundAdmission::new();
    let mut outbound = OutboundDials::default();
    let mut shutdown = shutdown_receiver()?;
    let mut instance_bytes = [0_u8; 16];
    getrandom::fill(&mut instance_bytes).map_err(|_| ServiceError::InvalidConfiguration)?;
    let instance_id = hex::encode(instance_bytes);
    let mut restart_requested = false;
    let mut fresh_peers = fresh_peers::FreshPeers::new(directory);
    let mut next_dial =
        tokio::time::Instant::now() + aligned_retry_delay(hive_id, system_time_since_epoch()?, config.retry_interval);
    let refresh_delay = config.record_lifetime / 2;
    let mut next_refresh = tokio::time::Instant::now() + refresh_delay;
    let interface_refresh = Duration::from_secs(AUTOMATIC_INTERFACE_REFRESH_SECONDS);
    let mut next_interface_refresh = tokio::time::Instant::now() + interface_refresh;
    let mut router_mapping = NonZeroU16::new(config.listen.port())
        .filter(|_port| config.automatic_router_mapping)
        .map(RouterMapping::start);
    let mut router_mapping_budget = RouterMappingUpdateBudget::new(tokio::time::Instant::now());
    let mut interface_refresh_health = InterfaceRefreshHealth::new();
    let mut known_networks = crate::network::interface_networks().unwrap_or_default();
    let anchor_mode = config.max_active_peers > MAX_ACTIVE_PEERS;
    let tunnels = tunnel::TunnelRuntime::start(state_directory)?;
    let mut update_context = PeerUpdateContext::new(state_directory, local_state.identity(), &tunnels)?;
    let relay_grants =
        relay_grants::RelayGrantRuntime::load(state_directory, &local_state.identity().root_verifying_key);
    update_context.relay_grants = Some(relay_grants.subscribe());
    let relay_path = relay_path::RelayPath::new(
        &transport_identity,
        local_state.identity(),
        Arc::clone(&update_context.state_directory),
        relay_grants.subscribe(),
        update_context.blocks.clone(),
    )?;
    update_context.relay = Some(relay_path.clone());
    let _relay_guard = relay_path.start_guard();
    let gang_share = gang_names::channel(local_state);
    update_context.gang_names = Some(Arc::clone(&gang_share));
    let mut gang_fetches = gang_names::GangNameFetches::new();
    let mut tunnel_tasks = tokio::task::JoinSet::new();
    let mut sign_tasks = tokio::task::JoinSet::new();
    let mut update_delivery = UpdateDeliveryQueue::open(state_directory, unix_time()?)?;
    let mut silence = silence::SilenceWatch::default();
    let mut path_quality = path_quality::PathQualityWatch::default();
    let mut history = history::ConnectionHistory::default();
    let mut unheard = unheard::UnheardWatch::load(state_directory);
    let mut release_log = crate::release::ReleaseNoticeLog::new();
    let (control_publisher, control_snapshots) = local_control::ControlPublisher::new();
    let (control_forward, mut forwarded_control) = tokio::sync::mpsc::channel(local_control::CONTROL_FORWARD_QUEUE);
    let control_acceptor = local_control::ControlAcceptor::start(control_listener, control_snapshots, control_forward)?;
    loop {
        #[cfg(test)]
        test_controls::stall_loop_if_requested();
        if restart_requested || stop_if_requested(&mut shutdown, &endpoint).await {
            break;
        }
        let mut directory_changed = false;
        let now = tokio::time::Instant::now();
        draining.reap(local_state.revocations(), now);
        let wall_refresh = contact_state::needs_wall_clock_refresh(
            local_contact.endpoint.record.issued_at,
            local_contact.endpoint.record.expires_at,
            unix_time()?,
            refresh_delay.as_secs(),
        );
        retry_schedule::refresh_deadlines_if_due(
            wall_refresh,
            hive_id,
            config.retry_interval,
            now,
            &mut next_interface_refresh,
            &mut next_dial,
        )?;
        let candidate_refresh = refresh_service_candidates(
            &mut router_mapping,
            &mut router_mapping_budget,
            now,
            &mut next_interface_refresh,
            interface_refresh,
            &mut config,
            &mut interface_refresh_health,
        );
        if let Some(status) = candidate_refresh.mapping_changed {
            directory_changed |= replace_gateway_reachability(local_state, directory, local_node, status)?;
        }
        directory_changed |= contact_state::refresh_contact_if_due(
            local_state,
            &transport_identity,
            &config,
            &mut local_contact,
            &mut next_refresh,
            (now, unix_time()?),
            candidate_refresh.interfaces_changed,
        )?;
        if candidate_refresh.interfaces_changed {
            #[cfg(test)]
            test_controls::note_interface_change();
            path_quality.network_changed(now);
            let networks = crate::network::interface_networks().unwrap_or_default();
            live_session::cancel_departed_replacements(&mut replacements, &networks);
            live_session::reset_network_recovery(
                &mut active,
                &mut noncanonical_outbound,
                [&mut outbound_tasks, &mut inbound_tasks, &mut priority_inbound_tasks],
                &mut outbound,
                &mut known_networks,
            );
            silence.probe_departed(&active, &known_networks);
            next_dial = retry_schedule::on_link_retry_deadline(&active, directory, unix_time()?, now, next_dial);
        }
        silence.retire_departed_and_schedule(&mut active, &mut noncanonical_outbound, &mut next_dial, now);
        silence.observe(active.iter());
        path_quality.observe(&active, now);
        history.observe(&active, unix_time()?);
        unheard.observe_service(&active, directory, &update_context.blocks, now);
        publish_gossip_if(
            directory_changed,
            &page_sender,
            &local_contact,
            directory,
            local_state,
            &mut gossip_cursor,
        )?;
        let mut rendezvous_offers = Vec::new();
        let directory_changed = process_peer_events(
            &mut event_receiver,
            PeerEventState {
                state_directory,
                authority_commit: &update_context.authority_commit,
                active: &mut active,
                draining: &mut draining,
                noncanonical_outbound: &mut noncanonical_outbound,
                local_state,
                directory,
                rendezvous_offers: &mut rendezvous_offers,
                rendezvous_intents: &mut rendezvous_intents,
                sync_budget: &mut sync_mutation_budget,
                local_release: &config.release_identity,
                release_log: &mut release_log,
                relay_grants: &relay_grants,
                gang_fetches: &mut gang_fetches,
                gang_share: &gang_share,
            },
        )?;
        reap_ready_tasks(&mut actor_tasks)?;
        relay_path.refresh(&active, local_state, directory);
        reap_ready_tasks(&mut tunnel_tasks)?;
        reap_ready_tasks(&mut sign_tasks)?;
        {
            let mut live = LiveSessionState {
                update: Some(&update_context),
                local_node,
                local_state,
                directory,
                config: &mut config,
                local_contact: &mut local_contact,
                active: &mut active,
                draining: &mut draining,
                replacements: &mut replacements,
                replacement_tasks: &mut replacement_tasks,
                quality: &mut path_quality,
                noncanonical_outbound: &mut noncanonical_outbound,
                known_networks: &known_networks,
                page_sender: &page_sender,
                event_sender: &event_sender,
                actor_tasks: &mut actor_tasks,
                gossip_cursor: &mut gossip_cursor,
            };
            // Inbound sessions hold no outbound dial, so `outbound` is untouched.
            finish_ready_sessions(
                &mut priority_inbound_tasks,
                &mut inbound_admission,
                &mut outbound,
                &mut live,
            )?;
            finish_ready_sessions(&mut inbound_tasks, &mut inbound_admission, &mut outbound, &mut live)?;
        }
        update_delivery.drive(
            state_directory,
            &update_context.admission,
            local_state,
            &active,
            unix_time()?,
        )?;
        {
            let mut live = LiveSessionState {
                update: Some(&update_context),
                local_node,
                local_state,
                directory,
                config: &mut config,
                local_contact: &mut local_contact,
                active: &mut active,
                draining: &mut draining,
                replacements: &mut replacements,
                replacement_tasks: &mut replacement_tasks,
                quality: &mut path_quality,
                noncanonical_outbound: &mut noncanonical_outbound,
                known_networks: &known_networks,
                page_sender: &page_sender,
                event_sender: &event_sender,
                actor_tasks: &mut actor_tasks,
                gossip_cursor: &mut gossip_cursor,
            };
            finish_ready_sessions(&mut outbound_tasks, &mut inbound_admission, &mut outbound, &mut live)?;
            finish_ready_replacements(&mut live)?;
            rendezvous_offers.truncate(MAX_PENDING_OUTBOUND_SESSIONS.saturating_sub(outbound_tasks.len()));
            schedule_rendezvous_offers(
                &endpoint,
                rendezvous_offers,
                &network_identity,
                &mut outbound_tasks,
                &live,
            );
        }
        publish_gossip_if(
            directory_changed,
            &page_sender,
            &local_contact,
            directory,
            local_state,
            &mut gossip_cursor,
        )?;
        fresh_peers.observe(directory, &active);
        outbound_tasks.yield_to_sessions(&active);
        let retry_interval = config.retry_interval;
        let mut live = LiveSessionState {
            update: Some(&update_context),
            local_node,
            local_state,
            directory,
            config: &mut config,
            local_contact: &mut local_contact,
            active: &mut active,
            draining: &mut draining,
            replacements: &mut replacements,
            replacement_tasks: &mut replacement_tasks,
            quality: &mut path_quality,
            noncanonical_outbound: &mut noncanonical_outbound,
            known_networks: &known_networks,
            page_sender: &page_sender,
            event_sender: &event_sender,
            actor_tasks: &mut actor_tasks,
            gossip_cursor: &mut gossip_cursor,
        };
        let dialer = (&network_identity, &mut outbound);
        schedule_owed_peers(&endpoint, &mut fresh_peers, dialer, &mut outbound_tasks, &live);
        let now = tokio::time::Instant::now();
        // Anchors must participate in outbound recovery too. Besides recovering
        // through an open peer firewall, synchronized outbound rounds are the
        // only sovereign chance of crossing compatible NATs without a relay.
        if now >= next_dial && !outbound.round_in_flight() {
            let retry_round = retry_epoch(system_time_since_epoch()?, retry_interval);
            if outbound_tasks.len() < MAX_PENDING_OUTBOUND_SESSIONS
                && let Some(scheduled) = schedule_remembered_peer(
                    &endpoint,
                    (&mut dial_cursor, &mut outbound),
                    &network_identity,
                    &mut outbound_tasks,
                    &mut live,
                )
                && let Some(intent) = rendezvous::request_introduction(&active, scheduled.target, retry_round)
            {
                rendezvous_intents.remember(intent, tokio::time::Instant::now());
            }
            next_dial = tokio::time::Instant::now()
                + aligned_retry_delay(hive_id, system_time_since_epoch()?, config.retry_interval);
        }
        #[cfg(test)]
        test_controls::record_recovery(&active, &replacements, &path_quality, outbound.round_in_flight(), now);
        let wait = silence.bound_wait(draining.bound_wait(next_service_wait(
            outbound.round_in_flight(),
            next_dial,
            next_refresh,
            config.automatic_interface_refresh.then_some(next_interface_refresh),
        )));
        // Nothing above awaits after a session is admitted or replaced, so the
        // snapshot published first thing in this call is the next state any
        // reader sees; connections superseded this turn close only after it.
        let activity = poll_control_or_incoming(
            &mut forwarded_control,
            live_session::incoming_or_finished(
                relay_path::accept_any(&endpoint, Some(&relay_path)),
                [&mut outbound_tasks, &mut inbound_tasks, &mut priority_inbound_tasks],
                &mut replacement_tasks,
            ),
            wait,
            local_state,
            directory,
            &mut active,
            ControlView {
                draining: &mut draining,
                instance_id: &instance_id,
                restart_requested: &mut restart_requested,
                state_directory: &update_context.state_directory,
                update_delivery: &mut update_delivery,
                listen: config.listen,
                local_contact: &mut local_contact,
                router_mapping: router_mapping
                    .as_ref()
                    .map_or(RouterMappingStatus::Disabled, RouterMapping::status),
                anchor_mode,
                blocks: &update_context.blocks,
                tunnels: &tunnels,
                relay_grants: &relay_grants,
                relay_path: Some(&relay_path),
                tunnel_tasks: &mut tunnel_tasks,
                sign_tasks: &mut sign_tasks,
                recent_connections: history.events(),
                config: &mut config,
                transport_identity: &transport_identity,
                publisher: &control_publisher,
                fresh_peers: &mut fresh_peers,
                connected_before: history.connected_before(),
            },
        )
        .await?;
        let incoming = match activity {
            ControlActivity::Control(control_changed) => {
                publish_gossip_if(
                    control_changed,
                    &page_sender,
                    &local_contact,
                    directory,
                    local_state,
                    &mut gossip_cursor,
                )?;
                None
            }
            ControlActivity::Incoming(incoming) => incoming,
        };
        if let Some(incoming) = incoming {
            let incoming_mtu_cap = path_quality
                .capped_source(incoming.remote_address())
                .then(|| Arc::clone(&capped_server_config));
            admission::schedule_admitted_incoming(
                incoming,
                incoming_mtu_cap,
                &mut inbound_admission,
                &network_identity,
                &mut inbound_tasks,
                &mut priority_inbound_tasks,
                &LiveSessionState {
                    update: Some(&update_context),
                    local_node,
                    local_state,
                    directory,
                    config: &mut config,
                    local_contact: &mut local_contact,
                    active: &mut active,
                    draining: &mut draining,
                    replacements: &mut replacements,
                    replacement_tasks: &mut replacement_tasks,
                    quality: &mut path_quality,
                    noncanonical_outbound: &mut noncanonical_outbound,
                    known_networks: &known_networks,
                    page_sender: &page_sender,
                    event_sender: &event_sender,
                    actor_tasks: &mut actor_tasks,
                    gossip_cursor: &mut gossip_cursor,
                },
            );
        }
    }
    drop(control_acceptor);
    endpoint.close(0_u8.into(), b"service handoff");
    inbound_tasks.shutdown().await;
    priority_inbound_tasks.shutdown().await;
    outbound_tasks.shutdown().await;
    live_session::cancel_pending_replacements(&mut replacements, &mut replacement_tasks, b"service handoff").await;
    tunnels.finish(&mut actor_tasks, &mut tunnel_tasks).await;
    shutdown_router_mapping(&mut router_mapping).await;
    Ok(())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionOrigin {
    Inbound,
    Outbound,
}
fn unix_time() -> Result<u64, ServiceError> {
    system_time_since_epoch().map(|duration| duration.as_secs())
}
fn system_time_since_epoch() -> Result<Duration, ServiceError> {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_err(|_| ServiceError::InvalidSystemTime)
}
#[cfg(test)]
mod tests;
