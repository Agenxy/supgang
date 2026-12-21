//! The member relay data path inside the running service (ADR 0016, part 2).
//!
//! One runtime serves three roles. As a relay it splices a requester's relay
//! stream to a target's; as a target it attaches an accepted relayed flow to
//! its virtual socket, where the requester's inner session arrives; as a
//! requester it opens a flow through a granted relay and dials the target's
//! inner session over it. Only the end members hold inner-session keys.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use ed25519_dalek::VerifyingKey;
use quinn::{Endpoint, Incoming};
use tokio::{sync::oneshot, time::Instant};

use super::{ServiceError, active::ActiveConnection, relay_grants::HeldGrants};
use crate::{
    control::{RelayRequesterCount, RelayRuntime},
    ids::NodeId,
    peer_directory::PeerDirectory,
    relay_flow::{
        guard::{ByteRate, FlowBudget, FlowPermit, LoadGuard},
        socket::RelaySocket,
        wire::RelayStatus,
    },
    relay_grant::{MemberStanding, RelayGrant},
    state::LocalState,
    transport::{TransportError, TransportIdentity},
};

mod roles;
mod selection;
#[cfg(test)]
mod tests;

pub(super) use roles::dispatch;

/// Per-leg setup deadline: stream open, preface and reply.
pub(super) const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Timer-lag sampling interval for the load guard.
const GUARD_TICK: Duration = Duration::from_millis(250);
/// How often live flows are checked against the grant and the local opt-out.
const POLICY_CHECK: Duration = Duration::from_secs(5);
/// At most one flow is shed per interval while the relay is overloaded.
const SHED_INTERVAL: Duration = Duration::from_secs(10);
/// How often the member standing used for grant checks is refreshed.
const MEMBER_REFRESH: Duration = Duration::from_secs(5);

/// Live relayed flows this relay can end on demand, newest last.
#[derive(Default)]
struct Flows {
    next: u64,
    stops: BTreeMap<u64, oneshot::Sender<RelayStatus>>,
    last_shed: Option<Instant>,
}

#[derive(Default)]
struct Counters {
    refusals: [u64; RelayStatus::ALL.len()],
    shed: u64,
}

struct Shared {
    socket: Arc<RelaySocket>,
    endpoint: Endpoint,
    local_node: NodeId,
    root_key: VerifyingKey,
    state_directory: Arc<PathBuf>,
    held: tokio::sync::watch::Receiver<HeldGrants>,
    /// Members refused here, as either end of a flow and as a relay.
    blocks: super::blocks::Blocks,
    /// Verified, unrevoked members and their membership expiry, this
    /// computer included, refreshed from the state owner.
    members: Mutex<(BTreeMap<NodeId, u64>, Option<Instant>)>,
    /// Live direct sessions to peers that accept relay streams.
    routes: Mutex<BTreeMap<NodeId, ActiveConnection>>,
    budget: FlowBudget,
    inbound: FlowBudget,
    rate: Arc<Mutex<ByteRate>>,
    load_tripped: AtomicBool,
    flows: Mutex<Flows>,
    counters: Mutex<Counters>,
    selection: Mutex<selection::Selection>,
    flow_seq: AtomicU64,
}

/// Cloneable handle on the service's relay runtime.
#[derive(Clone)]
pub(super) struct RelayPath {
    shared: Arc<Shared>,
}

/// Ends the load guard with the service.
pub(super) struct GuardTask(tokio::task::JoinHandle<()>);

impl Drop for GuardTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

impl RelayPath {
    /// Builds the virtual socket and the second QUIC endpoint the inner
    /// sessions use. It binds no network socket.
    ///
    /// # Errors
    ///
    /// Returns a transport error when the endpoint cannot be built.
    pub(super) fn new(
        transport_identity: &TransportIdentity,
        identity: &crate::storage::LocalIdentity,
        state_directory: Arc<PathBuf>,
        held: tokio::sync::watch::Receiver<HeldGrants>,
        blocks: super::blocks::Blocks,
    ) -> Result<Self, ServiceError> {
        let socket = RelaySocket::new();
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(transport_identity.server_config()?),
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(TransportError::Endpoint)?;
        Ok(Self::with_endpoint(
            socket,
            endpoint,
            identity,
            state_directory,
            held,
            blocks,
        ))
    }

    pub(super) fn with_endpoint(
        socket: Arc<RelaySocket>,
        endpoint: Endpoint,
        identity: &crate::storage::LocalIdentity,
        state_directory: Arc<PathBuf>,
        held: tokio::sync::watch::Receiver<HeldGrants>,
        blocks: super::blocks::Blocks,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                socket,
                endpoint,
                local_node: identity.device.node_id(),
                root_key: identity.root_verifying_key,
                state_directory,
                held,
                blocks,
                members: Mutex::new((BTreeMap::new(), None)),
                routes: Mutex::new(BTreeMap::new()),
                budget: FlowBudget::new(),
                inbound: FlowBudget::new(),
                rate: Arc::new(Mutex::new(ByteRate::new(
                    crate::relay_grant::MIN_RELAY_BYTES_PER_SECOND,
                    Instant::now(),
                ))),
                load_tripped: AtomicBool::new(false),
                flows: Mutex::new(Flows::default()),
                counters: Mutex::new(Counters::default()),
                selection: Mutex::new(selection::Selection::default()),
                flow_seq: AtomicU64::new(0),
            }),
        }
    }

    /// Starts the load guard and the periodic policy check.
    pub(super) fn start_guard(&self) -> GuardTask {
        GuardTask(tokio::spawn(guard_loop(self.clone())))
    }

    pub(super) fn endpoint(&self) -> &Endpoint {
        &self.shared.endpoint
    }

    pub(super) fn socket(&self) -> &Arc<RelaySocket> {
        &self.shared.socket
    }

    /// The relay carrying the inner session at `address`, if it is relayed.
    pub(super) fn relay_for(&self, address: SocketAddr) -> Option<NodeId> {
        self.shared.socket.relay_for(address)
    }

    /// Republishes the sessions a relay may splice to and, at most every few
    /// seconds, the member standing grant checks use. Called by the state
    /// owner; relays never read the directory themselves.
    pub(super) fn refresh(
        &self,
        active: &BTreeMap<NodeId, ActiveConnection>,
        local_state: &LocalState,
        directory: &PeerDirectory,
    ) {
        let routes = active
            .iter()
            .filter(|(_, connection)| {
                !connection.is_relayed() && connection.relay_capable() && connection.close_reason().is_none()
            })
            .map(|(peer, connection)| (*peer, connection.clone()))
            .collect();
        *lock(&self.shared.routes) = routes;
        let now = Instant::now();
        let mut members = lock(&self.shared.members);
        if members.1.is_some_and(|refreshed| now < refreshed + MEMBER_REFRESH) {
            return;
        }
        let local = self.shared.local_node;
        let mut standing = directory
            .entries()
            .iter()
            .filter(|(node, _)| !directory.is_revoked(node) && !local_state.revocations().contains(node))
            .map(|(node, entry)| (*node, entry.current().membership.certificate.expires_at))
            .collect::<BTreeMap<_, _>>();
        if let Some(membership) = local_state.membership(&local) {
            standing.insert(local, membership.certificate.expires_at);
        }
        *members = (standing, Some(now));
    }

    /// A member's standing here. One the owner blocked has none, so it is
    /// neither a relay nor either end of a flow, whatever it was granted.
    fn standing(&self, node: &NodeId) -> MemberStanding {
        let blocked = self.shared.blocks.contains(node);
        MemberStanding {
            membership_expires_at: lock(&self.shared.members).0.get(node).copied().filter(|_| !blocked),
            revoked: false,
        }
    }

    /// `node`'s grant in this computer's held list, only if it is current.
    pub(super) fn grant_of(&self, node: &NodeId, now: u64) -> Option<RelayGrant> {
        let held = self.shared.held.borrow().clone()?;
        held.current_grant(&self.shared.root_key, node, self.standing(node), now)
    }

    fn is_member(&self, node: &NodeId, now: u64) -> bool {
        self.standing(node)
            .membership_expires_at
            .is_some_and(|expires_at| now <= expires_at)
    }

    fn serving_enabled(&self) -> bool {
        crate::settings::load(&self.shared.state_directory).is_ok_and(crate::settings::Settings::relay_serving)
    }

    fn route(&self, node: &NodeId) -> Option<ActiveConnection> {
        let now = unix_now();
        lock(&self.shared.routes)
            .get(node)
            .filter(|connection| connection.close_reason().is_none() && connection.authorization().is_current(now))
            .cloned()
    }

    fn count_refusal(&self, status: RelayStatus) {
        let mut counters = lock(&self.shared.counters);
        if let Some(count) = counters.refusals.get_mut(status as usize) {
            *count = count.saturating_add(1);
        }
        drop(counters);
    }

    fn shedding(&self) -> bool {
        self.shared.load_tripped.load(Ordering::Acquire) || lock(&self.shared.rate).is_shedding(Instant::now())
    }

    /// Admits one relayed flow from `requester` under `grant`, or says why not.
    fn admit_relay(&self, requester: NodeId, grant: &RelayGrant) -> Result<FlowPermit, RelayStatus> {
        if self.shedding() {
            return Err(RelayStatus::Shedding);
        }
        let permit = self.shared.budget.admit(requester, usize::from(grant.max_flows))?;
        let mut rate = lock(&self.shared.rate);
        if rate.rate() != grant.max_bytes_per_second {
            rate.set_rate(grant.max_bytes_per_second);
        }
        drop(rate);
        Ok(permit)
    }

    fn admit_inbound(&self, source: NodeId) -> Result<FlowPermit, RelayStatus> {
        self.shared
            .inbound
            .admit(source, crate::relay_flow::guard::MAX_INBOUND_RELAYED_FLOWS)
    }

    /// Registers a live flow so the guard can end it; returns its stop signal.
    fn register_flow(&self) -> (u64, oneshot::Receiver<RelayStatus>) {
        let (sender, receiver) = oneshot::channel();
        let mut flows = lock(&self.shared.flows);
        let id = flows.next;
        flows.next = flows.next.wrapping_add(1);
        flows.stops.insert(id, sender);
        drop(flows);
        (id, receiver)
    }

    fn finish_flow(&self, id: u64) {
        lock(&self.shared.flows).stops.remove(&id);
    }

    fn stop_all(&self, status: RelayStatus) {
        let stops = std::mem::take(&mut lock(&self.shared.flows).stops);
        for stop in stops.into_values() {
            let _ended = stop.send(status);
        }
    }

    /// Resets the newest flow, at most once per [`SHED_INTERVAL`].
    fn shed_newest(&self, now: Instant) {
        let mut flows = lock(&self.shared.flows);
        if flows.last_shed.is_some_and(|last| now < last + SHED_INTERVAL) {
            return;
        }
        let Some((_, stop)) = flows.stops.pop_last() else {
            return;
        };
        flows.last_shed = Some(now);
        drop(flows);
        if stop.send(RelayStatus::Shedding).is_ok() {
            let mut counters = lock(&self.shared.counters);
            counters.shed = counters.shed.saturating_add(1);
        }
    }

    fn next_flow_id(&self) -> crate::relay_flow::wire::FlowId {
        let mut flow_id = [0_u8; 16];
        if getrandom::fill(&mut flow_id).is_err() {
            // Correlation only, never a capability: a counter still works.
            let sequence = self.shared.flow_seq.fetch_add(1, Ordering::Relaxed);
            flow_id[..8].copy_from_slice(&sequence.to_be_bytes());
        }
        flow_id
    }

    /// Live counters for `supgang relay status`; names no address.
    pub(super) fn runtime_status(&self) -> RelayRuntime {
        let now = unix_now();
        let grant = self.grant_of(&self.shared.local_node, now);
        let enabled = self.serving_enabled();
        let serving = match (enabled, grant.is_some()) {
            (false, _) => "off",
            (true, false) => "no-grant",
            (true, true) => "on",
        };
        let counters = lock(&self.shared.counters);
        let refusals = RelayStatus::ALL
            .iter()
            .filter_map(|status| {
                let count = counters.refusals.get(*status as usize).copied().unwrap_or(0);
                (count > 0).then(|| (status.code().to_owned(), count))
            })
            .collect();
        RelayRuntime {
            serving: serving.to_owned(),
            load_guard_tripped: self.shared.load_tripped.load(Ordering::Acquire),
            shedding: self.shedding(),
            active_flows: self.shared.budget.active(),
            flow_limit: grant.map_or(0, |grant| grant.max_flows),
            byte_rate_limit: grant.map_or(0, |grant| grant.max_bytes_per_second),
            requesters: self
                .shared
                .budget
                .by_requester()
                .into_iter()
                .map(|(node, flows)| RelayRequesterCount {
                    node_id: node.to_string(),
                    flows,
                })
                .collect(),
            relayed_inbound_flows: self.shared.inbound.active(),
            shed: counters.shed,
            refusals,
        }
    }
}

#[cfg(test)]
impl RelayPath {
    /// Replaces the member standing the state owner would publish.
    pub(super) fn set_members(&self, members: BTreeMap<NodeId, u64>) {
        *lock(&self.shared.members) = (members, Some(Instant::now()));
    }

    /// Replaces the sessions a relay may splice to.
    pub(super) fn set_routes(&self, routes: BTreeMap<NodeId, ActiveConnection>) {
        *lock(&self.shared.routes) = routes;
    }
}

/// Waits for an inbound connection on either the network endpoint or the
/// relay endpoint. A closed relay endpoint leaves only the network one.
pub(super) async fn accept_any(network: &Endpoint, relay: Option<&RelayPath>) -> Option<Incoming> {
    let relayed = async {
        match relay {
            Some(relay) => relay.endpoint().accept().await,
            None => None,
        }
    };
    tokio::select! {
        incoming = network.accept() => incoming,
        Some(incoming) = relayed => Some(incoming),
    }
}

/// Samples timer lag for the load guard, sheds while overloaded, and ends
/// live flows when the grant lapses or the owner turns relay serving off.
async fn guard_loop(path: RelayPath) {
    let mut load = LoadGuard::default();
    let mut expected = Instant::now() + GUARD_TICK;
    let mut next_policy = Instant::now() + POLICY_CHECK;
    loop {
        tokio::time::sleep_until(expected).await;
        let now = Instant::now();
        let lag = now.saturating_duration_since(expected);
        expected = now + GUARD_TICK;
        path.shared.load_tripped.store(load.record(lag, now), Ordering::Release);
        if path.shedding() {
            path.shed_newest(now);
        }
        if now >= next_policy {
            next_policy = now + POLICY_CHECK;
            if !path.serving_enabled() {
                path.stop_all(RelayStatus::DisabledLocally);
            } else if path.grant_of(&path.shared.local_node, unix_now()).is_none() {
                path.stop_all(RelayStatus::NotGranted);
            }
        }
    }
}
