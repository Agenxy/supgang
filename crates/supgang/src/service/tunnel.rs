//! Session-authorized, bounded transport to explicit local services.

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use quinn::{RecvStream, SendStream};
use tokio::{
    io::AsyncWriteExt,
    sync::{Semaphore, watch},
};

use crate::{
    caller_preamble::{self, CallerIdentity},
    peer_stream::{self, StreamKind},
    record::ServiceName,
    tunnel_log::{Attempt, Direction, Outcome, TunnelLog},
    tunnel_policy::{self, Exposure, ExposureChange, ExposureSnapshot, ExposureTarget, TunnelPolicy},
};

use super::{
    active::{ActiveConnection, SessionAuthorization},
    unix_time,
};

mod relay;

const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_REFUSED: u8 = 0;
const REPLY_ACCEPTED: u8 = 1;
const REPLY_AT_CAPACITY: u8 = 2;
/// The service is exposed but its loopback listener refused or failed the connect.
const REPLY_UPSTREAM_UNAVAILABLE: u8 = 3;
const MAX_CAPACITY_REFUSALS: usize = 4;

/// Which exposure grants are in force. A name is present only while it is
/// exposed, so this is bounded by the exposure limit, and its number changes
/// whenever the owner removes, retargets or re-grants it. A tunnel holds the
/// number it was admitted under, so even a removal undone at once ends it.
#[derive(Debug, Default)]
pub(super) struct Grants {
    latest: u64,
    current: BTreeMap<ServiceName, u64>,
}

impl Grants {
    fn of(policy: &TunnelPolicy) -> Self {
        let mut grants = Self::default();
        for exposure in &policy.exposures {
            grants.renew(exposure.name.clone());
        }
        grants
    }

    fn renew(&mut self, name: ServiceName) {
        self.latest = self.latest.wrapping_add(1);
        self.current.insert(name, self.latest);
    }

    fn number(&self, name: &ServiceName) -> Option<u64> {
        self.current.get(name).copied()
    }
}

#[derive(Clone)]
pub(super) struct TunnelRuntime {
    pub(super) policy: watch::Sender<TunnelPolicy>,
    grants: watch::Sender<Grants>,
    pub(super) admission: Arc<Semaphore>,
    pub(super) admission_total: usize,
    /// The owner's local record of tunnel use (ADR 0018).
    pub(super) log: TunnelLog,
}

/// Live, read-only exposure state for local-control replies.
#[derive(Clone)]
pub(super) struct ExposureView {
    policy: watch::Receiver<TunnelPolicy>,
    admission: Arc<Semaphore>,
    admission_total: usize,
    log: TunnelLog,
}

impl ExposureView {
    /// Whether the tunnel record is being kept, read live.
    pub(super) fn log_health(&self) -> Option<crate::tunnel_log::Health> {
        self.log.health()
    }

    pub(super) fn reply(&self) -> crate::control::ControlReply {
        let active_tunnels = self.admission_total.saturating_sub(self.admission.available_permits());
        crate::control::ControlReply::Exposures {
            value: ExposureSnapshot::from_policy_with_usage(
                &self.policy.borrow(),
                Some(self.admission_total),
                Some(active_tunnels),
            ),
        }
    }

    pub(super) fn per_peer_limit(&self) -> usize {
        self.policy.borrow().per_peer
    }

    /// The names of the exposures limited to named members, sorted.
    pub(super) fn limited(&self) -> Vec<String> {
        let mut names: Vec<_> = self
            .policy
            .borrow()
            .exposures
            .iter()
            .filter(|exposure| exposure.only.is_some())
            .map(|exposure| exposure.name.as_str().to_owned())
            .collect();
        names.sort();
        names
    }
}

impl TunnelRuntime {
    /// Loads the exposure policy and starts the tunnel record.
    pub(super) fn start(directory: &Path) -> Result<Self, super::ServiceError> {
        let mut runtime = Self::new(directory).map_err(|_| super::ServiceError::InvalidConfiguration)?;
        runtime.log = TunnelLog::start(directory);
        Ok(runtime)
    }

    /// Ends every peer session and tunnel of a stopping service, then writes
    /// what they left to record, within the record's own time bound.
    pub(super) async fn finish(
        &self,
        sessions: &mut tokio::task::JoinSet<()>,
        outgoing: &mut tokio::task::JoinSet<()>,
    ) {
        sessions.shutdown().await;
        outgoing.shutdown().await;
        self.log.close().await;
    }

    /// The exposure policy without a record.
    pub(super) fn new(directory: &Path) -> Result<Self, String> {
        let policy = tunnel_policy::load(directory)?;
        let admission_total = policy.total;
        let admission = Arc::new(Semaphore::new(policy.total));
        let (grants, _) = watch::channel(Grants::of(&policy));
        let (policy, _) = watch::channel(policy);
        Ok(Self {
            policy,
            grants,
            admission,
            admission_total,
            log: TunnelLog::default(),
        })
    }

    /// A read-only view of the live exposure policy and tunnel usage. It holds
    /// a receiver, never a sender, so it cannot keep tunnel tasks alive.
    pub(super) fn exposure_view(&self) -> ExposureView {
        ExposureView {
            policy: self.policy.subscribe(),
            admission: Arc::clone(&self.admission),
            admission_total: self.admission_total,
            log: self.log.clone(),
        }
    }

    /// Saves new tunnel limits while the service runs. New connections take
    /// the per-peer and idle limits at once; the runtime-wide admission budget
    /// is sized at start, so a raised total applies after the next restart.
    /// Active tunnels are unaffected: removing or retargeting an exposure ends them.
    pub(super) fn save_limits(
        &self,
        directory: &Path,
        per_peer: usize,
        total: usize,
        idle_seconds: u64,
    ) -> Result<(), String> {
        let mut policy = self.policy.borrow().clone();
        policy.per_peer = per_peer;
        policy.total = total;
        policy.idle_seconds = idle_seconds;
        tunnel_policy::save(directory, &policy)?;
        self.policy.send_replace(policy);
        Ok(())
    }

    /// The grant in force for `name` and the exposure it covers.
    ///
    /// The number must be read before the exposure, because [`Self::expose`]
    /// publishes the exposure before the number. A change between the two
    /// reads then pairs a new target with the old number, which the caller's
    /// later check refuses. Read the other way round, it would pair the old
    /// target with the new number: a tunnel nothing would ever end.
    pub(super) fn granted(
        &self,
        name: &ServiceName,
        read_exposure: impl FnOnce() -> Option<Exposure>,
    ) -> Option<(u64, Exposure)> {
        let grant = self.grants.borrow().number(name)?;
        Some((grant, read_exposure()?))
    }

    /// The number of the grant now in force for `name`.
    #[cfg(test)]
    pub(super) fn grant_number(&self, name: &ServiceName) -> Option<u64> {
        self.grants.borrow().number(name)
    }

    /// Saves and applies one exposure change. Removing, retargeting or
    /// changing the preamble of an exposure ends the tunnels admitted under
    /// it, and nothing else: the peer sessions that carry them, and every
    /// tunnel to another service, stay up.
    pub(super) fn expose(&self, directory: &Path, change: ExposureChange) -> Result<(), String> {
        let mut policy = self.policy.borrow().clone();
        let ends_grant = change.ends_grant(&policy);
        let name = change.name().clone();
        change.apply(&mut policy)?;
        tunnel_policy::save(directory, &policy)?;
        let exposed = policy.exposure(&name).is_some();
        self.policy.send_replace(policy);
        self.grants.send_if_modified(|grants| {
            if !exposed {
                return grants.current.remove(&name).is_some();
            }
            if ends_grant || grants.number(&name).is_none() {
                grants.renew(name);
                return true;
            }
            false
        });
        Ok(())
    }
}

/// The authenticated session an incoming service stream arrived on.
#[derive(Clone)]
pub(super) struct IncomingSession {
    pub(super) authorization: SessionAuthorization,
    /// Taken from the session's authentication, never from stream bytes.
    pub(super) caller: CallerIdentity,
    /// The session's connection, watched for acknowledgements while a
    /// finished tunnel waits for its last bytes to arrive.
    pub(super) connection: quinn::Connection,
}

pub(super) fn dispatch_incoming(
    send: SendStream,
    receive: RecvStream,
    runtime: TunnelRuntime,
    session: IncomingSession,
    peer_admission: &Arc<Semaphore>,
    tunnels: &mut tokio::task::JoinSet<()>,
    refusals: &mut tokio::task::JoinSet<()>,
) {
    // Reap completed tasks before checking JoinSet bounds: peer_actor spends
    // idle time awaiting accept(), so tasks that finished while idle would
    // otherwise falsely count against per_peer until after a bogus refusal.
    while tunnels.try_join_next().is_some() {}
    while refusals.try_join_next().is_some() {}
    // Dropped anywhere below without an answer, it is recorded as failed.
    let attempt = runtime.log.attempt(session.caller.node(), Direction::Inbound, None);
    // A draining connection closes its per-peer semaphore so callers retry on
    // the replacement session instead of seeing a permanent capacity refusal.
    if peer_admission.is_closed() {
        return;
    }
    let permits = (tunnels.len() < runtime.policy.borrow().per_peer)
        .then(|| {
            let global = runtime.admission.clone().try_acquire_owned().ok()?;
            let peer = Arc::clone(peer_admission).try_acquire_owned().ok()?;
            Some((global, peer))
        })
        .flatten();
    if let Some((global, peer)) = permits {
        tunnels.spawn(incoming(send, receive, runtime, session, (global, peer), attempt));
    } else if refusals.len() < MAX_CAPACITY_REFUSALS {
        refusals.spawn(refuse_at_capacity(send, receive, session.authorization, attempt));
    } else {
        attempt.refuse(Outcome::AtCapacity);
    }
}

async fn refuse_at_capacity(
    mut send: SendStream,
    mut receive: RecvStream,
    authorization: SessionAuthorization,
    mut attempt: Attempt,
) {
    let reply = async {
        // Consume the fixed 16-byte service name before answering so the peer's
        // write does not race with STOP_SENDING and mask the explicit refusal.
        let mut bytes = [0; 16];
        if receive.read_exact(&mut bytes).await.is_ok()
            && let Ok(name) = tunnel_policy::decoded_name(bytes)
        {
            attempt.name(name);
        }
        let _refusal = send.write_all(&[REPLY_AT_CAPACITY]).await;
    };
    tokio::select! {
        _result = tokio::time::timeout(SETUP_TIMEOUT, reply) => {}
        () = authorization.wait_until_invalid(unix_time().unwrap_or(u64::MAX)) => {}
    }
    attempt.refuse(Outcome::AtCapacity);
}

/// A connected local server of either target kind.
enum LocalKind {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}

/// A connection to an exposed server. Unless its tunnel ended cleanly, a TCP
/// server reads a reset when it closes, however the tunnel ended: by error,
/// by policy, or by its task being cancelled with the session. A Unix stream
/// socket has no reset, so a server on one must frame what it reads to tell
/// a cut-short request from a whole one.
struct LocalStream {
    kind: LocalKind,
    clean: bool,
}

impl LocalStream {
    async fn connect(target: &ExposureTarget) -> std::io::Result<Self> {
        let kind = match target {
            ExposureTarget::Loopback(port) => tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, *port))
                .await
                .map(LocalKind::Tcp)?,
            ExposureTarget::Unix(path) => path.connect().await.map(LocalKind::Unix)?,
        };
        Ok(Self { kind, clean: false })
    }

    async fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match &mut self.kind {
            LocalKind::Tcp(stream) => stream.write_all(bytes).await,
            LocalKind::Unix(stream) => stream.write_all(bytes).await,
        }
    }

    async fn relay(
        &mut self,
        streams: (&mut SendStream, &mut RecvStream),
        connection: &quinn::Connection,
        idle: Duration,
    ) -> std::io::Result<()> {
        match &mut self.kind {
            LocalKind::Tcp(stream) => {
                let (read, write) = stream.split();
                relay::bridge(read, (write, false), streams, connection, idle).await
            }
            LocalKind::Unix(stream) => {
                let (read, write) = stream.split();
                relay::bridge(read, (write, false), streams, connection, idle).await
            }
        }
    }

    /// Records that both directions finished, so the server reads an
    /// ordinary close.
    const fn ended_cleanly(&mut self) {
        self.clean = true;
    }
}

impl Drop for LocalStream {
    fn drop(&mut self) {
        if let (false, LocalKind::Tcp(stream)) = (self.clean, &self.kind) {
            let _reset = stream.set_zero_linger();
        }
    }
}

/// Connects the exposure's local server and, when the exposure asks for it,
/// writes the caller-identity preamble before any caller byte can follow.
async fn connect_local(exposure: &Exposure, caller: &CallerIdentity) -> std::io::Result<LocalStream> {
    let mut local = LocalStream::connect(&exposure.target).await?;
    if let Some(version) = exposure.identity_preamble {
        local
            .write_all(caller_preamble::encode(version, caller).as_bytes())
            .await?;
    }
    Ok(local)
}

/// The runtime's and the peer's slot a tunnel holds while it lives.
pub(super) type Permits = (tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit);

async fn incoming(
    mut send: SendStream,
    mut receive: RecvStream,
    runtime: TunnelRuntime,
    session: IncomingSession,
    _admission: Permits,
    mut attempt: Attempt,
) {
    let IncomingSession {
        authorization,
        caller,
        connection,
    } = session;
    let mut grants = runtime.grants.subscribe();
    let setup = async {
        if !authorization.is_current(unix_time().map_err(|_| Outcome::Failed)?) {
            return Err(Outcome::Failed);
        }
        let mut bytes = [0; 16];
        receive.read_exact(&mut bytes).await.map_err(|_| Outcome::Failed)?;
        let name = tunnel_policy::decoded_name(bytes).map_err(|_| Outcome::Failed)?;
        // Only a name that passed the service-name rules reaches the record.
        attempt.name(name.clone());
        let read_exposure = || runtime.policy.borrow().exposure(&name).cloned();
        // A member outside an exposure's limit is answered exactly as for a
        // service that is not exposed, before its server is ever connected.
        // `caller` is the session's authenticated peer, never a relay's.
        let Some((grant, exposure)) = runtime
            .granted(&name, read_exposure)
            .filter(|(_, exposure)| exposure.admits(&caller.node()))
        else {
            let _refusal = send.write_all(&[REPLY_REFUSED]).await;
            return Err(Outcome::NotExposed);
        };
        if !authorization.is_current(unix_time().map_err(|_| Outcome::Failed)?) {
            return Err(Outcome::Failed);
        }
        let Ok(local) = connect_local(&exposure, &caller).await else {
            let _refusal = send.write_all(&[REPLY_UPSTREAM_UNAVAILABLE]).await;
            return Err(Outcome::UpstreamUnavailable);
        };
        if !authorization.is_current(unix_time().map_err(|_| Outcome::Failed)?) {
            return Err(Outcome::Failed);
        }
        // The owner may have changed the exposure while its server was being
        // connected; a tunnel never starts on a grant that has ended.
        if runtime.grants.borrow().number(&exposure.name) != Some(grant) {
            let _refusal = send.write_all(&[REPLY_REFUSED]).await;
            return Err(Outcome::NotExposed);
        }
        send.write_all(&[REPLY_ACCEPTED]).await.map_err(|_| Outcome::Failed)?;
        Ok((local, exposure.name, grant))
    };
    let setup = tokio::select! {
        result = tokio::time::timeout(SETUP_TIMEOUT, setup) => result,
        () = authorization.wait_until_invalid(unix_time().unwrap_or(u64::MAX)) => return,
    };
    let (local, name, grant) = match setup {
        Ok(Ok(opened)) => opened,
        Ok(Err(outcome)) => return attempt.refuse(outcome),
        Err(_) => return,
    };
    let mut open = attempt.open();
    let idle = Duration::from_secs(runtime.policy.borrow().idle_seconds);
    let mut local = local;
    let mut send = relay::Resetting::new(send);
    let cancellation = async {
        while grants.borrow().number(&name) == Some(grant) {
            if grants.changed().await.is_err() {
                break;
            }
        }
    };
    // Checked in this order, so no byte moves once the session or the grant
    // has ended.
    let clean = tokio::select! {
        biased;
        () = authorization.wait_until_invalid(unix_time().unwrap_or(u64::MAX)) => false,
        () = cancellation => false,
        result = local.relay((send.stream(), &mut receive), &connection, idle) => result.is_ok(),
    };
    if clean {
        send.ended_cleanly();
        local.ended_cleanly();
        open.ended_cleanly();
    }
}

enum SetupFailure {
    Refused,
    PeerAtCapacity,
    UpstreamUnavailable,
    SessionFailed,
}

pub(super) async fn outgoing(
    (mut local, framed): (tokio::net::UnixStream, bool),
    active: ActiveConnection,
    name: ServiceName,
    runtime: TunnelRuntime,
    _admission: Permits,
    attempt: Attempt,
) {
    let setup = async {
        let (mut send, mut receive) = peer_stream::open(active.connection(), StreamKind::Service)
            .await
            .map_err(|_| SetupFailure::SessionFailed)?;
        send.write_all(&tunnel_policy::encoded_name(&name))
            .await
            .map_err(|_| SetupFailure::SessionFailed)?;
        let mut accepted = [0];
        receive
            .read_exact(&mut accepted)
            .await
            .map_err(|_| SetupFailure::SessionFailed)?;
        match accepted {
            [REPLY_ACCEPTED] => Ok((send, receive)),
            [REPLY_AT_CAPACITY] => Err(SetupFailure::PeerAtCapacity),
            [REPLY_UPSTREAM_UNAVAILABLE] => Err(SetupFailure::UpstreamUnavailable),
            _ => Err(SetupFailure::Refused),
        }
    };
    let setup = tokio::select! {
        result = tokio::time::timeout(SETUP_TIMEOUT, setup) => result,
        () = active.authorization().wait_until_invalid(unix_time().unwrap_or(u64::MAX)) => Ok(Err(SetupFailure::SessionFailed)),
    };
    let (send, receive) = match setup {
        Ok(Ok(streams)) => streams,
        failure => {
            attempt.refuse(match failure {
                Ok(Err(SetupFailure::Refused)) => Outcome::NotExposed,
                Ok(Err(SetupFailure::PeerAtCapacity)) => Outcome::AtCapacity,
                Ok(Err(SetupFailure::UpstreamUnavailable)) => Outcome::UpstreamUnavailable,
                _ => Outcome::Failed,
            });
            let reply = match failure {
                Ok(Err(SetupFailure::Refused)) => crate::control::ControlReply::coded(
                    crate::control::ErrorCode::Refused,
                    "the peer refused the service; check its exposure and runtime version",
                ),
                Ok(Err(SetupFailure::PeerAtCapacity)) => crate::control::ControlReply::coded(
                    crate::control::ErrorCode::PeerAtCapacity,
                    crate::control::PEER_AT_CAPACITY,
                ),
                Ok(Err(SetupFailure::UpstreamUnavailable)) => crate::control::ControlReply::coded(
                    crate::control::ErrorCode::UpstreamUnavailable,
                    crate::control::PEER_UPSTREAM_UNAVAILABLE,
                ),
                _ => {
                    // A missed probe is inconclusive on a delayed or congested
                    // path. Only a transport-confirmed close may retire the
                    // session and its other tunnels.
                    if !super::liveness::is_live(active.connection()).await
                        && active.connection().close_reason().is_some()
                    {
                        active.invalidate(b"tunnel setup failed");
                    }
                    crate::control::ControlReply::coded(
                        crate::control::ErrorCode::SessionFailed,
                        crate::control::PEER_SESSION_FAILED,
                    )
                }
            };
            let _reply = crate::control::write_reply(&mut local, &reply).await;
            return;
        }
    };
    if crate::control::write_reply_open(&mut local, &crate::control::ControlReply::Connected)
        .await
        .is_err()
    {
        return;
    }
    let mut open = attempt.open();
    let idle = Duration::from_secs(runtime.policy.borrow().idle_seconds);
    let (mut send, mut receive) = (relay::Resetting::new(send), receive);
    let (read, write) = local.split();
    let clean = tokio::select! {
        result = relay::bridge(read, (write, framed), (send.stream(), &mut receive), active.connection(), idle) => result.is_ok(),
        () = active.authorization().wait_until_invalid(unix_time().unwrap_or(u64::MAX)) => false,
    };
    if clean {
        send.ended_cleanly();
        open.ended_cleanly();
    }
}
