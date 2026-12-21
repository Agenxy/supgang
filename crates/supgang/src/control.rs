//! Owner-authenticated, bounded local control protocol for a running service.

use std::{
    fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream as BlockingUnixStream,
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

use crate::{cli_peer, ids::NodeId, storage, tunnel_policy::ExposureSnapshot};

mod messages;
mod runtime;
pub use messages::{
    BLOCK_SELF, LEGACY_SETUP_FAILED, PEER_AT_CAPACITY, PEER_AUTHORIZATION_LAPSED, PEER_BLOCKED, PEER_NOT_CONNECTED,
    PEER_NOT_YET_CONNECTED, PEER_SESSION_FAILED, PEER_UPSTREAM_UNAVAILABLE, REMOTE_SIGNING_OFF, SIGNATURE_REFUSED,
};
pub use runtime::{ConnectionEvent, ControlStatus, RelayRequesterCount, RelayRuntime};

/// Filename of the private local-control socket inside protected state.
pub const CONTROL_SOCKET_FILE_NAME: &str = "control.sock";
pub const STARTUP_ID_ENV: &str = "SUPGANG_STARTUP_ID";

pub fn startup_id() -> String {
    std::env::var(STARTUP_ID_ENV)
        .ok()
        .filter(|value| value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .unwrap_or_default()
}

const REQUEST_MAGIC: &[u8; 8] = b"SUPGIPC1";
const REQUEST_STATUS: u8 = 1;
const REQUEST_PEERS: u8 = 2;
const REQUEST_RESOLVE: u8 = 3;
const REQUEST_REVOKE: u8 = 4;
const REQUEST_UPDATE: u8 = 5;
const REQUEST_RESTART: u8 = 6;
const REQUEST_CONNECT: u8 = 7;
const REQUEST_EXPOSE: u8 = 8;
const REQUEST_ADD_MAPPED: u8 = 9;
const REQUEST_TUNNEL_LIMITS: u8 = 10;
const REQUEST_EXPOSURES: u8 = 11;
const REQUEST_AGENT_SIGN: u8 = 12;
const REQUEST_AGENT_KEYGEN: u8 = 13;
const REQUEST_EXPOSE_TARGET: u8 = 14;
const REQUEST_RELAY_GRANT: u8 = 15;
const REQUEST_RELAY_REVOKE: u8 = 16;
const REQUEST_RELAY_STATUS: u8 = 17;
const REQUEST_GANG_NAME_SET: u8 = 18;
const REQUEST_GANG_NAME_REMOVE: u8 = 19;
const REQUEST_GANG_NAMES: u8 = 20;
const REQUEST_INVITE: u8 = 21;
const REQUEST_PUBLISH: u8 = 22;
const REQUEST_IMPORT: u8 = 23;
const REQUEST_NAME_SET: u8 = 24;
const REQUEST_ADVERTISE: u8 = 25;
const REQUEST_UNADVERTISE: u8 = 26;
const REQUEST_BLOCK: u8 = 27;
const REQUEST_BLOCKED_MEMBERS: u8 = 28;
/// Largest request frame: a root operation carries at most a signed contact.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Largest join bundle or contact file a root-operation reply carries, before
/// hex encoding; the encoded reply stays inside the response ceiling.
pub const MAX_ROOT_REPLY_FILE_BYTES: usize = 16 * 1024;
const _: () = assert!(crate::invitation::MAX_JOIN_BUNDLE_BYTES <= MAX_ROOT_REPLY_FILE_BYTES);
const _: () = assert!(crate::contact::MAX_CONTACT_BYTES <= MAX_ROOT_REPLY_FILE_BYTES);
const _: () = assert!(crate::contact::MAX_CONTACT_BYTES + 64 <= MAX_REQUEST_BYTES);
const _: () = assert!(2 * MAX_ROOT_REPLY_FILE_BYTES + 1024 <= MAX_RESPONSE_BYTES);
/// What an older service answers to a request it cannot decode.
pub const INVALID_REQUEST_MESSAGE: &str = "local control request is invalid";
/// What a newer client tells the owner when the running service is older.
pub const SERVICE_TOO_OLD: &str = "the running Supgang service is older than this command and cannot do it while running; update the service with `supgang service refresh`, or stop it and retry";

/// One bounded local request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlRequest {
    /// Publish an explicit owner-managed public IPv4 UDP endpoint.
    AddMapped { address: std::net::SocketAddrV4 },
    /// Open byte transport to a named service on an exact authenticated peer.
    Connect { target: NodeId, name: [u8; 16] },
    /// Ask one authenticated member to sign a canonical bounded request.
    AgentSign {
        target: NodeId,
        request: Box<[u8; crate::agent_sign_protocol::MAX_REQUEST_BYTES]>,
        length: u16,
    },
    /// Ask one authenticated member to create a sealed agent-purpose key.
    AgentKeygen {
        /// Exact certified target member.
        target: NodeId,
        /// Canonical creation request, zero-padded in a fixed-size buffer.
        request: Box<[u8; crate::agent_keygen_protocol::MAX_REQUEST_BYTES]>,
        /// Number of populated request bytes.
        length: u16,
    },
    /// Change an owner-approved loopback service; port zero removes exposure.
    Expose { name: [u8; 16], port: u16 },
    /// Add or replace an exposure with any target and preamble setting.
    /// Plain loopback exposures keep using `Expose`, which older services read.
    ExposeTarget { exposure: crate::tunnel_policy::Exposure },
    /// Save tunnel admission and idle limits for the next start of the
    /// service, which the running service owns and would otherwise overwrite.
    TunnelLimits {
        per_peer: u16,
        total: u16,
        idle_seconds: u32,
    },
    /// Read the running exposure policy and effective admission ceiling.
    Exposures,
    /// Read the verified owner-assigned gang names.
    GangNames,
    /// Restart an installed supervisor payload, available only to the local owner.
    Restart,
    /// Return non-secret service and identity status.
    Status,
    /// Return known peers with their signed addresses.
    Peers,
    /// Return fresh signed candidates for exactly one peer.
    Resolve(NodeId),
    /// Root-revoke exactly one stable peer identity.
    Revoke(NodeId),
    /// Refuse one member on this computer only, or admit it again (ADR 0018).
    Block { target: NodeId, blocked: bool },
    /// Read the members blocked on this computer.
    BlockedMembers,
    /// Root-grant or remove one member's relay role (ADR 0016).
    Relay(crate::relay_grant::GrantRequest),
    /// Read this computer's live relay counters (ADR 0016).
    RelayStatus,
    /// Root-sign a gang name for exactly one member.
    GangNameSet {
        /// Canonical gang name.
        name: crate::gang_name::GangName,
        /// Exact member to bind.
        target: NodeId,
        /// Allow moving the name or renaming the member.
        replace: bool,
    },
    /// Root-sign the removal of one gang name.
    GangNameRemove(crate::gang_name::GangName),
    /// Root-authorize one verified join request; the reply carries the bundle.
    Invite {
        /// Exact joining-computer identity confirmed out of band.
        expected_node: NodeId,
        /// Membership lifetime, 1 through 3650 days.
        days: u16,
        /// Whether the member may introduce two authenticated peers.
        introducer: bool,
        /// Canonical join-request bytes, at most `MAX_JOIN_REQUEST_BYTES`.
        request: Vec<u8>,
    },
    /// Sign this computer's contact from the running service's endpoints.
    Publish {
        /// Contact lifetime, 1 through 168 hours.
        hours: u16,
        /// The UDP port the owner expects the contact to name.
        port: u16,
    },
    /// Verify and remember one signed peer contact.
    Import {
        /// Canonical contact bytes, at most `MAX_CONTACT_BYTES`.
        contact: Vec<u8>,
    },
    /// Change this computer's signed display name.
    NameSet { name: crate::profile::PeerName },
    /// Add or replace one advertised service.
    Advertise { advert: crate::record::ServiceAdvert },
    /// Remove one advertised service by name.
    Unadvertise { name: crate::record::ServiceName },
    /// Root-authorize delivery of one exact prepared update bundle to one peer.
    Update {
        /// Exact authenticated receiver.
        target: NodeId,
        /// SHA-256 identity of the protected local bundle.
        digest: [u8; 32],
    },
}

impl ControlRequest {
    /// Whether the reply to this request opens a stream. Clients of these
    /// requests read an error code they do not know as a final refusal, so
    /// a transient service-wide refusal is sent to them without one.
    #[must_use]
    pub const fn opens_stream(&self) -> bool {
        matches!(
            self,
            Self::Connect { .. } | Self::AgentSign { .. } | Self::AgentKeygen { .. }
        )
    }

    /// Whether this request changes root-authorized or signed local state and
    /// is therefore one of the root operations a service runs one at a time.
    /// Revocation is the emergency path and is never refused as busy: it
    /// waits its turn on the service loop instead.
    #[must_use]
    pub const fn is_root_operation(&self) -> bool {
        matches!(
            self,
            Self::Invite { .. }
                | Self::Publish { .. }
                | Self::Import { .. }
                | Self::NameSet { .. }
                | Self::Advertise { .. }
                | Self::Unadvertise { .. }
                | Self::Relay(_)
                | Self::GangNameSet { .. }
                | Self::GangNameRemove(_)
        )
    }
}

/// Versioned response from the local service.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum ControlReply {
    /// Authenticated member signing result, still requiring a consumer key pin.
    AgentSigned {
        nonce: String,
        public_key: String,
        signature: String,
    },
    /// Created key's public material; no private key crosses the socket.
    AgentKeyCreated {
        /// Exact request nonce, lowercase hex.
        nonce: String,
        /// Raw Ed25519 public key, lowercase hex.
        public_key: String,
    },
    /// The local socket now carries only application bytes.
    Connected,
    /// The runtime committed the owner's exposure policy.
    ExposureChanged,
    /// The runtime saved tunnel limits that apply when it next starts.
    LimitsSaved,
    /// Read-only exposure and limit summary without mapped addresses.
    Exposures { value: ExposureSnapshot },
    /// The runtime signed and queued publication of an owner-mapped endpoint.
    EndpointChanged,
    /// The local supervisor payload has accepted a restart request.
    Restarting {
        /// Instance that is shutting down; readiness requires a different instance.
        instance_id: String,
    },
    /// Service status response.
    Status {
        /// Non-secret service status.
        value: ControlStatus,
    },
    /// Human-oriented peer and address summary.
    Peers {
        /// Stable CLI peer result.
        value: cli_peer::PeersOutput,
    },
    /// Verified owner-assigned gang names.
    GangNames {
        /// Stable CLI gang-name list.
        value: crate::cli_peer_types::GangNamesOutput,
    },
    /// Explicit address resolution.
    Resolve {
        /// Stable CLI resolution result.
        value: cli_peer::ResolveOutput,
    },
    /// Root revocation result.
    Revoked {
        /// Revoked stable device identity.
        node_id: String,
        /// Current root revocation serial.
        serial: u64,
        /// Whether this request advanced the root snapshot.
        changed: bool,
    },
    /// Whether a member is blocked on this computer after an owner change.
    BlockChanged {
        node_id: String,
        blocked: bool,
        /// Whether this request changed anything.
        changed: bool,
    },
    /// The members blocked on this computer.
    BlockedMembers {
        members: Vec<crate::member_block::BlockedMember>,
    },
    /// This computer's live relay counters.
    RelayRuntime {
        /// Counters and state at the time of the read.
        value: RelayRuntime,
    },
    /// The relay-grant list after an owner change.
    RelayGrants {
        /// Serial of the held list; zero when none was ever issued.
        serial: u64,
        /// Whether this request issued a new serial.
        changed: bool,
    },
    /// Root gang-name change result.
    GangNameChanged {
        /// Canonical gang name.
        name: String,
        /// Bound member, or absent once removed.
        node_id: Option<String>,
        /// Current root gang-name map serial.
        serial: u64,
        /// Whether this request advanced the root map.
        changed: bool,
    },
    /// A join request was root-authorized; the bundle is for the CLI to write.
    Invited {
        /// Hive the bundle joins.
        hive_id: String,
        /// Authorized member identity.
        node_id: String,
        /// Canonical join-bundle bytes, lowercase hex.
        bundle: String,
    },
    /// This computer's contact was signed; the contact is for the CLI to write.
    Published {
        node_id: String,
        sequence: u64,
        expires_at: u64,
        candidate_count: usize,
        /// Canonical contact bytes, lowercase hex.
        contact: String,
    },
    /// A signed peer contact was verified against the running directory.
    Imported {
        node_id: String,
        /// `inserted`, `updated`, `unchanged` or the directory's own word.
        decision: String,
    },
    /// The running service signed its new display name.
    NameChanged { name: String },
    /// The running service signed its new set of advertised services.
    ServicesChanged { services: Vec<cli_peer::ServiceRow> },
    /// A root-authorized update delivery was durably queued for its peer.
    UpdateQueued {
        /// Exact receiver node identity.
        node_id: String,
        /// Exact carried bundle digest.
        digest: String,
    },
    /// Safe request failure.
    Error {
        /// Stable machine-readable class for local clients to branch on;
        /// absent when the failure has no defined class.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<ErrorCode>,
        /// Human-readable failure with no secret material.
        message: String,
    },
}

impl ControlReply {
    /// A failure with no stable machine-readable class.
    #[must_use]
    pub const fn error(message: String) -> Self {
        Self::Error { code: None, message }
    }

    /// A failure local clients can branch on by `code` instead of `message`.
    #[must_use]
    pub fn coded(code: ErrorCode, message: &str) -> Self {
        Self::Error {
            code: Some(code),
            message: message.to_owned(),
        }
    }
}

/// Stable class of a local-control failure. Clients must branch on this, never
/// on `message` text. New classes may be added; an older client reads a class
/// it does not know as `Unknown`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The remote peer has no free tunnel slot; retry later.
    PeerAtCapacity,
    /// This computer's per-peer tunnel budget for the target is in use; retry later.
    PeerFull,
    /// This computer's runtime-wide tunnel budget is in use; retry later.
    RuntimeFull,
    /// The peer session failed during tunnel setup and reconnects on its own; retry.
    SessionFailed,
    /// The peer is not connected right now and reconnects on its own; retry.
    NotConnected,
    /// The peer session authorization lapsed and renews on next contact; retry.
    AuthorizationLapsed,
    /// The peer is revoked; final.
    Revoked,
    /// The owner blocked the peer on this computer; final until unblocked.
    PeerBlocked,
    /// The member is blocked until the service stops, but the list was not saved.
    BlockNotSaved,
    /// The peer's owner refuses signing and key creation for other members; final.
    RemoteSigningOff,
    /// The peer refused the named service; final until its exposure changes.
    Refused,
    /// The peer's loopback server did not accept the connection; retry later.
    UpstreamUnavailable,
    /// The service name is invalid; final.
    InvalidName,
    /// Another root or state-changing operation is in flight; retry once it ends.
    RootOperationBusy,
    /// The service loop's request queue is full; retry shortly. Never sent on
    /// a tunnel request, where an older client reads an unknown code as final.
    ServiceBusy,
    /// The service is stopping; retry once it runs again. Never sent on a
    /// tunnel request, for the same reason.
    ServiceStopping,
    /// No verified peer record names this computer; final until it joins.
    PeerUnknown,
    /// No fresh, non-conflicted signed record; a cached copy is stale too.
    RecordUnavailable,
    /// A class this client does not know, sent by a newer service.
    #[serde(other)]
    Unknown,
}

/// Local-control validation or I/O failure.
#[derive(Debug, Error)]
pub enum ControlError {
    /// Protected state-directory validation failed.
    #[error("local control state directory failed validation")]
    Storage(#[from] storage::StorageError),
    /// Socket filesystem or stream operation failed.
    #[error("local control socket operation failed")]
    Io(#[from] io::Error),
    /// The service accepted the request but did not answer in time.
    #[error(
        "the local Supgang service did not answer within {seconds} s; this computer may be heavily loaded. Retry, or run `supgang service status`"
    )]
    Unresponsive {
        /// The bound the client waited.
        seconds: u64,
    },
    /// An existing path is not a safely replaceable owner socket.
    #[error("local control socket path is unsafe or already occupied")]
    UnsafeSocketPath,
    /// Socket permissions are not owner-only.
    #[error("local control socket permissions must be 0600")]
    InsecurePermissions,
    /// The connected process is owned by another operating-system user.
    #[error("local control peer belongs to another user")]
    WrongPeer,
    /// Request bytes are malformed, non-canonical, or outside fixed bounds.
    #[error("local control request is invalid")]
    InvalidRequest,
    /// A response exceeded its fixed bound or failed decoding.
    #[error(
        "local control response is invalid or incompatible with this client; check `supgang service status` and run `supgang service refresh` for an older service"
    )]
    InvalidResponse,
}

/// Bound private socket whose path is removed only if it is still this socket.
pub struct ControlListener {
    inner: UnixListener,
    socket: SocketPath,
}

/// Removes the bound socket path on drop, only while it is still this socket.
struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl core::fmt::Debug for ControlListener {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ControlListener")
            .field("path", &self.socket.path)
            .field("socket", &"<owner-only>")
            .finish_non_exhaustive()
    }
}

impl ControlListener {
    /// Binds the service control socket inside an already protected state directory.
    ///
    /// # Errors
    ///
    /// Rejects symlinks, non-sockets, foreign-owned stale sockets, permissive
    /// modes, invalid state directories, and operating-system failures.
    pub fn bind(state_directory: &Path) -> Result<Self, ControlError> {
        let directory = storage::validate_directory(state_directory)?;
        let path = directory.join(CONTROL_SOCKET_FILE_NAME);
        remove_stale_owner_socket(&path)?;
        let inner = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let metadata = validate_socket_metadata(&path)?;
        Ok(Self {
            inner,
            socket: SocketPath {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        })
    }

    /// Re-registers the bound socket with the runtime current on the calling
    /// thread, so a dedicated control thread can own it.
    ///
    /// # Errors
    ///
    /// Returns an I/O failure; the socket path is then removed.
    pub(crate) fn into_current_runtime(self) -> Result<Self, ControlError> {
        let Self { inner, socket } = self;
        let inner = UnixListener::from_std(inner.into_std()?)?;
        Ok(Self { inner, socket })
    }

    /// Accepts a connection only from the same operating-system user.
    ///
    /// # Errors
    ///
    /// Returns an I/O or peer-credential failure without exposing service state.
    pub async fn accept(&self) -> Result<UnixStream, ControlError> {
        let (stream, _address) = self.inner.accept().await?;
        validate_peer(&stream)?;
        Ok(stream)
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        let Ok(metadata) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && metadata.uid() == rustix::process::getuid().as_raw()
        {
            let _remove_result = fs::remove_file(&self.path);
        }
    }
}

/// Reads one request with a length prefix and fixed upper bound.
///
/// # Errors
///
/// Rejects truncated, oversized, unknown, and non-canonical requests.
pub async fn read_request(stream: &mut UnixStream) -> Result<ControlRequest, ControlError> {
    let length = read_async_length(stream, MAX_REQUEST_BYTES).await?;
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes).await?;
    decode_request(&bytes)
}

/// Writes one bounded JSON response.
///
/// # Errors
///
/// Rejects an unexpectedly large response and returns serialization or I/O failures.
pub async fn write_reply(stream: &mut UnixStream, reply: &ControlReply) -> Result<(), ControlError> {
    write_reply_open(stream, reply).await?;
    stream.shutdown().await?;
    Ok(())
}

pub async fn write_reply_open(stream: &mut UnixStream, reply: &ControlReply) -> Result<(), ControlError> {
    let bytes = serde_json::to_vec(reply).map_err(|_| ControlError::InvalidResponse)?;
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ControlError::InvalidResponse);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| ControlError::InvalidResponse)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

mod codec;
use codec::{decode_request, encode_request};

async fn read_async_length(stream: &mut UnixStream, maximum: usize) -> Result<usize, ControlError> {
    let mut length_bytes = [0_u8; 4];
    stream.read_exact(&mut length_bytes).await?;
    bounded_length(length_bytes, maximum, ControlError::InvalidRequest)
}

fn bounded_length(length_bytes: [u8; 4], maximum: usize, error: ControlError) -> Result<usize, ControlError> {
    let length = usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| ControlError::InvalidResponse)?;
    if length == 0 || length > maximum {
        return Err(error);
    }
    Ok(length)
}

fn remove_stale_owner_socket(path: &Path) -> Result<(), ControlError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() || metadata.uid() != rustix::process::getuid().as_raw() {
                return Err(ControlError::UnsafeSocketPath);
            }
            fs::remove_file(path)?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn validate_socket_metadata(path: &Path) -> Result<fs::Metadata, ControlError> {
    let metadata = fs::symlink_metadata(path)?;
    validate_existing_socket_metadata(&metadata)?;
    Ok(metadata)
}

fn validate_existing_socket_metadata(metadata: &fs::Metadata) -> Result<(), ControlError> {
    if !metadata.file_type().is_socket() || metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(ControlError::UnsafeSocketPath);
    }
    if metadata.mode() & 0o777 != 0o600 {
        return Err(ControlError::InsecurePermissions);
    }
    Ok(())
}

/// Refuses a local server socket whose process runs as another user.
pub fn validate_server(stream: &UnixStream) -> Result<(), ControlError> {
    validate_peer(stream)
}

#[cfg(target_os = "linux")]
fn validate_peer(stream: &UnixStream) -> Result<(), ControlError> {
    let credentials =
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials).map_err(io::Error::other)?;
    if credentials.uid() == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(ControlError::WrongPeer)
    }
}

#[cfg(target_os = "linux")]
fn validate_peer_blocking(stream: &BlockingUnixStream) -> Result<(), ControlError> {
    let credentials =
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials).map_err(io::Error::other)?;
    if credentials.uid() == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(ControlError::WrongPeer)
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn validate_peer(stream: &UnixStream) -> Result<(), ControlError> {
    let (uid, _gid) = nix::unistd::getpeereid(stream).map_err(io::Error::other)?;
    if uid.as_raw() == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(ControlError::WrongPeer)
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn validate_peer_blocking(stream: &BlockingUnixStream) -> Result<(), ControlError> {
    let (uid, _gid) = nix::unistd::getpeereid(stream).map_err(io::Error::other)?;
    if uid.as_raw() == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(ControlError::WrongPeer)
    }
}

mod client;

#[cfg(test)]
use client::request_within;
pub use client::{
    connect_service, connect_service_by, probe, request, request_keygen, request_observed, request_root, request_sign,
};

#[cfg(test)]
mod root_tests;
#[cfg(test)]
mod tests;
