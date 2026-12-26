//! Stable, non-secret data contracts shared by the CLI, control socket, and MCP server.

use serde::{Deserialize, Serialize};

/// A non-secret row returned by `peers`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PeerRow {
    pub name: String,
    pub name_source: String,
    /// Owner-assigned, root-signed gang name; never a name the computer
    /// claimed for itself. Absent when the owner assigned none. A boxed `str`
    /// keeps the peers control reply within its size budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gang_name: Option<Box<str>>,
    /// Local nicknames, never signed by or synchronized with the peer.
    #[serde(default)]
    pub tags: Vec<String>,
    pub fingerprint: String,
    pub node_id: String,
    /// Live authenticated session state, or absent when read offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected: Option<bool>,
    /// Owner-only live transport diagnostics, not an advertised or durable address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<PeerConnection>,
    /// Whether the owner of this computer blocked the member here. A local
    /// decision, never signed or shared; absent when it is not blocked.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub blocked: bool,
    pub status: String,
    pub generation: u64,
    pub sequence: u64,
    pub expires_at: u64,
    pub candidate_count: usize,
    pub addresses: Vec<ResolvedCandidate>,
    /// Services the computer advertises in its signed record, at its addresses.
    #[serde(default)]
    pub services: Vec<ServiceRow>,
    /// Release identity reported on the live authenticated session (or compiled locally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<crate::release::ReleaseInfo>,
    /// How long this computer has heard nothing from the member, counted only
    /// while its own service ran. Absent before anything was counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence: Option<PeerSilence>,
}

/// How long nothing was heard from a member, and whether that passes the
/// owner's limit. Says nothing about whether the member is on or off.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PeerSilence {
    /// Seconds of this computer's service running time, with a network
    /// address, in which neither a session nor a newer record signed by the
    /// member arrived.
    pub unheard_seconds: u64,
    /// The owner's limit for this member, in seconds.
    pub silent_after_seconds: u64,
    /// Whether `unheard_seconds` passed the limit and the member is not exempt.
    pub silent: bool,
    /// Why the member is never flagged: blocked here, or tagged `away` or
    /// `occasional`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exempt: Option<String>,
}

/// The actual socket used by an authenticated connection at the time of the read.
/// Counters describe transport activity, not application-level delivery receipts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PeerConnection {
    /// Canonical remote socket, distinct from the peer's advertised candidates.
    /// Absent for a relayed connection, which has no network path of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
    /// How the connection reaches the peer: direct, or relayed through a named
    /// member (ADR 0016). Absent from older services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<PeerRoute>,
    /// Number of UDP datagrams received on this connection.
    pub received_datagrams: u64,
    /// Number of UDP datagrams sent on this connection.
    pub sent_datagrams: u64,
    /// The QUIC path's measured state, for telling a lossy or policed network
    /// from a transport problem. Absent from older services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathStatistics>,
    /// Active tunnels (inbound and outbound) held on this connection.
    /// Absent from older services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tunnels: Option<usize>,
    /// Effective per-peer tunnel limit enforced on this connection.
    /// Absent from older services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_limit: Option<usize>,
}

/// How an authenticated connection reaches its peer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PeerRoute {
    /// Over a network path of its own.
    Direct,
    /// Inside a flow that a granted member relays; the relay carries only
    /// end-to-end encrypted packets.
    Relayed {
        /// The member relaying the connection.
        relay: RelayIdentity,
    },
}

/// The member relaying a connection, by identity and signed name only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RelayIdentity {
    /// The relay's stable node identity.
    pub node_id: String,
    /// The relay's signed display name, when this computer knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl PeerRoute {
    /// The route of a direct connection, or of one relayed through `relay`.
    #[must_use]
    pub fn of(relay: RouteRelay, names: &std::collections::BTreeMap<String, String>) -> Self {
        let node_id = match relay {
            RouteRelay::Direct => return Self::Direct,
            RouteRelay::Via(node) => node.to_string(),
            RouteRelay::Detached => "unknown".to_owned(),
        };
        Self::Relayed {
            relay: RelayIdentity {
                name: names.get(&node_id).cloned(),
                node_id,
            },
        }
    }
}

/// What a connection's route is known to be, before names are looked up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteRelay {
    /// Not relayed.
    Direct,
    /// Relayed through this member.
    Via(crate::ids::NodeId),
    /// Relayed, but the flow has already detached from its relay.
    Detached,
}

/// One QUIC path's congestion and loss state at the time of the read.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PathStatistics {
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: u64,
    /// Congestion window in bytes: how much may be in flight.
    pub congestion_window_bytes: u64,
    /// Times congestion control reduced the window.
    pub congestion_events: u64,
    /// QUIC packets sent on this path.
    pub sent_packets: u64,
    /// QUIC packets declared lost on this path.
    pub lost_packets: u64,
    /// Current path MTU in bytes.
    pub current_mtu: u16,
    /// Times MTU discovery found larger packets silently dropped.
    pub black_holes_detected: u64,
}

impl From<&quinn::PathStats> for PathStatistics {
    fn from(path: &quinn::PathStats) -> Self {
        Self {
            rtt_ms: u64::try_from(path.rtt.as_millis()).unwrap_or(u64::MAX),
            congestion_window_bytes: path.cwnd,
            congestion_events: path.congestion_events,
            sent_packets: path.sent_packets,
            lost_packets: path.lost_packets,
            current_mtu: path.current_mtu,
            black_holes_detected: path.black_holes_detected,
        }
    }
}

/// One service a computer says it offers, signed by that computer's device.
///
/// A claim, not an observation: Supgang has not dialled the port. A consumer
/// that connects to one of the computer's addresses on `port` and finds a
/// TLS key whose SHA-256 is `key_pin` is talking to what the computer signed.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceRow {
    /// The service's own name: `dibs`, `remap`, and so on.
    pub name: String,
    /// The port it listens on, at the computer's addresses.
    pub port: u16,
    /// Lowercase hex SHA-256 of the service's TLS public key.
    pub key_pin: String,
}

/// Machine-readable peer-directory summary.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PeersOutput {
    pub schema: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub this_computer: Option<PeerRow>,
    pub peers: Vec<PeerRow>,
    /// Advisory release awareness from live authenticated gang peers.
    #[serde(default)]
    pub update_notice: Option<crate::release::UpdateNotice>,
    /// Serial of the verified revocation list, for comparing two computers.
    /// Absent from older releases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_serial: Option<u64>,
    /// Members the verified revocation list names that have no saved contact
    /// here, so they have no row in `peers`. At most the list's own limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_without_contact: Vec<RevokedMemberRow>,
}

/// A revoked member known only from the verified revocation list: this
/// computer has no contact for it, so it has no name or address here.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RevokedMemberRow {
    pub node_id: String,
    pub fingerprint: String,
    /// Always `revoked`.
    pub status: String,
}

/// One explicitly requested address candidate.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ResolvedCandidate {
    pub scope: String,
    pub kind: String,
    pub transport: String,
    pub address: String,
    pub provenance: String,
    /// Device that signed a short-lived report, when this is not authoritative endpoint state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporter: Option<String>,
    /// Expiry of a short-lived report, when distinct from the endpoint record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_expires_at: Option<u64>,
    /// Whether this computer has a compatible address family for an attempt.
    /// This is not a route-table lookup or proof of firewall/router permission.
    #[serde(default)]
    pub route_compatible: bool,
    pub preferred: bool,
}

/// Machine-readable address resolution with signed-record provenance.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ResolveOutput {
    pub schema: String,
    pub status: String,
    pub node_id: String,
    pub name: String,
    /// Owner-assigned, root-signed gang name; never a name the computer
    /// claimed for itself. Absent when the owner assigned none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gang_name: Option<String>,
    /// Local nicknames, never signed by or synchronized with the peer.
    #[serde(default)]
    pub tags: Vec<String>,
    pub fingerprint: String,
    pub generation: u64,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub candidates: Vec<ResolvedCandidate>,
    /// Services the computer advertises in its signed record, at these candidates.
    #[serde(default)]
    pub services: Vec<ServiceRow>,
}

impl From<&crate::record::ServiceAdvert> for ServiceRow {
    fn from(advert: &crate::record::ServiceAdvert) -> Self {
        Self {
            name: advert.name.as_str().to_owned(),
            port: advert.port,
            key_pin: advert.key_pin_hex(),
        }
    }
}

/// Every owner-assigned gang name in the verified root-signed map.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GangNamesOutput {
    pub schema: String,
    pub status: String,
    /// Root map serial; 0 when the owner never assigned a gang name.
    pub serial: u64,
    pub issued_at: Option<u64>,
    pub names: Vec<GangNameRow>,
}

/// One gang name and what a selector does with it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GangNameRow {
    pub name: String,
    /// `bound`, `revoked` (bound to a revoked computer, refused), or
    /// `removed` (reserved, refused).
    pub status: String,
    pub node_id: Option<String>,
    pub fingerprint: Option<String>,
}
