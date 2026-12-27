//! Status, runtime events and relay counters a running service reports.

use serde::{Deserialize, Serialize};

/// Non-secret status returned by a running service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ControlStatus {
    /// Version compiled into the running executable.
    #[serde(default)]
    pub version: String,
    /// Source commit compiled into the running executable (40 hex or `"unknown"`).
    #[serde(default)]
    pub commit: String,
    /// Operating-system process serving this response.
    #[serde(default)]
    pub process_id: u32,
    /// Supervisor challenge for this specific child startup; not a credential.
    #[serde(default)]
    pub startup_id: String,
    /// Random identifier for this running process, used to observe a completed restart.
    #[serde(default)]
    pub instance_id: String,
    /// Whether a supervisor will restore this payload after a local restart request.
    #[serde(default)]
    pub restart_supported: bool,
    /// Device-signed human label.
    pub name: String,
    /// Hive identifier.
    pub hive_id: String,
    /// This device's stable identifier.
    pub node_id: String,
    /// Actual bound QUIC socket.
    pub listen: String,
    /// Number of currently authenticated neighbors.
    pub active_peers: usize,
    /// Number of cryptographically known peer records.
    pub known_peers: usize,
    /// Current local-gateway mapping state.
    pub router_mapping: String,
    /// Honest summary of this computer's advertised Internet path.
    pub internet_reachability: String,
    /// Automatic connection recovery methods available in this runtime.
    #[serde(default = "legacy_connection_recovery")]
    pub connection_recovery: String,
    /// Runtime role selected by the local owner.
    #[serde(default = "device_mode")]
    pub mode: String,
    /// Number of root-authorized hive members.
    pub member_count: usize,
    /// Number of verified authoritative state events.
    pub event_count: usize,
    /// The most recent connections made and ended, oldest first; bounded.
    #[serde(default)]
    pub recent_connections: Vec<ConnectionEvent>,
    /// Members the owner blocked on this computer, by node identity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_members: Vec<String>,
    /// Whether this service obeys the owner's remote-signing setting; an older
    /// one does not know it.
    #[serde(default)]
    pub obeys_remote_signing: bool,
    /// Whether the local tunnel record is being kept; absent from a service
    /// that keeps none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_log: Option<crate::tunnel_log::Health>,
    /// Names of the exposures limited to named members; `exposures` lists
    /// who. Absent when none is limited.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limited_exposures: Vec<String>,
    /// Advisory release awareness from live authenticated peers; never triggers an update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_notice: Option<crate::release::UpdateNotice>,
}

fn legacy_connection_recovery() -> String {
    "remembered-addresses-only".to_owned()
}

fn device_mode() -> String {
    "device".to_owned()
}

/// One connection made or ended. It names the path's kind, never its address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConnectionEvent {
    /// Unix seconds.
    pub at: u64,
    /// The peer's short fingerprint.
    pub peer: String,
    /// `connected` or `ended`.
    pub event: String,
    /// `private-ipv4`, `private-ipv6`, `internet-ipv4`, `internet-ipv6`, or
    /// `relayed` for a session carried by a granted member relay.
    pub path: String,
    /// Why it ended; empty for a connection made.
    pub reason: String,
}

/// Live relay state of one computer (ADR 0016). It names members by node
/// identity only and never carries an address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RelayRuntime {
    /// `on` (granted and enabled), `no-grant`, or `off` (the owner's local opt-out).
    pub serving: String,
    /// Whether sustained timer lag has stopped relaying on this computer.
    pub load_guard_tripped: bool,
    /// Whether the load or byte-rate guard is shedding relayed flows.
    pub shedding: bool,
    /// Relayed flows this computer splices now.
    pub active_flows: usize,
    /// The grant's concurrent-flow limit; zero without a grant.
    pub flow_limit: u16,
    /// The grant's byte-rate limit in bytes per second; zero without a grant.
    pub byte_rate_limit: u64,
    /// Admitted flows per requesting member.
    pub requesters: Vec<RelayRequesterCount>,
    /// Flows other relays deliver to this computer now.
    pub relayed_inbound_flows: usize,
    /// Flows ended to shed load since the service started.
    pub shed: u64,
    /// Refusals and relay-ended flows by stable code since the service started.
    pub refusals: std::collections::BTreeMap<String, u64>,
}

/// Relayed flows one requester holds at this relay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RelayRequesterCount {
    /// The requester's node identity.
    pub node_id: String,
    /// Its admitted flows.
    pub flows: usize,
}
