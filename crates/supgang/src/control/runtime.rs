//! Runtime events and relay counters a running service reports.

use serde::{Deserialize, Serialize};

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
