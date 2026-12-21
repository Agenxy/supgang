//! One line of the tunnel record: its fields, bounds and hash chain.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{ids::NodeId, record::ServiceName};

const DOMAIN: &[u8] = b"supgang/tunnel-log/v1\0";
const VERSION: u8 = 1;
/// Largest encoded record, newline included.
pub(super) const MAX_RECORD_BYTES: usize = 768;
/// The `previous` of the first record of a chain.
pub(super) const CHAIN_START: [u8; 32] = [0; 32];

/// What one record says happened.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    /// The service started recording. A tunnel opened before this and not
    /// closed ended with the service that opened it.
    Started,
    /// A tunnel opened.
    Opened,
    /// A recorded tunnel closed.
    Closed,
    /// One attempt was refused or failed.
    Refused,
    /// Several like events, counted together instead of recorded one by one.
    Repeated,
    /// Events that could not be recorded were lost; `count` says how many.
    Lost,
    /// At start, a file of the owner's limits was not what Supgang last wrote
    /// to it; `limit_file` says which.
    LimitFileChanged,
}

/// Whether an event is about one service tunnel or a whole peer session.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// One tunnel to a named service.
    Tunnel,
    /// The peer's whole session with this computer.
    Session,
}

/// Which side asked.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// The peer asked this computer.
    Inbound,
    /// This computer asked the peer.
    Outbound,
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// The tunnel was admitted and connected.
    Opened,
    /// The tunnel closed.
    Closed,
    /// The answering computer does not expose the service.
    NotExposed,
    /// A tunnel limit was reached.
    AtCapacity,
    /// The exposed service's own server did not accept the connection.
    UpstreamUnavailable,
    /// The member is blocked on this computer.
    Blocked,
    /// The attempt ended before it was admitted or refused.
    Failed,
}

impl Outcome {
    /// The stable name used in the record and in output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Closed => "closed",
            Self::NotExposed => "not-exposed",
            Self::AtCapacity => "at-capacity",
            Self::UpstreamUnavailable => "upstream-unavailable",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
        }
    }
}

/// What happened, before it has a place in the chain. Every field is a fixed
/// size, a closed set or a validated name: nothing a peer writes freely.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Entry {
    /// Unix seconds; for `repeated`, when the last of them happened.
    pub at: u64,
    /// What this line says.
    pub event: Event,
    /// Tunnel or session; absent for `started` and `lost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    /// Which side asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    /// The peer's authenticated identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<NodeId>,
    /// The service named; absent when the name was invalid or there were too
    /// many different names to record each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceName>,
    /// How it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    /// Pairs `opened` with its `closed` within one run of the service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<u64>,
    /// How long the tunnel was open; for `repeated`, the longest of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u64>,
    /// How many events a `repeated` or `lost` line stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// When the first event of a `repeated` line happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<u64>,
    /// The file of a `limit-file-changed` line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_file: Option<crate::settings::LimitFile>,
}

impl Entry {
    /// An entry about the record itself.
    pub(super) const fn note(at: u64, event: Event, count: Option<u64>) -> Self {
        Self {
            at,
            event,
            scope: None,
            direction: None,
            peer: None,
            service: None,
            outcome: None,
            tunnel: None,
            duration_seconds: None,
            count,
            first_at: None,
            limit_file: None,
        }
    }
}

/// One line of the record, chained to the line before it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Record {
    version: u8,
    /// Position in the record, rising by one.
    pub sequence: u64,
    /// What happened.
    #[serde(flatten)]
    pub entry: Entry,
    previous: String,
    hash: String,
}

impl Record {
    pub(super) fn new(sequence: u64, previous: [u8; 32], entry: Entry) -> Option<(Self, [u8; 32])> {
        let mut record = Self {
            version: VERSION,
            sequence,
            entry,
            previous: hex::encode(previous),
            hash: String::new(),
        };
        let hash = record.compute_hash()?;
        record.hash = hex::encode(hash);
        Some((record, hash))
    }

    fn compute_hash(&self) -> Option<[u8; 32]> {
        let mut core = self.clone();
        core.hash.clear();
        let bytes = serde_json::to_vec(&core).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN);
        hasher.update(bytes);
        Some(hasher.finalize().into())
    }

    /// The canonical line, newline included.
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self).ok()?;
        bytes.push(b'\n');
        (bytes.len() <= MAX_RECORD_BYTES).then_some(bytes)
    }

    /// Reads one line without its newline, and its own hash if that is right.
    pub(super) fn decode(line: &[u8]) -> Option<(Self, [u8; 32])> {
        if line.len() >= MAX_RECORD_BYTES {
            return None;
        }
        let record: Self = serde_json::from_slice(line).ok()?;
        let hash = record.compute_hash()?;
        let canonical = serde_json::to_vec(&record).ok()?;
        (record.version == VERSION && canonical == line && record.hash == hex::encode(hash)).then_some((record, hash))
    }

    pub(super) fn follows(&self, previous: [u8; 32]) -> bool {
        self.previous == hex::encode(previous)
    }
}
