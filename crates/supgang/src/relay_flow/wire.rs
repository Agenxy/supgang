//! Relay stream prefaces and coded replies (ADR 0016, stream kind 7).

use crate::ids::NodeId;

/// Relay preface version.
pub const RELAY_VERSION: u16 = 1;
/// Fixed size of an open or incoming preface.
pub const PREFACE_BYTES: usize = 51;
/// Fixed size of a reply.
pub const REPLY_BYTES: usize = 4;
/// Random correlation identifier chosen by the requester.
pub type FlowId = [u8; 16];

const OPEN: u8 = 1;
const INCOMING: u8 = 2;

/// The first bytes on a relay stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Preface {
    /// Requester to relay: splice me to `target`.
    Open {
        /// The member the requester wants.
        target: NodeId,
        /// Correlation only, chosen by the requester; never a capability.
        flow_id: FlowId,
    },
    /// Relay to target: `source` asks for an inner session through me.
    Incoming {
        /// The requesting member.
        source: NodeId,
        /// The requester's correlation identifier.
        flow_id: FlowId,
    },
}

/// Coded outcome of a relay request, also the stream reset code when a relay
/// ends an accepted flow. Never a silent close.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RelayStatus {
    /// The splice is established.
    Accepted = 0,
    /// The relay holds no current grant.
    NotGranted = 1,
    /// The relay has no live session to the target.
    TargetNotConnected = 2,
    /// The relayed-flow budget is full.
    AtCapacity = 3,
    /// The byte-rate or load guard tripped.
    Shedding = 4,
    /// The requester or target is not a current, unrevoked member.
    NotMember = 5,
    /// The preface version is unknown.
    UnsupportedVersion = 6,
    /// The target refused; the reply's detail carries its status.
    TargetRefused = 7,
    /// The target is the requester or the relay.
    InvalidTarget = 8,
    /// The flow carried no bytes for the idle timeout.
    Idle = 9,
    /// The relay's owner turned relay serving off on that computer.
    DisabledLocally = 10,
}

impl RelayStatus {
    /// Decodes a wire status.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Accepted,
            1 => Self::NotGranted,
            2 => Self::TargetNotConnected,
            3 => Self::AtCapacity,
            4 => Self::Shedding,
            5 => Self::NotMember,
            6 => Self::UnsupportedVersion,
            7 => Self::TargetRefused,
            8 => Self::InvalidTarget,
            9 => Self::Idle,
            10 => Self::DisabledLocally,
            _ => return None,
        })
    }

    /// Stable machine-readable name for local clients and logs.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::NotGranted => "relay_not_granted",
            Self::TargetNotConnected => "target_not_connected",
            Self::AtCapacity => "relay_at_capacity",
            Self::Shedding => "relay_shedding",
            Self::NotMember => "not_member",
            Self::UnsupportedVersion => "unsupported_version",
            Self::TargetRefused => "target_refused",
            Self::InvalidTarget => "invalid_target",
            Self::Idle => "relay_idle",
            Self::DisabledLocally => "relay_disabled_locally",
        }
    }

    /// Every status, in wire order.
    pub const ALL: [Self; 11] = [
        Self::Accepted,
        Self::NotGranted,
        Self::TargetNotConnected,
        Self::AtCapacity,
        Self::Shedding,
        Self::NotMember,
        Self::UnsupportedVersion,
        Self::TargetRefused,
        Self::InvalidTarget,
        Self::Idle,
        Self::DisabledLocally,
    ];

    /// Whether a later attempt may succeed without an owner change.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::TargetNotConnected | Self::AtCapacity | Self::Shedding | Self::Idle
        )
    }
}

/// A relay reply: status plus the target's status when it refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    /// Outcome at the replying hop.
    pub status: RelayStatus,
    /// The target's own status for `TargetRefused`, else `Accepted`.
    pub detail: RelayStatus,
}

/// Encodes a fixed-size preface.
#[must_use]
pub fn encode_preface(preface: &Preface) -> [u8; PREFACE_BYTES] {
    let mut bytes = [0_u8; PREFACE_BYTES];
    let (kind, node, flow_id) = match preface {
        Preface::Open { target, flow_id } => (OPEN, target, flow_id),
        Preface::Incoming { source, flow_id } => (INCOMING, source, flow_id),
    };
    let version = RELAY_VERSION.to_be_bytes();
    bytes[0] = version[0];
    bytes[1] = version[1];
    bytes[2] = kind;
    bytes[3..35].copy_from_slice(node.as_bytes());
    bytes[35..51].copy_from_slice(flow_id);
    bytes
}

/// Decodes a fixed-size preface.
///
/// # Errors
///
/// Returns the status the receiver must reply with.
pub fn decode_preface(bytes: &[u8; PREFACE_BYTES]) -> Result<Preface, RelayStatus> {
    if u16::from_be_bytes([bytes[0], bytes[1]]) != RELAY_VERSION {
        return Err(RelayStatus::UnsupportedVersion);
    }
    let mut node = [0_u8; 32];
    node.copy_from_slice(&bytes[3..35]);
    let mut flow_id = [0_u8; 16];
    flow_id.copy_from_slice(&bytes[35..51]);
    let node = NodeId::from_bytes(node);
    match bytes[2] {
        OPEN => Ok(Preface::Open { target: node, flow_id }),
        INCOMING => Ok(Preface::Incoming { source: node, flow_id }),
        _ => Err(RelayStatus::UnsupportedVersion),
    }
}

/// Encodes a fixed-size reply.
#[must_use]
pub const fn encode_reply(reply: Reply) -> [u8; REPLY_BYTES] {
    let version = RELAY_VERSION.to_be_bytes();
    [version[0], version[1], reply.status as u8, reply.detail as u8]
}

/// Decodes a fixed-size reply.
///
/// # Errors
///
/// Rejects an unknown version or status.
pub fn decode_reply(bytes: [u8; REPLY_BYTES]) -> Result<Reply, RelayStatus> {
    if u16::from_be_bytes([bytes[0], bytes[1]]) != RELAY_VERSION {
        return Err(RelayStatus::UnsupportedVersion);
    }
    let status = RelayStatus::from_byte(bytes[2]).ok_or(RelayStatus::UnsupportedVersion)?;
    let detail = RelayStatus::from_byte(bytes[3]).ok_or(RelayStatus::UnsupportedVersion)?;
    Ok(Reply { status, detail })
}
