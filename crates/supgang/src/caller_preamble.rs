//! Opt-in caller-identity preamble a target writes to its own local server.
//!
//! When an exposure enables it, the target-side service writes exactly one
//! frame to the local server before relaying any caller byte. Every field
//! comes from the authenticated session, never from bytes the caller sent.
//! The frame never carries an address. See
//! `docs/architecture/0015-caller-identity-preamble.md` for the trust model.
//!
//! Version 1 layout, all integers big-endian:
//!
//! | Offset | Bytes | Field |
//! | --- | --- | --- |
//! | 0 | 4 | magic `SGID` |
//! | 4 | 1 | version `0x01` |
//! | 5 | 1 | flags: bit 0 member, bit 1 device guest, bits 2..7 zero |
//! | 6 | 32 | caller node ID |
//! | 38 | 2 | name length, 0 through 63 |
//! | 40 | length | caller's device-signed name, UTF-8 |

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ids::NodeId, profile::PeerName};

/// The four magic bytes that open every preamble.
pub const MAGIC: [u8; 4] = *b"SGID";
/// The only preamble version this build writes.
pub const VERSION_1: u8 = 0x01;
/// Flag bit set when the caller is a hive member.
pub const FLAG_MEMBER: u8 = 0b0000_0001;
/// Flag bit set when the caller is a device guest.
pub const FLAG_DEVICE_GUEST: u8 = 0b0000_0010;
/// Flag bits version 1 reserves; a version 1 frame always has them zero.
pub const RESERVED_FLAGS: u8 = !(FLAG_MEMBER | FLAG_DEVICE_GUEST);
/// Magic, version, flags and node ID: the part that never varies in length.
pub const FIXED_BYTES: usize = 38;
/// The fixed part plus the two-byte name length.
pub const HEADER_BYTES: usize = FIXED_BYTES + 2;
/// The longest name a frame carries, equal to a signed peer name's bound.
pub const MAX_NAME_BYTES: usize = 63;
/// The longest version 1 frame.
pub const MAX_FRAME_BYTES: usize = HEADER_BYTES + MAX_NAME_BYTES;

/// A preamble version an owner can enable on an exposure.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PreambleVersion {
    /// The 40-byte header plus an optional name defined above.
    #[serde(rename = "v1")]
    V1,
}

impl PreambleVersion {
    /// The owner-facing label, also the CLI and JSON spelling.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Parses the CLI spelling.
    ///
    /// # Errors
    ///
    /// Rejects any version this build cannot write.
    pub fn parse(value: &str) -> Result<Self, PreambleError> {
        match value {
            "v1" => Ok(Self::V1),
            _ => Err(PreambleError::Version),
        }
    }
}

/// The kind of principal the authenticated session admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerKind {
    /// An authenticated, unrevoked hive member.
    Member,
    /// A device guest admitted under its own credential (ADR 0008).
    DeviceGuest,
}

impl CallerKind {
    const fn flag(self) -> u8 {
        match self {
            Self::Member => FLAG_MEMBER,
            Self::DeviceGuest => FLAG_DEVICE_GUEST,
        }
    }
}

/// Who opened a service stream, as the authenticated session established it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerIdentity {
    node: NodeId,
    kind: CallerKind,
    name: Option<PeerName>,
}

impl CallerIdentity {
    /// A hive member with its device-signed name, if its record carries one.
    #[must_use]
    pub const fn member(node: NodeId, name: Option<PeerName>) -> Self {
        Self {
            node,
            kind: CallerKind::Member,
            name,
        }
    }

    /// A device guest with its device-signed name, if it has one.
    #[must_use]
    pub const fn device_guest(node: NodeId, name: Option<PeerName>) -> Self {
        Self {
            node,
            kind: CallerKind::DeviceGuest,
            name,
        }
    }

    /// The authenticated node ID.
    #[must_use]
    pub const fn node(&self) -> NodeId {
        self.node
    }

    /// The admitted principal kind.
    #[must_use]
    pub const fn kind(&self) -> CallerKind {
        self.kind
    }

    /// The device-signed name, if any.
    #[must_use]
    pub const fn name(&self) -> Option<&PeerName> {
        self.name.as_ref()
    }
}

/// One encoded frame, held without allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    bytes: [u8; MAX_FRAME_BYTES],
    length: usize,
}

impl Frame {
    /// The bytes to write before any caller byte.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }
}

/// Encodes the frame for `caller` in `version`.
///
/// A name longer than [`MAX_NAME_BYTES`] cannot come from a valid signed
/// record; it is omitted rather than truncated, so a frame never carries a
/// shortened name that could read as another computer's.
#[must_use]
pub fn encode(version: PreambleVersion, caller: &CallerIdentity) -> Frame {
    let PreambleVersion::V1 = version;
    let name = caller
        .name
        .as_ref()
        .map(PeerName::as_str)
        .filter(|name| name.len() <= MAX_NAME_BYTES)
        .unwrap_or("");
    let length = u16::try_from(name.len()).unwrap_or(0);
    let version_and_flags = [VERSION_1, caller.kind.flag()];
    let length_bytes = length.to_be_bytes();
    let fields = [
        MAGIC.as_slice(),
        version_and_flags.as_slice(),
        caller.node.as_bytes().as_slice(),
        length_bytes.as_slice(),
        name.as_bytes(),
    ];
    let mut bytes = [0_u8; MAX_FRAME_BYTES];
    for (target, source) in bytes.iter_mut().zip(fields.into_iter().flatten()) {
        *target = *source;
    }
    Frame {
        bytes,
        length: HEADER_BYTES + usize::from(length),
    }
}

/// Why bytes are not a valid version 1 preamble.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PreambleError {
    /// The input ends before the frame does.
    #[error("the caller-identity preamble is truncated")]
    Truncated,
    /// The first four bytes are not `SGID`.
    #[error("the caller-identity preamble has the wrong magic")]
    Magic,
    /// The version is not one this build understands.
    #[error("the caller-identity preamble version is unsupported")]
    Version,
    /// A reserved flag is set, or not exactly one principal flag is.
    #[error("the caller-identity preamble flags are invalid")]
    Flags,
    /// The name is too long or not UTF-8.
    #[error("the caller-identity preamble name is invalid")]
    Name,
}

/// A parsed frame and how many input bytes it used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parsed {
    /// The caller the frame names.
    pub kind: CallerKind,
    /// The caller's node ID.
    pub node: NodeId,
    /// The caller's name, empty when the frame carries none.
    pub name: String,
    /// Bytes the frame occupied; caller bytes start here.
    pub consumed: usize,
}

/// Parses a version 1 frame from the start of `input`; the reference reader
/// for a local server.
///
/// # Errors
///
/// Rejects truncation, the wrong magic or version, reserved or ambiguous
/// flags, and an overlong or non-UTF-8 name.
pub fn parse(input: &[u8]) -> Result<Parsed, PreambleError> {
    let header = input.get(..HEADER_BYTES).ok_or(PreambleError::Truncated)?;
    if header.get(..4) != Some(MAGIC.as_slice()) {
        return Err(PreambleError::Magic);
    }
    if header.get(4) != Some(&VERSION_1) {
        return Err(PreambleError::Version);
    }
    let flags = header.get(5).copied().ok_or(PreambleError::Truncated)?;
    let kind = match flags {
        FLAG_MEMBER => CallerKind::Member,
        FLAG_DEVICE_GUEST => CallerKind::DeviceGuest,
        _ => return Err(PreambleError::Flags),
    };
    let node: [u8; 32] = header
        .get(6..FIXED_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(PreambleError::Truncated)?;
    let length: [u8; 2] = header
        .get(FIXED_BYTES..HEADER_BYTES)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(PreambleError::Truncated)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length > MAX_NAME_BYTES {
        return Err(PreambleError::Name);
    }
    let name = input
        .get(HEADER_BYTES..HEADER_BYTES + length)
        .ok_or(PreambleError::Truncated)?;
    let name = std::str::from_utf8(name).map_err(|_| PreambleError::Name)?.to_owned();
    Ok(Parsed {
        kind,
        node: NodeId::from_bytes(node),
        name,
        consumed: HEADER_BYTES + length,
    })
}

#[cfg(test)]
mod tests;
