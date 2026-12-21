//! Owner-assigned, root-signed gang names for hive members.
//!
//! A gang name is a DNS label the owner binds to one stable node identity with
//! the hive root, so a service can be addressed as
//! `supgang+http://<gang-name>/<service>`. It is never a name a device claims
//! for itself: device-signed names stay in endpoint records, and only a
//! snapshot verified against the hive root can bind or remove a gang name.

use ed25519_dalek::VerifyingKey;
use minicbor::{Decoder, Encoder, data::Type, decode, encode};
use thiserror::Error;

use crate::{
    identity::{RootIdentity, verify_domain},
    ids::{HiveId, NodeId},
    revocation::RevocationList,
};

/// Current root-signed gang-name map version.
pub const GANG_NAMES_VERSION: u16 = 1;
/// Longest gang name, the DNS label limit.
pub const MAX_GANG_NAME_BYTES: usize = 63;
/// Most bound and removed names one map may hold.
pub const MAX_GANG_NAME_ENTRIES: usize = 512;
/// Maximum canonical signed map size.
pub const MAX_SIGNED_GANG_NAMES_BYTES: usize = 56 * 1024;
/// Maximum encoded serial-announcement datagram.
pub const MAX_GANG_ANNOUNCE_BYTES: usize = 16;

const GANG_NAMES_DOMAIN: &[u8] = b"supgang/gang-names/v1\0";
const MAP_FIELDS: u64 = 5;
const ENTRY_FIELDS: u64 = 2;
const SIGNED_VERSION: u16 = 1;
const ANNOUNCE_VERSION: u8 = 1;
/// Datagram kind: rendezvous uses 1 and 2, release 3, relay grants 4.
const ANNOUNCE_KIND: u8 = 5;
const ANNOUNCE_FIELDS: u64 = 3;
/// Shortest all-hex selector read as a fingerprint prefix.
const FINGERPRINT_SELECTOR_BYTES: usize = 8;

/// A lowercase DNS label owner-bound to at most one node.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GangName(String);

impl GangName {
    /// Parses operator input, folding ASCII uppercase to lowercase.
    ///
    /// # Errors
    ///
    /// Rejects anything that is not a 1-63 byte DNS label of `a-z`, `0-9` and
    /// `-` without a leading or trailing hyphen, and an all-hex label of eight
    /// or more characters, which would read as a fingerprint selector.
    pub fn parse(input: &str) -> Result<Self, GangNameError> {
        if !input.is_ascii() {
            return Err(GangNameError::InvalidName);
        }
        Self::canonical(&input.to_ascii_lowercase())
    }

    fn canonical(input: &str) -> Result<Self, GangNameError> {
        let bytes = input.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_GANG_NAME_BYTES
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
            || bytes.first() == Some(&b'-')
            || bytes.last() == Some(&b'-')
        {
            return Err(GangNameError::InvalidName);
        }
        if bytes.len() >= FINGERPRINT_SELECTOR_BYTES && bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(GangNameError::FingerprintLike);
        }
        Ok(Self(input.to_owned()))
    }

    /// Returns the canonical lowercase label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for GangName {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One name and the node it is bound to, or `None` once the owner removed it.
///
/// A removed name stays in the map so a selector that used to mean an
/// owner-assigned computer is refused instead of falling back to a device's
/// self-claimed name or a local tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GangNameEntry {
    /// The canonical gang name.
    pub name: GangName,
    /// The bound stable node identity, or `None` for a removed name.
    pub node_id: Option<NodeId>,
}

/// One root-authorized snapshot of every gang name in the hive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GangNameMap {
    /// Exact schema version.
    pub version: u16,
    /// Self-certifying hive identifier.
    pub hive_id: HiveId,
    /// Root-controlled monotonic snapshot serial, starting at one.
    pub serial: u64,
    /// UNIX time at which this snapshot was issued.
    pub issued_at: u64,
    /// Entries strictly sorted by name.
    pub entries: Vec<GangNameEntry>,
}

/// One owner change to the gang-name map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GangNameUpdate {
    /// Bind `name` to `node_id`; `replace` allows moving either side.
    Set {
        /// Name to bind.
        name: GangName,
        /// Member to bind it to.
        node_id: NodeId,
        /// Allow taking the name from another node, or renaming this node.
        replace: bool,
    },
    /// Remove a bound name, keeping it reserved as removed.
    Remove {
        /// Name to remove.
        name: GangName,
    },
}

impl GangNameMap {
    /// Validates bounds, ordering, uniqueness, version, and serial.
    ///
    /// # Errors
    ///
    /// Rejects unsupported versions, serial zero, oversized or unordered
    /// entries, and one node bound to two names.
    pub fn validate_shape(&self) -> Result<(), GangNameError> {
        if self.version != GANG_NAMES_VERSION {
            return Err(GangNameError::UnsupportedVersion);
        }
        if self.serial == 0 {
            return Err(GangNameError::InvalidSerial);
        }
        if self.entries.len() > MAX_GANG_NAME_ENTRIES {
            return Err(GangNameError::Oversized);
        }
        if !self.entries.is_sorted_by(|left, right| left.name < right.name) {
            return Err(GangNameError::Unordered);
        }
        let mut bound = self
            .entries
            .iter()
            .filter_map(|entry| entry.node_id)
            .collect::<Vec<_>>();
        let count = bound.len();
        bound.sort_unstable();
        bound.dedup();
        if bound.len() != count {
            return Err(GangNameError::NodeNamedTwice);
        }
        Ok(())
    }

    /// Returns the entry for one exact canonical name.
    #[must_use]
    pub fn get(&self, name: &GangName) -> Option<&GangNameEntry> {
        self.entries
            .binary_search_by(|entry| entry.name.cmp(name))
            .ok()
            .and_then(|index| self.entries.get(index))
    }

    /// Returns the name currently bound to one node.
    #[must_use]
    pub fn name_of(&self, node_id: &NodeId) -> Option<&GangName> {
        self.entries
            .iter()
            .find(|entry| entry.node_id.as_ref() == Some(node_id))
            .map(|entry| &entry.name)
    }

    /// Computes the next snapshot for one owner change, or `None` when the
    /// change is already in effect.
    ///
    /// Membership and revocation checks belong to the caller, which holds the
    /// authoritative member set.
    ///
    /// # Errors
    ///
    /// Rejects taking a bound name or renaming a named node without
    /// `replace`, removing an unknown name, a full map, and serial exhaustion.
    pub fn next(
        current: Option<&Self>,
        hive_id: HiveId,
        update: &GangNameUpdate,
        issued_at: u64,
    ) -> Result<Option<Self>, GangNameError> {
        let mut entries = current.map_or_else(Vec::new, |map| map.entries.clone());
        match update {
            GangNameUpdate::Set { name, node_id, replace } => {
                let existing = entries.binary_search_by(|entry| entry.name.cmp(name));
                if let Ok(index) = existing
                    && let Some(bound) = entries.get(index).and_then(|entry| entry.node_id)
                {
                    if bound == *node_id {
                        return Ok(None);
                    }
                    if !replace {
                        return Err(GangNameError::NameTaken);
                    }
                }
                if let Some(previous) = entries
                    .iter_mut()
                    .find(|entry| entry.node_id == Some(*node_id) && entry.name != *name)
                {
                    if !replace {
                        return Err(GangNameError::NodeAlreadyNamed);
                    }
                    previous.node_id = None;
                }
                match existing {
                    Ok(index) => {
                        if let Some(entry) = entries.get_mut(index) {
                            entry.node_id = Some(*node_id);
                        }
                    }
                    Err(index) => {
                        if entries.len() >= MAX_GANG_NAME_ENTRIES {
                            return Err(GangNameError::Full);
                        }
                        entries.insert(
                            index,
                            GangNameEntry {
                                name: name.clone(),
                                node_id: Some(*node_id),
                            },
                        );
                    }
                }
            }
            GangNameUpdate::Remove { name } => {
                let entry = entries
                    .iter_mut()
                    .find(|entry| entry.name == *name)
                    .ok_or(GangNameError::UnknownName)?;
                if entry.node_id.is_none() {
                    return Ok(None);
                }
                entry.node_id = None;
            }
        }
        let serial = current
            .map_or(Some(1), |map| map.serial.checked_add(1))
            .ok_or(GangNameError::CounterExhausted)?;
        let next = Self {
            version: GANG_NAMES_VERSION,
            hive_id,
            serial,
            issued_at: current.map_or(issued_at, |map| map.issued_at.max(issued_at)),
            entries,
        };
        next.validate_shape()?;
        Ok(Some(next))
    }
}

/// Gang-name snapshot plus its hive-root signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedGangNameMap {
    /// Authorized map content.
    pub map: GangNameMap,
    /// Domain-separated Ed25519 root signature.
    pub signature: Vec<u8>,
}

impl SignedGangNameMap {
    /// Signs a canonical map with the matching hive root.
    ///
    /// # Errors
    ///
    /// Rejects malformed content or another hive's identifier.
    pub fn sign(map: GangNameMap, root: &RootIdentity) -> Result<Self, GangNameError> {
        map.validate_shape()?;
        if map.hive_id != root.hive_id() {
            return Err(GangNameError::HiveRootMismatch);
        }
        let payload = encode_map(&map)?;
        Ok(Self {
            map,
            signature: root.sign_domain(GANG_NAMES_DOMAIN, &payload).to_vec(),
        })
    }

    /// Verifies shape, hive binding, and the root signature.
    ///
    /// # Errors
    ///
    /// Rejects malformed, cross-hive, or incorrectly signed snapshots.
    pub fn verify(&self, root_key: &VerifyingKey) -> Result<(), GangNameError> {
        self.map.validate_shape()?;
        if self.map.hive_id != HiveId::from_root_verifying_key(&root_key.to_bytes()) {
            return Err(GangNameError::HiveRootMismatch);
        }
        let signature: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| GangNameError::InvalidSignature)?;
        let payload = encode_map(&self.map)?;
        if verify_domain(root_key, GANG_NAMES_DOMAIN, &payload, &signature) {
            Ok(())
        } else {
            Err(GangNameError::InvalidSignature)
        }
    }
}

/// How one selector reads against the owner's gang names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GangNameLookup {
    /// The name is bound to a current member.
    Bound(NodeId),
    /// The name is bound to a revoked member and must be refused.
    Revoked(NodeId),
    /// The owner removed the name and it must be refused.
    Removed,
    /// The selector is no gang name the owner has ever assigned.
    Unknown,
}

/// The verified gang names and revocations a selector is read against.
#[derive(Clone, Debug, Default)]
pub struct GangNameBook {
    map: Option<GangNameMap>,
    revoked: Vec<NodeId>,
    revocation_serial: u64,
}

impl GangNameBook {
    /// Builds a book from verified local authority state.
    #[must_use]
    pub fn new(map: Option<&GangNameMap>, revocations: &RevocationList) -> Self {
        Self {
            map: map.cloned(),
            revoked: revocations.revoked_nodes.clone(),
            revocation_serial: revocations.serial,
        }
    }

    /// Every root-revoked node, sorted; at most the revocation list's limit.
    #[must_use]
    pub fn revoked(&self) -> &[NodeId] {
        &self.revoked
    }

    /// The serial of the verified revocation list, zero if none was issued.
    #[must_use]
    pub const fn revocation_serial(&self) -> u64 {
        self.revocation_serial
    }

    /// Reads one selector exactly and case-insensitively; never fuzzily.
    #[must_use]
    pub fn lookup(&self, selector: &str) -> GangNameLookup {
        let (Ok(name), Some(map)) = (GangName::parse(selector), self.map.as_ref()) else {
            return GangNameLookup::Unknown;
        };
        match map.get(&name).map(|entry| entry.node_id) {
            None => GangNameLookup::Unknown,
            Some(None) => GangNameLookup::Removed,
            Some(Some(node_id)) if self.revoked.binary_search(&node_id).is_ok() => GangNameLookup::Revoked(node_id),
            Some(Some(node_id)) => GangNameLookup::Bound(node_id),
        }
    }

    /// Returns the owner-assigned name of one node, if it has one.
    #[must_use]
    pub fn name_of(&self, node_id: &NodeId) -> Option<&GangName> {
        self.map.as_ref().and_then(|map| map.name_of(node_id))
    }

    /// Returns the verified map, if the owner has ever assigned a name.
    #[must_use]
    pub const fn map(&self) -> Option<&GangNameMap> {
        self.map.as_ref()
    }

    /// Reports whether a node is root-revoked.
    #[must_use]
    pub fn is_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked.binary_search(node_id).is_ok()
    }
}

/// Encodes a canonical signed gang-name snapshot.
///
/// # Errors
///
/// Rejects invalid signatures, malformed content, and oversized output.
pub fn encode_signed_gang_names(value: &SignedGangNameMap) -> Result<Vec<u8>, GangNameError> {
    if value.signature.len() != 64 {
        return Err(GangNameError::InvalidSignature);
    }
    let payload = encode_map(&value.map)?;
    let mut output = Vec::with_capacity(payload.len().saturating_add(80));
    let mut encoder = Encoder::new(&mut output);
    encoder.array(3)?;
    encoder.u16(SIGNED_VERSION)?;
    encoder.bytes(&payload)?;
    encoder.bytes(&value.signature)?;
    if output.len() > MAX_SIGNED_GANG_NAMES_BYTES {
        return Err(GangNameError::Oversized);
    }
    Ok(output)
}

/// Decodes a canonical signed gang-name snapshot. Signature verification
/// remains the caller's job.
///
/// # Errors
///
/// Rejects malformed, trailing, non-canonical, or oversized input.
pub fn decode_signed_gang_names(input: &[u8]) -> Result<SignedGangNameMap, GangNameError> {
    if input.is_empty() || input.len() > MAX_SIGNED_GANG_NAMES_BYTES {
        return Err(GangNameError::Oversized);
    }
    let mut decoder = Decoder::new(input);
    require_array(&mut decoder, 3)?;
    if decoder.u16()? != SIGNED_VERSION {
        return Err(GangNameError::UnsupportedVersion);
    }
    let payload = decoder.bytes()?;
    let signature = decoder.bytes()?;
    if signature.len() != 64 || decoder.position() != input.len() {
        return Err(GangNameError::Malformed);
    }
    let value = SignedGangNameMap {
        map: decode_map(payload)?,
        signature: signature.to_vec(),
    };
    if encode_signed_gang_names(&value)?.as_slice() != input {
        return Err(GangNameError::NonCanonical);
    }
    Ok(value)
}

/// Encodes the small datagram that announces a member's current map serial.
///
/// # Errors
///
/// Returns canonical-encoding failures.
pub fn encode_announce(serial: u64) -> Result<Vec<u8>, GangNameError> {
    let mut output = Vec::with_capacity(MAX_GANG_ANNOUNCE_BYTES);
    let mut encoder = Encoder::new(&mut output);
    encoder.array(ANNOUNCE_FIELDS)?;
    encoder.u8(ANNOUNCE_VERSION)?;
    encoder.u8(ANNOUNCE_KIND)?;
    encoder.u64(serial)?;
    if output.len() > MAX_GANG_ANNOUNCE_BYTES {
        return Err(GangNameError::Oversized);
    }
    Ok(output)
}

/// Decodes a serial announcement. The serial is a hint to fetch, never state.
///
/// # Errors
///
/// Rejects empty, oversized, malformed, non-canonical, or other frames.
pub fn decode_announce(input: &[u8]) -> Result<u64, GangNameError> {
    if input.is_empty() || input.len() > MAX_GANG_ANNOUNCE_BYTES {
        return Err(GangNameError::Oversized);
    }
    let mut decoder = Decoder::new(input);
    // The kind is read and checked on its own, whatever the field count, so
    // another datagram kind is refused outright rather than by its shape.
    let fields = decoder.array()?;
    let version = decoder.u8()?;
    if decoder.u8()? != ANNOUNCE_KIND || version != ANNOUNCE_VERSION || fields != Some(ANNOUNCE_FIELDS) {
        return Err(GangNameError::Malformed);
    }
    let serial = decoder.u64()?;
    if serial == 0 || decoder.position() != input.len() || encode_announce(serial)?.as_slice() != input {
        return Err(GangNameError::Malformed);
    }
    Ok(serial)
}

/// Gang-name construction, canonicalization, or verification failure.
#[derive(Debug, Error)]
pub enum GangNameError {
    /// The text is not a valid gang name.
    #[error("a gang name is 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-'")]
    InvalidName,
    /// The text would read as a fingerprint selector.
    #[error("a gang name of eight or more hex digits would read as a fingerprint; choose another name")]
    FingerprintLike,
    /// Exact schema version is unsupported.
    #[error("gang-name map version is not supported")]
    UnsupportedVersion,
    /// The serial is reserved.
    #[error("gang-name map serial must be greater than zero")]
    InvalidSerial,
    /// Entries are not strictly sorted and unique.
    #[error("gang names must be sorted and unique")]
    Unordered,
    /// One node is bound to more than one name.
    #[error("a computer may hold at most one gang name")]
    NodeNamedTwice,
    /// The map exceeds fixed entry or byte limits.
    #[error("gang-name map exceeds its fixed limit")]
    Oversized,
    /// The map does not belong to the supplied hive root.
    #[error("gang-name map hive does not match its root key")]
    HiveRootMismatch,
    /// Root signature is absent or invalid.
    #[error("gang-name map root signature is invalid")]
    InvalidSignature,
    /// The name is bound to another computer.
    #[error("that gang name is bound to another computer; pass --replace to move it")]
    NameTaken,
    /// The computer already holds another name.
    #[error("that computer already has a gang name; pass --replace to rename it")]
    NodeAlreadyNamed,
    /// The name has never been assigned.
    #[error("no such gang name")]
    UnknownName,
    /// The map holds its maximum number of names.
    #[error("the hive holds its maximum of 512 bound and removed gang names")]
    Full,
    /// The serial cannot advance.
    #[error("gang-name map serial is exhausted")]
    CounterExhausted,
    /// Canonical encoding failed.
    #[error("gang-name map could not be encoded")]
    Encode(#[from] encode::Error<core::convert::Infallible>),
    /// CBOR decoding failed.
    #[error("gang-name map is malformed")]
    Decode(#[from] decode::Error),
    /// Field count, fixed size, or trailing data is invalid.
    #[error("gang-name map has an invalid shape")]
    Malformed,
    /// A semantically valid value used non-canonical bytes.
    #[error("gang-name map is not canonically encoded")]
    NonCanonical,
}

fn encode_map(map: &GangNameMap) -> Result<Vec<u8>, GangNameError> {
    map.validate_shape()?;
    let mut output = Vec::with_capacity(64 + map.entries.len().saturating_mul(100));
    let mut encoder = Encoder::new(&mut output);
    encoder.array(MAP_FIELDS)?;
    encoder.u16(map.version)?;
    encoder.bytes(map.hive_id.as_bytes())?;
    encoder.u64(map.serial)?;
    encoder.u64(map.issued_at)?;
    encoder.array(u64::try_from(map.entries.len()).map_err(|_| GangNameError::Oversized)?)?;
    for entry in &map.entries {
        encoder.array(ENTRY_FIELDS)?;
        encoder.str(entry.name.as_str())?;
        match &entry.node_id {
            Some(node_id) => encoder.bytes(node_id.as_bytes())?,
            None => encoder.null()?,
        };
    }
    Ok(output)
}

fn decode_map(input: &[u8]) -> Result<GangNameMap, GangNameError> {
    let mut decoder = Decoder::new(input);
    require_array(&mut decoder, MAP_FIELDS)?;
    let version = decoder.u16()?;
    let hive_id = HiveId::from_bytes(read_fixed(&mut decoder)?);
    let serial = decoder.u64()?;
    let issued_at = decoder.u64()?;
    let count = decoder.array()?.ok_or(GangNameError::Malformed)?;
    let count = usize::try_from(count).map_err(|_| GangNameError::Oversized)?;
    if count > MAX_GANG_NAME_ENTRIES {
        return Err(GangNameError::Oversized);
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        require_array(&mut decoder, ENTRY_FIELDS)?;
        let text = decoder.str()?;
        if text.len() > MAX_GANG_NAME_BYTES {
            return Err(GangNameError::InvalidName);
        }
        let name = GangName::canonical(text)?;
        let node_id = match decoder.datatype()? {
            Type::Null => {
                decoder.null()?;
                None
            }
            Type::Bytes => Some(NodeId::from_bytes(read_fixed(&mut decoder)?)),
            _ => return Err(GangNameError::Malformed),
        };
        entries.push(GangNameEntry { name, node_id });
    }
    if decoder.position() != input.len() {
        return Err(GangNameError::Malformed);
    }
    let map = GangNameMap {
        version,
        hive_id,
        serial,
        issued_at,
        entries,
    };
    map.validate_shape()?;
    if encode_map(&map)?.as_slice() != input {
        return Err(GangNameError::NonCanonical);
    }
    Ok(map)
}

fn require_array(decoder: &mut Decoder<'_>, expected: u64) -> Result<(), GangNameError> {
    if decoder.array()? == Some(expected) {
        Ok(())
    } else {
        Err(GangNameError::Malformed)
    }
}

fn read_fixed(decoder: &mut Decoder<'_>) -> Result<[u8; 32], GangNameError> {
    decoder.bytes()?.try_into().map_err(|_| GangNameError::Malformed)
}

#[cfg(test)]
mod tests;
