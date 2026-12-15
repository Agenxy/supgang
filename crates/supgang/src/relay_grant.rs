//! Root-signed, monotonic member-relay grants (ADR 0016).
//!
//! A member may relay traffic between two other members only while it holds a
//! current entry in the newest root-signed grant list. There is no implicit
//! grant: a member absent from the list relays nothing.

use ed25519_dalek::VerifyingKey;
use minicbor::{Decoder, Encoder, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    identity::{RootIdentity, verify_domain},
    ids::{HiveId, NodeId},
};

pub mod store;
pub mod wire;

/// Current relay-grant list schema version.
pub const RELAY_GRANT_VERSION: u16 = 1;
/// Maximum members granted the relay role at once.
pub const MAX_RELAY_GRANTS: usize = 16;
/// Maximum canonical signed relay-grant list size.
pub const MAX_SIGNED_RELAY_GRANTS_BYTES: usize = 2 * 1024;
/// Longest a single grant may outlive the list that issued it.
pub const MAX_GRANT_LIFETIME_SECONDS: u64 = 366 * 24 * 60 * 60;
/// Hard ceiling on concurrent relayed flows any grant may allow.
pub const MAX_RELAY_FLOWS: u16 = 32;
/// Smallest byte-rate cap a grant may carry, in bytes per second.
pub const MIN_RELAY_BYTES_PER_SECOND: u64 = 64 * 1024;
/// Largest byte-rate cap a grant may carry (1 Gbit/s), in bytes per second.
pub const MAX_RELAY_BYTES_PER_SECOND: u64 = 125_000_000;

const RELAY_GRANT_DOMAIN: &[u8] = b"supgang/relay-grants/v1\0";
const LIST_FIELDS: u64 = 5;
const GRANT_FIELDS: u64 = 4;
const SIGNED_VERSION: u16 = 1;

/// Root authorization for one member to relay, with its own bounds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RelayGrant {
    /// Exact member allowed to relay.
    pub node_id: NodeId,
    /// UNIX time after which the grant has lapsed.
    pub not_after: u64,
    /// Concurrent relayed flows this member may carry, 1 through 32.
    pub max_flows: u16,
    /// Byte-rate cap over both directions of all relayed flows.
    pub max_bytes_per_second: u64,
}

impl RelayGrant {
    fn validate(&self, issued_at: u64) -> Result<(), RelayGrantError> {
        if self.not_after <= issued_at || self.not_after.saturating_sub(issued_at) > MAX_GRANT_LIFETIME_SECONDS {
            return Err(RelayGrantError::InvalidLifetime);
        }
        if self.max_flows == 0 || self.max_flows > MAX_RELAY_FLOWS {
            return Err(RelayGrantError::InvalidLimit);
        }
        if !(MIN_RELAY_BYTES_PER_SECOND..=MAX_RELAY_BYTES_PER_SECOND).contains(&self.max_bytes_per_second) {
            return Err(RelayGrantError::InvalidLimit);
        }
        Ok(())
    }
}

/// The complete set of members currently allowed to relay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RelayGrantList {
    /// Exact schema version.
    pub version: u16,
    /// Self-certifying hive identifier.
    pub hive_id: HiveId,
    /// Root-controlled monotonic serial; a higher serial replaces the list.
    pub serial: u64,
    /// UNIX time at which this list was issued.
    pub issued_at: u64,
    /// Grants strictly sorted by node identity.
    pub grants: Vec<RelayGrant>,
}

impl RelayGrantList {
    /// Validates bounds, ordering, version, serial, and each grant.
    ///
    /// # Errors
    ///
    /// Rejects unsupported versions, a zero serial, oversized or unordered
    /// sets, and grants with invalid lifetimes or limits.
    pub fn validate_shape(&self) -> Result<(), RelayGrantError> {
        if self.version != RELAY_GRANT_VERSION {
            return Err(RelayGrantError::UnsupportedVersion);
        }
        if self.serial == 0 {
            return Err(RelayGrantError::InvalidSerial);
        }
        if self.grants.len() > MAX_RELAY_GRANTS {
            return Err(RelayGrantError::Oversized);
        }
        if !self.grants.is_sorted_by(|left, right| left.node_id < right.node_id) {
            return Err(RelayGrantError::Unordered);
        }
        for grant in &self.grants {
            grant.validate(self.issued_at)?;
        }
        Ok(())
    }

    /// Returns the entry for one member, current or not.
    #[must_use]
    pub fn entry(&self, node_id: &NodeId) -> Option<&RelayGrant> {
        self.grants
            .binary_search_by(|grant| grant.node_id.cmp(node_id))
            .ok()
            .and_then(|index| self.grants.get(index))
    }
}

/// A grant list plus its hive-root signature.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedRelayGrants {
    /// Authorized grant content.
    pub list: RelayGrantList,
    /// Domain-separated Ed25519 root signature.
    pub signature: Vec<u8>,
}

/// Facts about a member, taken from local verified state, that a grant
/// alone cannot prove.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberStanding {
    /// Expiry of the member's verified membership, if one is known.
    pub membership_expires_at: Option<u64>,
    /// Whether the current root revocation snapshot names the member.
    pub revoked: bool,
}

impl SignedRelayGrants {
    /// Signs a canonical grant list with the matching hive root.
    ///
    /// # Errors
    ///
    /// Rejects malformed content or another hive's identifier.
    pub fn sign(list: RelayGrantList, root: &RootIdentity) -> Result<Self, RelayGrantError> {
        list.validate_shape()?;
        if list.hive_id != root.hive_id() {
            return Err(RelayGrantError::HiveRootMismatch);
        }
        let payload = encode_list(&list)?;
        Ok(Self {
            list,
            signature: root.sign_domain(RELAY_GRANT_DOMAIN, &payload).to_vec(),
        })
    }

    /// Verifies shape, hive binding, and the root signature.
    ///
    /// # Errors
    ///
    /// Rejects malformed, cross-hive, or incorrectly signed lists.
    pub fn verify(&self, root_key: &VerifyingKey) -> Result<(), RelayGrantError> {
        self.list.validate_shape()?;
        if self.list.hive_id != HiveId::from_root_verifying_key(&root_key.to_bytes()) {
            return Err(RelayGrantError::HiveRootMismatch);
        }
        let signature: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| RelayGrantError::InvalidSignature)?;
        let payload = encode_list(&self.list)?;
        if verify_domain(root_key, RELAY_GRANT_DOMAIN, &payload, &signature) {
            Ok(())
        } else {
            Err(RelayGrantError::InvalidSignature)
        }
    }

    /// Returns the member's grant only if it is current: verified against the
    /// root, unexpired, and held by an unexpired, unrevoked member.
    #[must_use]
    pub fn current_grant(
        &self,
        root_key: &VerifyingKey,
        node_id: &NodeId,
        standing: MemberStanding,
        now: u64,
    ) -> Option<RelayGrant> {
        if self.verify(root_key).is_err() || standing.revoked {
            return None;
        }
        if standing.membership_expires_at.is_none_or(|expires_at| expires_at < now) {
            return None;
        }
        self.list.entry(node_id).filter(|grant| now <= grant.not_after).copied()
    }

    /// SHA-256 of the canonical signed form, as sync announcements carry it.
    ///
    /// # Errors
    ///
    /// Rejects a list that cannot be canonically encoded.
    pub fn digest(&self) -> Result<[u8; 32], RelayGrantError> {
        Ok(Sha256::digest(encode_signed_relay_grants(self)?).into())
    }
}

/// One owner change to the grant list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantChange {
    /// Add or replace one member's grant.
    Grant(RelayGrant),
    /// Remove one member's grant.
    Revoke(NodeId),
}

/// Owner parameters for one change, as the CLI and local socket carry them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantRequest {
    /// Grant or re-grant one member the relay role.
    Grant {
        /// Exact member.
        node_id: NodeId,
        /// Days until the grant lapses, 1 through 366.
        days: u16,
        /// Concurrent relayed flows, 1 through 32.
        max_flows: u16,
        /// Byte-rate cap in megabits per second, 1 through 1000.
        max_mbit: u16,
    },
    /// Remove one member's relay role.
    Revoke(NodeId),
}

/// Default grant lifetime in days.
pub const DEFAULT_GRANT_DAYS: u16 = 30;
/// Default concurrent relayed flows per grant.
pub const DEFAULT_GRANT_FLOWS: u16 = 8;
/// Default byte-rate cap per grant, in megabits per second.
pub const DEFAULT_GRANT_MBIT: u16 = 20;

impl GrantRequest {
    /// Checks the owner's parameters against their fixed ranges.
    ///
    /// # Errors
    ///
    /// Names the first parameter that is out of range.
    pub fn validate(&self) -> Result<(), &'static str> {
        let Self::Grant {
            days,
            max_flows,
            max_mbit,
            ..
        } = *self
        else {
            return Ok(());
        };
        if !(1..=366).contains(&days) {
            return Err("--days must be 1 through 366");
        }
        if !(1..=MAX_RELAY_FLOWS).contains(&max_flows) {
            return Err("--max-flows must be 1 through 32");
        }
        if !(1..=1000).contains(&max_mbit) {
            return Err("--max-mbit must be 1 through 1000");
        }
        Ok(())
    }

    /// The change this request makes when issued at `now`.
    #[must_use]
    pub fn into_change(self, now: u64) -> GrantChange {
        match self {
            Self::Grant {
                node_id,
                days,
                max_flows,
                max_mbit,
            } => GrantChange::Grant(RelayGrant {
                node_id,
                not_after: now.saturating_add(u64::from(days).saturating_mul(24 * 60 * 60)),
                max_flows,
                max_bytes_per_second: u64::from(max_mbit).saturating_mul(125_000),
            }),
            Self::Revoke(node_id) => GrantChange::Revoke(node_id),
        }
    }
}

/// Result of issuing a change against the held list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Issued {
    /// The list now held: new if `changed`, else the previous one.
    pub signed: Option<SignedRelayGrants>,
    /// Whether a new serial was issued.
    pub changed: bool,
}

/// Issues the next grant list after one owner change, signed by the root.
///
/// Expired grants are dropped from the new list. Revoking a member that holds
/// no grant changes nothing.
///
/// # Errors
///
/// Rejects a held list from another hive, a full grant set, invalid limits,
/// and counter exhaustion.
pub fn issue(
    held: Option<&SignedRelayGrants>,
    root: &RootIdentity,
    change: GrantChange,
    now: u64,
) -> Result<Issued, RelayGrantError> {
    if held.is_some_and(|held| held.list.hive_id != root.hive_id()) {
        return Err(RelayGrantError::HiveRootMismatch);
    }
    let mut grants = held.map_or_default(|held| held.list.grants.clone());
    let node_id = match change {
        GrantChange::Grant(grant) => grant.node_id,
        GrantChange::Revoke(node_id) => node_id,
    };
    let existing = grants.iter().position(|grant| grant.node_id == node_id);
    match (change, existing) {
        (GrantChange::Revoke(_), None) => {
            return Ok(Issued {
                signed: held.cloned(),
                changed: false,
            });
        }
        (GrantChange::Revoke(_), Some(index)) => {
            grants.remove(index);
        }
        (GrantChange::Grant(grant), Some(index)) => {
            if let Some(slot) = grants.get_mut(index) {
                *slot = grant;
            }
        }
        (GrantChange::Grant(grant), None) => grants.push(grant),
    }
    let issued_at = held.map_or(now, |held| now.max(held.list.issued_at));
    if let GrantChange::Grant(grant) = change {
        grant.validate(issued_at)?;
    }
    grants.retain(|grant| grant.not_after > issued_at);
    grants.sort_unstable_by_key(|grant| grant.node_id);
    let serial = held
        .map_or(0, |held| held.list.serial)
        .checked_add(1)
        .ok_or(RelayGrantError::CounterExhausted)?;
    let signed = SignedRelayGrants::sign(
        RelayGrantList {
            version: RELAY_GRANT_VERSION,
            hive_id: root.hive_id(),
            serial,
            issued_at,
            grants,
        },
        root,
    )?;
    Ok(Issued {
        signed: Some(signed),
        changed: true,
    })
}

/// What a verified incoming list means for the held one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeOutcome {
    /// The incoming list is newer and replaces the held list.
    Replace,
    /// The incoming list is the held list.
    Unchanged,
    /// The incoming list is older than the held list and is ignored.
    Stale,
}

/// Decides whether a received list replaces the held one.
///
/// # Errors
///
/// Rejects an invalid signature, a different list at the held serial
/// (equivocation), and a newer serial whose issue time moved backwards.
pub fn merge_decision(
    held: Option<&SignedRelayGrants>,
    incoming: &SignedRelayGrants,
    root_key: &VerifyingKey,
) -> Result<MergeOutcome, RelayGrantError> {
    incoming.verify(root_key)?;
    let Some(held) = held else {
        return Ok(MergeOutcome::Replace);
    };
    match incoming.list.serial.cmp(&held.list.serial) {
        core::cmp::Ordering::Less => Ok(MergeOutcome::Stale),
        core::cmp::Ordering::Equal if incoming == held => Ok(MergeOutcome::Unchanged),
        core::cmp::Ordering::Equal => Err(RelayGrantError::Equivocation),
        core::cmp::Ordering::Greater if incoming.list.issued_at < held.list.issued_at => Err(RelayGrantError::Rollback),
        core::cmp::Ordering::Greater => Ok(MergeOutcome::Replace),
    }
}

/// Encodes a canonical signed grant list.
///
/// # Errors
///
/// Rejects invalid signatures, malformed content, and oversized output.
pub fn encode_signed_relay_grants(value: &SignedRelayGrants) -> Result<Vec<u8>, RelayGrantError> {
    if value.signature.len() != 64 {
        return Err(RelayGrantError::InvalidSignature);
    }
    let payload = encode_list(&value.list)?;
    let mut output = Vec::with_capacity(payload.len().saturating_add(80));
    let mut encoder = Encoder::new(&mut output);
    encoder.array(3)?;
    encoder.u16(SIGNED_VERSION)?;
    encoder.bytes(&payload)?;
    encoder.bytes(&value.signature)?;
    if output.len() > MAX_SIGNED_RELAY_GRANTS_BYTES {
        return Err(RelayGrantError::Oversized);
    }
    Ok(output)
}

/// Decodes a canonical signed grant list. Signature verification remains the
/// caller's job.
///
/// # Errors
///
/// Rejects malformed, trailing, non-canonical, or oversized input.
pub fn decode_signed_relay_grants(input: &[u8]) -> Result<SignedRelayGrants, RelayGrantError> {
    if input.is_empty() || input.len() > MAX_SIGNED_RELAY_GRANTS_BYTES {
        return Err(RelayGrantError::Oversized);
    }
    let mut decoder = Decoder::new(input);
    require_array(&mut decoder, 3)?;
    if decoder.u16()? != SIGNED_VERSION {
        return Err(RelayGrantError::UnsupportedVersion);
    }
    let payload = decoder.bytes()?;
    let signature = decoder.bytes()?;
    if signature.len() != 64 || decoder.position() != input.len() {
        return Err(RelayGrantError::Malformed);
    }
    let value = SignedRelayGrants {
        list: decode_list(payload)?,
        signature: signature.to_vec(),
    };
    if encode_signed_relay_grants(&value)?.as_slice() != input {
        return Err(RelayGrantError::NonCanonical);
    }
    Ok(value)
}

/// Relay-grant construction, canonicalization, or verification failure.
#[derive(Debug, Error)]
pub enum RelayGrantError {
    /// Exact schema version is unsupported.
    #[error("relay grant version is not supported")]
    UnsupportedVersion,
    /// A signed list must have a nonzero serial.
    #[error("relay grant serial is invalid")]
    InvalidSerial,
    /// Grants are not strictly sorted and unique.
    #[error("relay grants must be sorted and unique")]
    Unordered,
    /// The list exceeds its fixed grant or byte limit.
    #[error("relay grant list exceeds its fixed limit")]
    Oversized,
    /// A grant's expiry is not after issue or is too far ahead.
    #[error("relay grant lifetime is invalid")]
    InvalidLifetime,
    /// A grant's flow or byte-rate limit is out of range.
    #[error("relay grant limit is out of range")]
    InvalidLimit,
    /// The list does not belong to the supplied hive root.
    #[error("relay grant hive does not match its root key")]
    HiveRootMismatch,
    /// Root signature is absent or invalid.
    #[error("relay grant root signature is invalid")]
    InvalidSignature,
    /// Two different lists were signed at one serial.
    #[error("relay grant equivocation detected")]
    Equivocation,
    /// A newer serial moved its issue time backwards.
    #[error("relay grant list attempted a rollback")]
    Rollback,
    /// The serial cannot advance further.
    #[error("relay grant serial is exhausted")]
    CounterExhausted,
    /// Canonical encoding failed.
    #[error("relay grant list could not be encoded")]
    Encode(#[from] encode::Error<core::convert::Infallible>),
    /// CBOR decoding failed.
    #[error("relay grant list is malformed")]
    Decode(#[from] decode::Error),
    /// Field count, fixed size, or trailing data is invalid.
    #[error("relay grant list has an invalid shape")]
    Malformed,
    /// A semantically valid value used non-canonical bytes.
    #[error("relay grant list is not canonically encoded")]
    NonCanonical,
}

fn encode_list(list: &RelayGrantList) -> Result<Vec<u8>, RelayGrantError> {
    list.validate_shape()?;
    let mut output = Vec::with_capacity(64 + list.grants.len().saturating_mul(64));
    let mut encoder = Encoder::new(&mut output);
    encoder.array(LIST_FIELDS)?;
    encoder.u16(list.version)?;
    encoder.bytes(list.hive_id.as_bytes())?;
    encoder.u64(list.serial)?;
    encoder.u64(list.issued_at)?;
    encoder.array(u64::try_from(list.grants.len()).map_err(|_| RelayGrantError::Oversized)?)?;
    for grant in &list.grants {
        encoder.array(GRANT_FIELDS)?;
        encoder.bytes(grant.node_id.as_bytes())?;
        encoder.u64(grant.not_after)?;
        encoder.u16(grant.max_flows)?;
        encoder.u64(grant.max_bytes_per_second)?;
    }
    Ok(output)
}

fn decode_list(input: &[u8]) -> Result<RelayGrantList, RelayGrantError> {
    let mut decoder = Decoder::new(input);
    require_array(&mut decoder, LIST_FIELDS)?;
    let version = decoder.u16()?;
    let hive_id = HiveId::from_bytes(read_fixed(&mut decoder)?);
    let serial = decoder.u64()?;
    let issued_at = decoder.u64()?;
    let count = decoder.array()?.ok_or(RelayGrantError::Malformed)?;
    let count = usize::try_from(count).map_err(|_| RelayGrantError::Oversized)?;
    if count > MAX_RELAY_GRANTS {
        return Err(RelayGrantError::Oversized);
    }
    let mut grants = Vec::with_capacity(count);
    for _ in 0..count {
        require_array(&mut decoder, GRANT_FIELDS)?;
        grants.push(RelayGrant {
            node_id: NodeId::from_bytes(read_fixed(&mut decoder)?),
            not_after: decoder.u64()?,
            max_flows: decoder.u16()?,
            max_bytes_per_second: decoder.u64()?,
        });
    }
    if decoder.position() != input.len() {
        return Err(RelayGrantError::Malformed);
    }
    let list = RelayGrantList {
        version,
        hive_id,
        serial,
        issued_at,
        grants,
    };
    if encode_list(&list)?.as_slice() != input {
        return Err(RelayGrantError::NonCanonical);
    }
    Ok(list)
}

fn require_array(decoder: &mut Decoder<'_>, expected: u64) -> Result<(), RelayGrantError> {
    if decoder.array()? == Some(expected) {
        Ok(())
    } else {
        Err(RelayGrantError::Malformed)
    }
}

fn read_fixed(decoder: &mut Decoder<'_>) -> Result<[u8; 32], RelayGrantError> {
    decoder.bytes()?.try_into().map_err(|_| RelayGrantError::Malformed)
}

#[cfg(test)]
mod tests;
