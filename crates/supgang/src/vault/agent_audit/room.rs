//! Room in the fixed set of audit segments, counted before it is used.
//!
//! A key whose change is reserved but not activated signs for nobody. The
//! audit never makes room, so every record leaves space for the activations
//! that are still missing: running an interrupted change again can finish it.

use super::*;

/// The segment the last record is in, and the bytes used in it.
#[derive(Clone, Copy)]
pub(super) struct Position {
    pub(super) segment: usize,
    pub(super) bytes: usize,
}

impl Position {
    pub(super) fn of(state: &Scan) -> Self {
        Self {
            segment: state.last.unwrap_or(0),
            bytes: state.last.map_or(0, |_| state.last_bytes),
        }
    }

    /// The position after one more record, or `None` if the first `segments`
    /// have no room. A record never spans two segments, so the space it does
    /// not fit into stays unused.
    pub(super) const fn after(self, record: usize, segments: usize) -> Option<Self> {
        if self.segment < segments && self.bytes + record <= MAX_SEGMENT_BYTES {
            Some(Self {
                segment: self.segment,
                bytes: self.bytes + record,
            })
        } else if self.segment + 1 < segments {
            Some(Self {
                segment: self.segment + 1,
                bytes: record,
            })
        } else {
            None
        }
    }

    fn after_all(self, records: impl IntoIterator<Item = usize>) -> Option<Self> {
        records
            .into_iter()
            .try_fold(self, |position, record| position.after(record, MAX_SEGMENTS))
    }
}

/// Requires that every missing activation still fits after `position`, where
/// the record `sequence` ends.
///
/// They can come in any order, so each counts as the longest. No append skips
/// this, whichever lock its caller holds: what fits now still fits later.
pub(super) fn keep_for_activations(keys: &KeyStates, sequence: u64, position: Position) -> Result<(), VaultError> {
    let missing = keys.unfinished();
    let last = sequence + missing.len() as u64;
    let longest = longest_activation(&missing, last)?;
    position
        .after_all(missing.iter().map(|_| longest))
        .map(|_| ())
        .ok_or(VaultError::AgentAuditFull)
}

/// The records a change of one key still has to write.
#[derive(Clone, Copy)]
pub(in crate::vault) enum Change {
    /// Reserve and activate a policy for an existing key.
    Migration,
    /// Reserve and activate a shorter member list.
    Limit,
    /// Only activate what is reserved.
    Activation,
}

/// Refuses a change that the audit cannot record to its end.
///
/// `signs_in` holds the key's contexts if it signs now. The audit must then
/// also have room for one signature afterwards: a key that a full audit stops
/// is no better than one stopped halfway.
pub(in crate::vault) fn require_room(
    directory: &Path,
    purpose: &str,
    public_key: &[u8; 32],
    change: Change,
    signs_in: &[String],
) -> Result<(), VaultError> {
    let _lock = Lock::open_briefly(directory, LOCK_NAME).map_err(|_| VaultError::AgentAudit)?;
    let state = scan(directory)?;
    let mut records = match change {
        Change::Migration => vec![
            (Action::CreateReserved, None, true),
            (Action::CreateActivated, None, false),
        ],
        Change::Limit => vec![
            (Action::LimitReserved, None, false),
            (Action::LimitActivated, None, false),
        ],
        Change::Activation => vec![(Action::LimitActivated, None, false)],
    };
    if let Some(context) = signs_in.iter().max_by_key(|context| context.len()) {
        records.push((Action::NonceReserved, Some(context.as_str()), true));
        records.push((Action::Sign, Some(context.as_str()), false));
    }
    let fingerprint = hex::encode(Sha256::digest(public_key));
    let mut others = state.keys.unfinished();
    others.retain(|key| key.purpose != purpose || key.fingerprint != fingerprint);
    let last = state.sequence + (records.len() + others.len()) as u64;
    let mut sizes = Vec::with_capacity(records.len() + others.len());
    for (sequence, (action, context, nonce)) in (state.sequence + 1..).zip(records) {
        // Other keys' activations may come between these records.
        let sequence = if others.is_empty() { sequence } else { last };
        sizes.push(record_bytes(sequence, action, purpose, context, nonce)?);
    }
    if !others.is_empty() {
        let longest = sizes
            .iter()
            .copied()
            .fold(longest_activation(&others, last)?, usize::max);
        sizes = vec![longest; sizes.len() + others.len()];
    }
    Position::of(&state)
        .after_all(sizes)
        .map(|_| ())
        .ok_or(VaultError::AgentAuditNoRoom)
}

/// The longest activation of any of these keys, as record number `sequence`.
fn longest_activation(keys: &[Unfinished<'_>], sequence: u64) -> Result<usize, VaultError> {
    keys.iter().try_fold(0, |longest, key| {
        Ok(longest.max(record_bytes(sequence, key.activation, key.purpose, None, false)?))
    })
}

/// The encoded size of a record. Digests, keys, members and times all have one
/// width, so only what is given here matters.
fn record_bytes(
    sequence: u64,
    action: Action,
    purpose: &str,
    context: Option<&str>,
    nonce: bool,
) -> Result<usize, VaultError> {
    let event = Event {
        requester: NodeId::from_bytes([0; 32]),
        action,
        purpose,
        context,
        digest: &[0; 32],
        public_key: Some(&[0; 32]),
    };
    let record = if nonce {
        Record::new_nonce(sequence, [0; 32], event, [0; 32], unix_now().saturating_add(1))?
    } else {
        Record::new(sequence, [0; 32], event)?
    };
    Ok(record.encode()?.len())
}

#[cfg(test)]
pub(in crate::vault) mod tests;
