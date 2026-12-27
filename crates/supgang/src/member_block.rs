//! The members this computer's owner blocks here (ADR 0018).
//!
//! A block is one computer's own decision. It needs no root key, is never
//! signed or sent to anyone, changes no membership, and the owner can lift it.
//! It is not `revoke`, which is root-signed, hive-wide and permanent.

use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};

use crate::{
    artifact,
    ids::NodeId,
    settings::{self, LostLimits},
    state::MAX_HIVE_MEMBERS,
    storage,
};

/// Name of the owner-only block list in protected state.
pub const FILE_NAME: &str = "blocked-members.json";
const VERSION: u16 = 1;
/// Most members one computer can block: a whole hive.
pub const MAX_BLOCKED: usize = MAX_HIVE_MEMBERS;
/// Above the encoding of `MAX_BLOCKED` entries, each under 128 bytes.
/// Largest list file.
pub const MAX_BYTES: usize = 128 * MAX_BLOCKED + 256;

/// One blocked member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedMember {
    /// The member's stable identity.
    pub node_id: NodeId,
    /// When the owner blocked it, in Unix seconds.
    pub blocked_at: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    blocked: Vec<BlockedMember>,
}

/// The validated set of members blocked on this computer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BlockedMembers {
    members: BTreeMap<NodeId, u64>,
}

impl BlockedMembers {
    /// Whether `node` is blocked here.
    #[must_use]
    pub fn contains(&self, node: &NodeId) -> bool {
        self.members.contains_key(node)
    }

    /// Every blocked member, in identity order.
    pub fn entries(&self) -> Vec<BlockedMember> {
        self.members
            .iter()
            .map(|(node_id, blocked_at)| BlockedMember {
                node_id: *node_id,
                blocked_at: *blocked_at,
            })
            .collect()
    }

    /// Every blocked member's identity as text, for status output.
    pub fn node_ids(&self) -> Vec<String> {
        self.members.keys().map(ToString::to_string).collect()
    }

    /// Blocks `node`, keeping the time of an earlier block; returns whether
    /// it was not blocked before.
    ///
    /// # Errors
    ///
    /// Refuses a member beyond the list's bound.
    pub fn block(&mut self, node: NodeId, now: u64) -> Result<bool, String> {
        if self.members.contains_key(&node) {
            return Ok(false);
        }
        if self.members.len() >= MAX_BLOCKED {
            return Err(format!(
                "{MAX_BLOCKED} members are already blocked on this computer; unblock one that has left the hive first"
            ));
        }
        self.members.insert(node, now);
        Ok(true)
    }

    /// Lifts the block on `node`; returns whether it was blocked.
    pub fn unblock(&mut self, node: &NodeId) -> bool {
        self.members.remove(node).is_some()
    }
}

/// Every failure to read the list says that nothing is admitted on a guess,
/// and how the owner recovers.
fn unusable(reason: &str) -> String {
    format!(
        "the list of members blocked on this computer ({FILE_NAME} in the state directory) {reason}, so Supgang \
         cannot tell who is blocked and admits no one; restore the file, or remove it and block each member again, the \
         first with --forget-lost-limits if Supgang then says that the file is missing"
    )
}

/// Whether the saved list names anyone, or `None` if there is no list. A list
/// that cannot be read counts as naming someone.
#[must_use]
pub fn saved_list_blocks(directory: &Path) -> Option<bool> {
    match fs::symlink_metadata(directory.join(FILE_NAME)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        _ => Some(load(directory).map_or(true, |blocked| !blocked.members.is_empty())),
    }
}

/// Reads the block list. No one is blocked only if the file is absent and
/// nothing says that it must exist.
///
/// # Errors
///
/// Fails for an unsafe directory, for a missing list that must exist, and for a list that is unreadable, not
/// owner-only, oversized, malformed, of another version or ambiguous.
pub fn load(directory: &Path) -> Result<BlockedMembers, String> {
    let directory = storage::validate_directory(directory).map_err(|_| unusable("is in an unsafe directory"))?;
    let path = directory.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            settings::check_missing_block_list(&directory)?;
            return Ok(BlockedMembers::default());
        }
        Err(_) => return Err(unusable("cannot be examined")),
        Ok(_) => {}
    }
    let bytes = artifact::read(&path, MAX_BYTES)
        .map_err(|error| unusable(&format!("is not a readable, bounded, owner-only file ({error})")))?;
    let document: Document = serde_json::from_slice(&bytes).map_err(|_| unusable("is malformed"))?;
    if document.version != VERSION {
        return Err(unusable("has a version this release does not know"));
    }
    let count = document.blocked.len();
    let members = document
        .blocked
        .into_iter()
        .map(|entry| (entry.node_id, entry.blocked_at))
        .collect::<BTreeMap<_, _>>();
    if count > MAX_BLOCKED || members.len() != count {
        return Err(unusable("names too many members or one member twice"));
    }
    Ok(BlockedMembers { members })
}

/// Replaces the list atomically with an owner-only file.
///
/// # Errors
///
/// Refuses to overwrite a list it cannot read, or to replace a missing one
/// unless the owner accepts the loss, and reports write failures.
pub fn save(directory: &Path, blocked: &BlockedMembers, lost: LostLimits) -> Result<(), String> {
    let directory = storage::validate_directory(directory).map_err(|_| unusable("is in an unsafe directory"))?;
    match lost {
        LostLimits::Refuse => drop(load(&directory)?),
        LostLimits::Forget => settings::accept_lost_block_list(&directory)?,
    }
    let failed = |step: &str| format!("the list of blocked members could not be saved: {step} failed");
    let bytes = serde_json::to_vec(&Document {
        version: VERSION,
        blocked: blocked.entries(),
    })
    .map_err(|_| failed("encoding"))?;
    settings::around_block_list(&directory, !blocked.members.is_empty(), &bytes, || {
        replace(&directory, &bytes)
    })
}

fn replace(directory: &Path, bytes: &[u8]) -> Result<(), String> {
    let failed = |step: &str| format!("the list of blocked members could not be saved: {step} failed");
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| failed("naming the replacement"))?;
    let temporary = directory.join(format!(".blocked-members-{}.tmp", hex::encode(random)));
    let result = artifact::write_new(&temporary, bytes, MAX_BYTES)
        .map_err(|error| failed(&format!("writing the replacement ({error})")))
        .and_then(|()| fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|_| failed("the replacement")))
        .and_then(|()| storage::sync_directory(directory).map_err(|_| failed("the directory sync")));
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests;
