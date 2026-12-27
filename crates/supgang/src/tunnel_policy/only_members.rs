//! The members one exposure is limited to.

use serde::{Deserialize, Serialize};

use crate::ids::NodeId;

/// The most members one exposure may be limited to.
pub const MAX_ONLY_MEMBERS: usize = 16;

/// A nonempty, bounded set of full member node IDs, kept sorted. An empty
/// list never means every member: it is refused wherever one is read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "Vec<NodeId>", into = "Vec<NodeId>")]
pub struct OnlyMembers(Vec<NodeId>);

impl OnlyMembers {
    /// Sorts and deduplicates `members`, then checks the bounds.
    pub fn new(mut members: Vec<NodeId>) -> Result<Self, &'static str> {
        members.sort_unstable();
        members.dedup();
        if members.is_empty() {
            return Err("an exposure limit must name at least one member");
        }
        if members.len() > MAX_ONLY_MEMBERS {
            return Err("an exposure may be limited to at most 16 members");
        }
        Ok(Self(members))
    }

    /// Whether `member` is one of the members.
    pub fn contains(&self, member: &NodeId) -> bool {
        self.0.binary_search(member).is_ok()
    }

    pub fn members(&self) -> &[NodeId] {
        &self.0
    }
}

impl TryFrom<Vec<NodeId>> for OnlyMembers {
    type Error = &'static str;

    fn try_from(members: Vec<NodeId>) -> Result<Self, Self::Error> {
        Self::new(members)
    }
}

impl From<OnlyMembers> for Vec<NodeId> {
    fn from(members: OnlyMembers) -> Self {
        members.0
    }
}

/// Reads a field that, when present, must hold a nonempty list: absence is
/// the only way to say every member, so `null` is refused like `[]`.
pub(super) fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<OnlyMembers>, D::Error> {
    OnlyMembers::deserialize(deserializer).map(Some)
}
