//! Prompt dials for peers that become known, authorized or disconnected
//! while the service runs (issue #85).
//!
//! Recovery dials one remembered peer per shared retry boundary, round robin,
//! so a peer can wait its turn behind every switched-off member. A peer
//! imported, admitted or learned by gossip while the service runs, or a peer
//! whose session just ended, is instead owed a few prompt dials: one at once,
//! then a short bounded backoff that outlasts a peer restarting its service.
//! At start, every remembered peer is owed one dial, after those, so a
//! restarted computer reaches its peers at once. Directory changes, root
//! operations and lost sessions notify this scheduler; the owed set is
//! bounded by the hive's member ceiling, and a peer leaves it once connected
//! or once its attempts are spent, after which the round robin carries on.
//!
//! At start both ends may owe each other a dial at the same moment, because
//! both started. Two crossing dials leave two sessions, the fallback one is
//! replaced while tunnels may be starting on it, and each spends the other's
//! per-source handshake allowance. So for the dials owed at start only the end
//! whose outbound connection is the preferred one, the lower node ID, dials at
//! once; the other waits one connect timeout first, by which time the
//! preferred connection has normally arrived and the dial is no longer owed.
//! If it has not, as when the other end kept running, it dials then.
//!
//! A lost session or a newly learned peer is dialed at once whatever the node
//! IDs. The loss is often one-sided: this end's network changed, or it ended
//! the session for a reason the peer cannot see, so the peer still believes
//! the session is up and has no reason to dial. Waiting for it would leave
//! the pair apart.

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::{Duration, Instant};

use crate::{ids::NodeId, peer_directory::PeerDirectory, state::MAX_HIVE_MEMBERS};

/// How long the end with the higher node ID lets the other end's preferred
/// connection arrive before its dial owed at start.
const YIELD_TO_PREFERRED: Duration = Duration::from_secs(super::CONNECT_TIMEOUT_SECONDS);

/// Delay before each owed attempt after the first, which starts at once. Each
/// gap is at least the connect timeout, so one owed peer has at most one
/// prompt dial in flight; together they span a typical service restart.
const OWED_BACKOFF: [Duration; 3] = [
    Duration::from_secs(super::CONNECT_TIMEOUT_SECONDS),
    Duration::from_secs(2 * super::CONNECT_TIMEOUT_SECONDS),
    Duration::from_secs(4 * super::CONNECT_TIMEOUT_SECONDS),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Owed {
    /// Prompt attempts already started.
    attempts: usize,
    due: Instant,
    /// Owed only the one dial every remembered peer gets at start.
    at_start: bool,
    /// For a dial owed at start: when this device last authenticated a
    /// session to the peer. The most recent go first, so a restarted
    /// computer reaches the peers it was just connected to before any
    /// switched-off member.
    last_seen: Option<u64>,
}

pub(super) struct FreshPeers {
    /// Peers the directory held at the last observed revision.
    known: BTreeSet<NodeId>,
    revision: u64,
    /// Peers connected at the last observation, to notice a lost session.
    connected: BTreeSet<NodeId>,
    /// Peers owed a prompt dial, with their progress.
    owed: BTreeMap<NodeId, Owed>,
}

impl FreshPeers {
    /// Starts with every remembered peer owed one dial: after a restart this
    /// computer reaches its peers at once, not one per retry boundary.
    pub(super) fn new(directory: &PeerDirectory) -> Self {
        let known = directory.entries().keys().copied().collect::<BTreeSet<_>>();
        let now = Instant::now();
        let local = directory.local_node();
        let owed = known
            .iter()
            .take(MAX_HIVE_MEMBERS)
            .map(|peer| {
                let owed = Owed {
                    attempts: 0,
                    due: start_due(local, *peer, now),
                    at_start: true,
                    last_seen: directory.last_authenticated(*peer),
                };
                (*peer, owed)
            })
            .collect();
        Self {
            known,
            revision: directory.revision(),
            connected: BTreeSet::new(),
            owed,
        }
    }

    /// Owes prompt dials to `peer`; a full set keeps its earlier notifications.
    pub(super) fn notify(&mut self, peer: NodeId) {
        self.notify_at(peer, Instant::now());
    }

    fn notify_at(&mut self, peer: NodeId, now: Instant) {
        if self.owed.contains_key(&peer) || self.owed.len() < MAX_HIVE_MEMBERS {
            let owed = Owed {
                attempts: 0,
                due: now,
                at_start: false,
                last_seen: None,
            };
            self.owed.insert(peer, owed);
        }
    }

    /// Notes every peer the directory gained and every peer whose session
    /// ended since the last observation; a connected peer is no longer owed.
    pub(super) fn observe<T>(&mut self, directory: &PeerDirectory, active: &BTreeMap<NodeId, T>) {
        let now = Instant::now();
        let connected = active.keys().copied().collect::<BTreeSet<_>>();
        let lost = self.connected.difference(&connected).copied().collect::<Vec<_>>();
        self.connected = connected;
        self.owed.retain(|peer, _| !active.contains_key(peer));
        for peer in lost {
            self.notify_at(peer, now);
        }
        if directory.revision() == self.revision {
            return;
        }
        self.revision = directory.revision();
        let current = directory.entries().keys().copied().collect::<BTreeSet<_>>();
        let known = std::mem::replace(&mut self.known, current);
        let gained = self
            .known
            .difference(&known)
            .filter(|peer| !active.contains_key(peer))
            .copied()
            .collect::<Vec<_>>();
        for peer in gained {
            self.notify_at(peer, now);
        }
    }

    /// Takes an owed peer, among those eligible for a dial, whose next attempt
    /// is due, and returns it with that attempt's index. Peers owed for a new
    /// contact or a lost session come before the dials owed since start,
    /// which are taken only when `include_start` allows.
    pub(super) fn take_due<T>(
        &mut self,
        eligible: &BTreeMap<NodeId, T>,
        now: Instant,
        include_start: bool,
    ) -> Option<(NodeId, usize)> {
        let due = |at_start: bool| {
            move |(peer, owed): &(&NodeId, &Owed)| {
                owed.at_start == at_start && owed.due <= now && eligible.contains_key(*peer)
            }
        };
        let peer = self
            .owed
            .iter()
            .find(due(false))
            .or_else(|| {
                self.owed
                    .iter()
                    .filter(|_| include_start)
                    .filter(due(true))
                    .max_by_key(|(_, owed)| owed.last_seen)
            })
            .map(|(peer, _)| *peer)?;
        let owed = self.owed.get_mut(&peer)?;
        let attempt = owed.attempts;
        owed.attempts = attempt.saturating_add(1);
        match OWED_BACKOFF.get(attempt).filter(|_| !owed.at_start) {
            Some(gap) => owed.due = now + *gap,
            None => {
                self.owed.remove(&peer);
            }
        }
        Some((peer, attempt))
    }

    #[cfg(test)]
    pub(super) fn is_owed(&self, peer: &NodeId) -> bool {
        self.owed.contains_key(peer)
    }
}

/// When the dial `local` owes `peer` at start is due: both may have just
/// started, so the higher end yields to the preferred direction.
fn start_due(local: NodeId, peer: NodeId, now: Instant) -> Instant {
    if local > peer { now + YIELD_TO_PREFERRED } else { now }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use super::FreshPeers;
    use crate::ids::NodeId;

    /// A device lower than every test peer, which dials them at once.
    fn empty() -> FreshPeers {
        FreshPeers {
            known: std::collections::BTreeSet::new(),
            revision: 0,
            connected: std::collections::BTreeSet::new(),
            owed: BTreeMap::new(),
        }
    }

    #[test]
    fn an_owed_peer_is_preferred_once_and_only_while_eligible() {
        let mut fresh = empty();
        let new = NodeId::from_bytes([7; 32]);
        let other = NodeId::from_bytes([1; 32]);
        fresh.notify(new);
        let now = tokio::time::Instant::now();
        let mut eligible = BTreeMap::from([(other, 0_u8)]);
        assert_eq!(fresh.take_due(&eligible, now, true), None);
        assert!(fresh.is_owed(&new));
        eligible.insert(new, 1);
        assert_eq!(fresh.take_due(&eligible, now, true), Some((new, 0)));
        assert_eq!(fresh.take_due(&eligible, now, true), None);
    }

    /// A peer whose session ends is redialled at once, then on a short
    /// backoff that outlasts a service restart, and then left to the round
    /// robin: a restart costs seconds, not a turn behind every offline member.
    #[test]
    fn a_lost_session_is_owed_prompt_dials_on_a_bounded_backoff() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        let state = crate::state::initialize(&path)?;
        let directory = crate::peer_directory::PeerDirectory::open(
            &path,
            state.identity().root_verifying_key,
            state.identity().device.node_id(),
            state.revocations(),
        )?;
        let mut fresh = empty();
        let peer = NodeId::from_bytes([5; 32]);
        let eligible = BTreeMap::from([(peer, 0_u8)]);
        fresh.observe(&directory, &BTreeMap::from([(peer, 0_u8)]));
        assert!(!fresh.is_owed(&peer));
        fresh.observe(&directory, &BTreeMap::<NodeId, u8>::new());
        assert!(fresh.is_owed(&peer), "a lost session was not owed a dial");

        let start = tokio::time::Instant::now();
        let mut at = start;
        let mut attempts = Vec::new();
        while at <= start + Duration::from_mins(2) {
            if let Some((owed, attempt)) = fresh.take_due(&eligible, at, true) {
                assert_eq!(owed, peer);
                attempts.push((at - start, attempt));
            }
            at += Duration::from_millis(500);
        }
        let connect = super::super::CONNECT_TIMEOUT_SECONDS;
        assert_eq!(
            attempts,
            vec![
                (Duration::ZERO, 0),
                (Duration::from_secs(connect), 1),
                (Duration::from_secs(3 * connect), 2),
                (Duration::from_secs(7 * connect), 3),
            ]
        );
        assert!(!fresh.is_owed(&peer), "the owed attempts were not bounded");
        Ok(())
    }

    /// Every remembered peer is owed one dial at start, taken only when the
    /// caller has room for it and after any peer owed a prompt dial.
    #[test]
    fn dials_owed_at_start_are_single_and_yield_to_prompt_ones() {
        let remembered = NodeId::from_bytes([1; 32]);
        let lost = NodeId::from_bytes([9; 32]);
        let mut fresh = empty();
        fresh.notify(lost);
        let now = tokio::time::Instant::now();
        fresh.owed.insert(
            remembered,
            super::Owed {
                attempts: 0,
                due: now,
                at_start: true,
                last_seen: None,
            },
        );
        let eligible = BTreeMap::from([(remembered, 0_u8), (lost, 0_u8)]);
        assert_eq!(fresh.take_due(&eligible, now, false), Some((lost, 0)));
        assert_eq!(fresh.take_due(&eligible, now, false), None);
        assert_eq!(fresh.take_due(&eligible, now, true), Some((remembered, 0)));
        assert!(!fresh.is_owed(&remembered));
        assert_eq!(
            fresh.take_due(&eligible, now + Duration::from_mins(5), true),
            Some((lost, 1))
        );
    }

    /// The higher end of a pair leaves the first dial to the lower end, whose
    /// outbound connection is the preferred one, for one connect timeout.
    #[test]
    fn only_the_dial_owed_at_start_yields_to_the_preferred_direction() {
        let local = NodeId::from_bytes([8; 32]);
        let peer_below = NodeId::from_bytes([2; 32]);
        let peer_above = NodeId::from_bytes([9; 32]);
        let now = tokio::time::Instant::now();
        let yielded = now + Duration::from_secs(super::super::CONNECT_TIMEOUT_SECONDS);
        assert_eq!(super::start_due(local, peer_below, now), yielded);
        assert_eq!(super::start_due(local, peer_above, now), now);
        // A lost session may be lost on this end only, so the redial is
        // prompt whichever end is higher.
        let mut fresh = empty();
        fresh.notify_at(peer_below, now);
        fresh.notify_at(peer_above, now);
        let eligible = BTreeMap::from([(peer_below, 0_u8), (peer_above, 0_u8)]);
        assert_eq!(fresh.take_due(&eligible, now, true), Some((peer_below, 0)));
        assert_eq!(fresh.take_due(&eligible, now, true), Some((peer_above, 0)));
    }

    #[test]
    fn the_owed_set_is_bounded_by_the_hive_ceiling() {
        let mut fresh = empty();
        for index in 0..=u16::try_from(crate::state::MAX_HIVE_MEMBERS).unwrap_or(u16::MAX) {
            let mut bytes = [0_u8; 32];
            let [high, low] = index.to_be_bytes();
            bytes[0] = high;
            bytes[1] = low;
            fresh.notify(NodeId::from_bytes(bytes));
        }
        assert_eq!(fresh.owed.len(), crate::state::MAX_HIVE_MEMBERS);
    }

    #[test]
    fn a_connected_peer_is_no_longer_owed() -> Result<(), Box<dyn std::error::Error>> {
        let mut fresh = empty();
        let peer = NodeId::from_bytes([3; 32]);
        fresh.notify(peer);
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        let state = crate::state::initialize(&path)?;
        let directory = crate::peer_directory::PeerDirectory::open(
            &path,
            state.identity().root_verifying_key,
            state.identity().device.node_id(),
            state.revocations(),
        )?;
        fresh.observe(&directory, &BTreeMap::from([(peer, 0_u8)]));
        assert!(!fresh.is_owed(&peer));
        Ok(())
    }
}
