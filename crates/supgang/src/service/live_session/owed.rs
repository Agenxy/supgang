//! Prompt dials owed to peers that just became known, authorized or
//! disconnected (see [`crate::service::fresh_peers`]).
//!
//! These run beside the round robin, as soon as they are due rather than at
//! the next shared retry boundary, and never hold its outbound slot. They
//! share the bounded pool of pending outbound sessions; the dials every
//! remembered peer is owed at start use at most half of it, so a burst of
//! them at start never delays a prompt dial, a round or an introduction.

use std::{collections::BTreeMap, sync::Arc};

use quinn::Endpoint;

use super::{LiveSessionState, OutboundDials, SessionTasks, direct::spawn_dial, recovery::recovery_candidates};
use crate::{
    identity::DeviceIdentity,
    ids::NodeId,
    network,
    service::{MAX_PENDING_OUTBOUND_SESSIONS, fresh_peers::FreshPeers, retry_schedule::should_attempt_peer, unix_time},
};

/// Starts every owed dial that is due, while the pending-session pool has
/// room. A peer is eligible while it is not blocked here and has no direct
/// session, no replacement in progress and no dial in flight: a second dial would only spend the
/// peer's per-source admission allowance on a duplicate session.
pub(in crate::service) fn schedule_owed_peers(
    endpoint: &Endpoint,
    fresh: &mut FreshPeers,
    (device, dials): (&Arc<DeviceIdentity>, &mut OutboundDials),
    tasks: &mut SessionTasks,
    live: &LiveSessionState<'_>,
) {
    #[cfg(test)]
    if crate::service::test_controls::dials_held() {
        return;
    }
    let Ok(unix_now) = unix_time() else {
        return;
    };
    let now = tokio::time::Instant::now();
    let networks = network::interface_networks().unwrap_or_default();
    let blocks = live.blocks();
    let mut peers = BTreeMap::<NodeId, Vec<_>>::new();
    for hint in live.directory.dial_hints(unix_now) {
        let peer = hint.contact().endpoint.record.node_id;
        if !live.replacements.contains_key(&peer)
            && !dials.dialing(&peer)
            && !blocks.contains(&peer)
            && should_attempt_peer(live.active, peer)
        {
            peers.entry(peer).or_default().push(hint);
        }
    }
    while tasks.len() < MAX_PENDING_OUTBOUND_SESSIONS
        && let Some((target, attempt)) = fresh.take_due(&peers, now, tasks.len() < MAX_PENDING_OUTBOUND_SESSIONS / 2)
    {
        let Some(hints) = peers.get(&target) else {
            continue;
        };
        // Each attempt starts at the next batch of candidates, so successive
        // attempts cover every signed candidate of the peer.
        let candidates = recovery_candidates(hints, &networks, attempt);
        if !candidates.is_empty() {
            spawn_dial(
                endpoint,
                (device, &mut *dials),
                tasks,
                live,
                (target, candidates),
                false,
            );
        }
    }
}
