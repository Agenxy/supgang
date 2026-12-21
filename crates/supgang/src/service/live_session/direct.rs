//! Starts direct dials: the round robin's one dial per retry boundary, and the
//! bounded task every direct dial runs in.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use quinn::Endpoint;

use super::{
    Footing, LiveSessionState, OutboundDials, RememberedPeerSchedule, SessionTaskResult, SessionTasks, completed,
    recovery::{on_link_bypass_candidates, recovery_candidates},
};
use crate::{
    contact::PeerContact,
    identity::DeviceIdentity,
    ids::NodeId,
    network,
    service::{
        ConnectionOrigin, connection::SessionAuthentication, dial_peer, retry_schedule::should_attempt_peer, unix_time,
    },
};

pub(super) fn schedule_direct_peer(
    endpoint: &Endpoint,
    (dial_cursor, dials): (&mut usize, &mut OutboundDials),
    device: &Arc<DeviceIdentity>,
    tasks: &mut SessionTasks,
    live: &mut LiveSessionState<'_>,
) -> Option<RememberedPeerSchedule> {
    let now = tokio::time::Instant::now();
    let unix_now = unix_time().ok()?;
    let networks = network::interface_networks().unwrap_or_default();
    let blocks = live.blocks();
    let mut peers = BTreeMap::<NodeId, Vec<_>>::new();
    for hint in live.directory.dial_hints(unix_now) {
        let peer = hint.contact().endpoint.record.node_id;
        if live.replacements.contains_key(&peer) || dials.dialing(&peer) || blocks.contains(&peer) {
            continue;
        }
        let wants_on_link = crate::service::retry_schedule::wants_on_link_path(live.active, peer, &networks);
        let bypass = wants_on_link
            && !live.quality.allows_replacement(peer, now)
            && live.directory.usable(&peer, unix_now).is_some_and(|contact| {
                let record = &contact.endpoint.record;
                live.quality
                    .allows_on_link_bypass(peer, (record.generation, record.sequence))
            })
            && !live
                .directory
                .authenticated_on_link_routes(peer, &networks, unix_now)
                .is_empty();
        if should_attempt_peer(live.active, peer)
            || (live.quality.allows_replacement(peer, now)
                && (wants_on_link || live.quality.wants_replacement(peer, now)))
            || bypass
        {
            peers.entry(peer).or_default().push(hint);
        }
    }
    let round = *dial_cursor;
    let peer_count = peers.len();
    let order = peers.keys().copied().collect::<Vec<_>>();
    #[cfg(test)]
    let order = crate::service::test_controls::round_robin_order(order);
    let selected = order.get(round % peer_count.max(1)).copied()?;
    let (target, hints) = peers.get_key_value(&selected)?;
    let peer_cycle = round / peer_count.max(1);
    let bypass_record = live.directory.usable(target, unix_now).and_then(|contact| {
        let record = &contact.endpoint.record;
        let version = (record.generation, record.sequence);
        (!live.quality.allows_replacement(*target, now)
            && crate::service::retry_schedule::wants_on_link_path(live.active, *target, &networks)
            && live.quality.allows_on_link_bypass(*target, version))
        .then_some(version)
    });
    let mut candidates = if bypass_record.is_some() {
        on_link_bypass_candidates(live.directory, *target, &networks, unix_now)
    } else {
        recovery_candidates(hints, &networks, peer_cycle)
    };
    let quality_replacement = live.quality.wants_replacement(*target, now);
    if let Some(active) = live.active.get(target).filter(|active| !active.is_relayed()) {
        // A connected peer is dialled only over a directly attached path,
        // unless its live path is measurably degraded. Never redial its same
        // address as a candidate for a quality replacement.
        let current = crate::candidate::canonical_socket_address(active.remote_address());
        candidates.retain(|(_, address)| {
            let ip = address.ip().to_canonical();
            crate::candidate::canonical_socket_address(*address) != current
                && (quality_replacement || networks.iter().any(|network| network.contains(ip)))
        });
    }
    *dial_cursor = dial_cursor.wrapping_add(1);
    if quality_replacement {
        live.quality.mark_attempt(*target, now);
    }
    if candidates.is_empty() {
        #[cfg(test)]
        crate::service::test_controls::note_recovery_event(
            crate::service::test_controls::RecoveryEvent::EmptyCandidates,
        );
        return Some(RememberedPeerSchedule { target: *target });
    }
    if let Some(record) = bypass_record {
        live.quality.mark_on_link_bypass(*target, record, now);
    }
    #[cfg(test)]
    if candidates
        .iter()
        .any(|(_, address)| networks.iter().any(|network| network.contains(address.ip())))
    {
        crate::service::test_controls::note_recovery_event(crate::service::test_controls::RecoveryEvent::OnLinkDial);
    }
    spawn_dial(endpoint, (device, dials), tasks, live, (*target, candidates), true);
    Some(RememberedPeerSchedule { target: *target })
}

/// Dials `target` over `candidates` in a session task. A dial that claims the
/// round's outbound slot releases it when it completes.
pub(super) fn spawn_dial(
    endpoint: &Endpoint,
    (device, dials): (&Arc<DeviceIdentity>, &mut OutboundDials),
    tasks: &mut SessionTasks,
    live: &LiveSessionState<'_>,
    (target, candidates): (NodeId, Vec<(PeerContact, SocketAddr)>),
    claims_outbound_slot: bool,
) {
    let endpoint = endpoint.clone();
    let snapshot = live.snapshot(device);
    let capped_address = live.quality.capped_address(target);
    dials.start(target, claims_outbound_slot);
    let footing = Footing::now(candidates.iter().map(|(_, address)| address.ip()));
    tasks.spawn(footing, Some((target, claims_outbound_slot)), async move {
        let authenticated = dial_peer(
            &endpoint,
            &SessionAuthentication {
                local_contact: &snapshot.local_contact,
                device: &snapshot.device,
                root_key: &snapshot.root_key,
                revocations: &snapshot.revocations,
                page: &snapshot.page,
                blocks: &snapshot.blocks,
            },
            &candidates,
            capped_address,
        )
        .await;
        let result = completed(
            ConnectionOrigin::Outbound,
            claims_outbound_slot,
            authenticated,
            &snapshot.registered,
            &snapshot.recent_admissions,
        )
        .await;
        SessionTaskResult {
            dialed: Some(target),
            ..result
        }
    });
}
