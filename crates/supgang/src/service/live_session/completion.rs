//! Finishes bounded session and replacement tasks and credits authenticated
//! inbound sources.

use std::collections::BTreeMap;

use super::{Finishing, LiveSessionState, OutboundDials, PendingReplacement, ReplacementResult, SessionTasks};
use crate::service::{
    ConnectionOrigin, ServiceError, active::SessionAuthorization, admission::InboundAdmission, unix_time,
};
use crate::{ids::NodeId, network::InterfaceNetwork};

pub(in crate::service) fn finish_ready_sessions(
    tasks: &mut SessionTasks,
    inbound_admission: &mut InboundAdmission,
    dials: &mut OutboundDials,
    live: &mut LiveSessionState<'_>,
) -> Result<(), ServiceError> {
    while let Some(joined) = tasks.try_join_next() {
        let (footing, completed) = joined?;
        dials.finish(completed.dialed, completed.claimed_outbound_slot);
        if let Some((exchange, connection)) = completed.authenticated {
            let inbound = completed.origin == ConnectionOrigin::Inbound;
            let source = connection.remote_address();
            let peer = exchange.peer;
            let expires_at = exchange.authorization_expires_at;
            // A candidate whose peer left in the middle of its proof would
            // otherwise refuse this one until the proof times out.
            if let Some(silent) = completed.silent_proof
                && live
                    .replacements
                    .get(&peer)
                    .is_some_and(|pending| pending.connection.stable_id() == silent)
                && let Some(pending) = live.replacements.remove(&peer)
            {
                pending.connection.close(2_u8.into(), b"replacement went silent");
            }
            live.finish_authenticated(
                connection,
                exchange,
                (completed.origin, footing),
                completed.superseded,
                completed.registered_old,
            )?;
            if inbound
                && !crate::relay_flow::socket::is_flow_address(source)
                && !live.local_state.revocations().contains(&peer)
                && SessionAuthorization::new(expires_at, unix_time()?).is_some()
            {
                inbound_admission.note_authenticated(source, tokio::time::Instant::now());
            }
        }
    }
    Ok(())
}

pub(in crate::service) fn finish_ready_replacements(live: &mut LiveSessionState<'_>) -> Result<(), ServiceError> {
    while let Some(joined) = live.replacement_tasks.try_join_next() {
        let (_, result) = joined?;
        let peer = result.exchange.peer;
        let id = result.connection.stable_id();
        let current = live
            .replacements
            .get(&peer)
            .is_some_and(|slot| slot.connection.stable_id() == id && slot.old_id == result.old_id);
        if !current {
            result.connection.close(2_u8.into(), b"replacement no longer current");
            continue;
        }
        live.replacements.remove(&peer);
        let current = live.active.get(&peer).map(|active| active.stable_id());
        if let Some(deferred) = result.deferred
            && (current.is_none() || current == Some(result.old_id))
        {
            #[cfg(test)]
            crate::service::test_controls::note_recovery_event(
                crate::service::test_controls::RecoveryEvent::ProofSucceeded,
            );
            // The old route can die while both peers prove the candidate.
            // In that case admit the proved connection as a new session;
            // there is no surviving old tunnel to drain.
            live.admit_authenticated(result.connection, result.exchange, result.origin, current, deferred)?;
        } else {
            #[cfg(test)]
            crate::service::test_controls::note_recovery_event(
                crate::service::test_controls::RecoveryEvent::ProofFailed,
            );
            result.connection.close(2_u8.into(), b"replacement proof failed");
            live.quality.backoff(peer, tokio::time::Instant::now());
        }
    }
    Ok(())
}

pub(in crate::service) async fn cancel_pending_replacements(
    replacements: &mut BTreeMap<NodeId, PendingReplacement>,
    tasks: &mut Finishing<ReplacementResult>,
    reason: &'static [u8],
) {
    tasks.shutdown().await;
    for pending in replacements.values() {
        pending.connection.close(2_u8.into(), reason);
    }
    replacements.clear();
}

/// Ends the replacements that began on a network this computer has left.
///
/// Ending one that already runs on `networks` would leave the peer, which may
/// have switched to it, without a session this end still holds. A proof whose
/// connection closes here ends as no longer current.
pub(in crate::service) fn cancel_departed_replacements(
    replacements: &mut BTreeMap<NodeId, PendingReplacement>,
    networks: &[InterfaceNetwork],
) {
    replacements.retain(|_, pending| {
        let holds = pending.footing.holds(networks);
        if !holds {
            pending.connection.close(2_u8.into(), b"network route changed");
        }
        holds
    });
}
