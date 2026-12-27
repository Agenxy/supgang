//! The relayed attempt after failed retry rounds (ADR 0016).
//!
//! Each retry round first schedules the ordinary direct, mapped, introduced
//! and synchronized attempts. Only when a peer has stayed unreachable for
//! consecutive rounds does a round also try one granted relay, and the
//! direct schedule keeps running while a relayed session is up.

use std::{io::Write as _, sync::Arc};

use quinn::Endpoint;

use super::{
    Footing, LiveSessionState, RememberedPeerSchedule, SessionAuthentication, SessionTasks, completed,
    direct::schedule_direct_peer,
};
use crate::{
    identity::DeviceIdentity,
    ids::NodeId,
    service::{ConnectionOrigin, MAX_PENDING_OUTBOUND_SESSIONS, connection::dial_addresses, unix_time},
};

pub(in crate::service) fn schedule_remembered_peer(
    endpoint: &Endpoint,
    round: (&mut usize, &mut super::OutboundDials),
    device: &Arc<DeviceIdentity>,
    tasks: &mut SessionTasks,
    live: &mut LiveSessionState<'_>,
) -> Option<RememberedPeerSchedule> {
    #[cfg(test)]
    if crate::service::test_controls::dials_held() {
        return None;
    }
    let scheduled = schedule_direct_peer(endpoint, round, device, tasks, live)?;
    if tasks.len() < MAX_PENDING_OUTBOUND_SESSIONS {
        schedule_relayed_peer(scheduled.target, device, tasks, live);
    }
    Some(scheduled)
}

fn schedule_relayed_peer(
    target: NodeId,
    device: &Arc<DeviceIdentity>,
    tasks: &mut SessionTasks,
    live: &LiveSessionState<'_>,
) {
    let Some(path) = live.update.and_then(|update| update.relay.clone()) else {
        return;
    };
    let Ok(now) = unix_time() else {
        return;
    };
    let Some(expected) = live.directory.recovery_authority(&target).cloned() else {
        return;
    };
    let Some((relay, relay_connection)) = path.select_relay(target, live.active, now) else {
        return;
    };
    let snapshot = live.snapshot(device);
    let footing = Footing::now([relay_connection.remote_address().ip()]);
    tasks.spawn(footing, None, async move {
        let authenticated = match path.open_flow(relay, &relay_connection, target).await {
            Ok(address) => {
                let authentication = SessionAuthentication {
                    local_contact: &snapshot.local_contact,
                    device: &snapshot.device,
                    root_key: &snapshot.root_key,
                    revocations: &snapshot.revocations,
                    page: &snapshot.page,
                    blocks: &snapshot.blocks,
                };
                let dialed = dial_addresses(path.endpoint(), &authentication, &expected, &[address]).await;
                if let Some((_, connection)) = &dialed {
                    path.socket().detach_when_closed(connection.clone());
                } else {
                    path.socket().detach(address);
                    let _written = writeln!(
                        std::io::stderr(),
                        "supgang: relayed session to {target} through {relay} failed: relay_session_failed"
                    );
                }
                dialed
            }
            Err(refused) => {
                let _written = writeln!(
                    std::io::stderr(),
                    "supgang: relay {relay} did not open a flow to {target}: {}",
                    refused.code()
                );
                None
            }
        };
        path.attempt_finished(target);
        completed(
            ConnectionOrigin::Outbound,
            false,
            authenticated,
            &snapshot.registered,
            &snapshot.recent_admissions,
        )
        .await
    });
}
