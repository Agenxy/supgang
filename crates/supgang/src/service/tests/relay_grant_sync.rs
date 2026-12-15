//! Owner relay grants spread between running services (ADR 0016).
//!
//! The founder holds the hive root and grants the relay role through its
//! control socket. Every member must come to hold the same signed list, and a
//! later revocation must replace it everywhere.

use std::{sync::Arc, time::Duration};

use super::sim_harness::{Error, Fleet, eventually, request, wait_connected};
use crate::{
    control::{ControlReply, ControlRequest},
    relay_grant::{GrantRequest, store},
    simnet::{Network, SiteSpec, V4Access},
};

const PAIRING: Duration = Duration::from_secs(30);
/// A grant reaches a connected member at its next announcement or at once
/// on change; this bounds a few announcement intervals on a loaded host.
const SPREAD: Duration = Duration::from_secs(30);

fn lab() -> SiteSpec {
    SiteSpec {
        v4: Some(V4Access::Public {
            first: std::net::Ipv4Addr::new(203, 0, 113, 10),
        }),
        v6: None,
    }
}

fn held_serial(fleet: &Fleet, index: usize) -> Result<u64, Error> {
    let computer = fleet.computer(index)?;
    let local = crate::state::open_read_only(&computer.path)?;
    Ok(store::load(&computer.path, &local.identity().root_verifying_key)?.map_or(0, |held| held.list.serial))
}

fn relay_change(fleet: &Fleet, change: GrantRequest) -> Result<(u64, bool), Error> {
    match request(&fleet.computer(0)?.path, ControlRequest::Relay(change))? {
        Some(ControlReply::RelayGrants { serial, changed }) => Ok((serial, changed)),
        other => Err(format!("relay change refused: {other:?}").into()),
    }
}

#[test]
fn a_root_grant_and_its_revocation_reach_every_running_member() -> Result<(), Error> {
    let network = Network::new(16);
    let site = network.add_site(lab())?;
    let hosts = [
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
    ];
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    fleet.start_all()?;
    wait_connected(&fleet, 1, 0, PAIRING)?.ok_or("member 1 never connected")?;
    wait_connected(&fleet, 2, 0, PAIRING)?.ok_or("member 2 never connected")?;

    let relay = fleet.computer(1)?.node;
    // A member without the hive root cannot grant.
    let refused = request(
        &fleet.computer(2)?.path,
        ControlRequest::Relay(GrantRequest::Revoke(relay)),
    )?;
    assert!(matches!(refused, Some(ControlReply::Error { .. })), "{refused:?}");

    let (serial, changed) = relay_change(
        &fleet,
        GrantRequest::Grant {
            node_id: relay,
            days: 30,
            max_flows: 8,
            max_mbit: 20,
        },
    )?;
    assert_eq!((serial, changed), (1, true));
    for member in [1, 2] {
        eventually(SPREAD, || Ok((held_serial(&fleet, member)? == 1).then_some(())))?
            .ok_or_else(|| format!("member {member} never received the grant"))?;
    }

    let (serial, changed) = relay_change(&fleet, GrantRequest::Revoke(relay))?;
    assert_eq!((serial, changed), (2, true));
    for member in [1, 2] {
        eventually(SPREAD, || Ok((held_serial(&fleet, member)? == 2).then_some(())))?
            .ok_or_else(|| format!("member {member} never received the revocation"))?;
        let computer = fleet.computer(member)?;
        let local = crate::state::open_read_only(&computer.path)?;
        let held = store::load(&computer.path, &local.identity().root_verifying_key)?.ok_or("no held list")?;
        assert!(
            held.list.entry(&relay).is_none(),
            "member {member} still holds the revoked grant"
        );
    }
    // Repeating the revocation issues nothing new.
    assert_eq!(relay_change(&fleet, GrantRequest::Revoke(relay))?, (2, false));
    Ok(())
}
