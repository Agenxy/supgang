//! An exposure limited to named members, on production services over the
//! simulated network: who gets in, how a refused member is answered and
//! recorded, and what survives a restart of the target.

use super::{
    relay_path::{RelayedFleet, connection, relayed_fleet, relayed_via},
    sim_harness::{Computer, Error, Fleet, eventually, open_tunnel, request, wait_connected},
    trio::{BYSTANDER, OWNER, PAIRING, PROMPT, SUBJECT, connected_trio, ends, live_echo_port, node, open_settled},
};
use crate::{
    control::{ControlReply, ControlRequest},
    ids::NodeId,
    record::ServiceName,
    simnet::{SiteSpec, V4Access},
    tunnel_log::{self, Direction, Outcome, Scope},
    tunnel_policy::{self, Exposure, OnlyMembers},
};

/// What a caller is told for a service its target does not expose to it.
const SERVICE_REFUSED: &str = "the peer refused the service; check its exposure and runtime version";

/// Exposes `name` on `computer` at `port` for `members` only.
fn limit(computer: &Computer, name: &str, port: u16, members: &[NodeId]) -> Result<(), Error> {
    let mut exposure = Exposure::loopback(ServiceName::new(name)?, port);
    exposure.only = Some(OnlyMembers::new(members.to_vec())?);
    match request(&computer.path, ControlRequest::ExposeAccess { exposure, open: false })? {
        Some(ControlReply::ExposureChanged) => Ok(()),
        other => Err(format!("the limited exposure was refused: {other:?}").into()),
    }
}

/// The answer `computer` gets for `name` once it is connected to `target`,
/// which for a refused member is the answer for a service never exposed.
fn refusal(computer: &Computer, target: NodeId, name: &str) -> Result<String, Error> {
    eventually(PAIRING, || {
        Ok(match open_tunnel(computer, target, name) {
            Ok(_) => Some(Err("the tunnel opened".to_owned())),
            Err(error) if error.to_string() == SERVICE_REFUSED => Some(Ok(error.to_string())),
            Err(_) => None,
        })
    })?
    .ok_or("the caller never reached the target")?
    .map_err(Into::into)
}

/// Whether `computer` gets exactly the not-exposed answer for `name`.
fn refused_as_absent(computer: &Computer, target: NodeId, name: &str) -> Result<bool, Error> {
    Ok(refusal(computer, target, name)? == refusal(computer, target, "absent")?)
}

/// How many inbound tunnels to `service` the target recorded as not exposed
/// for `peer`.
fn not_exposed(target: &Computer, peer: NodeId, service: &str) -> Result<u64, Error> {
    let service = ServiceName::new(service)?;
    Ok(tunnel_log::read(&target.path)?
        .records
        .iter()
        .map(|record| &record.entry)
        .filter(|entry| {
            entry.peer == Some(peer)
                && entry.direction == Some(Direction::Inbound)
                && entry.scope == Some(Scope::Tunnel)
                && entry.outcome == Some(Outcome::NotExposed)
                && entry.service.as_ref() == Some(&service)
        })
        .map(|entry| entry.count.unwrap_or(1))
        .sum())
}

/// Waits until `target` recorded more refusals of `service` for each peer
/// than the count given beside it, with no line its reader counts as damaged.
fn recorded(target: &Computer, peers: &[(NodeId, u64)], service: &str) -> Result<(), Error> {
    eventually(PROMPT * 3, || {
        let damaged = tunnel_log::read(&target.path)?.damaged;
        let all = peers.iter().try_fold(true, |all, (peer, before)| {
            Ok::<_, Error>(all && not_exposed(target, *peer, service)? > *before)
        })?;
        Ok((all && damaged == 0).then_some(()))
    })?
    .ok_or_else(|| format!("refusals missing from {:#?}", tunnel_log::read(&target.path)).into())
}

/// The members the target's own listing names for `service`.
fn listed(target: &Computer, service: &str) -> Result<Option<Vec<NodeId>>, Error> {
    let Some(ControlReply::Exposures { value }) = request(&target.path, ControlRequest::Exposures)? else {
        return Err("no exposure listing".into());
    };
    Ok(value
        .exposures
        .into_iter()
        .find(|exposure| exposure.name.as_str() == service)
        .ok_or("the service is not listed")?
        .only
        .map(|only| only.members().to_vec()))
}

/// Invites a new computer on its own public site through the running owner,
/// starts it, and waits until it and the owner are connected.
fn join_late(fleet: &mut Fleet) -> Result<usize, Error> {
    let site = fleet.network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: std::net::Ipv4Addr::new(203, 0, 113, 60),
        }),
        v6: None,
    })?;
    let host = fleet.network.add_host(Some(site))?;
    let hive = crate::state::open_read_only(&fleet.computer(OWNER)?.path)?
        .identity()
        .hive_id;
    let (late, join_request) = fleet.add_candidate(host)?;
    let bundle = fleet.live_invite(&join_request)?;
    fleet.install(late, &bundle, hive)?;
    fleet.start(late)?;
    let contact = fleet.live_publish(late)?;
    fleet.live_import(OWNER, contact)?;
    wait_connected(fleet, OWNER, late, PAIRING)?.ok_or("the late member never connected")?;
    Ok(late)
}

#[test]
fn only_the_named_member_opens_a_limited_service_before_and_after_a_restart() -> Result<(), Error> {
    let mut fleet = connected_trio(0x0191)?;
    let (owner, subject, bystander) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?, node(&fleet, BYSTANDER)?);
    limit(fleet.computer(OWNER)?, "echo", live_echo_port()?, &[subject])?;
    assert_eq!(listed(fleet.computer(OWNER)?, "echo")?, Some(vec![subject]));

    drop(open_settled(fleet.computer(SUBJECT)?, owner, "echo")?);
    assert!(refused_as_absent(fleet.computer(BYSTANDER)?, owner, "echo")?);
    // A member that joins after the exposure was made is not in its list.
    let late = join_late(&mut fleet)?;
    let joined = node(&fleet, late)?;
    assert!(refused_as_absent(fleet.computer(late)?, owner, "echo")?);
    recorded(fleet.computer(OWNER)?, &[(bystander, 0), (joined, 0)], "echo")?;
    assert_eq!(not_exposed(fleet.computer(OWNER)?, subject, "echo")?, 0);

    // The record is kept across a restart, so the refusals after it must add
    // to what was there. Stopping writes the counts that were not yet due.
    fleet.stop(OWNER)?;
    let at_owner = fleet.computer(OWNER)?;
    let before = [
        (bystander, not_exposed(at_owner, bystander, "echo")?),
        (joined, not_exposed(at_owner, joined, "echo")?),
    ];
    fleet.start(OWNER)?;
    for member in [SUBJECT, BYSTANDER, late] {
        wait_connected(&fleet, member, OWNER, PAIRING)?.ok_or("a member never reconnected")?;
    }
    assert_eq!(listed(fleet.computer(OWNER)?, "echo")?, Some(vec![subject]));
    drop(open_settled(fleet.computer(SUBJECT)?, owner, "echo")?);
    assert!(refused_as_absent(fleet.computer(BYSTANDER)?, owner, "echo")?);
    assert!(refused_as_absent(fleet.computer(late)?, owner, "echo")?);
    recorded(fleet.computer(OWNER)?, &before, "echo")?;
    assert_eq!(not_exposed(fleet.computer(OWNER)?, subject, "echo")?, 0);
    Ok(())
}

#[test]
fn changing_the_list_ends_open_tunnels_and_a_plain_expose_cannot_lift_it() -> Result<(), Error> {
    let fleet = connected_trio(0x0192)?;
    let (at_owner, at_subject, at_bystander) = (
        fleet.computer(OWNER)?,
        fleet.computer(SUBJECT)?,
        fleet.computer(BYSTANDER)?,
    );
    let (owner, subject, bystander) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?, node(&fleet, BYSTANDER)?);
    let port = live_echo_port()?;
    limit(at_owner, "echo", port, &[subject])?;
    let mut open = open_settled(at_subject, owner, "echo")?;

    // Re-exposing without a limit, as an older client or a forgotten
    // `--only` would, is refused and changes nothing.
    let plain = ControlRequest::Expose {
        name: tunnel_policy::encoded_name(&ServiceName::new("echo")?),
        port,
    };
    let refused = request(&at_owner.path, plain)?;
    assert!(
        matches!(&refused, Some(ControlReply::Error { message, .. }) if message == tunnel_policy::LIMIT_KEPT),
        "{refused:?}"
    );
    assert!(super::trio::echoes(&mut open), "a refused change ended a tunnel");
    assert_eq!(listed(at_owner, "echo")?, Some(vec![subject]));

    // A changed list ends the tunnel opened under the old one.
    limit(at_owner, "echo", port, &[subject, bystander])?;
    assert!(ends(&mut open), "a tunnel outlived the list it was admitted under");
    drop(open_settled(at_bystander, owner, "echo")?);

    // Only an explicit opening lifts the limit.
    let mut exposure = Exposure::loopback(ServiceName::new("echo")?, port);
    let reply = request(
        &at_owner.path,
        ControlRequest::ExposeAccess {
            exposure: exposure.clone(),
            open: true,
        },
    )?;
    assert!(matches!(reply, Some(ControlReply::ExposureChanged)), "{reply:?}");
    assert_eq!(listed(at_owner, "echo")?, None);
    // An opening that also names members is malformed.
    exposure.only = Some(OnlyMembers::new(vec![subject])?);
    let reply = request(&at_owner.path, ControlRequest::ExposeAccess { exposure, open: true })?;
    assert!(matches!(reply, Some(ControlReply::Error { .. })), "{reply:?}");
    Ok(())
}

#[test]
fn an_unexposed_limited_service_stays_closed_after_a_restart() -> Result<(), Error> {
    let mut fleet = connected_trio(0x0193)?;
    let (owner, subject) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?);
    limit(fleet.computer(OWNER)?, "echo", live_echo_port()?, &[subject])?;
    drop(open_settled(fleet.computer(SUBJECT)?, owner, "echo")?);
    let remove = ControlRequest::Expose {
        name: tunnel_policy::encoded_name(&ServiceName::new("echo")?),
        port: 0,
    };
    let reply = request(&fleet.computer(OWNER)?.path, remove)?;
    assert!(matches!(reply, Some(ControlReply::ExposureChanged)), "{reply:?}");
    fleet.stop(OWNER)?;
    assert_eq!(tunnel_policy::load(&fleet.computer(OWNER)?.path)?.exposures, Vec::new());
    fleet.start(OWNER)?;
    wait_connected(&fleet, SUBJECT, OWNER, PAIRING)?.ok_or("the member never reconnected")?;
    assert!(refused_as_absent(fleet.computer(SUBJECT)?, owner, "echo")?);
    Ok(())
}

/// A relayed session is checked against the caller's end-to-end identity,
/// never the relay's that carries it.
#[test]
fn a_relayed_caller_is_judged_by_its_own_identity_not_the_relays() -> Result<(), Error> {
    let RelayedFleet {
        fleet,
        nodes: [relay, a, c],
        ..
    } = relayed_fleet(0x0194)?;
    let port = live_echo_port()?;
    let at_c = fleet.computer(2)?;
    // Limited to the relay: A, whose session the relay carries, is refused.
    limit(at_c, "echo", port, &[relay])?;
    assert!(refused_as_absent(fleet.computer(1)?, c, "echo")?);
    recorded(at_c, &[(a, 0)], "echo")?;
    assert_eq!(not_exposed(at_c, relay, "echo")?, 0);
    // Limited to A: A gets in through the same relayed session.
    limit(at_c, "echo", port, &[a])?;
    drop(open_settled(fleet.computer(1)?, c, "echo")?);
    let carried = connection(&fleet, 1, c)?.ok_or("A lost C")?;
    assert!(relayed_via(&carried, relay), "the tunnel did not ride the relay");
    Ok(())
}
