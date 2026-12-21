//! Changing an exposure ends the tunnels admitted under it and nothing else.

use super::{
    sim_harness::{Error, eventually, open_tunnel, request},
    trio::{BYSTANDER, OWNER, PROMPT, SUBJECT, connected_trio, echoes, ends, expose_live_echo, node, open_settled},
};
use crate::{
    control::{ControlReply, ControlRequest},
    record::ServiceName,
    tunnel_policy::{TunnelPolicy, encoded_name},
};

fn unexpose(fleet: &super::sim_harness::Fleet, name: &str) -> Result<(), Error> {
    let name = encoded_name(&ServiceName::new(name)?);
    match request(&fleet.computer(OWNER)?.path, ControlRequest::Expose { name, port: 0 })? {
        Some(ControlReply::ExposureChanged) => Ok(()),
        other => Err(format!("unexpose refused: {other:?}").into()),
    }
}

#[test]
fn removing_an_exposure_ends_only_its_own_tunnels() -> Result<(), Error> {
    let fleet = connected_trio(0x0181)?;
    let owner = node(&fleet, OWNER)?;
    expose_live_echo(fleet.computer(OWNER)?, "gone")?;
    expose_live_echo(fleet.computer(OWNER)?, "kept")?;
    let mut gone = open_settled(fleet.computer(SUBJECT)?, owner, "gone")?;
    let mut kept = open_settled(fleet.computer(SUBJECT)?, owner, "kept")?;
    let mut other = open_settled(fleet.computer(BYSTANDER)?, owner, "kept")?;

    unexpose(&fleet, "gone")?;
    assert!(ends(&mut gone), "a tunnel to the removed exposure outlived its removal");
    assert!(
        echoes(&mut kept),
        "another service's tunnel on the same session was ended"
    );
    // The caller still holds its idle end open; the slot must be free anyway.
    let caller = &fleet.computer(SUBJECT)?.path;
    eventually(PROMPT, || {
        let open = match request(caller, ControlRequest::Exposures)? {
            Some(ControlReply::Exposures { value }) => value.limits.active_tunnels,
            other => return Err(format!("no exposure state: {other:?}").into()),
        };
        Ok((open == Some(1)).then_some(()))
    })?
    .ok_or("an ended tunnel kept its slot on the caller")?;
    assert!(echoes(&mut other), "another member's tunnel was ended");
    let Err(refused) = open_tunnel(fleet.computer(SUBJECT)?, owner, "gone") else {
        return Err("a removed exposure still accepted a tunnel".into());
    };
    assert!(refused.to_string().contains("refused the service"), "{refused}");
    Ok(())
}

#[test]
fn retargeting_an_exposure_moves_new_tunnels_and_ends_old_ones() -> Result<(), Error> {
    let fleet = connected_trio(0x0182)?;
    let owner = node(&fleet, OWNER)?;
    expose_live_echo(fleet.computer(OWNER)?, "moved")?;
    expose_live_echo(fleet.computer(OWNER)?, "kept")?;
    let mut old = open_settled(fleet.computer(SUBJECT)?, owner, "moved")?;
    let mut kept = open_settled(fleet.computer(SUBJECT)?, owner, "kept")?;
    expose_live_echo(fleet.computer(OWNER)?, "moved")?;
    assert!(ends(&mut old), "a tunnel to the old target outlived the change");
    assert!(echoes(&mut kept), "another service's tunnel was ended");
    let mut new = open_tunnel(fleet.computer(SUBJECT)?, owner, "moved")?;
    assert!(echoes(&mut new), "the new target did not answer");
    Ok(())
}

#[tokio::test]
async fn an_exposure_removed_and_restored_at_once_still_ends_its_grant() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    let runtime = super::super::tunnel::TunnelRuntime::new(&path)?;
    let (kept, moved) = (ServiceName::new("kept")?, ServiceName::new("moved")?);
    let set = |name: &ServiceName| {
        crate::tunnel_policy::ExposureChange::Set(crate::tunnel_policy::Exposure::loopback(name.clone(), 22))
    };
    runtime.expose(&path, set(&kept))?;
    runtime.expose(&path, set(&moved))?;
    let (kept_before, moved_before) = (runtime.grant_number(&kept), runtime.grant_number(&moved));
    assert!(kept_before.is_some() && moved_before.is_some());

    runtime.expose(&path, crate::tunnel_policy::ExposureChange::Remove(moved.clone()))?;
    assert_eq!(runtime.grant_number(&moved), None);
    runtime.expose(&path, set(&moved))?;
    assert_ne!(runtime.grant_number(&moved), moved_before);
    // Neither that nor saving the same exposure again touches other grants.
    runtime.expose(&path, set(&kept))?;
    assert_eq!(runtime.grant_number(&kept), kept_before);
    let _policy: TunnelPolicy = crate::tunnel_policy::load(&path)?;
    Ok(())
}

#[tokio::test]
async fn an_exposure_retargeted_between_the_two_reads_never_gets_the_new_grant() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    let runtime = super::super::tunnel::TunnelRuntime::new(&path)?;
    let name = ServiceName::new("moved")?;
    let target = |port| crate::tunnel_policy::Exposure::loopback(name.clone(), port);
    runtime.expose(&path, crate::tunnel_policy::ExposureChange::Set(target(22)))?;
    let (grant, _exposure) = runtime
        .granted(&name, || {
            let before = runtime.policy.borrow().exposure(&name).cloned();
            let change = crate::tunnel_policy::ExposureChange::Set(target(23));
            runtime.expose(&path, change).ok().and(before)
        })
        .ok_or("the exposure was not granted")?;
    // Whichever target was read, the pair is stale and the later check ends it.
    assert_ne!(runtime.grant_number(&name), Some(grant));
    Ok(())
}
