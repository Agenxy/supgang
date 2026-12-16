//! Root-signed gang names in authoritative state.

use super::super::{StateError, create_join_request, initialize, install_join_bundle, open, unix_time};
use crate::{
    gang_name::{GangName, GangNameError, GangNameMap, GangNameUpdate, SignedGangNameMap},
    identity::{DeviceIdentity, RootIdentity},
    ids::NodeId,
    invitation::JoinBundle,
    membership::MembershipRoles,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn set(name: &str, node_id: NodeId, replace: bool) -> Result<GangNameUpdate, GangNameError> {
    Ok(GangNameUpdate::Set {
        name: GangName::parse(name)?,
        node_id,
        replace,
    })
}

#[test]
fn gang_names_bind_only_current_members_and_survive_restart_and_compaction() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let path = directory.path().join("state");
    let mut state = initialize(&path)?;
    let now = unix_time()?;
    let member = DeviceIdentity::generate()?;
    let revoked = DeviceIdentity::generate()?;
    state.issue_membership(
        &member.verifying_key(),
        MembershipRoles::DEVICE,
        [1; 32],
        now,
        now + 100,
    )?;
    state.issue_membership(
        &revoked.verifying_key(),
        MembershipRoles::DEVICE,
        [2; 32],
        now,
        now + 100,
    )?;
    state.revoke(revoked.node_id(), now)?;

    let (signed, changed) = state.update_gang_names(&set("NAS", member.node_id(), false)?, now)?;
    assert!(changed);
    let signed = signed.ok_or("no map")?;
    signed.verify(&state.identity().root_verifying_key)?;
    assert_eq!(signed.map.serial, 1);
    assert!(!state.update_gang_names(&set("nas", member.node_id(), false)?, now)?.1);
    assert!(matches!(
        state.update_gang_names(&set("stranger", DeviceIdentity::generate()?.node_id(), false)?, now),
        Err(StateError::GangNameNonMember)
    ));
    assert!(matches!(
        state.update_gang_names(&set("old-mac", revoked.node_id(), false)?, now),
        Err(StateError::RevokedMember)
    ));
    assert!(matches!(
        state.update_gang_names(&set("storage", member.node_id(), false)?, now),
        Err(StateError::GangName(GangNameError::NodeAlreadyNamed))
    ));
    drop(state);

    let mut reopened = open(&path)?;
    assert_eq!(reopened.gang_names(), Some(&signed));
    reopened.compact()?;
    drop(reopened);
    assert_eq!(open(&path)?.gang_names(), Some(&signed));
    Ok(())
}

#[test]
fn members_merge_only_newer_root_signed_maps() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let founder_path = directory.path().join("founder");
    let member_path = directory.path().join("member");
    let mut founder = initialize(&founder_path)?;
    let now = unix_time()?;
    let request = create_join_request(&member_path)?;
    let node = NodeId::from_verifying_key(&request.device_verifying_key);
    let membership = founder.authorize_join_request(&request, node, MembershipRoles::DEVICE, now, now + 86_400)?;
    let bundle = {
        let root = founder.identity().root.as_ref().ok_or("founder holds no root")?;
        JoinBundle::new(root, membership, founder.revocations().clone(), now)?
    };
    let mut member = install_join_bundle(&member_path, &bundle, founder.identity().hive_id)?;
    assert!(member.gang_names().is_none());

    let first = founder
        .update_gang_names(&set("laptop", node, false)?, now)?
        .0
        .ok_or("no map")?;
    let second = founder
        .update_gang_names(&set("work-laptop", node, true)?, now)?
        .0
        .ok_or("no map")?;
    assert!(member.merge_gang_names(second.clone())?);
    assert!(!member.merge_gang_names(second.clone())?);
    // A stale map never replaces a newer one.
    assert!(!member.merge_gang_names(first)?);
    assert_eq!(member.gang_names(), Some(&second));

    // Different content at the same serial is root equivocation.
    let equivocation = {
        let root = founder.identity().root.as_ref().ok_or("founder holds no root")?;
        let map = GangNameMap::next(None, founder.identity().hive_id, &set("other", node, false)?, now)?
            .ok_or("unchanged")?;
        SignedGangNameMap::sign(
            GangNameMap {
                serial: second.map.serial,
                ..map
            },
            root,
        )?
    };
    assert!(matches!(
        member.merge_gang_names(equivocation),
        Err(StateError::GangNameEquivocation)
    ));

    // A map that claims this hive but is signed by another key is refused.
    let impostor = RootIdentity::generate()?;
    let forged = SignedGangNameMap {
        map: GangNameMap {
            serial: second.map.serial + 1,
            ..second.map.clone()
        },
        signature: SignedGangNameMap::sign(
            GangNameMap {
                hive_id: impostor.hive_id(),
                serial: second.map.serial + 1,
                ..second.map.clone()
            },
            &impostor,
        )?
        .signature,
    };
    assert!(matches!(
        member.merge_gang_names(forged),
        Err(StateError::GangName(GangNameError::InvalidSignature))
    ));
    // A member without root authority cannot sign a change itself.
    assert!(matches!(
        member.update_gang_names(&set("mine", node, true)?, now),
        Err(StateError::AdmissionUnavailable)
    ));
    drop(member);
    assert_eq!(open(&member_path)?.gang_names(), Some(&second));
    Ok(())
}
