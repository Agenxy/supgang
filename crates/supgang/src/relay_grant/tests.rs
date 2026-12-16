use super::{
    GrantChange, MAX_RELAY_GRANTS, MemberStanding, MergeOutcome, RELAY_GRANT_VERSION, RelayGrant, RelayGrantError,
    RelayGrantList, SignedRelayGrants, decode_signed_relay_grants, encode_signed_relay_grants, issue, merge_decision,
    store,
    wire::{self, Announcement},
};
use crate::{identity::RootIdentity, ids::NodeId};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;

fn grant(node: u8, days: u64) -> RelayGrant {
    RelayGrant {
        node_id: NodeId::from_bytes([node; 32]),
        not_after: NOW + days * DAY,
        max_flows: 8,
        max_bytes_per_second: 2_500_000,
    }
}

const fn member() -> MemberStanding {
    MemberStanding {
        membership_expires_at: Some(NOW + 400 * DAY),
        revoked: false,
    }
}

fn granted(root: &RootIdentity, grants: &[RelayGrant]) -> Result<SignedRelayGrants, RelayGrantError> {
    let mut held = None;
    for grant in grants {
        held = issue(held.as_ref(), root, GrantChange::Grant(*grant), NOW)?.signed;
    }
    held.ok_or(RelayGrantError::InvalidSerial)
}

#[test]
fn signed_grants_round_trip_and_detect_mutation() -> TestResult {
    let root = RootIdentity::generate()?;
    let signed = granted(&root, &[grant(2, 30), grant(1, 30)])?;
    assert_eq!(signed.list.serial, 2);
    assert!(signed.list.grants.is_sorted_by_key(|grant| grant.node_id));
    let decoded = decode_signed_relay_grants(&encode_signed_relay_grants(&signed)?)?;
    decoded.verify(&root.verifying_key())?;
    assert_eq!(decoded, signed);

    let mut widened = decoded;
    if let Some(entry) = widened.list.grants.first_mut() {
        entry.max_flows = 32;
    }
    assert!(matches!(
        widened.verify(&root.verifying_key()),
        Err(RelayGrantError::InvalidSignature)
    ));
    Ok(())
}

#[test]
fn a_list_from_the_wrong_signer_is_refused() -> TestResult {
    let root = RootIdentity::generate()?;
    let impostor = RootIdentity::generate()?;
    let foreign = granted(&impostor, &[grant(1, 30)])?;
    assert!(matches!(
        foreign.verify(&root.verifying_key()),
        Err(RelayGrantError::HiveRootMismatch)
    ));
    assert!(matches!(
        merge_decision(None, &foreign, &root.verifying_key()),
        Err(RelayGrantError::HiveRootMismatch)
    ));

    // The impostor signs a list that claims this hive.
    let mut forged = foreign;
    forged.list.hive_id = root.hive_id();
    let payload = super::encode_list(&forged.list)?;
    forged.signature = impostor.sign_domain(super::RELAY_GRANT_DOMAIN, &payload).to_vec();
    assert!(matches!(
        forged.verify(&root.verifying_key()),
        Err(RelayGrantError::InvalidSignature)
    ));
    let relay = NodeId::from_bytes([1; 32]);
    assert!(
        forged
            .current_grant(&root.verifying_key(), &relay, member(), NOW)
            .is_none()
    );
    Ok(())
}

#[test]
fn a_revoked_grant_is_refused() -> TestResult {
    let root = RootIdentity::generate()?;
    let relay = NodeId::from_bytes([1; 32]);
    let granted_list = granted(&root, &[grant(1, 30), grant(2, 30)])?;
    assert!(
        granted_list
            .current_grant(&root.verifying_key(), &relay, member(), NOW)
            .is_some()
    );
    let revoked = issue(Some(&granted_list), &root, GrantChange::Revoke(relay), NOW + 1)?;
    assert!(revoked.changed);
    let revoked = revoked.signed.ok_or("revocation issued no list")?;
    assert_eq!(revoked.list.serial, granted_list.list.serial + 1);
    assert!(
        revoked
            .current_grant(&root.verifying_key(), &relay, member(), NOW + 1)
            .is_none()
    );
    // The older list granting the relay cannot come back.
    assert_eq!(
        merge_decision(Some(&revoked), &granted_list, &root.verifying_key())?,
        MergeOutcome::Stale
    );
    // Revoking a member with no grant issues nothing.
    let again = issue(Some(&revoked), &root, GrantChange::Revoke(relay), NOW + 2)?;
    assert!(!again.changed);
    assert_eq!(again.signed.as_ref(), Some(&revoked));
    Ok(())
}

#[test]
fn a_grant_is_current_only_for_an_unexpired_unrevoked_member() -> TestResult {
    let root = RootIdentity::generate()?;
    let relay = NodeId::from_bytes([1; 32]);
    let other = NodeId::from_bytes([9; 32]);
    let signed = granted(&root, &[grant(1, 30)])?;
    let key = root.verifying_key();
    assert!(signed.current_grant(&key, &relay, member(), NOW + 30 * DAY).is_some());
    assert!(
        signed
            .current_grant(&key, &relay, member(), NOW + 30 * DAY + 1)
            .is_none()
    );
    assert!(signed.current_grant(&key, &other, member(), NOW).is_none());
    let revoked_device = MemberStanding {
        revoked: true,
        ..member()
    };
    assert!(signed.current_grant(&key, &relay, revoked_device, NOW).is_none());
    let lapsed_member = MemberStanding {
        membership_expires_at: Some(NOW - 1),
        revoked: false,
    };
    assert!(signed.current_grant(&key, &relay, lapsed_member, NOW).is_none());
    let unknown_member = MemberStanding {
        membership_expires_at: None,
        revoked: false,
    };
    assert!(signed.current_grant(&key, &relay, unknown_member, NOW).is_none());
    Ok(())
}

#[test]
fn equivocation_and_rollback_are_refused() -> TestResult {
    let root = RootIdentity::generate()?;
    let key = root.verifying_key();
    let first = granted(&root, &[grant(1, 30)])?;
    let second = issue(Some(&first), &root, GrantChange::Grant(grant(2, 30)), NOW + 10)?
        .signed
        .ok_or("grant issued no list")?;
    assert_eq!(merge_decision(Some(&first), &second, &key)?, MergeOutcome::Replace);
    assert_eq!(merge_decision(Some(&second), &second, &key)?, MergeOutcome::Unchanged);

    let rival = SignedRelayGrants::sign(
        RelayGrantList {
            grants: vec![grant(3, 30)],
            ..second.list
        },
        &root,
    )?;
    assert!(matches!(
        merge_decision(Some(&second), &rival, &key),
        Err(RelayGrantError::Equivocation)
    ));

    let backdated = SignedRelayGrants::sign(
        RelayGrantList {
            serial: second.list.serial + 1,
            issued_at: second.list.issued_at - 1,
            ..second.list.clone()
        },
        &root,
    )?;
    assert!(matches!(
        merge_decision(Some(&second), &backdated, &key),
        Err(RelayGrantError::Rollback)
    ));
    Ok(())
}

#[test]
fn issue_bounds_limits_lifetimes_and_set_size() -> TestResult {
    let root = RootIdentity::generate()?;
    for bad in [
        RelayGrant {
            max_flows: 0,
            ..grant(1, 30)
        },
        RelayGrant {
            max_flows: 33,
            ..grant(1, 30)
        },
        RelayGrant {
            max_bytes_per_second: 1024,
            ..grant(1, 30)
        },
        grant(1, 367),
        RelayGrant {
            not_after: NOW,
            ..grant(1, 30)
        },
    ] {
        assert!(issue(None, &root, GrantChange::Grant(bad), NOW).is_err(), "{bad:?}");
    }
    let full = (0..u8::try_from(MAX_RELAY_GRANTS)?)
        .map(|node| grant(node, 30))
        .collect::<Vec<_>>();
    let held = granted(&root, &full)?;
    assert!(matches!(
        issue(Some(&held), &root, GrantChange::Grant(grant(200, 30)), NOW),
        Err(RelayGrantError::Oversized)
    ));
    // Expired grants are dropped when the next list is issued.
    let short = granted(&root, &[grant(1, 1), grant(2, 30)])?;
    let later = issue(Some(&short), &root, GrantChange::Grant(grant(3, 30)), NOW + 2 * DAY)?
        .signed
        .ok_or("grant issued no list")?;
    assert!(later.list.entry(&NodeId::from_bytes([1; 32])).is_none());
    assert_eq!(later.list.grants.len(), 2);
    Ok(())
}

#[test]
fn decoding_rejects_non_canonical_and_oversized_input() -> TestResult {
    let root = RootIdentity::generate()?;
    let encoded = encode_signed_relay_grants(&granted(&root, &[grant(1, 30)])?)?;
    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_signed_relay_grants(&trailing).is_err());
    assert!(decode_signed_relay_grants(&[]).is_err());
    assert!(decode_signed_relay_grants(&vec![0_u8; 4096]).is_err());
    let unsorted = RelayGrantList {
        version: RELAY_GRANT_VERSION,
        hive_id: root.hive_id(),
        serial: 1,
        issued_at: NOW,
        grants: vec![grant(2, 30), grant(1, 30)],
    };
    assert!(matches!(
        SignedRelayGrants::sign(unsorted, &root),
        Err(RelayGrantError::Unordered)
    ));
    Ok(())
}

#[test]
fn announcements_are_canonical_and_distinct_from_other_datagrams() -> TestResult {
    let root = RootIdentity::generate()?;
    let signed = granted(&root, &[grant(1, 30)])?;
    let announcement = Announcement::for_held(Some(&signed))?;
    assert_eq!(announcement.serial, signed.list.serial);
    let frame = wire::encode_announcement(&announcement)?;
    assert!(frame.len() <= wire::MAX_ANNOUNCE_BYTES);
    assert_eq!(wire::decode_announcement(&frame)?, announcement);
    assert!(crate::release::decode_frame(&frame).is_err());
    assert!(crate::rendezvous::decode(&frame).is_err());

    let empty = Announcement::for_held(None)?;
    assert_eq!(wire::decode_announcement(&wire::encode_announcement(&empty)?)?, empty);
    let inconsistent = wire::encode_announcement(&Announcement {
        serial: 0,
        digest: [1; 32],
    })?;
    assert!(wire::decode_announcement(&inconsistent).is_err());
    let release = crate::release::encode_frame(&crate::release::ReleaseIdentity::local())?;
    assert!(wire::decode_announcement(&release).is_err());
    Ok(())
}

#[test]
fn pull_frames_round_trip_and_reject_trailing_bytes() -> TestResult {
    let root = RootIdentity::generate()?;
    let signed = granted(&root, &[grant(1, 30)])?;
    assert_eq!(wire::decode_request(&wire::encode_request(7)?)?, 7);
    assert_eq!(wire::decode_reply(&wire::encode_reply(Some(&signed))?)?, Some(signed));
    assert_eq!(wire::decode_reply(&wire::encode_reply(None)?)?, None);
    let mut trailing = wire::encode_request(7)?;
    trailing.push(0);
    assert!(wire::decode_request(&trailing).is_err());
    Ok(())
}

#[test]
fn the_held_list_only_moves_forward_on_disk() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let root = RootIdentity::generate()?;
    let key = root.verifying_key();
    assert_eq!(store::load(directory.path(), &key)?, None);
    let first = granted(&root, &[grant(1, 30)])?;
    store::save(directory.path(), &key, &first)?;
    let second = issue(
        Some(&first),
        &root,
        GrantChange::Revoke(NodeId::from_bytes([1; 32])),
        NOW,
    )?
    .signed
    .ok_or("revocation issued no list")?;
    store::save(directory.path(), &key, &second)?;
    assert_eq!(store::load(directory.path(), &key)?, Some(second.clone()));
    assert!(store::save(directory.path(), &key, &first).is_err());
    assert_eq!(store::load(directory.path(), &key)?, Some(second));

    let other = RootIdentity::generate()?;
    assert!(store::load(directory.path(), &other.verifying_key()).is_err());
    Ok(())
}
