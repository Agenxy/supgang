use std::path::Path;

use super::*;
use crate::vault::agent_audit::{create_activated, create_reserved, limit_activated, limit_reserved, reserve_nonce};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MEMBER: NodeId = NodeId::from_bytes([1; 32]);
const KEY: [u8; 32] = [3; 32];

/// Appends valid records until only `leaving` bytes of the last segment are
/// free. Works on an audit that is still in an earlier segment.
pub(in crate::vault) fn fill(directory: &Path, leaving: usize) -> Result<(), VaultError> {
    fill_to(directory, MAX_SEGMENTS - 1, leaving)
}

/// Like [`fill`], for the segment number `target`.
fn fill_to(directory: &Path, target: usize, leaving: usize) -> Result<(), VaultError> {
    let state = scan(directory)?;
    let mut position = Position::of(&state);
    let (mut sequence, mut previous, mut at) = (state.sequence, state.hash, state.last_at);
    while position.segment <= target {
        let path = directory.join(segment_name(position.segment));
        let mut bytes = if position.bytes == 0 {
            Vec::new()
        } else {
            fs::read(&path)?
        };
        let end = MAX_SEGMENT_BYTES - if position.segment == target { leaving } else { 0 };
        while bytes.len() < end {
            sequence += 1;
            let shortest = record_bytes(sequence, Action::Sign, "a", Some("a"), false)?;
            let left = end - bytes.len();
            // The last four records take up what does not divide evenly.
            let more = if left / shortest > 4 {
                0
            } else {
                (left % shortest).div_ceil((left / shortest).max(1))
            };
            let name = "a".repeat(1 + more.min(63));
            let context = "a".repeat(1 + more.saturating_sub(63));
            let record = Record::new(
                sequence,
                previous,
                Event {
                    requester: MEMBER,
                    action: Action::Sign,
                    purpose: &name,
                    context: Some(&context),
                    digest: &[4; 32],
                    public_key: Some(&KEY),
                },
            )?;
            previous = record.compute_hash()?;
            at = record.at;
            bytes.extend(record.encode()?);
        }
        assert_eq!(bytes.len(), end);
        if position.bytes > 0 {
            fs::remove_file(&path)?;
        }
        artifact::write_new(&path, &bytes, MAX_SEGMENT_BYTES).map_err(|_| VaultError::AgentAudit)?;
        position = Position {
            segment: position.segment + 1,
            bytes: 0,
        };
    }
    assert!((1_000..9_000).contains(&sequence), "{sequence}");
    write_head(directory, sequence, previous, at)
}

/// Like [`fill`], leaving the last segment unused.
pub(in crate::vault) fn fill_to_second_last(directory: &Path, leaving: usize) -> Result<(), VaultError> {
    fill_to(directory, MAX_SEGMENTS - 2, leaving)
}

/// What one operation writes.
#[derive(Clone, Copy)]
pub(in crate::vault) enum Written {
    Limit,
    Migration,
    Signature,
}

/// The sizes of its two records in an audit that [`fill`] filled, where every
/// sequence number has four digits.
pub(in crate::vault) fn bytes_for(written: Written, purpose: &str, context: &str) -> Result<[usize; 2], VaultError> {
    let size = |action, context, nonce| record_bytes(9_999, action, purpose, context, nonce);
    Ok(match written {
        Written::Limit => [
            size(Action::LimitReserved, None, false)?,
            size(Action::LimitActivated, None, false)?,
        ],
        Written::Migration => [
            size(Action::CreateReserved, None, true)?,
            size(Action::CreateActivated, None, false)?,
        ],
        Written::Signature => [
            size(Action::NonceReserved, Some(context), true)?,
            size(Action::Sign, Some(context), false)?,
        ],
    })
}

fn active_key(directory: &Path, purpose: &str) -> Result<(), VaultError> {
    create_reserved(directory, MEMBER, purpose, b"every member", &KEY, false, None)
}

fn request(nonce: u8, context: &str) -> crate::agent_sign_protocol::SignRequest {
    crate::agent_sign_protocol::SignRequest {
        nonce: [nonce; 32],
        purpose: "build".to_owned(),
        context: context.to_owned(),
        digest: [4; 32],
        expires_at: unix_now() + 60,
    }
}

#[test]
fn a_record_that_does_not_fit_leaves_the_end_of_its_segment_unused() {
    let near_the_end = Position {
        segment: MAX_SEGMENTS - 2,
        bytes: MAX_SEGMENT_BYTES - 10,
    };
    let same = near_the_end.after(10, MAX_SEGMENTS).map(|to| (to.segment, to.bytes));
    assert_eq!(same, Some((MAX_SEGMENTS - 2, MAX_SEGMENT_BYTES)));
    let next = near_the_end.after(11, MAX_SEGMENTS).map(|to| (to.segment, to.bytes));
    assert_eq!(next, Some((MAX_SEGMENTS - 1, 11)));
    let whole = MAX_SEGMENT_BYTES - 11;
    assert!(near_the_end.after_all([11, whole]).is_some());
    // The ten bytes left behind do not count.
    assert!(near_the_end.after_all([11, whole, 1]).is_none());
}

#[test]
fn an_unfinished_change_keeps_its_room_from_every_other_record() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let path = directory.path();
    active_key(path, "build")?;
    active_key(path, "other")?;
    limit_reserved(path, MEMBER, "build", b"fewer", &KEY)?;
    // Room for the activation and all but one byte of a signature's record.
    let nonce = record_bytes(9_999, Action::NonceReserved, "other", Some("build.stage"), true)?;
    let activation = record_bytes(9_999, Action::LimitActivated, "build", None, false)?;
    fill(path, activation + nonce - 1)?;
    let mut other = request(1, "build.stage");
    other.purpose = "other".to_owned();
    let before = scan(path)?.sequence;
    assert!(before > 999 && before < 9_998, "{before}");
    assert!(matches!(
        reserve_nonce(path, MEMBER, &other, &KEY),
        Err(VaultError::AgentAuditFull)
    ));
    assert!(matches!(
        limit_reserved(path, MEMBER, "other", b"fewer", &KEY),
        Err(VaultError::AgentAuditFull)
    ));
    assert_eq!(scan(path)?.sequence, before);
    limit_activated(path, MEMBER, "build", b"fewer", &KEY)?;
    reserve_nonce(path, MEMBER, &other, &KEY)
        .err()
        .ok_or("no room is left")?;
    Ok(())
}

#[test]
fn a_reservation_is_refused_unless_its_activation_fits_too() -> TestResult {
    for missing in [1, 0] {
        let directory = crate::storage::test_tempdir()?;
        let path = directory.path();
        active_key(path, "build")?;
        let reserved = record_bytes(9_998, Action::CreateReserved, "new", None, true)?;
        let activated = record_bytes(9_999, Action::CreateActivated, "new", None, false)?.max(record_bytes(
            9_999,
            Action::LimitActivated,
            "new",
            None,
            false,
        )?);
        fill(path, reserved + activated - missing)?;
        let nonce = Some(([9; 32], unix_now() + 60));
        let result = create_reserved(path, MEMBER, "new", b"policy", &KEY, true, nonce);
        if missing == 1 {
            assert!(matches!(result, Err(VaultError::AgentAuditFull)));
        } else {
            result?;
            create_activated(path, MEMBER, "new", b"policy", &KEY)?;
        }
    }
    Ok(())
}

#[test]
fn refusals_cannot_take_room_that_a_change_was_promised() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let path = directory.path();
    active_key(path, "build")?;
    // Refusals may still write here, so the check and the change can have
    // them in between. Four whole segments are left all the same.
    fill_to(path, MAX_SEGMENTS - SEGMENTS_KEPT_FROM_DENIALS - 1, 2_000)?;
    require_room(path, "build", &KEY, Change::Limit, &["build.stage".to_owned()])?;
    for nonce in 0..10 {
        let refused = super::super::denied(path, MEMBER, &request(nonce, "build.stage"), Some(&KEY), true);
        assert!(matches!(refused, Ok(()) | Err(VaultError::AgentAuditFull)));
    }
    limit_reserved(path, MEMBER, "build", b"fewer", &KEY)?;
    limit_activated(path, MEMBER, "build", b"fewer", &KEY)?;
    reserve_nonce(path, MEMBER, &request(100, "build.stage"), &KEY)?;
    Ok(())
}
