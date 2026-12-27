use std::{fs, os::unix::fs::PermissionsExt};

#[cfg(not(target_os = "macos"))]
use std::io::Write;

#[cfg(target_os = "macos")]
use std::process::Command;

use sha2::{Digest, Sha256};

use super::{
    ACTIVE_FILE, PENDING_FILE, PREVIOUS_FILE, STAGED_FILE, SlotRecord, commit_pending, discard_pending,
    effective_version_floor, persist_staged, preflight_local_install_unlocked, preflight_local_refresh_unlocked,
    read_pending, read_record, write_atomic,
};
use crate::{
    VERSION,
    update::{StagedUpdate, UpdateError, activate_staged, cancel_activation, initialize_installed},
};

fn initialized_state() -> Result<(tempfile::TempDir, std::path::PathBuf), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state = temporary.path().join("state");
    drop(crate::state::initialize(&state)?);
    let executable = temporary.path().join("supgang");
    fs::copy(super::super::tests::fixture_executable()?, &executable)?;
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
    sign_lifecycle_fixture(&executable, 0)?;
    let _installed = initialize_installed(&state, &executable)?;
    Ok((temporary, state))
}

fn candidate(state: &std::path::Path, version: &str, marker: u8) -> Result<StagedUpdate, Box<dyn std::error::Error>> {
    let updates = crate::update::updates_directory(state, false)?;
    let slots = crate::update::ensure_child(&updates, crate::update::SLOTS_DIRECTORY)?;
    let unsigned = state.join(format!(".lifecycle-candidate-{marker}"));
    let bytes = fs::read(super::super::tests::fixture_executable()?)?;
    crate::update::write_new_file(&unsigned, &bytes, 0o700)?;
    sign_lifecycle_fixture(&unsigned, marker)?;
    let signed_bytes = fs::read(&unsigned)?;
    let digest = hex::encode(Sha256::digest(&signed_bytes));
    let slot = crate::update::ensure_child(&slots, &digest)?;
    let executable = slot.join("supgang");
    crate::update::write_new_file(&executable, &signed_bytes, 0o700)?;
    fs::remove_file(unsigned)?;
    Ok(StagedUpdate {
        version: version.to_owned(),
        digest,
        executable,
    })
}

#[cfg(target_os = "macos")]
fn sign_lifecycle_fixture(path: &std::path::Path, marker: u8) -> Result<(), Box<dyn std::error::Error>> {
    let entitlements = path.with_extension(format!("entitlements-{marker}.plist"));
    fs::write(
        &entitlements,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>org.agenxy.supgang.test-marker</key><integer>{marker}</integer></dict></plist>\n"
        ),
    )?;
    let output = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--identifier",
            "org.agenxy.supgang.lifecycle-test",
            "--requirements",
            "=designated => identifier \"org.agenxy.supgang.lifecycle-test\"",
            "--entitlements",
        ])
        .arg(&entitlements)
        .args(["--timestamp=none"])
        .arg(path)
        .output()?;
    fs::remove_file(entitlements)?;
    if output.status.success() {
        Ok(())
    } else {
        Err("codesign did not prepare the lifecycle fixture".into())
    }
}

#[cfg(not(target_os = "macos"))]
fn sign_lifecycle_fixture(path: &std::path::Path, marker: u8) -> Result<(), Box<dyn std::error::Error>> {
    fs::OpenOptions::new().append(true).open(path)?.write_all(&[marker])?;
    Ok(())
}

#[test]
fn finishing_one_pending_slot_never_deletes_a_different_staged_slot() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let first = candidate(&state, "9998.0.0", 1)?;
    let second = candidate(&state, "9999.0.0", 2)?;
    persist_staged(&updates, &first)?;
    let pending_first = activate_staged(&state)?;
    persist_staged(&updates, &second)?;

    commit_pending(&state, &SlotRecord::from(&pending_first))?;
    assert_eq!(
        read_record(&updates.join(STAGED_FILE))?.map(|record| record.digest),
        Some(second.digest.clone())
    );

    let pending_second = activate_staged(&state)?;
    persist_staged(&updates, &first)?;
    assert_eq!(pending_second.digest, second.digest);
    discard_pending(&state)?;
    assert_eq!(
        read_record(&updates.join(STAGED_FILE))?.map(|record| record.digest),
        Some(first.digest)
    );
    Ok(())
}

#[test]
fn recovered_commit_is_idempotent_and_preserves_the_real_previous_slot() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let old_active = read_record(&updates.join(ACTIVE_FILE))?.ok_or("missing active slot")?;
    let staged = candidate(&state, "9998.0.0", 3)?;
    persist_staged(&updates, &staged)?;
    let pending = SlotRecord::from(&activate_staged(&state)?);
    commit_pending(&state, &pending)?;
    let previous = read_record(&updates.join(PREVIOUS_FILE))?.ok_or("missing previous slot")?;
    assert_eq!(previous.digest, old_active.digest);

    write_atomic(&updates, PENDING_FILE, &serde_json::to_vec(&pending)?, 0o600)?;
    commit_pending(&state, &pending)?;
    let recovered_previous = read_record(&updates.join(PREVIOUS_FILE))?.ok_or("missing recovered previous slot")?;
    assert_eq!(recovered_previous.digest, previous.digest);
    Ok(())
}

#[test]
fn a_discarded_candidate_does_not_leave_a_permanent_semantic_floor() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let baseline = effective_version_floor(&updates)?;
    let staged = candidate(&state, "9999.0.0", 4)?;
    persist_staged(&updates, &staged)?;
    assert!(effective_version_floor(&updates)? > baseline);
    fs::remove_file(updates.join(STAGED_FILE))?;
    assert_eq!(effective_version_floor(&updates)?, baseline);
    Ok(())
}

#[test]
fn local_reinstall_clears_same_version_staged_and_pending_slots() -> Result<(), Box<dyn std::error::Error>> {
    let (temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let obsolete_candidate = candidate(&state, VERSION, 5)?;
    let obsolete_record = SlotRecord::from(&obsolete_candidate);
    persist_staged(&updates, &obsolete_candidate)?;
    write_atomic(&updates, PENDING_FILE, &serde_json::to_vec(&obsolete_record)?, 0o600)?;

    let replacement = temporary.path().join("replacement-supgang");
    fs::copy(super::super::tests::fixture_executable()?, &replacement)?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700))?;
    sign_lifecycle_fixture(&replacement, 6)?;
    let installed = initialize_installed(&state, &replacement)?;

    assert!(!updates.join(STAGED_FILE).exists());
    assert!(!updates.join(PENDING_FILE).exists());
    let active = read_record(&updates.join(ACTIVE_FILE))?.ok_or("missing active slot")?;
    assert_eq!(active.executable, installed);
    assert_eq!(active.version, VERSION);
    assert_eq!(crate::update::status(&state)?.staged_version, None);
    Ok(())
}

#[test]
fn stale_pending_slot_is_rejected_before_supervisor_handoff() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let obsolete_record = SlotRecord::from(&candidate(&state, VERSION, 7)?);
    write_atomic(&updates, PENDING_FILE, &serde_json::to_vec(&obsolete_record)?, 0o600)?;

    assert!(matches!(read_pending(&state), Err(UpdateError::Rollback)));
    Ok(())
}

#[test]
fn cancelling_activation_preserves_the_verified_staged_release() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let staged = candidate(&state, "9999.0.0", 8)?;
    persist_staged(&updates, &staged)?;
    let _pending = activate_staged(&state)?;

    cancel_activation(&state)?;

    assert!(!updates.join(PENDING_FILE).exists());
    assert_eq!(
        read_record(&updates.join(STAGED_FILE))?.map(|record| record.digest),
        Some(staged.digest)
    );
    Ok(())
}

#[test]
fn local_refresh_preflight_rejects_a_newer_durable_version_floor() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let newer = candidate(&state, "9999.0.0", 9)?;
    persist_staged(&updates, &newer)?;

    assert!(matches!(
        preflight_local_refresh_unlocked(&state),
        Err(UpdateError::Rollback)
    ));
    assert!(matches!(
        preflight_local_install_unlocked(&state),
        Err(UpdateError::Rollback)
    ));
    Ok(())
}

#[test]
fn same_bytes_at_a_higher_version_advance_the_active_record() -> Result<(), Box<dyn std::error::Error>> {
    let (_temporary, state) = initialized_state()?;
    let updates = crate::update::updates_directory(&state, false)?;
    let active = read_record(&updates.join(ACTIVE_FILE))?.ok_or("missing active slot")?;
    let promoted = SlotRecord {
        version: "9999.0.0".to_owned(),
        ..active
    };
    write_atomic(&updates, PENDING_FILE, &serde_json::to_vec(&promoted)?, 0o600)?;

    let validated = read_pending(&state)?.ok_or("missing pending slot")?;
    commit_pending(&state, &validated)?;

    let committed = read_record(&updates.join(ACTIVE_FILE))?.ok_or("missing active slot")?;
    assert_eq!(committed.version, "9999.0.0");
    assert_eq!(committed.digest, promoted.digest);
    assert!(!updates.join(PENDING_FILE).exists());
    Ok(())
}
