use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{MAX_UPDATE_TARGET_BYTES, StagedUpdate, UpdateError, artifact_like_read, ensure_child, updates_directory};
use crate::{VERSION, artifact};

const STAGED_FILE: &str = "staged.json";
const PENDING_FILE: &str = "pending.json";
const ACTIVE_FILE: &str = "active.json";
const PREVIOUS_FILE: &str = "previous.json";
const RECORD_BYTES: usize = 1024;
const MAX_SLOT_ENTRIES_PER_PASS: usize = 16;

mod filesystem;
mod local_candidate;
mod replacement;
mod service_identity;
use filesystem::remove_file;
pub(super) use filesystem::{write_atomic, write_atomic_bounded};
pub use local_candidate::{
    RefreshOutcome, active_digest, last_refresh_outcome, record_refresh_outcome, revert_local_candidate_unlocked,
    revert_target, stage_local_candidate_unlocked,
};
#[cfg(test)]
pub use replacement::Step;
pub use replacement::{
    ReplacedCopy, ReplacementPlan, plan_replacement_unlocked, program_digest, replace_unlocked, replacement_unfinished,
};
#[cfg(test)]
use service_identity::{preflight_local_install_unlocked, preflight_local_refresh_unlocked};
pub use service_identity::{preflight_service_install_unlocked, preflight_service_refresh_unlocked};

/// Non-secret local update readiness and activation state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UpdateStatus {
    /// Whether a TUF root has been explicitly pinned on this computer.
    pub trusted: bool,
    /// Running or initially installed release version.
    pub active_version: String,
    /// Newer verified release waiting for activation, if any.
    pub staged_version: Option<String>,
    /// Whether a verified release will be tried on the next supervisor handoff.
    pub activation_pending: bool,
    /// Root-authorized peer deliveries retained across reconnects and restarts.
    pub queued_peer_deliveries: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct SlotRecord {
    pub(super) schema: String,
    pub(super) version: String,
    pub(super) digest: String,
    pub(super) executable: PathBuf,
}

impl From<&StagedUpdate> for SlotRecord {
    fn from(value: &StagedUpdate) -> Self {
        Self {
            schema: "supgang.update-slot/v1".to_owned(),
            version: value.version.clone(),
            digest: value.digest.clone(),
            executable: value.executable.clone(),
        }
    }
}

pub(super) fn persist_staged(updates: &Path, staged: &StagedUpdate) -> Result<(), UpdateError> {
    Version::parse(&staged.version).map_err(|_| UpdateError::InvalidTargetName)?;
    let bytes = serde_json::to_vec(&SlotRecord::from(staged)).map_err(|_| UpdateError::InvalidBundle)?;
    write_atomic(updates, STAGED_FILE, &bytes, 0o600)
}

/// Marks the latest verified release for a supervisor handoff.
///
/// The stable supervisor revalidates and health-checks it before promotion.
/// # Errors
/// Rejects unsafe state, an invalid staged slot, or concurrent update work.
pub fn activate_staged(state_directory: &Path) -> Result<StagedUpdate, UpdateError> {
    let _lock = super::lock::UpdateLock::acquire(state_directory)?;
    activate_staged_unlocked(state_directory)
}

/// Disarms a pending activation while preserving the verified staged release.
///
/// # Errors
/// Rejects unsafe state or concurrent update work.
pub fn cancel_activation(state_directory: &Path) -> Result<(), UpdateError> {
    let _lock = super::lock::UpdateLock::acquire(state_directory)?;
    let updates = updates_directory(state_directory, false)?;
    remove_file(&updates.join(PENDING_FILE))?;
    prune_slots(&updates)
}

pub(super) fn activate_staged_unlocked(state_directory: &Path) -> Result<StagedUpdate, UpdateError> {
    require_no_replacement(state_directory)?;
    let updates = updates_directory(state_directory, false)?;
    let record = read_record(&updates.join(STAGED_FILE))?.ok_or(UpdateError::InvalidBundle)?;
    validate_record(&updates, &record)?;
    validate_against_active(&updates, &record)?;
    let bytes = serde_json::to_vec(&record).map_err(|_| UpdateError::InvalidBundle)?;
    super::supervisor::reset_attempts(&updates)?;
    write_atomic(&updates, PENDING_FILE, &bytes, 0o600)?;
    Ok(StagedUpdate {
        version: record.version,
        digest: record.digest,
        executable: record.executable,
    })
}

/// Reports local trust, active slot, and pending activation without networking.
///
/// # Errors
/// Rejects unsafe or malformed protected update state.
pub fn status(state_directory: &Path) -> Result<UpdateStatus, UpdateError> {
    require_no_replacement(state_directory)?;
    let updates = match updates_directory(state_directory, false) {
        Ok(value) => value,
        Err(UpdateError::Storage(crate::storage::StorageError::Io(error)))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(UpdateStatus {
                trusted: false,
                active_version: VERSION.to_owned(),
                staged_version: None,
                activation_pending: false,
                queued_peer_deliveries: 0,
            });
        }
        Err(error) => return Err(error),
    };
    let active = read_record(&updates.join(ACTIVE_FILE))?;
    let staged = read_record(&updates.join(STAGED_FILE))?;
    let pending = read_validated_pending(&updates)?;
    if let Some(record) = active.as_ref() {
        validate_record(&updates, record)?;
    }
    if let Some(record) = staged.as_ref() {
        validate_record(&updates, record)?;
        validate_against_active(&updates, record)?;
    }
    Ok(UpdateStatus {
        trusted: super::trusted_root_valid(&updates)?,
        active_version: active.map_or_else(|| VERSION.to_owned(), |value| value.version),
        staged_version: staged.map(|value| value.version),
        activation_pending: pending.is_some(),
        queued_peer_deliveries: super::delivery_queue::queued_delivery_count(&updates)?,
    })
}

pub fn activation_pending(state_directory: &Path) -> Result<bool, UpdateError> {
    let updates = updates_directory(state_directory, false)?;
    read_validated_pending(&updates).map(|record| record.is_some())
}

/// Installs the current binary as the supervisor's first known-good slot.
///
/// # Errors
/// Rejects unsafe state or bytes, capacity failures, and concurrent work.
pub fn initialize_installed(state_directory: &Path, executable: &Path) -> Result<PathBuf, UpdateError> {
    let _lock = super::lock::UpdateLock::acquire(state_directory)?;
    initialize_installed_unlocked(state_directory, executable)
}

pub fn initialize_installed_unlocked(state_directory: &Path, executable: &Path) -> Result<PathBuf, UpdateError> {
    initialize_installed_with_policy(state_directory, executable, false)
}

pub fn initialize_service_installed_unlocked(
    state_directory: &Path,
    executable: &Path,
) -> Result<PathBuf, UpdateError> {
    initialize_installed_with_policy(state_directory, executable, true)
}

fn initialize_installed_with_policy(
    state_directory: &Path,
    executable: &Path,
    service_command: bool,
) -> Result<PathBuf, UpdateError> {
    require_no_replacement(state_directory)?;
    let updates = updates_directory(state_directory, true)?;
    let installed_version = Version::parse(VERSION).map_err(|_| UpdateError::InvalidTargetName)?;
    let existing = read_record(&updates.join(ACTIVE_FILE))?;
    let mut transition = false;
    if let Some(active) = existing.as_ref() {
        validate_record(&updates, active)?;
        if service_command {
            transition = super::executable::validate_service_identity(&active.executable, executable)?;
        } else {
            super::executable::validate_compatible_identity(&active.executable, executable)?;
        }
        let active_version = Version::parse(&active.version).map_err(|_| UpdateError::InvalidTargetName)?;
        if installed_version < active_version {
            return Err(UpdateError::Rollback);
        }
    }
    if installed_version < effective_version_floor(&updates)? {
        return Err(UpdateError::Rollback);
    }
    let bytes = artifact_like_read(executable, MAX_UPDATE_TARGET_BYTES, 0o700)?;
    super::executable::validate(&bytes)?;
    super::executable::validate_staged(executable, &Sha256::digest(&bytes))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let unchanged = if let Some(active) = existing.as_ref()
        && active.version == VERSION
        && active.digest == digest
    {
        Some(active.executable.clone())
    } else {
        None
    };
    let target = if let Some(target) = unchanged {
        target
    } else {
        let slots = ensure_child(&updates, super::SLOTS_DIRECTORY)?;
        let slot = ensure_child(&slots, &digest)?;
        let target = slot.join("supgang");
        match fs::symlink_metadata(&target) {
            Ok(_) => {
                super::executable::validate_staged(&target, &Sha256::digest(&bytes))?;
                super::executable::validate_compatible_identity(executable, &target)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                super::write_new_file(&target, &bytes, 0o700)?;
                super::executable::validate_staged(&target, &Sha256::digest(&bytes))?;
                super::executable::validate_compatible_identity(executable, &target)?;
            }
            Err(error) => return Err(error.into()),
        }
        target
    };
    if transition {
        service_identity::record_transition_audit(
            &updates,
            existing.as_ref().ok_or(UpdateError::InvalidBundle)?,
            executable,
            &digest,
        )?;
    }
    remove_file(&updates.join(STAGED_FILE))?;
    remove_file(&updates.join(PENDING_FILE))?;
    if existing
        .as_ref()
        .is_some_and(|active| active.version == VERSION && active.digest == digest)
    {
        prune_slots(&updates)?;
        return Ok(target);
    }
    let record = SlotRecord {
        schema: "supgang.update-slot/v1".to_owned(),
        version: VERSION.to_owned(),
        digest,
        executable: target.clone(),
    };
    if let Some(active) = existing {
        if transition {
            // An ad hoc slot cannot be selected as a fallback after the
            // owner-certificate identity becomes active.
            remove_file(&updates.join(PREVIOUS_FILE))?;
        } else {
            write_atomic(
                &updates,
                PREVIOUS_FILE,
                &serde_json::to_vec(&active).map_err(|_| UpdateError::InvalidBundle)?,
                0o600,
            )?;
        }
    }
    write_atomic(
        &updates,
        ACTIVE_FILE,
        &serde_json::to_vec(&record).map_err(|_| UpdateError::InvalidBundle)?,
        0o600,
    )?;
    prune_slots(&updates)?;
    Ok(target)
}

pub(super) fn read_pending(state_directory: &Path) -> Result<Option<SlotRecord>, UpdateError> {
    let updates = updates_directory(state_directory, false)?;
    read_validated_pending(&updates)
}

fn read_validated_pending(updates: &Path) -> Result<Option<SlotRecord>, UpdateError> {
    let record = read_record(&updates.join(PENDING_FILE))?;
    if let Some(value) = record.as_ref() {
        validate_record(updates, value)?;
        validate_against_active(updates, value)?;
    }
    Ok(record)
}

/// Refuses to start or change releases halfway through a replacement.
fn require_no_replacement(state_directory: &Path) -> Result<(), UpdateError> {
    if replacement_unfinished(state_directory)? {
        Err(UpdateError::ReplacementUnfinished)
    } else {
        Ok(())
    }
}

/// The program of the active slot.
///
/// # Errors
///
/// Rejects unsafe or missing update state, and an unfinished replacement.
pub fn active_program(state_directory: &Path) -> Result<PathBuf, UpdateError> {
    read_active(state_directory).map(|record| record.executable)
}

pub(super) fn read_active(state_directory: &Path) -> Result<SlotRecord, UpdateError> {
    require_no_replacement(state_directory)?;
    let updates = updates_directory(state_directory, false)?;
    let record = read_record(&updates.join(ACTIVE_FILE))?.ok_or(UpdateError::InvalidBundle)?;
    validate_record(&updates, &record)?;
    Ok(record)
}

pub(super) fn commit_pending(state_directory: &Path, record: &SlotRecord) -> Result<(), UpdateError> {
    let updates = updates_directory(state_directory, false)?;
    validate_record(&updates, record)?;
    validate_against_active(&updates, record)?;
    let active = read_record(&updates.join(ACTIVE_FILE))?;
    if active
        .as_ref()
        .is_some_and(|active| active.digest != record.digest || active.version != record.version)
        && let Some(active) = active
    {
        write_atomic(
            &updates,
            PREVIOUS_FILE,
            &serde_json::to_vec(&active).map_err(|_| UpdateError::InvalidBundle)?,
            0o600,
        )?;
    }
    if read_record(&updates.join(ACTIVE_FILE))?
        .as_ref()
        .is_none_or(|active| active.digest != record.digest || active.version != record.version)
    {
        write_atomic(
            &updates,
            ACTIVE_FILE,
            &serde_json::to_vec(record).map_err(|_| UpdateError::InvalidBundle)?,
            0o600,
        )?;
    }
    remove_file(&updates.join(PENDING_FILE))?;
    remove_staged_if_matching(&updates, &record.digest)?;
    prune_slots(&updates)
}

pub(super) fn discard_pending(state_directory: &Path) -> Result<(), UpdateError> {
    let updates = updates_directory(state_directory, false)?;
    let pending = read_record(&updates.join(PENDING_FILE))?;
    remove_file(&updates.join(PENDING_FILE))?;
    if let Some(pending) = pending {
        remove_staged_if_matching(&updates, &pending.digest)?;
    }
    prune_slots(&updates)
}

fn remove_staged_if_matching(updates: &Path, digest: &str) -> Result<(), UpdateError> {
    if read_record(&updates.join(STAGED_FILE))?
        .as_ref()
        .is_some_and(|staged| staged.digest == digest)
    {
        remove_file(&updates.join(STAGED_FILE))?;
    }
    Ok(())
}

fn validate_record(updates: &Path, record: &SlotRecord) -> Result<(), UpdateError> {
    if record.schema != "supgang.update-slot/v1"
        || Version::parse(&record.version).is_err()
        || record.digest.len() != 64
    {
        return Err(UpdateError::InvalidBundle);
    }
    let digest = hex::decode(&record.digest).map_err(|_| UpdateError::InvalidBundle)?;
    let expected = updates
        .join(super::SLOTS_DIRECTORY)
        .join(&record.digest)
        .join("supgang");
    if record.executable != expected {
        return Err(UpdateError::InvalidBundle);
    }
    super::executable::validate_staged(&record.executable, &digest)
}

fn validate_against_active(updates: &Path, record: &SlotRecord) -> Result<(), UpdateError> {
    let active = read_record(&updates.join(ACTIVE_FILE))?.ok_or(UpdateError::InvalidBundle)?;
    validate_record(updates, &active)?;
    let active_version = Version::parse(&active.version).map_err(|_| UpdateError::Rollback)?;
    let candidate_version = Version::parse(&record.version).map_err(|_| UpdateError::Rollback)?;
    let same_release = record.version == active.version && record.digest == active.digest;
    if !same_release && candidate_version <= active_version {
        return Err(UpdateError::Rollback);
    }
    super::executable::validate_compatible_identity(&active.executable, &record.executable)
}

pub(super) fn effective_version_floor(updates: &Path) -> Result<Version, UpdateError> {
    let mut floor = Version::parse(VERSION).map_err(|_| UpdateError::InvalidTargetName)?;
    for name in [ACTIVE_FILE, PREVIOUS_FILE, STAGED_FILE, PENDING_FILE] {
        if let Some(record) = read_record(&updates.join(name))? {
            validate_record(updates, &record)?;
            let version = Version::parse(&record.version).map_err(|_| UpdateError::Rollback)?;
            floor = floor.max(version);
        }
    }
    Ok(floor)
}

fn read_record(path: &Path) -> Result<Option<SlotRecord>, UpdateError> {
    let bytes = match fs::symlink_metadata(path) {
        Ok(_) => artifact::read(path, RECORD_BYTES)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let record = serde_json::from_slice(&bytes).map_err(|_| UpdateError::InvalidBundle)?;
    if serde_json::to_vec(&record).map_err(|_| UpdateError::InvalidBundle)? != bytes {
        return Err(UpdateError::InvalidBundle);
    }
    Ok(Some(record))
}

pub(super) fn prune_slots(updates: &Path) -> Result<(), UpdateError> {
    let slots = ensure_child(updates, super::SLOTS_DIRECTORY)?;
    let mut keep = BTreeSet::new();
    for name in [ACTIVE_FILE, PREVIOUS_FILE, STAGED_FILE, PENDING_FILE] {
        if let Some(record) = read_record(&updates.join(name))? {
            validate_record(updates, &record)?;
            keep.insert(record.digest);
        }
    }
    let mut inspected = 0_usize;
    for entry in fs::read_dir(&slots)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| UpdateError::InvalidBundle)?;
        if name.len() != 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(UpdateError::InvalidBundle);
        }
        crate::storage::validate_trusted_owner_directory(&entry.path())?;
        if !keep.contains(&name) {
            fs::remove_dir_all(entry.path())?;
        }
        inspected = inspected.checked_add(1).ok_or(UpdateError::Capacity)?;
        if inspected > MAX_SLOT_ENTRIES_PER_PASS {
            return Err(UpdateError::Capacity);
        }
    }
    File::open(slots)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests;
