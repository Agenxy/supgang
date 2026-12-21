//! Replacing every copy the service can run, while it is stopped.
//!
//! A refresh keeps the release it replaces, so that a failed one can be undone.
//! That is wrong when the earlier releases must not run again. This installs
//! one release as the supervisor's program and the active slot, and removes
//! every other copy and every record that leads to one.
//!
//! The order keeps an interruption safe. A journal comes first. The active
//! record goes next, and without it no supervisor, old or new, starts anything.
//! The new active record comes back only once nothing older is left to run
//! beside it, and the journal goes last. While the journal is there, this
//! release's supervisor and service commands refuse too. Running the
//! replacement again starts over from the journal and finishes it.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ACTIVE_FILE, PENDING_FILE, PREVIOUS_FILE, STAGED_FILE, SlotRecord, effective_version_floor,
    local_candidate::{FALLBACK_DIRECTORY, FALLBACK_RECORD},
    read_record, remove_file, service_identity, validate_record, write_atomic,
};
use crate::{
    VERSION, artifact,
    update::{
        MAX_UPDATE_TARGET_BYTES, SLOTS_DIRECTORY, UpdateError, artifact_like_read, ensure_child, executable,
        remove_work_directory, updates_directory,
    },
};

const JOURNAL_FILE: &str = "replacement.json";
const JOURNAL_SCHEMA: &str = "supgang.replacement/v1";
const JOURNAL_BYTES: usize = 2048;
const WORK_PREFIX: &str = ".verify-";
/// Far more copies or leftovers than Supgang ever keeps.
const MAX_ENTRIES: usize = 256;

/// What an interrupted replacement still needs to know.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: String,
    /// The oldest version that may finish the replacement.
    floor: String,
    /// The release whose signing identity the new one had to match.
    replaced: SlotRecord,
}

/// One copy or record that a replacement removes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReplacedCopy {
    /// `supervisor`, `active`, `previous`, `staged`, `pending`, `fallback`, or
    /// `unlisted` for a copy that no record names.
    pub role: &'static str,
    /// The release version, where a record gives one.
    pub version: Option<String>,
    /// SHA-256 of the copy.
    pub digest: String,
}

/// What a replacement will do, before anything is changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplacementPlan {
    /// Every release copy that stops being usable.
    pub copies: Vec<ReplacedCopy>,
    /// Whether an earlier replacement was interrupted.
    pub unfinished: bool,
}

/// The parts of a replacement between which it can be interrupted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// The new slot is about to be written, which nothing refers to yet.
    Slot,
    Journal,
    Disarm,
    Records,
    Fallback,
    Supervisor,
    Slots,
    Activate,
    Finish,
}

/// Whether a replacement was interrupted and has to be run again.
///
/// # Errors
///
/// Rejects unsafe update state.
pub fn replacement_unfinished(state_directory: &Path) -> Result<bool, UpdateError> {
    match updates_directory(state_directory, false) {
        Ok(updates) => exists(&updates.join(JOURNAL_FILE)),
        Err(UpdateError::Storage(crate::storage::StorageError::Io(error)))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn exists(path: &Path) -> Result<bool, UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read_journal(updates: &Path) -> Result<Option<Journal>, UpdateError> {
    let path = updates.join(JOURNAL_FILE);
    if !exists(&path)? {
        return Ok(None);
    }
    let journal: Journal =
        serde_json::from_slice(&artifact::read(&path, JOURNAL_BYTES)?).map_err(|_| UpdateError::InvalidBundle)?;
    if journal.schema == JOURNAL_SCHEMA {
        Ok(Some(journal))
    } else {
        Err(UpdateError::InvalidBundle)
    }
}

/// Checks that `source` may replace the installed releases, and lists them.
/// Changes nothing. The caller holds the update lock until the replacement is
/// done, so that the list stays true.
///
/// # Errors
///
/// Fails as a refresh does for an older version or another signing identity,
/// and for update state it could not clear.
pub fn plan_replacement_unlocked(state_directory: &Path, source: &Path) -> Result<ReplacementPlan, UpdateError> {
    let updates = updates_directory(state_directory, false)?;
    let journal = read_journal(&updates)?;
    let _authority = authorize(&updates, journal.as_ref(), source)?;
    let installing = hex::encode(Sha256::digest(read_source(source)?));
    let mut copies: Vec<ReplacedCopy> = Vec::new();
    for (role, name) in [
        ("active", ACTIVE_FILE),
        ("previous", PREVIOUS_FILE),
        ("staged", STAGED_FILE),
        ("pending", PENDING_FILE),
        ("fallback", FALLBACK_RECORD),
    ] {
        let mut record = read_record(&updates.join(name))?;
        if role == "active" && record.is_none() {
            record = journal.as_ref().map(|journal| journal.replaced.clone());
        }
        if let Some(record) = record {
            copies.push(ReplacedCopy {
                role,
                version: Some(record.version),
                digest: record.digest,
            });
        }
    }
    for store in [SLOTS_DIRECTORY, FALLBACK_DIRECTORY] {
        for (digest, _) in stored(&updates, store)? {
            if digest != installing && copies.iter().all(|copy| copy.digest != digest) {
                copies.push(ReplacedCopy {
                    role: "unlisted",
                    version: None,
                    digest,
                });
            }
        }
    }
    let _leftovers = work_directories(&updates)?;
    Ok(ReplacementPlan {
        copies,
        unfinished: journal.is_some(),
    })
}

/// The release that `source` has to match, after the checks a refresh makes.
/// The second value says whether the owner's identity change is used.
fn authorize(updates: &Path, journal: Option<&Journal>, source: &Path) -> Result<(SlotRecord, bool), UpdateError> {
    let replaced = match read_record(&updates.join(ACTIVE_FILE))? {
        Some(active) => active,
        None => journal.ok_or(UpdateError::InvalidBundle)?.replaced.clone(),
    };
    validate_record(updates, &replaced)?;
    let transition = executable::validate_service_identity(&replaced.executable, source)?;
    let version = |text: &str| Version::parse(text).map_err(|_| UpdateError::InvalidTargetName);
    let installing = version(VERSION)?;
    let mut floor = effective_version_floor(updates)?.max(version(&replaced.version)?);
    if let Some(journal) = journal {
        floor = floor.max(version(&journal.floor)?);
    }
    if installing < floor {
        return Err(UpdateError::Rollback);
    }
    Ok((replaced, transition))
}

/// Makes `source` the only release the service can run, and returns its
/// digest. `install_supervisor` puts the same program where the manager starts
/// it and returns the path. `reached` hears of each step before it is taken.
///
/// The service must be stopped, and the caller holds the state and update
/// locks.
///
/// # Errors
///
/// Fails as [`plan_replacement_unlocked`] does before anything has changed.
/// After that, a failure leaves a state that starts nothing older beside
/// something newer, and running it again finishes the replacement.
pub fn replace_unlocked<E: From<UpdateError>>(
    state_directory: &Path,
    source: &Path,
    install_supervisor: impl FnOnce() -> Result<PathBuf, E>,
    mut reached: impl FnMut(Step) -> Result<(), E>,
) -> Result<String, E> {
    let updates = updates_directory(state_directory, false)?;
    let journal = read_journal(&updates)?;
    let (replaced, transition) = authorize(&updates, journal.as_ref(), source)?;
    let bytes = read_source(source)?;
    let digest = hex::encode(Sha256::digest(&bytes));

    reached(Step::Slot)?;
    let active = write_slot(&updates, source, &bytes, &digest)?;
    if transition {
        service_identity::record_transition_audit(&updates, &replaced, source, &digest)?;
    }
    reached(Step::Journal)?;
    write_journal(&updates, replaced)?;
    reached(Step::Disarm)?;
    remove_file(&updates.join(ACTIVE_FILE))?;
    reached(Step::Records)?;
    for name in [PENDING_FILE, STAGED_FILE, PREVIOUS_FILE] {
        remove_file(&updates.join(name))?;
    }
    reached(Step::Fallback)?;
    remove_file(&updates.join(FALLBACK_RECORD))?;
    clear_store(&updates, FALLBACK_DIRECTORY, &[])?;
    reached(Step::Supervisor)?;
    let supervisor = install_supervisor()?;
    require_digest(&supervisor, &digest)?;
    reached(Step::Activate)?;
    write_atomic(
        &updates,
        ACTIVE_FILE,
        &serde_json::to_vec(&active).map_err(|_| UpdateError::InvalidBundle)?,
        0o600,
    )?;
    // The replaced slot goes only now: until the new active record is there,
    // it is what an interrupted replacement checks the next program against.
    reached(Step::Slots)?;
    clear_store(&updates, SLOTS_DIRECTORY, &[&digest])?;
    for work in work_directories(&updates)? {
        remove_work_directory(&work)?;
    }
    reached(Step::Finish)?;
    only_copy(&updates, &digest)?;
    remove_file(&updates.join(JOURNAL_FILE))?;
    Ok(digest)
}

/// Reads the program to install, which need not have an installed copy's mode.
fn read_source(source: &Path) -> Result<Vec<u8>, UpdateError> {
    use std::io::Read as _;
    let mut file = fs::OpenOptions::new().read(true).open(source)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_UPDATE_TARGET_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_UPDATE_TARGET_BYTES) {
        return Err(UpdateError::Capacity);
    }
    executable::validate(&bytes)?;
    Ok(bytes)
}

fn write_slot(updates: &Path, source: &Path, bytes: &[u8], digest: &str) -> Result<SlotRecord, UpdateError> {
    let slot = ensure_child(&ensure_child(updates, SLOTS_DIRECTORY)?, digest)?;
    let target = slot.join("supgang");
    // A cut-off write leaves a partial program, and a cut-off download a
    // temporary file. Neither is running, because the service is stopped.
    for entry in bounded_entries(&slot)? {
        if entry != target || require_digest(&target, digest).is_err() {
            fs::remove_file(entry)?;
        }
    }
    if !exists(&target)? {
        crate::update::write_new_file(&target, bytes, 0o700)?;
    }
    executable::validate_staged(&target, &Sha256::digest(bytes))?;
    executable::validate_compatible_identity(source, &target)?;
    Ok(SlotRecord {
        schema: "supgang.update-slot/v1".to_owned(),
        version: VERSION.to_owned(),
        digest: digest.to_owned(),
        executable: target,
    })
}

fn write_journal(updates: &Path, replaced: SlotRecord) -> Result<(), UpdateError> {
    let journal = Journal {
        schema: JOURNAL_SCHEMA.to_owned(),
        floor: VERSION.to_owned(),
        replaced,
    };
    super::write_atomic_bounded(
        updates,
        JOURNAL_FILE,
        &serde_json::to_vec(&journal).map_err(|_| UpdateError::InvalidBundle)?,
        0o600,
        JOURNAL_BYTES,
    )
}

fn require_digest(program: &Path, digest: &str) -> Result<(), UpdateError> {
    let bytes = artifact_like_read(program, MAX_UPDATE_TARGET_BYTES, 0o700)?;
    if hex::encode(Sha256::digest(bytes)) == digest {
        Ok(())
    } else {
        Err(UpdateError::InvalidExecutable)
    }
}

/// The digest of an installed program.
///
/// # Errors
///
/// Rejects a missing or unsafe program.
pub fn program_digest(program: &Path) -> Result<String, UpdateError> {
    Ok(hex::encode(Sha256::digest(artifact_like_read(
        program,
        MAX_UPDATE_TARGET_BYTES,
        0o700,
    )?)))
}

fn bounded_entries(directory: &Path) -> Result<Vec<PathBuf>, UpdateError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory)? {
        if entries.len() == MAX_ENTRIES {
            return Err(UpdateError::Capacity);
        }
        entries.push(entry?.path());
    }
    Ok(entries)
}

/// The copies in one content-addressed store, by digest.
fn stored(updates: &Path, store: &str) -> Result<Vec<(String, PathBuf)>, UpdateError> {
    let directory = updates.join(store);
    if !exists(&directory)? {
        return Ok(Vec::new());
    }
    crate::storage::validate_trusted_owner_directory(&directory)?;
    bounded_entries(&directory)?
        .into_iter()
        .map(|path| {
            let digest = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| {
                    name.len() == 64
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
                .ok_or(UpdateError::InvalidBundle)?
                .to_owned();
            crate::storage::validate_trusted_owner_directory(&path)?;
            Ok((digest, path))
        })
        .collect()
}

fn clear_store(updates: &Path, store: &str, keep: &[&str]) -> Result<(), UpdateError> {
    let copies = stored(updates, store)?;
    if copies.is_empty() {
        return Ok(());
    }
    for (digest, path) in copies {
        if !keep.contains(&digest.as_str()) {
            fs::remove_dir_all(path)?;
        }
    }
    File::open(updates.join(store))?.sync_all()?;
    Ok(())
}

/// Unpacked bundles that a cut-off verification left behind.
fn work_directories(updates: &Path) -> Result<Vec<PathBuf>, UpdateError> {
    Ok(bounded_entries(updates)?
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(WORK_PREFIX))
        })
        .collect())
}

/// Requires that one release is left, and that no record leads to another.
fn only_copy(updates: &Path, digest: &str) -> Result<(), UpdateError> {
    let mut slots = stored(updates, SLOTS_DIRECTORY)?.into_iter();
    let alone = slots.next().is_some_and(|(only, slot)| {
        only == digest && bounded_entries(&slot).is_ok_and(|files| files == [slot.join("supgang")])
    }) && slots.next().is_none()
        && stored(updates, FALLBACK_DIRECTORY)?.is_empty();
    for name in [PREVIOUS_FILE, STAGED_FILE, PENDING_FILE, FALLBACK_RECORD] {
        if exists(&updates.join(name))? {
            return Err(UpdateError::InvalidBundle);
        }
    }
    if alone { Ok(()) } else { Err(UpdateError::InvalidBundle) }
}
