//! Owner-only, bounded local settings with conservative defaults.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::storage::{self, no_follow_flag, sync_directory, validate_directory, validate_owner_file_metadata};

mod limits;
mod record;
mod written;

use limits::Saved;
pub use limits::{LostLimits, accept_lost_block_list, around_block_list, block_list_is_lost, check_missing_block_list};
pub use written::{FILE_NAME as WRITTEN_FILE_NAME, LimitFile, changed_limit_files, limit_file_warnings};

/// Name of the optional owner-only configuration document.
pub const SETTINGS_FILE_NAME: &str = "settings.toml";
/// Default number of historically signed addresses retried for each peer.
pub const DEFAULT_ADDRESS_HISTORY: usize = 16;
/// Smallest supported address-history budget.
pub const MIN_ADDRESS_HISTORY: usize = 8;
/// Largest supported address-history budget.
pub const MAX_ADDRESS_HISTORY: usize = 64;

const SETTINGS_LOCK_FILE_NAME: &str = "settings.lock";
const SETTINGS_VERSION: u16 = 1;
const MAX_SETTINGS_BYTES: u64 = 4 * 1024;
const TEMPORARY_ATTEMPTS: usize = 8;

/// Validated local runtime preferences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings {
    address_history: usize,
    relay_serving: bool,
    remote_signing: bool,
}

impl Settings {
    /// Returns the number of stale, authenticated addresses available only to
    /// bounded reconnection attempts.
    #[must_use]
    pub const fn address_history(self) -> usize {
        self.address_history
    }

    /// Whether this computer may serve as a relay when the hive root grants it
    /// the role (ADR 0016). Off refuses every relay request, even when granted;
    /// no remote input can change it.
    #[must_use]
    pub const fn relay_serving(self) -> bool {
        self.relay_serving
    }

    /// Whether other members may ask this computer to sign or to create a
    /// signing or SSH key (ADR 0011). Off refuses them all and leaves local use
    /// alone; no remote input can change it.
    #[must_use]
    pub const fn remote_signing(self) -> bool {
        self.remote_signing
    }

    /// Whether the owner turned anything off. The address history is a
    /// preference, not a limit.
    const fn holds_limit(self) -> bool {
        !self.relay_serving || !self.remote_signing
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            address_history: DEFAULT_ADDRESS_HISTORY,
            relay_serving: true,
            remote_signing: true,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SettingsDocument {
    version: u16,
    network: NetworkSettings,
    /// Written only when it differs from the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<RelaySettings>,
    /// Written only when off, like `relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing: Option<SigningSettings>,
    /// Written while any limit is set, blocked members included. Releases that
    /// do not know the section refuse the file, and so cannot run without the
    /// limits they do not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limits: Option<LimitsSection>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LimitsSection {
    /// Whether the list of blocked members must exist.
    blocked_members: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SigningSettings {
    remote: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelaySettings {
    serving: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NetworkSettings {
    address_history: usize,
}

impl From<Saved> for SettingsDocument {
    fn from(Saved { settings, limits }: Saved) -> Self {
        Self {
            version: SETTINGS_VERSION,
            network: NetworkSettings {
                address_history: settings.address_history,
            },
            relay: (!settings.relay_serving).then_some(RelaySettings { serving: false }),
            signing: (!settings.remote_signing).then_some(SigningSettings { remote: false }),
            limits: limits.map(|blocked_members| LimitsSection { blocked_members }),
        }
    }
}

/// A settings validation, concurrency, or persistence failure.
#[derive(Debug, Error)]
pub enum SettingsError {
    /// The requested history budget is outside the fixed safety bounds.
    #[error("address history must be from 8 through 64")]
    InvalidAddressHistory,
    /// Another process currently owns the settings mutation lock.
    #[error("another settings change is in progress; retry the command")]
    Busy,
    /// The protected state directory failed validation.
    #[error("settings state directory failed validation")]
    Storage(#[from] storage::StorageError),
    /// The operating system rejected a settings-file operation.
    #[error("settings filesystem operation failed")]
    Io(#[from] io::Error),
    /// Existing bytes are malformed, oversized, or unsupported.
    #[error("settings file is invalid or corrupt")]
    InvalidFile,
    /// The file is missing although it held limits, or their record is unusable.
    #[error("{0}")]
    Limits(String),
}

/// Loads settings without creating a missing document.
///
/// # Errors
///
/// Rejects missing settings that held limits, unsafe state paths, symlinks, permissive files, malformed TOML,
/// unknown fields, unsupported versions, and out-of-range values.
pub fn load(state_directory: &Path) -> Result<Settings, SettingsError> {
    let directory = validate_directory(state_directory)?;
    Ok(limits::load(&directory)?.map_or_default(|saved| saved.settings))
}

/// Loads the settings for a starting service, and records which limits must be
/// there from now on.
///
/// # Errors
///
/// Fails as [`load_or_explain`] does, and if the record cannot be written.
pub fn load_for_start(state_directory: &Path) -> Result<Settings, String> {
    limits::settle(state_directory).map_err(|error| explain(state_directory, &error))
}

/// Writes each of [`limit_file_warnings`] to standard error for a starting
/// service. Only a notice: a hand-edited settings file is still used as it is.
pub fn warn_of_changed_limit_files(state_directory: &Path) {
    use std::io::Write as _;
    let mut stderr = std::io::stderr();
    for warning in limit_file_warnings(state_directory) {
        let _written = writeln!(stderr, "supgang: warning: {warning}");
    }
}

/// Loads the settings, or says which file is unusable and how to recover. The
/// defaults are looser than what an owner may have saved, so nothing falls
/// back to them.
///
/// # Errors
///
/// Fails as [`load`] does.
pub fn load_or_explain(state_directory: &Path) -> Result<Settings, String> {
    load(state_directory).map_err(|error| explain(state_directory, &error))
}

/// What the owner can do about `error`.
#[must_use]
pub fn explain(state_directory: &Path, error: &SettingsError) -> String {
    if matches!(
        error,
        SettingsError::InvalidAddressHistory | SettingsError::Busy | SettingsError::Limits(_)
    ) {
        return error.to_string();
    }
    format!(
        "{error}: {}. Supgang does not start without it, because it may hold limits you set. Correct the file and \
         its permissions (yours alone, mode 0600). Or move it away to return to the defaults, which let other members \
         ask this computer to sign and to relay; if you had turned either off, turn it off again with \
         `supgang config set` before you start Supgang, adding --forget-lost-limits if it says that the file is \
         missing.",
        state_directory.join(SETTINGS_FILE_NAME).display()
    )
}

/// Atomically changes the retained reconnection-address budget.
///
/// # Errors
///
/// Rejects out-of-range values, unsafe storage, concurrent mutation, malformed
/// existing settings, and persistence failures.
pub fn set_address_history(state_directory: &Path, address_history: usize) -> Result<Settings, SettingsError> {
    update(state_directory, Some(address_history), None, None, LostLimits::Refuse)
}

/// Atomically changes the local relay-serving opt-out (ADR 0016).
///
/// # Errors
///
/// Rejects unsafe storage, concurrent mutation, malformed existing settings,
/// and persistence failures.
pub fn set_relay_serving(state_directory: &Path, serving: bool) -> Result<Settings, SettingsError> {
    update(state_directory, None, Some(serving), None, LostLimits::Refuse)
}

/// Atomically changes whether other members may ask for signatures and keys.
///
/// # Errors
///
/// Rejects unsafe storage, concurrent mutation, malformed existing settings,
/// and persistence failures.
pub fn set_remote_signing(state_directory: &Path, admitted: bool) -> Result<Settings, SettingsError> {
    update(state_directory, None, None, Some(admitted), LostLimits::Refuse)
}

/// Atomically changes any of the bounded settings, keeping the others.
///
/// # Errors
///
/// Rejects out-of-range values, unsafe storage, concurrent mutation, malformed
/// existing settings, missing ones that held limits unless the owner accepts
/// the loss, and persistence failures.
pub fn update(
    state_directory: &Path,
    address_history: Option<usize>,
    relay_serving: Option<bool>,
    remote_signing: Option<bool>,
    lost: LostLimits,
) -> Result<Settings, SettingsError> {
    if let Some(history) = address_history {
        validated_settings(history, true, true)?;
    }
    let (directory, _lock) = SettingsLock::acquire(state_directory)?;
    limits::change(&directory, lost, |existing| {
        validated_settings(
            address_history.unwrap_or(existing.address_history),
            relay_serving.unwrap_or(existing.relay_serving),
            remote_signing.unwrap_or(existing.remote_signing),
        )
    })
}

fn validated_settings(
    address_history: usize,
    relay_serving: bool,
    remote_signing: bool,
) -> Result<Settings, SettingsError> {
    if !(MIN_ADDRESS_HISTORY..=MAX_ADDRESS_HISTORY).contains(&address_history) {
        return Err(SettingsError::InvalidAddressHistory);
    }
    Ok(Settings {
        address_history,
        relay_serving,
        remote_signing,
    })
}

fn load_path(path: &Path) -> Result<Option<Saved>, SettingsError> {
    let mut file = match OpenOptions::new().read(true).custom_flags(no_follow_flag()?).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    validate_owner_file_metadata(&file)?;
    let length = file.metadata()?.len();
    if length == 0 || length > MAX_SETTINGS_BYTES {
        return Err(SettingsError::InvalidFile);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(length).map_err(|_| SettingsError::InvalidFile)?);
    Read::by_ref(&mut file)
        .take(MAX_SETTINGS_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()) != Ok(length) {
        return Err(SettingsError::InvalidFile);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| SettingsError::InvalidFile)?;
    let document: SettingsDocument = toml::from_str(text).map_err(|_| SettingsError::InvalidFile)?;
    if document.version != SETTINGS_VERSION {
        return Err(SettingsError::InvalidFile);
    }
    validated_settings(
        document.network.address_history,
        document.relay.is_none_or(|relay| relay.serving),
        document.signing.is_none_or(|signing| signing.remote),
    )
    .map(|settings| {
        Some(Saved {
            settings,
            limits: document.limits.map(|limits| limits.blocked_members),
        })
    })
    .map_err(|_| SettingsError::InvalidFile)
}

/// The settings as Supgang writes them.
fn encode(saved: Saved) -> Result<String, SettingsError> {
    let text = toml::to_string(&SettingsDocument::from(saved)).map_err(|_| SettingsError::InvalidFile)?;
    if text.is_empty() || u64::try_from(text.len()).map_or(true, |length| length > MAX_SETTINGS_BYTES) {
        return Err(SettingsError::InvalidFile);
    }
    Ok(text)
}

fn replace_path(directory: &Path, path: &Path, text: &str) -> Result<(), SettingsError> {
    let temporary = temporary_path(directory)?;
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(no_follow_flag()?)
            .open(&temporary)?;
        supgang_acl::clear_inherited_acl(&file)?;
        validate_owner_file_metadata(&file)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        sync_directory(directory)?;
        Ok(())
    })();
    if result.is_err() {
        let _cleanup = fs::remove_file(&temporary);
    }
    result
}

fn temporary_path(directory: &Path) -> Result<PathBuf, SettingsError> {
    for _attempt in 0..TEMPORARY_ATTEMPTS {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let candidate = directory.join(format!(".supgang-settings-{}.tmp", hex::encode(random)));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not allocate settings replacement").into())
}

struct SettingsLock {
    file: File,
}

impl SettingsLock {
    fn acquire(state_directory: &Path) -> Result<(PathBuf, Self), SettingsError> {
        let directory = validate_directory(state_directory)?;
        let path = directory.join(SETTINGS_LOCK_FILE_NAME);
        let existed = fs::symlink_metadata(&path).is_ok();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(no_follow_flag()?)
            .open(path)?;
        if !existed {
            supgang_acl::clear_inherited_acl(&file)?;
        }
        validate_owner_file_metadata(&file)?;
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::WOULDBLOCK => return Err(SettingsError::Busy),
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error()).into()),
        }
        if !existed {
            file.sync_all()?;
            sync_directory(&directory)?;
        }
        Ok((directory, Self { file }))
    }
}

impl Drop for SettingsLock {
    fn drop(&mut self) {
        let _result = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::{DEFAULT_ADDRESS_HISTORY, SETTINGS_FILE_NAME, SettingsError, load, set_address_history};
    use crate::state;

    #[test]
    fn missing_settings_use_a_bounded_default_without_creating_a_file() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        let initialized = state::initialize(&state_path)?;
        drop(initialized);
        assert_eq!(load(&state_path)?.address_history(), DEFAULT_ADDRESS_HISTORY);
        assert!(!state_path.join(SETTINGS_FILE_NAME).exists());
        Ok(())
    }

    #[test]
    fn settings_are_owner_only_bounded_and_replaceable() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        let initialized = state::initialize(&state_path)?;
        drop(initialized);
        assert_eq!(set_address_history(&state_path, 32)?.address_history(), 32);
        assert_eq!(load(&state_path)?.address_history(), 32);
        assert_eq!(
            fs::metadata(state_path.join(SETTINGS_FILE_NAME))?.permissions().mode() & 0o777,
            0o600
        );
        assert!(matches!(
            set_address_history(&state_path, 7),
            Err(SettingsError::InvalidAddressHistory)
        ));
        Ok(())
    }

    #[test]
    fn relay_serving_is_on_by_default_and_an_off_switch_keeps_other_settings() -> Result<(), Box<dyn std::error::Error>>
    {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        drop(state::initialize(&state_path)?);
        assert!(load(&state_path)?.relay_serving());
        set_address_history(&state_path, 24)?;
        // The default is not written, so older releases still read the file.
        assert!(!fs::read_to_string(state_path.join(SETTINGS_FILE_NAME))?.contains("relay"));
        let off = super::set_relay_serving(&state_path, false)?;
        assert!(!off.relay_serving());
        assert_eq!(off.address_history(), 24);
        assert!(!load(&state_path)?.relay_serving());
        assert!(super::set_relay_serving(&state_path, true)?.relay_serving());
        assert!(!fs::read_to_string(state_path.join(SETTINGS_FILE_NAME))?.contains("relay"));
        Ok(())
    }

    #[test]
    fn remote_signing_is_on_by_default_and_off_is_kept_beside_other_settings() -> Result<(), Box<dyn std::error::Error>>
    {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        drop(state::initialize(&state_path)?);
        assert!(load(&state_path)?.remote_signing());
        super::set_relay_serving(&state_path, false)?;
        assert!(!super::set_remote_signing(&state_path, false)?.remote_signing());
        let kept = set_address_history(&state_path, 24)?;
        assert!(!kept.remote_signing() && !kept.relay_serving());
        assert_eq!(load(&state_path)?, kept);
        super::set_remote_signing(&state_path, true)?;
        // The default is not written, so older releases still read the file.
        assert!(!fs::read_to_string(state_path.join(SETTINGS_FILE_NAME))?.contains("signing"));
        Ok(())
    }

    #[test]
    fn unknown_permissive_and_symlinked_settings_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let state_path = temporary.path().join("state");
        let initialized = state::initialize(&state_path)?;
        drop(initialized);
        let path = state_path.join(SETTINGS_FILE_NAME);
        fs::write(&path, "version = 1\nunknown = true\n[network]\naddress_history = 16\n")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(load(&state_path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(load(&state_path).is_err());
        fs::remove_file(&path)?;
        let target = temporary.path().join("target");
        fs::write(&target, "version = 1\n[network]\naddress_history = 16\n")?;
        std::os::unix::fs::symlink(&target, &path)?;
        assert!(load(&state_path).is_err());
        fs::remove_file(&path)?;
        let missing_target = temporary.path().join("missing-target");
        std::os::unix::fs::symlink(&missing_target, &path)?;
        assert!(set_address_history(&state_path, 16).is_err());
        assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
        Ok(())
    }
}
