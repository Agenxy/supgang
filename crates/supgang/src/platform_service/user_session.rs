//! The account's own systemd instance, which runs the service on Linux.
//!
//! systemd starts that instance at login and ends it at the last logout,
//! unless the account lingers. Nothing here changes any of it.

use std::{
    ffi::OsStr,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
use super::ServiceError;

const RUNTIME_DIRECTORIES: &str = "/run/user";
#[cfg(target_os = "linux")]
const LINGERING: &str = "/var/lib/systemd/linger";

/// The account's runtime directory when the environment does not name it, as
/// under cron, `sudo -u` or `su`, or names another account's.
fn missing_runtime_directory(given: Option<&OsStr>, directories: &Path, uid: u32) -> Option<PathBuf> {
    let own = |path: &Path| fs::symlink_metadata(path).is_ok_and(|entry| entry.is_dir() && entry.uid() == uid);
    if given.is_some_and(|given| own(Path::new(given))) {
        return None;
    }
    Some(directories.join(uid.to_string())).filter(|path| own(path))
}

/// Lets a `systemctl --user` child find the account's systemd instance.
#[cfg(target_os = "linux")]
pub(super) fn prepare(command: &mut std::process::Command) {
    let given = std::env::var_os("XDG_RUNTIME_DIR");
    let uid = rustix::process::getuid().as_raw();
    if let Some(directory) = missing_runtime_directory(given.as_deref(), Path::new(RUNTIME_DIRECTORIES), uid) {
        command
            .env("XDG_RUNTIME_DIR", directory)
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
}

/// Requires a running systemd instance for this account.
#[cfg(target_os = "linux")]
pub(super) fn require_manager() -> Result<(), ServiceError> {
    // sd_booted(3): this directory exists only where systemd is the init.
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(ServiceError::NoSystemd);
    }
    let given = std::env::var_os("XDG_RUNTIME_DIR");
    let uid = rustix::process::getuid().as_raw();
    let directory = missing_runtime_directory(given.as_deref(), Path::new(RUNTIME_DIRECTORIES), uid)
        .or_else(|| given.map(PathBuf::from));
    if directory.is_some_and(|directory| directory.join("systemd/private").exists()) {
        return Ok(());
    }
    Err(ServiceError::NoUserManager(
        account().unwrap_or_else(|| uid.to_string()),
    ))
}

/// This account's login name.
#[cfg(target_os = "linux")]
pub(super) fn account() -> Option<String> {
    nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|user| user.name)
}

/// Whether this account lingers, read where systemd keeps it: `loginctl` can
/// answer only while the account is logged in or lingers.
#[cfg(target_os = "linux")]
pub(super) fn lingering() -> Option<bool> {
    lingers(Path::new(LINGERING), &account()?)
}

fn lingers(directory: &Path, account: &str) -> Option<bool> {
    directory.join(account).try_exists().ok()
}

#[cfg(test)]
mod tests {
    use super::{RUNTIME_DIRECTORIES, lingers, missing_runtime_directory};
    use std::{ffi::OsStr, fs, path::Path};

    #[test]
    fn a_shell_without_a_login_session_still_finds_the_accounts_own_instance() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(RUNTIME_DIRECTORIES, "/run/user");
        let uid = rustix::process::getuid().as_raw();
        let run = crate::storage::test_tempdir()?;
        assert_eq!(missing_runtime_directory(None, run.path(), uid), None, "not logged in");
        let own = run.path().join(uid.to_string());
        fs::create_dir(&own)?;
        assert_eq!(missing_runtime_directory(None, run.path(), uid), Some(own.clone()));
        assert_eq!(
            missing_runtime_directory(Some(OsStr::new("")), run.path(), uid),
            Some(own.clone())
        );
        // `su` keeps the caller's variable: here a directory that root owns.
        assert_eq!(
            missing_runtime_directory(Some(OsStr::new("/")), run.path(), uid),
            Some(own.clone())
        );
        assert_eq!(missing_runtime_directory(Some(own.as_os_str()), run.path(), uid), None);
        assert_eq!(
            missing_runtime_directory(None, run.path(), uid + 1),
            None,
            "another account"
        );
        Ok(())
    }

    #[test]
    fn lingering_is_read_without_a_session() -> Result<(), Box<dyn std::error::Error>> {
        let directory = crate::storage::test_tempdir()?;
        assert_eq!(lingers(directory.path(), "ana"), Some(false));
        fs::write(directory.path().join("ana"), b"")?;
        assert_eq!(lingers(directory.path(), "ana"), Some(true));
        assert_eq!(
            lingers(Path::new("/nonexistent"), "ana"),
            Some(false),
            "never turned on here"
        );
        Ok(())
    }
}
