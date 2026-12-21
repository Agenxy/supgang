//! One owner-only vault writer at a time.

use std::{
    fs, io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use super::{LOCK_FILE_NAME, VaultError};
use crate::storage::{no_follow_flag, validate_directory, validate_owner_file_metadata};

/// Half a second in all: many times what one append takes.
const BRIEF_ATTEMPTS: usize = 50;
const BRIEF_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

pub(super) struct Lock {
    file: fs::File,
}

impl Lock {
    /// The vault's single-writer lock; a second writer is refused, not queued.
    pub(super) fn acquire(state_directory: &Path) -> Result<(PathBuf, Self), VaultError> {
        let directory = validate_directory(state_directory)?;
        let lock = Self::open(&directory, LOCK_FILE_NAME, false)?;
        Ok((directory, lock))
    }

    /// Retries a short while for a lock held only for one bounded append, so a
    /// member's refused request cannot make the owner's own signing fail.
    pub(super) fn open_briefly(directory: &Path, file_name: &str) -> Result<Self, VaultError> {
        for _attempt in 0..BRIEF_ATTEMPTS {
            match Self::open(directory, file_name, false) {
                Err(VaultError::Busy) => std::thread::sleep(BRIEF_PAUSE),
                other => return other,
            }
        }
        Err(VaultError::Busy)
    }

    /// `wait` blocks for the audit lock, which is held only for one append.
    pub(super) fn open(directory: &Path, file_name: &str, wait: bool) -> Result<Self, VaultError> {
        let path = directory.join(file_name);
        let existed = fs::symlink_metadata(&path).is_ok();
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(no_follow_flag()?)
            .open(path)?;
        if !existed {
            supgang_acl::clear_inherited_acl(&file)?;
        }
        validate_owner_file_metadata(&file)?;
        let operation = if wait {
            rustix::fs::FlockOperation::LockExclusive
        } else {
            rustix::fs::FlockOperation::NonBlockingLockExclusive
        };
        match rustix::fs::flock(&file, operation) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::WOULDBLOCK => return Err(VaultError::Busy),
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error()).into()),
        }
        Ok(Self { file })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _result = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}
