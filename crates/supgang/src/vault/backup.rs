//! The platform backup exclusion for LMS reservation state.

use std::path::Path;

#[cfg(target_os = "macos")]
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

use super::VaultError;
use crate::device_key::custody::{CustodyKind, SealedKey};

/// Whether records under this key must be kept out of backups.
const fn required(kind: CustodyKind) -> Result<bool, VaultError> {
    match kind {
        CustodyKind::SecureEnclave => Ok(true),
        // File custody exists only in tests. Production vault access refuses it.
        CustodyKind::File => Ok(false),
        // LMS roots need owner presence, so none is ever made with these. Nor
        // is there a platform-wide backup exclusion to ask for on Linux.
        CustodyKind::Tpm2 | CustodyKind::SecurityKey => Err(VaultError::PresenceUnavailable),
    }
}

#[cfg(target_os = "macos")]
pub(super) fn exclude(path: &Path, key: &SealedKey) -> Result<(), VaultError> {
    if required(key.kind)? {
        crate::device_key::secure_enclave::exclude_from_backup(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(crate::storage::no_follow_flag()?)
            .open(path)?;
        file.sync_all()?;
        crate::storage::sync_directory(path.parent().ok_or(VaultError::Corrupt)?)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn exclude(_path: &Path, key: &SealedKey) -> Result<(), VaultError> {
    if required(key.kind)? {
        return Err(VaultError::Corrupt);
    }
    Ok(())
}
