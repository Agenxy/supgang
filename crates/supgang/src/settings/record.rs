//! The record, beside the settings, that the owner's limits must be there.

use std::{fs, io, path::Path};

use serde::{Deserialize, Serialize};

use crate::{artifact, storage::sync_directory};

/// Name of the record in protected state. It exists while any limit is set.
pub const FILE_NAME: &str = "owner-limits.json";
const VERSION: u16 = 1;
const MAX_BYTES: usize = 256;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    /// Whether the block list must exist too, beside the settings.
    blocked_members: bool,
}

/// Whether the block list must exist, or `None` if no limit is recorded.
///
/// # Errors
///
/// Says what is wrong with a record that cannot be relied on.
pub(super) fn read(directory: &Path) -> Result<Option<bool>, String> {
    let path = directory.join(FILE_NAME);
    if absent(&path) {
        return Ok(None);
    }
    let bytes = artifact::read(&path, MAX_BYTES)
        .map_err(|error| format!("is not a readable, bounded, owner-only file ({error})"))?;
    let document: Document = serde_json::from_slice(&bytes).map_err(|_| "is malformed".to_owned())?;
    if document.version != VERSION {
        return Err("has a version this release does not know".to_owned());
    }
    Ok(Some(document.blocked_members))
}

/// Replaces the record atomically.
pub(super) fn write(directory: &Path, blocked_members: bool) -> Result<(), String> {
    let failed = |step: &str| format!("{FILE_NAME} could not be saved: {step} failed");
    let bytes = serde_json::to_vec(&Document {
        version: VERSION,
        blocked_members,
    })
    .map_err(|_| failed("encoding"))?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| failed("naming the replacement"))?;
    let temporary = directory.join(format!(".owner-limits-{}.tmp", hex::encode(random)));
    let result = artifact::write_new(&temporary, &bytes, MAX_BYTES)
        .map_err(|error| failed(&format!("writing the replacement ({error})")))
        .and_then(|()| fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|_| failed("the replacement")))
        .and_then(|()| sync_directory(directory).map_err(|_| failed("the directory sync")));
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}

pub(super) fn remove(directory: &Path) -> io::Result<()> {
    match fs::remove_file(directory.join(FILE_NAME)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(()) => sync_directory(directory).map_err(io::Error::other),
    }
}

/// Whether nothing is at `path`. A path that cannot be examined is not absent.
pub(super) fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}
