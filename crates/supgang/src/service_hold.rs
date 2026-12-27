//! The owner's local note that this computer's service is stopped on purpose.
//!
//! A hold is one computer's own record. It is never signed, sent to a peer,
//! given to the running service, or written to a log; only local status
//! commands read it. It lives in its own file, so that no older release, which
//! opens its state files by name, ever reads it.

use std::{fs, io, path::Path};

use serde::{Deserialize, Serialize};

use crate::{artifact, storage};

/// Name of the hold marker in the state directory.
pub const FILE_NAME: &str = "service-hold.json";
const VERSION: u16 = 1;
/// Longest reason, in characters.
pub const MAX_REASON_CHARS: usize = 200;
/// Largest marker file: a reason of `MAX_REASON_CHARS` four-byte characters,
/// each escaped at worst to twelve bytes, is under this.
const MAX_BYTES: usize = 4 * 1024;

/// A recorded hold.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// Why the owner stopped the service, in their words.
    pub reason: String,
    /// When the hold was recorded, in Unix seconds.
    pub since: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    reason: String,
    since: u64,
}

/// Checks a reason the owner gave: one line of at most `MAX_REASON_CHARS`
/// characters, with no control characters, and not blank.
///
/// # Errors
///
/// Explains what is wrong with the reason.
pub fn validate_reason(reason: &str) -> Result<&str, String> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err("give a reason for the hold, such as --hold \"moving house\"".to_owned());
    }
    if trimmed.chars().count() > MAX_REASON_CHARS {
        return Err(format!("the hold reason is longer than {MAX_REASON_CHARS} characters"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("the hold reason must be one line without control characters".to_owned());
    }
    Ok(trimmed)
}

/// Reads the hold, if there is one.
///
/// # Errors
///
/// Fails for an unsafe directory, and for a marker that is unreadable, not
/// owner-only, oversized, malformed or of another version.
pub fn load(directory: &Path) -> Result<Option<Hold>, String> {
    let unusable = |reason: &str| {
        format!(
            "the service hold marker ({FILE_NAME} in the state directory) {reason}; `supgang service start` removes it"
        )
    };
    let directory = storage::validate_directory(directory).map_err(|_| unusable("is in an unsafe directory"))?;
    let path = directory.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unusable("cannot be examined")),
        Ok(_) => {}
    }
    let bytes = artifact::read(&path, MAX_BYTES)
        .map_err(|error| unusable(&format!("is not a readable, bounded, owner-only file ({error})")))?;
    let document: Document = serde_json::from_slice(&bytes).map_err(|_| unusable("is malformed"))?;
    if document.version != VERSION {
        return Err(unusable("has a version this release does not know"));
    }
    let reason = validate_reason(&document.reason).map_err(|_| unusable("has an unusable reason"))?;
    Ok(Some(Hold {
        reason: reason.to_owned(),
        since: document.since,
    }))
}

/// Records a hold, replacing any earlier one atomically.
///
/// # Errors
///
/// Refuses an unusable reason or directory, and reports write failures.
pub fn save(directory: &Path, reason: &str, since: u64) -> Result<Hold, String> {
    let reason = validate_reason(reason)?;
    let failed = |step: &str| format!("the service hold could not be recorded: {step} failed");
    let directory = storage::validate_directory(directory).map_err(|_| failed("checking the state directory"))?;
    let bytes = serde_json::to_vec(&Document {
        version: VERSION,
        reason: reason.to_owned(),
        since,
    })
    .map_err(|_| failed("encoding"))?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| failed("naming the replacement"))?;
    let temporary = directory.join(format!(".service-hold-{}.tmp", hex::encode(random)));
    let result = artifact::write_new(&temporary, &bytes, MAX_BYTES)
        .map_err(|error| failed(&format!("writing the replacement ({error})")))
        .and_then(|()| fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|_| failed("the replacement")))
        .and_then(|()| storage::sync_directory(&directory).map_err(|_| failed("the directory sync")));
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result.map(|()| Hold {
        reason: reason.to_owned(),
        since,
    })
}

/// Removes the hold; returns whether there was one.
///
/// # Errors
///
/// Reports an unsafe directory or a marker that could not be removed.
pub fn clear(directory: &Path) -> Result<bool, String> {
    let failed = "the service hold marker could not be removed";
    let directory = storage::validate_directory(directory).map_err(|_| failed.to_owned())?;
    match fs::remove_file(directory.join(FILE_NAME)) {
        Ok(()) => {
            storage::sync_directory(&directory).map_err(|_| failed.to_owned())?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(failed.to_owned()),
    }
}

/// The hold's time for people: minutes in UTC.
#[must_use]
pub fn human_time(since: u64) -> String {
    i64::try_from(since)
        .ok()
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map_or_else(
            || format!("Unix time {since}"),
            |time| time.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        )
}

#[cfg(test)]
mod tests;
