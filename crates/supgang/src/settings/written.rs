//! What Supgang last wrote to each limit file, to notice an older copy put
//! back (ADR 0018).
//!
//! The record holds the SHA-256 of each limit file as Supgang wrote it. A file
//! that differs gets a warning, never a refusal: the owner may edit the
//! settings by hand. It exists only while the owner-limits record does.
//!
//! A write first lets the record accept the file as it is and as it will be,
//! then replaces the file, then accepts only the new one. A crash at any step
//! leaves a file that the record accepts.

use std::{fs, io, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{SETTINGS_FILE_NAME, load_path, record};
use crate::{artifact, member_block, storage::sync_directory};

/// Name of the record in protected state.
pub const FILE_NAME: &str = "owner-limits-written.json";
const VERSION: u16 = 1;
const MAX_BYTES: usize = 512;
/// The file as it was and as it will be, while it is replaced.
const MAX_ACCEPTED: usize = 2;

/// A file that holds limits the owner set.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LimitFile {
    /// `settings.toml`.
    Settings,
    /// `blocked-members.json`.
    BlockedMembers,
}

impl LimitFile {
    /// The file's name in the state directory.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Settings => SETTINGS_FILE_NAME,
            Self::BlockedMembers => member_block::FILE_NAME,
        }
    }

    /// What the owner should know and do about a file that differs.
    #[must_use]
    pub const fn warning(self) -> &'static str {
        match self {
            Self::Settings => {
                "settings.toml is not what Supgang last wrote to it. If you edited it yourself, check it with \
                 `supgang config`; any `supgang config set` then records it as it is. If you did not, an older copy \
                 may have been put back: check that remote signing and relay serving are as you want them"
            }
            Self::BlockedMembers => {
                "blocked-members.json is not what Supgang last wrote to it, so an older copy may have been put back. \
                 Check `supgang blocked` and block anyone who is missing; the next change to the list records it as \
                 it is"
            }
        }
    }

    const fn accepted(self, document: &mut Document) -> &mut Vec<String> {
        match self {
            Self::Settings => &mut document.settings,
            Self::BlockedMembers => &mut document.blocked_members,
        }
    }
}

const FILES: [LimitFile; 2] = [LimitFile::Settings, LimitFile::BlockedMembers];

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    settings: Vec<String>,
    blocked_members: Vec<String>,
}

/// The SHA-256 of bytes as the record keeps it.
pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The digest of a limit file as it is, or `None` if it is absent or cannot be
/// read; other checks report those. Settings count as Supgang would write
/// them, so spacing and comments do not matter.
fn current(directory: &Path, file: LimitFile) -> Option<String> {
    match file {
        LimitFile::Settings => {
            let saved = load_path(&directory.join(SETTINGS_FILE_NAME)).ok()??;
            super::encode(saved).ok().map(|text| digest(text.as_bytes()))
        }
        LimitFile::BlockedMembers => {
            let path = directory.join(member_block::FILE_NAME);
            artifact::read(&path, member_block::MAX_BYTES)
                .ok()
                .map(|bytes| digest(&bytes))
        }
    }
}

fn read(directory: &Path) -> Result<Option<Document>, String> {
    let path = directory.join(FILE_NAME);
    if record::absent(&path) {
        return Ok(None);
    }
    let bytes = artifact::read(&path, MAX_BYTES)
        .map_err(|error| format!("is not a readable, bounded, owner-only file ({error})"))?;
    let document: Document = serde_json::from_slice(&bytes).map_err(|_| "is malformed".to_owned())?;
    let valid = |digests: &[String]| {
        digests.len() <= MAX_ACCEPTED
            && digests
                .iter()
                .all(|value| value.len() == 64 && value.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    };
    if document.version != VERSION || !valid(&document.settings) || !valid(&document.blocked_members) {
        return Err("has a version or a form this release does not know".to_owned());
    }
    Ok(Some(document))
}

fn write(directory: &Path, document: &Document) -> Result<(), String> {
    let bytes = serde_json::to_vec(document).map_err(|_| "encoding failed".to_owned())?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| "naming the replacement failed".to_owned())?;
    let temporary = directory.join(format!(".owner-limits-written-{}.tmp", hex::encode(random)));
    let result = artifact::write_new(&temporary, &bytes, MAX_BYTES)
        .map_err(|error| format!("writing the replacement failed ({error})"))
        .and_then(|()| fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|error| error.to_string()))
        .and_then(|()| sync_directory(directory).map_err(|error| error.to_string()));
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}

/// Removes the record, which matters only while limits are set.
pub(super) fn remove(directory: &Path) {
    match fs::remove_file(directory.join(FILE_NAME)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(()) => drop(sync_directory(directory)),
        // A record that could not go warns at worst, and the next start
        // tries again.
        Err(_) => {}
    }
}

/// Whether the record is there.
pub(super) fn present(directory: &Path) -> bool {
    !record::absent(&directory.join(FILE_NAME))
}

/// Before `file` is replaced by one with `new` as its digest: accepts both.
///
/// A record that cannot be read or written is removed instead, so that the
/// replaced file gets no false warning; the next start writes it again.
pub(super) fn expect(directory: &Path, file: LimitFile, new: &str) {
    let Ok(document) = read(directory) else {
        return remove(directory);
    };
    let mut document = document.unwrap_or_else(|| Document {
        version: VERSION,
        ..Document::default()
    });
    let accepted = file.accepted(&mut document);
    // The file as it is, if Supgang wrote it. One that differs is replaced
    // by what Supgang writes now, which ends the warning.
    let now = current(directory, file).filter(|now| accepted.is_empty() || accepted.contains(now));
    *accepted = now.into_iter().chain([new.to_owned()]).collect();
    accepted.dedup();
    if write(directory, &document).is_err() {
        remove(directory);
    }
}

/// After `file` was replaced: accepts only the new one. If this fails, the
/// record also accepts the file as it was, which only weakens the check.
pub(super) fn confirm(directory: &Path, file: LimitFile, new: &str) {
    if let Ok(Some(mut document)) = read(directory) {
        *file.accepted(&mut document) = vec![new.to_owned()];
        drop(write(directory, &document));
    }
}

/// For a starting service: records the files as they are if limits are set
/// and nothing is recorded yet, as after limits saved by an earlier release.
/// Finishes a change that a crash cut short, and removes a record that no
/// limit needs. Never fails: at worst a warning is missing or stays.
pub(super) fn settle(directory: &Path) {
    if let Some(document) = settled_document(directory) {
        drop(write(directory, &document));
    }
}

/// Whether [`settle`] has nothing to do. Takes no lock and writes nothing.
pub(super) fn settled(directory: &Path) -> bool {
    if record::absent(&directory.join(record::FILE_NAME)) {
        return !present(directory);
    }
    settled_document(directory).is_none()
}

/// The record that [`settle`] writes, or `None` if nothing changes. Without
/// the owner-limits record, removes this one.
fn settled_document(directory: &Path) -> Option<Document> {
    if record::absent(&directory.join(record::FILE_NAME)) {
        remove(directory);
        return None;
    }
    let mut document = match read(directory) {
        Ok(Some(document)) => document,
        Ok(None) => Document {
            version: VERSION,
            ..Document::default()
        },
        // Reported as a warning until the next change rewrites it.
        Err(_) => return None,
    };
    let mut changed = false;
    for file in FILES {
        let now = current(directory, file);
        let accepted = file.accepted(&mut document);
        let settled = match now {
            Some(now) if accepted.is_empty() || accepted.len() > 1 && accepted.contains(&now) => vec![now],
            _ => continue,
        };
        changed |= *accepted != settled;
        *accepted = settled;
    }
    (changed || !present(directory)).then_some(document)
}

/// Each limit file that is not what Supgang last wrote to it.
#[must_use]
pub fn changed_limit_files(state_directory: &Path) -> Vec<LimitFile> {
    let Ok(Some(mut document)) = read(state_directory) else {
        return Vec::new();
    };
    FILES
        .into_iter()
        .filter(|file| {
            let accepted = file.accepted(&mut document);
            !accepted.is_empty() && current(state_directory, *file).is_some_and(|now| !accepted.contains(&now))
        })
        .collect()
}

/// What `status` and `doctor` show: each limit file that differs from what
/// Supgang last wrote, and a record that cannot be read.
#[must_use]
pub fn limit_file_warnings(state_directory: &Path) -> Vec<String> {
    if let Err(reason) = read(state_directory) {
        return vec![format!(
            "{FILE_NAME}, which records what Supgang last wrote to the files of your limits, {reason}, so Supgang \
             cannot tell whether an older copy of them was put back. The next change of a limit writes it again"
        )];
    }
    changed_limit_files(state_directory)
        .into_iter()
        .map(|file| file.warning().to_owned())
        .collect()
}

#[cfg(test)]
mod tests;
