//! Telling a computer that has not joined a hive yet from damaged state.

use std::{fs, io, path::Path};

use crate::storage::{self, PENDING_FILE_NAME};

/// How far a computer that has not joined a hive has got.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NotJoined {
    /// No state at all: the directory is missing or empty.
    Fresh,
    /// `join-request` left a valid pending key, and `join` has not run.
    Requested,
}

/// What the identity check says before a computer joins.
pub(super) const NO_IDENTITY_YET: &str = "this computer has no identity yet because it has not joined a hive";

impl NotJoined {
    pub(super) const fn next_step(self) -> &'static str {
        match self {
            Self::Fresh => {
                "not joined: run `supgang join-request REQUEST_FILE` and take the request to a member of the \
                 hive, or run `supgang init` to start a new hive"
            }
            Self::Requested => {
                "join requested, not joined yet: run `supgang join JOIN_BUNDLE --expect-hive HIVE_ID` with the \
                 bundle a member of the hive returns"
            }
        }
    }
}

/// The most entries a never-joined state directory is read for. It holds at
/// most the pending key, so a longer directory has state of some other kind.
const MAX_ENTRIES: usize = 2;

/// Finds a state directory that has never joined: missing, empty, or holding
/// only a valid pending key. Anything else, including an unsafe directory, a
/// damaged pending key or any other file, is `None` and is checked as before.
pub(super) fn not_joined(state_directory: &Path) -> Option<NotJoined> {
    match fs::symlink_metadata(state_directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(NotJoined::Fresh),
        Err(_) => return None,
        Ok(_) => {}
    }
    let directory = storage::validate_directory(state_directory).ok()?;
    let mut names = Vec::new();
    for entry in fs::read_dir(&directory).ok()?.take(MAX_ENTRIES) {
        names.push(entry.ok()?.file_name());
    }
    match names.as_slice() {
        [] => Some(NotJoined::Fresh),
        [name] if name.as_os_str() == PENDING_FILE_NAME => storage::load_pending_identity(&directory)
            .ok()
            .map(|_| NotJoined::Requested),
        _ => None,
    }
}
