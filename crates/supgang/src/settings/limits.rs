//! Keeping the owner's limits from vanishing with a file (ADR 0018).
//!
//! An absent limit file otherwise means that the owner set no limit. So while
//! any limit is set, two things say so:
//!
//! - `[limits]` in the settings. Releases from before the block list refuse
//!   settings with a section they do not know, so none of them can run and
//!   ignore a limit. It also says whether the block list must exist.
//! - the record `owner-limits.json`, which says the same and is the only one
//!   left if the settings themselves are lost.
//!
//! Both come before a file that holds a new limit, and go only after the last
//! limit is lifted. A crash in between can refuse a start, but never lifts a
//! limit unnoticed. This guards against accidents, incomplete restores and
//! clean-ups, not against anyone who can write to the state directory. It
//! cannot see all the files lost together. An older valid file put back is
//! warned about by [`super::written`].

use std::{fs, path::Path, time::Duration};

use super::{
    SETTINGS_FILE_NAME, Settings, SettingsError, SettingsLock, encode, load_path, record, replace_path,
    written::{self, LimitFile},
};
use crate::{member_block, storage::sync_directory};

/// Together half a second: many times what one change takes.
const LOCK_ATTEMPTS: usize = 50;
const LOCK_PAUSE: Duration = Duration::from_millis(10);

/// What a change does when the file of earlier limits is missing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LostLimits {
    /// Refuse the change.
    Refuse,
    /// The owner accepts that the earlier limits are gone, and starts again.
    Forget,
}

impl From<bool> for LostLimits {
    fn from(forget: bool) -> Self {
        if forget { Self::Forget } else { Self::Refuse }
    }
}

/// The settings as saved. `limits` is the `[limits]` section: whether the block
/// list must exist, or `None` without the section.
#[derive(Clone, Copy)]
pub(super) struct Saved {
    pub(super) settings: Settings,
    pub(super) limits: Option<bool>,
}

/// Reads the settings, and refuses missing ones that must exist.
pub(super) fn load(directory: &Path) -> Result<Option<Saved>, SettingsError> {
    let saved = load_path(&directory.join(SETTINGS_FILE_NAME))?;
    match (&saved, record::read(directory)) {
        (None, Ok(Some(_))) => Err(lost_settings(directory, "it held limits you set")),
        (None, Err(reason)) => Err(lost_settings(
            directory,
            &format!("{}, which says whether it held limits, {reason}", record::FILE_NAME),
        )),
        (Some(_), Err(reason)) => Err(SettingsError::Limits(format!(
            "{}, the record of which limits you set, {reason}, so Supgang does not start and changes no limit. Check \
             that {SETTINGS_FILE_NAME} and {} are there and right, then remove the record; Supgang writes it again",
            directory.join(record::FILE_NAME).display(),
            member_block::FILE_NAME
        ))),
        (_, Ok(_)) => Ok(saved),
    }
}

fn lost_settings(directory: &Path, reason: &str) -> SettingsError {
    SettingsError::Limits(format!(
        "{} is missing, but {reason}, so Supgang does not start and changes no limit. Restore the file. If it is lost, \
         nobody can tell which limits it held: set each one again, starting with `supgang config set --remote-signing \
         off --forget-lost-limits`",
        directory.join(SETTINGS_FILE_NAME).display()
    ))
}

/// Refuses a missing block list that must exist.
///
/// # Errors
///
/// Names the file and says how to recover. An unusable record counts as a
/// list that must exist.
pub fn check_missing_block_list(directory: &Path) -> Result<(), String> {
    let reason = match record::read(directory) {
        Err(reason) => format!("{}, which says whether it named anyone, {reason}", record::FILE_NAME),
        Ok(recorded) if recorded == Some(true) || section(directory) == Some(true) => {
            "it named members you blocked".to_owned()
        }
        Ok(_) => return Ok(()),
    };
    Err(format!(
        "{} is missing, but {reason}, so Supgang does not start, admits no one and changes no limit. Restore the file. \
         If it is lost, nobody can tell whom it named: block each member again, starting with `supgang block PEER \
         --forget-lost-limits`",
        directory.join(member_block::FILE_NAME).display()
    ))
}

/// Refuses to forget limits that are not lost, so that the flag cannot sit
/// unnoticed in a script.
fn nothing_lost(file: &str) -> String {
    format!(
        "{file} is not a missing file that held limits, so there is nothing to forget and nothing changed; run the \
         command without --forget-lost-limits"
    )
}

/// Accepts a change that forgets a lost block list.
///
/// # Errors
///
/// Fails unless the list is missing although it must exist.
pub fn accept_lost_block_list(directory: &Path) -> Result<(), String> {
    if block_list_is_lost(directory) {
        Ok(())
    } else {
        Err(nothing_lost(member_block::FILE_NAME))
    }
}

/// Whether the block list is missing although it must exist.
#[must_use]
pub fn block_list_is_lost(directory: &Path) -> bool {
    member_block::saved_list_blocks(directory).is_none() && check_missing_block_list(directory).is_err()
}

fn section(directory: &Path) -> Option<bool> {
    load_path(&directory.join(SETTINGS_FILE_NAME)).ok().flatten()?.limits
}

/// Whether the block list must exist: it names someone, or it is missing and
/// one of the two notes still asks for it.
fn list_required(directory: &Path, section: Option<bool>) -> bool {
    member_block::saved_list_blocks(directory)
        // An unusable record cannot rule a lost list out.
        .unwrap_or_else(|| section == Some(true) || record::read(directory).unwrap_or(Some(true)) == Some(true))
}

/// Changes the settings under the caller's lock.
pub(super) fn change(
    directory: &Path,
    lost: LostLimits,
    choose: impl FnOnce(Settings) -> Result<Settings, SettingsError>,
) -> Result<Settings, SettingsError> {
    let saved = match lost {
        LostLimits::Refuse => load(directory)?,
        LostLimits::Forget => {
            let present = !record::absent(&directory.join(SETTINGS_FILE_NAME));
            if present || matches!(record::read(directory), Ok(None)) {
                return Err(SettingsError::Limits(nothing_lost(SETTINGS_FILE_NAME)));
            }
            None
        }
    };
    let settings = choose(saved.map_or_default(|saved| saved.settings))?;
    let blocked = list_required(directory, saved.and_then(|saved| saved.limits));
    store(directory, settings, blocked)?;
    Ok(settings)
}

/// Writes the settings with both notes: before them the record asks for all
/// that it asked for or will, and only after them for less.
fn store(directory: &Path, settings: Settings, blocked: bool) -> Result<(), SettingsError> {
    let wanted = notes(settings, blocked);
    let recorded = record::read(directory);
    if let Some(blocked) = wanted
        && recorded != Ok(wanted)
        && recorded != Ok(Some(true))
    {
        record::write(directory, blocked).map_err(SettingsError::Limits)?;
    }
    let text = encode(Saved {
        settings,
        limits: wanted,
    })?;
    let new = written::digest(text.as_bytes());
    let tracked = wanted.is_some() || written::present(directory);
    if tracked {
        written::expect(directory, LimitFile::Settings, &new);
    }
    replace_path(directory, &directory.join(SETTINGS_FILE_NAME), &text)?;
    if tracked {
        written::confirm(directory, LimitFile::Settings, &new);
    }
    // The change is made. A record that asks for too much is settled at the
    // next start, and until then can only refuse one.
    let _settled = match wanted {
        Some(false) if recorded == Ok(Some(true)) => record::write(directory, false).is_ok(),
        Some(_) => true,
        None => {
            record::remove(directory).is_ok() && {
                written::remove(directory);
                true
            }
        }
    };
    Ok(())
}

/// What both notes say for these limits.
const fn notes(settings: Settings, blocked: bool) -> Option<bool> {
    if blocked || settings.holds_limit() {
        Some(blocked)
    } else {
        None
    }
}

/// Runs `write`, which replaces the block list with `list`, with the notes and
/// the record of what was written around it.
///
/// # Errors
///
/// Fails before `write` if a note cannot be written, and as `write` does.
pub fn around_block_list(
    state_directory: &Path,
    names_someone: bool,
    list: &[u8],
    write: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let (directory, _lock) = wait_for_lock(state_directory)?;
    let new = written::digest(list);
    let write = || {
        let tracked = names_someone || written::present(&directory);
        if tracked {
            written::expect(&directory, LimitFile::BlockedMembers, &new);
        }
        write()?;
        if tracked {
            written::confirm(&directory, LimitFile::BlockedMembers, &new);
        }
        Ok(())
    };
    let explain = |error: SettingsError| super::explain(&directory, &error);
    let saved = load(&directory).map_err(explain)?;
    let settings = saved.map_or_default(|saved| saved.settings);
    let noted = (saved.and_then(|saved| saved.limits), record::read(&directory)?);
    if !names_someone {
        write()?;
        if noted != (None, None) {
            // The list is saved. A note that asks for too much is settled at
            // the next start, and until then can only refuse one.
            let _settled = store(&directory, settings, false);
        }
        return Ok(());
    }
    if noted != (Some(true), Some(true)) {
        store(&directory, settings, true).map_err(explain)?;
    }
    let result = write();
    let first = !matches!(noted, (Some(true), _) | (_, Some(true)));
    if result.is_err() && first && member_block::saved_list_blocks(&directory).is_none() {
        // The first block was never saved and the owner is told so. Take the
        // notes back, or a retry would look like a lost list.
        if saved.is_some() {
            let _undone = store(&directory, settings, false);
        } else if fs::remove_file(directory.join(SETTINGS_FILE_NAME)).is_ok() && sync_directory(&directory).is_ok() {
            let _undone = record::remove(&directory);
            written::remove(&directory);
        }
    }
    result
}

/// Brings both notes in line with the limits that are set, for a starting
/// service. That covers limits saved by an earlier release or by hand, and a
/// change that a crash cut short. Writes nothing if no limit was ever set.
pub(super) fn settle(state_directory: &Path) -> Result<Settings, SettingsError> {
    let settled = |directory: &Path| -> Result<(Settings, Option<bool>), SettingsError> {
        let saved = load(directory)?;
        let settings = saved.map_or_default(|saved| saved.settings);
        let section = saved.and_then(|saved| saved.limits);
        let blocked = list_required(directory, section);
        let wanted = notes(settings, blocked);
        let right = section == wanted && record::read(directory) == Ok(wanted);
        Ok((settings, (!right).then_some(blocked)))
    };
    let directory = super::validate_directory(state_directory)?;
    if let (settings, None) = settled(&directory)?
        && written::settled(&directory)
    {
        return Ok(settings);
    }
    let (directory, _lock) = wait_for_lock(state_directory).map_err(SettingsError::Limits)?;
    let (settings, unsettled) = settled(&directory)?;
    if let Some(blocked) = unsettled {
        store(&directory, settings, blocked)?;
    }
    written::settle(&directory);
    Ok(settings)
}

/// Changes to settings are short, so a block waits for one instead of failing.
fn wait_for_lock(state_directory: &Path) -> Result<(std::path::PathBuf, SettingsLock), String> {
    for _attempt in 0..LOCK_ATTEMPTS {
        match SettingsLock::acquire(state_directory) {
            Err(SettingsError::Busy) => std::thread::sleep(LOCK_PAUSE),
            other => return other.map_err(|error| error.to_string()),
        }
    }
    Err(SettingsError::Busy.to_string())
}

#[cfg(test)]
mod tests;
