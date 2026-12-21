use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use super::{LostLimits, around_block_list, record};
use crate::{
    ids::NodeId,
    member_block::{self, BlockedMembers},
    settings::{
        SETTINGS_FILE_NAME, Settings, SettingsError, load, load_for_start, set_address_history, set_relay_serving,
        set_remote_signing, update,
    },
};

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

/// The settings reader of the last release without the block list. It is a
/// copy, and must stay as it is: it stands for releases already installed.
mod earlier_release {
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SettingsDocument {
        version: u16,
        network: NetworkSettings,
        #[serde(default)]
        relay: Option<RelaySettings>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RelaySettings {
        serving: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NetworkSettings {
        address_history: usize,
    }

    /// Whether that release starts with these settings.
    pub(super) fn starts(text: &str) -> bool {
        toml::from_str::<SettingsDocument>(text).is_ok_and(|document| {
            let _known = document.relay.is_none_or(|relay| relay.serving);
            document.version == 1 && (8..=64).contains(&document.network.address_history)
        })
    }
}

struct Owner {
    _temporary: tempfile::TempDir,
    path: PathBuf,
}

impl Owner {
    fn new() -> Result<Self, Error> {
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        drop(crate::state::initialize(&path)?);
        Ok(Self {
            _temporary: temporary,
            path,
        })
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn save_blocks(&self, nodes: &[u8], lost: LostLimits) -> Result<(), String> {
        let mut blocked = BlockedMembers::default();
        for node in nodes {
            blocked.block(NodeId::from_bytes([*node; 32]), 1)?;
        }
        member_block::save(&self.path, &blocked, lost)
    }

    /// What a starting service does, in its order.
    fn start(&self) -> Result<(BlockedMembers, Settings), String> {
        let blocked = member_block::load(&self.path)?;
        Ok((blocked, load_for_start(&self.path)?))
    }

    /// Whether a release from before the block list starts on this state.
    fn earlier_release_starts(&self) -> std::io::Result<bool> {
        match fs::read_to_string(self.file(SETTINGS_FILE_NAME)) {
            Ok(text) => Ok(earlier_release::starts(&text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn write(&self, name: &str, text: &str) -> std::io::Result<()> {
        fs::write(self.file(name), text)?;
        fs::set_permissions(self.file(name), fs::Permissions::from_mode(0o600))
    }

    fn files(&self) -> std::io::Result<Vec<String>> {
        let mut names = fs::read_dir(&self.path)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }
}

fn names(message: &str, file: &str) -> bool {
    message.contains(file) && message.contains("--forget-lost-limits")
}

#[test]
fn an_earlier_release_cannot_start_while_any_limit_is_set() -> TestResult {
    let owner = Owner::new()?;
    assert!(owner.earlier_release_starts()?);
    let kept = LostLimits::Refuse;

    // Only a block, then with other settings changed around it.
    owner.save_blocks(&[1], kept)?;
    assert!(!owner.earlier_release_starts()?);
    set_address_history(&owner.path, 32)?;
    set_relay_serving(&owner.path, false)?;
    set_relay_serving(&owner.path, true)?;
    assert!(!owner.earlier_release_starts()?, "config set dropped the entry");
    // Both, then only remote signing off.
    set_remote_signing(&owner.path, false)?;
    assert!(!owner.earlier_release_starts()?);
    owner.save_blocks(&[], kept)?;
    assert!(!owner.earlier_release_starts()?);
    // Every limit lifted, in either order.
    set_remote_signing(&owner.path, true)?;
    assert!(owner.earlier_release_starts()?);
    owner.save_blocks(&[1], kept)?;
    set_remote_signing(&owner.path, false)?;
    set_remote_signing(&owner.path, true)?;
    assert!(!owner.earlier_release_starts()?);
    owner.save_blocks(&[], kept)?;
    assert!(owner.earlier_release_starts()?);
    assert_eq!(load(&owner.path)?.address_history(), 32);
    // The setting that release knows is a limit too.
    set_relay_serving(&owner.path, false)?;
    assert!(!owner.earlier_release_starts()?);
    Ok(())
}

#[test]
fn without_a_limit_nothing_is_written_and_lost_settings_are_only_defaults() -> TestResult {
    let owner = Owner::new()?;
    let before = owner.files()?;
    owner.start()?;
    assert_eq!(owner.files()?, before);
    set_address_history(&owner.path, 32)?;
    assert!(!owner.file(record::FILE_NAME).exists());
    fs::remove_file(owner.file(SETTINGS_FILE_NAME))?;
    assert_eq!(owner.start()?.1, Settings::default());
    // Nothing is lost, so there is nothing to forget.
    assert!(update(&owner.path, Some(32), None, None, LostLimits::Forget).is_err());
    assert!(owner.save_blocks(&[1], LostLimits::Forget).is_err());
    assert!(!owner.file(member_block::FILE_NAME).exists());
    Ok(())
}

#[test]
fn lost_settings_refuse_a_start_and_every_change_until_the_owner_accepts_the_loss() -> TestResult {
    for relay in [false, true] {
        let owner = Owner::new()?;
        if relay {
            set_relay_serving(&owner.path, false)?;
        } else {
            set_remote_signing(&owner.path, false)?;
        }
        fs::remove_file(owner.file(SETTINGS_FILE_NAME))?;
        let refused = owner.start().err().ok_or("it started without its settings")?;
        assert!(names(&refused, SETTINGS_FILE_NAME), "{refused}");
        for change in [
            set_address_history(&owner.path, 32),
            set_relay_serving(&owner.path, true),
            set_remote_signing(&owner.path, false),
        ] {
            assert!(matches!(change, Err(SettingsError::Limits(_))), "{change:?}");
        }
        let refused = owner.save_blocks(&[1], LostLimits::Refuse).err().ok_or("it blocked")?;
        assert!(names(&refused, SETTINGS_FILE_NAME), "{refused}");
        assert!(!owner.file(SETTINGS_FILE_NAME).exists() && !owner.file(member_block::FILE_NAME).exists());

        let fresh = update(&owner.path, None, None, Some(false), LostLimits::Forget)?;
        assert!(fresh.relay_serving() && !fresh.remote_signing());
        owner.start()?;
        // Turned off properly, the file may go.
        set_remote_signing(&owner.path, true)?;
        owner.start()?;
        fs::remove_file(owner.file(SETTINGS_FILE_NAME))?;
        owner.start()?;
    }
    Ok(())
}

#[test]
fn a_lost_block_list_refuses_a_start_and_every_save_until_the_owner_accepts_the_loss() -> TestResult {
    let owner = Owner::new()?;
    owner.save_blocks(&[1, 2], LostLimits::Refuse)?;
    let list = owner.file(member_block::FILE_NAME);
    fs::remove_file(&list)?;
    // Either note is enough.
    for note in [record::FILE_NAME, SETTINGS_FILE_NAME] {
        let aside = owner.file("aside");
        fs::rename(owner.file(note), &aside)?;
        let refused = member_block::load(&owner.path).err().ok_or("nobody was blocked")?;
        assert!(names(&refused, member_block::FILE_NAME), "{note}: {refused}");
        fs::rename(&aside, owner.file(note))?;
    }
    assert!(owner.save_blocks(&[3], LostLimits::Refuse).is_err());
    assert!(owner.save_blocks(&[], LostLimits::Refuse).is_err());
    // Changing a setting does not lift the demand for the list.
    set_remote_signing(&owner.path, false)?;
    set_remote_signing(&owner.path, true)?;
    assert!(owner.start().is_err() && !list.exists());

    owner.save_blocks(&[3], LostLimits::Forget)?;
    assert_eq!(owner.start()?.0.entries().len(), 1);
    owner.save_blocks(&[], LostLimits::Refuse)?;
    fs::remove_file(&list)?;
    owner.start()?;
    Ok(())
}

#[test]
fn settings_lost_together_with_the_list_do_not_hide_the_lost_list() -> TestResult {
    let owner = Owner::new()?;
    owner.save_blocks(&[1], LostLimits::Refuse)?;
    fs::remove_file(owner.file(SETTINGS_FILE_NAME))?;
    fs::remove_file(owner.file(member_block::FILE_NAME))?;
    update(&owner.path, None, None, Some(true), LostLimits::Forget)?;
    let refused = owner.start().err().ok_or("the lost list went unnoticed")?;
    assert!(names(&refused, member_block::FILE_NAME), "{refused}");
    owner.save_blocks(&[], LostLimits::Forget)?;
    owner.start()?;
    assert!(owner.earlier_release_starts()?);
    Ok(())
}

#[test]
fn an_unusable_record_refuses_a_start_and_is_written_again_once_removed() -> TestResult {
    let owner = Owner::new()?;
    owner.save_blocks(&[1], LostLimits::Refuse)?;
    let good = fs::read_to_string(owner.file(record::FILE_NAME))?;
    for bad in ["{", "{\"version\":2,\"blocked_members\":true}", "{\"version\":1}", ""] {
        owner.write(record::FILE_NAME, bad)?;
        let refused = owner.start().err().ok_or("it started")?;
        assert!(refused.contains(record::FILE_NAME), "{refused}");
        assert!(set_remote_signing(&owner.path, true).is_err());
        assert!(owner.save_blocks(&[], LostLimits::Refuse).is_err());
    }
    owner.write(record::FILE_NAME, &good)?;
    fs::set_permissions(owner.file(record::FILE_NAME), fs::Permissions::from_mode(0o644))?;
    assert!(owner.start().is_err());
    fs::remove_file(owner.file(record::FILE_NAME))?;
    owner.start()?;
    assert_eq!(fs::read_to_string(owner.file(record::FILE_NAME))?, good);
    Ok(())
}

#[test]
fn limits_from_an_earlier_release_or_by_hand_are_noted_at_the_next_start() -> TestResult {
    let owner = Owner::new()?;
    owner.write(
        member_block::FILE_NAME,
        &format!(
            "{{\"version\":1,\"blocked\":[{{\"node_id\":\"{}\",\"blocked_at\":1}}]}}",
            NodeId::from_bytes([1; 32])
        ),
    )?;
    assert_eq!(owner.start()?.0.entries().len(), 1);
    assert!(!owner.earlier_release_starts()?);
    fs::remove_file(owner.file(member_block::FILE_NAME))?;
    assert!(owner.start().is_err());

    let owner = Owner::new()?;
    owner.write(
        SETTINGS_FILE_NAME,
        "version = 1\n[network]\naddress_history = 16\n[signing]\nremote = false\n",
    )?;
    assert!(!owner.start()?.1.remote_signing());
    fs::remove_file(owner.file(SETTINGS_FILE_NAME))?;
    assert!(owner.start().is_err());

    // A limit lifted by hand lets go of both notes at the next start.
    let owner = Owner::new()?;
    set_remote_signing(&owner.path, false)?;
    let text = fs::read_to_string(owner.file(SETTINGS_FILE_NAME))?;
    owner.write(SETTINGS_FILE_NAME, &text.replace("remote = false", "remote = true"))?;
    owner.start()?;
    assert!(owner.earlier_release_starts()? && !owner.file(record::FILE_NAME).exists());
    Ok(())
}

/// Copies the state as it is while the list is being written, which is where a
/// crash would leave it.
fn state_during(owner: &Owner, nodes: &[u8]) -> Result<Owner, Error> {
    let crashed = Owner::new()?;
    let copy = |from: &Path, to: &Path| -> std::io::Result<()> {
        for name in [record::FILE_NAME, SETTINGS_FILE_NAME, member_block::FILE_NAME] {
            match fs::copy(from.join(name), to.join(name)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        Ok(())
    };
    around_block_list(&owner.path, !nodes.is_empty(), b"{}", || {
        copy(&owner.path, &crashed.path).map_err(|error| error.to_string())
    })?;
    Ok(crashed)
}

#[test]
fn a_crash_while_blocking_refuses_a_start_or_keeps_what_was_saved() -> TestResult {
    // The first block: both notes are there before the list.
    let crashed = state_during(&Owner::new()?, &[1])?;
    assert_eq!(record::read(&crashed.path), Ok(Some(true)));
    assert!(!crashed.earlier_release_starts()?);
    assert!(crashed.start().is_err());

    // Only the record was written.
    let owner = Owner::new()?;
    record::write(&owner.path, true)?;
    assert!(owner.start().is_err());

    // A later block: the earlier ones are still in force.
    let owner = Owner::new()?;
    owner.save_blocks(&[1], LostLimits::Refuse)?;
    let crashed = state_during(&owner, &[1, 2])?;
    assert_eq!(crashed.start()?.0.entries().len(), 1);
    Ok(())
}

#[test]
fn a_crash_while_lifting_the_last_block_keeps_the_notes() -> TestResult {
    let owner = Owner::new()?;
    owner.save_blocks(&[1], LostLimits::Refuse)?;
    let crashed = state_during(&owner, &[])?;
    // Before the list is replaced everything still holds.
    assert_eq!(crashed.start()?.0.entries().len(), 1);
    assert!(!crashed.earlier_release_starts()?);

    // The list names nobody, but neither note is gone: it starts, and settles.
    let empty = "{\"version\":1,\"blocked\":[]}";
    crashed.write(member_block::FILE_NAME, empty)?;
    crashed.start()?;
    assert!(crashed.earlier_release_starts()? && !crashed.file(record::FILE_NAME).exists());

    // Only the record is left.
    record::write(&crashed.path, true)?;
    crashed.start()?;
    assert!(!crashed.file(record::FILE_NAME).exists());
    Ok(())
}

#[test]
fn a_crash_while_changing_a_setting_never_lifts_one_unnoticed() -> TestResult {
    // Turning it off: only the record was written, with and without settings.
    let owner = Owner::new()?;
    record::write(&owner.path, false)?;
    assert!(owner.start().is_err());
    let owner = Owner::new()?;
    set_address_history(&owner.path, 32)?;
    record::write(&owner.path, false)?;
    // The change was never reported as made, and the start settles the record.
    assert!(owner.start()?.1.remote_signing());
    assert!(!owner.file(record::FILE_NAME).exists());

    // Turning it on again: the settings are replaced and the record is left.
    set_remote_signing(&owner.path, false)?;
    set_remote_signing(&owner.path, true)?;
    record::write(&owner.path, false)?;
    owner.start()?;
    assert!(!owner.file(record::FILE_NAME).exists());
    Ok(())
}

#[test]
fn a_note_that_cannot_be_written_stops_the_change_before_the_limit_is_saved() -> TestResult {
    let owner = Owner::new()?;
    // Nothing can be renamed over a directory.
    fs::create_dir(owner.file(record::FILE_NAME))?;
    assert!(owner.save_blocks(&[1], LostLimits::Refuse).is_err());
    assert!(!owner.file(member_block::FILE_NAME).exists());
    assert!(set_remote_signing(&owner.path, false).is_err());
    assert!(!owner.file(SETTINGS_FILE_NAME).exists());
    Ok(())
}

#[test]
fn a_first_block_that_fails_can_be_tried_again() -> TestResult {
    for existing_settings in [false, true] {
        let owner = Owner::new()?;
        if existing_settings {
            set_address_history(&owner.path, 32)?;
        }
        let failed = around_block_list(&owner.path, true, b"{}", || Err("no space".to_owned()));
        assert_eq!(failed, Err("no space".to_owned()));
        assert_eq!(owner.file(SETTINGS_FILE_NAME).exists(), existing_settings);
        assert!(!owner.file(record::FILE_NAME).exists());
        owner.start()?;
        owner.save_blocks(&[1], LostLimits::Refuse)?;
        assert_eq!(owner.start()?.0.entries().len(), 1);
    }
    Ok(())
}
