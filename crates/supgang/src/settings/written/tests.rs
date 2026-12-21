use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use super::{FILE_NAME, LimitFile, changed_limit_files, confirm, digest, expect, limit_file_warnings};
use crate::{
    ids::NodeId,
    member_block::{self, BlockedMembers},
    settings::{
        LostLimits, SETTINGS_FILE_NAME, load_for_start, record, set_address_history, set_relay_serving,
        set_remote_signing,
    },
};

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

const LIMIT_FILES: [&str; 4] = [
    SETTINGS_FILE_NAME,
    member_block::FILE_NAME,
    record::FILE_NAME,
    FILE_NAME,
];

struct Owner {
    _temporary: tempfile::TempDir,
    path: PathBuf,
    aside: PathBuf,
}

impl Owner {
    fn new() -> Result<Self, Error> {
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        let aside = temporary.path().join("aside");
        drop(crate::state::initialize(&path)?);
        fs::create_dir(&aside)?;
        Ok(Self {
            _temporary: temporary,
            path,
            aside,
        })
    }

    fn block(&self, nodes: &[u8]) -> Result<(), String> {
        let mut blocked = BlockedMembers::default();
        for node in nodes {
            blocked.block(NodeId::from_bytes([*node; 32]), 1)?;
        }
        member_block::save(&self.path, &blocked, LostLimits::Refuse)
    }

    /// What a starting service does, in its order. It must start.
    fn start(&self) -> Result<BlockedMembers, String> {
        let blocked = member_block::load(&self.path)?;
        load_for_start(&self.path)?;
        Ok(blocked)
    }

    /// Keeps a copy of these files, as a backup would.
    fn keep(&self, names: &[&str]) -> std::io::Result<()> {
        copy(&self.path, &self.aside, names)
    }

    /// Puts the kept copies back.
    fn restore(&self, names: &[&str]) -> std::io::Result<()> {
        copy(&self.aside, &self.path, names)
    }

    fn changed(&self) -> Vec<LimitFile> {
        changed_limit_files(&self.path)
    }

    fn has(&self, name: &str) -> bool {
        self.path.join(name).exists()
    }
}

fn copy(from: &Path, to: &Path, names: &[&str]) -> std::io::Result<()> {
    for name in names {
        match fs::copy(from.join(name), to.join(name)) {
            Ok(_) => fs::set_permissions(to.join(name), fs::Permissions::from_mode(0o600))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Err(error) = fs::remove_file(to.join(name))
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[test]
fn without_a_limit_nothing_is_recorded_and_lifting_the_last_one_removes_the_record() -> TestResult {
    let owner = Owner::new()?;
    set_address_history(&owner.path, 32)?;
    owner.start()?;
    assert!(!owner.has(FILE_NAME));
    assert_eq!(limit_file_warnings(&owner.path), Vec::<String>::new());

    owner.block(&[1])?;
    set_remote_signing(&owner.path, false)?;
    assert!(owner.has(FILE_NAME));
    owner.block(&[])?;
    set_remote_signing(&owner.path, true)?;
    owner.start()?;
    assert!(!owner.has(FILE_NAME) && !owner.has(record::FILE_NAME));
    Ok(())
}

#[test]
fn an_older_block_list_put_back_is_warned_about_but_still_used() -> TestResult {
    let owner = Owner::new()?;
    owner.block(&[1])?;
    owner.keep(&[member_block::FILE_NAME])?;
    owner.block(&[1, 2])?;
    assert_eq!(owner.changed(), []);

    owner.restore(&[member_block::FILE_NAME])?;
    assert_eq!(owner.changed(), [LimitFile::BlockedMembers]);
    let warnings = limit_file_warnings(&owner.path);
    assert_eq!(warnings, [LimitFile::BlockedMembers.warning()]);
    assert!(warnings[..].concat().contains("older copy may have been put back"));
    // It never refuses, and a start does not take the older copy as written.
    assert_eq!(owner.start()?.entries().len(), 1);
    owner.start()?;
    assert_eq!(owner.changed(), [LimitFile::BlockedMembers]);

    // The next change records the list as Supgang writes it.
    owner.block(&[1, 3])?;
    assert_eq!(owner.changed(), []);
    Ok(())
}

#[test]
fn older_settings_put_back_are_warned_about_but_still_used() -> TestResult {
    let owner = Owner::new()?;
    set_remote_signing(&owner.path, false)?;
    owner.keep(&[SETTINGS_FILE_NAME])?;
    set_relay_serving(&owner.path, false)?;
    owner.restore(&[SETTINGS_FILE_NAME])?;
    assert_eq!(owner.changed(), [LimitFile::Settings]);
    owner.start()?;
    assert_eq!(owner.changed(), [LimitFile::Settings]);
    assert!(crate::settings::load(&owner.path)?.relay_serving());
    Ok(())
}

#[test]
fn a_hand_edit_warns_only_if_it_changes_a_value_and_any_config_set_records_it() -> TestResult {
    let owner = Owner::new()?;
    set_remote_signing(&owner.path, false)?;
    let path = owner.path.join(SETTINGS_FILE_NAME);
    let text = fs::read_to_string(&path)?;
    fs::write(&path, format!("# kept by hand\n\n{}", text.replace(" = ", "=")))?;
    assert_eq!(owner.changed(), [], "spacing and comments are not a change");

    fs::write(&path, text.replace("address_history = 16", "address_history = 24"))?;
    assert_eq!(owner.changed(), [LimitFile::Settings]);
    assert!(
        limit_file_warnings(&owner.path)[..]
            .concat()
            .contains("If you edited it yourself")
    );
    owner.start()?;
    set_remote_signing(&owner.path, false)?;
    assert_eq!(owner.changed(), []);
    assert_eq!(crate::settings::load(&owner.path)?.address_history(), 24);
    Ok(())
}

#[test]
fn a_whole_directory_put_back_is_not_noticed() -> TestResult {
    let owner = Owner::new()?;
    owner.block(&[1])?;
    set_remote_signing(&owner.path, false)?;
    owner.keep(&LIMIT_FILES)?;
    owner.block(&[1, 2])?;
    set_relay_serving(&owner.path, false)?;
    // The documented limit: the record comes back with the files it vouches for.
    owner.restore(&LIMIT_FILES)?;
    assert_eq!(owner.changed(), []);
    assert_eq!(limit_file_warnings(&owner.path), Vec::<String>::new());
    assert_eq!(owner.start()?.entries().len(), 1);
    Ok(())
}

#[test]
fn a_crash_between_the_writes_gives_no_false_warning() -> TestResult {
    let owner = Owner::new()?;
    owner.block(&[1])?;
    let older = fs::read(owner.path.join(member_block::FILE_NAME))?;
    let other = Owner::new()?;
    other.block(&[1, 2])?;
    let newer = &fs::read(other.path.join(member_block::FILE_NAME))?[..];
    let new = digest(newer);

    // After the record accepts the new list, before the list is written.
    expect(&owner.path, LimitFile::BlockedMembers, &new);
    assert_eq!(owner.changed(), []);
    // After the list is written, before the record accepts only it.
    fs::write(owner.path.join(member_block::FILE_NAME), newer)?;
    assert_eq!(owner.changed(), []);

    // A start finishes the change, and the earlier list is then noticed.
    owner.start()?;
    fs::write(owner.path.join(member_block::FILE_NAME), &older)?;
    assert_eq!(owner.changed(), [LimitFile::BlockedMembers]);
    confirm(&owner.path, LimitFile::BlockedMembers, &digest(&older));
    assert_eq!(owner.changed(), []);
    Ok(())
}

#[test]
fn limits_from_before_the_record_are_taken_as_they_are_at_the_next_start() -> TestResult {
    let owner = Owner::new()?;
    owner.block(&[1])?;
    fs::remove_file(owner.path.join(FILE_NAME))?;
    assert_eq!(owner.changed(), []);
    owner.start()?;
    assert!(owner.has(FILE_NAME));
    owner.keep(&[member_block::FILE_NAME])?;
    owner.block(&[1, 2])?;
    owner.restore(&[member_block::FILE_NAME])?;
    assert_eq!(owner.changed(), [LimitFile::BlockedMembers]);
    Ok(())
}

#[test]
fn an_unreadable_record_warns_and_the_next_change_writes_it_again() -> TestResult {
    let owner = Owner::new()?;
    set_remote_signing(&owner.path, false)?;
    fs::write(owner.path.join(FILE_NAME), b"{")?;
    let warnings = limit_file_warnings(&owner.path);
    assert!(warnings[..].concat().contains("is malformed"), "{warnings:?}");
    owner.start()?;
    assert_eq!(limit_file_warnings(&owner.path).len(), 1);
    owner.block(&[1])?;
    assert_eq!(limit_file_warnings(&owner.path), Vec::<String>::new());
    Ok(())
}
