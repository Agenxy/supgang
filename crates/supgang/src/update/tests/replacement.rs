//! Replacing every copy of a stopped service: nothing older can run
//! afterwards, whatever interrupts it.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use super::{
    fixture_executable,
    local_candidate::{age_active, set_version, signed_bytes},
};
use crate::{
    ids::NodeId,
    member_block::{self, BlockedMembers},
    settings::{self, LostLimits},
    update::{
        UpdateError, initialize_installed,
        lifecycle::{self, SlotRecord, Step},
        updates_directory,
    },
};

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

const STEPS: [Step; 9] = [
    Step::Slot,
    Step::Journal,
    Step::Disarm,
    Step::Records,
    Step::Fallback,
    Step::Supervisor,
    Step::Activate,
    Step::Slots,
    Step::Finish,
];

/// A stopped computer with an owner's limits and every kind of older copy.
struct Computer {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    /// Where the background manager starts the supervisor.
    supervisor: PathBuf,
    /// The program that replaces the rest.
    source: PathBuf,
}

impl Computer {
    fn new() -> Result<Self, Error> {
        let temporary = crate::storage::test_tempdir()?;
        let root = temporary.path().to_path_buf();
        let state = root.join("state");
        drop(crate::state::initialize(&state)?);
        super::initialize_active_fixture(&state, &root)?;
        age_active(&state)?;
        // The first release becomes the previous one, then also the fallback
        // when a third waits as the candidate.
        let second = signed_bytes(&root, 2)?;
        lifecycle::stage_local_candidate_unlocked(&state, &second)?.ok_or("not staged")?;
        lifecycle::commit_pending(&state, &lifecycle::read_pending(&state)?.ok_or("not pending")?)?;
        set_version(&state, "active.json", "0.0.2")?;
        let third = signed_bytes(&root, 3)?;
        lifecycle::stage_local_candidate_unlocked(&state, &third)?.ok_or("not staged")?;
        let updates = updates_directory(&state, false)?;
        fs::copy(updates.join("pending.json"), updates.join("staged.json"))?;
        let unlisted = updates.join("slots").join("ab".repeat(32));
        for directory in [&unlisted, &updates.join(".verify-0011")] {
            fs::create_dir(directory)?;
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
            fs::write(directory.join("supgang"), "left behind")?;
        }

        let mut blocked = BlockedMembers::default();
        blocked.block(NodeId::from_bytes([7; 32]), 1)?;
        member_block::save(&state, &blocked, LostLimits::Refuse)?;
        settings::set_remote_signing(&state, false)?;

        let computer = Self {
            _temporary: temporary,
            supervisor: root.join("supervisor"),
            source: root.join("source"),
            root,
            state,
        };
        computer.write_program(&computer.supervisor, &second)?;
        computer.write_program(&computer.source, &signed_bytes(&computer.root, 4)?)?;
        Ok(computer)
    }

    fn write_program(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let temporary = self.root.join("program.tmp");
        fs::write(&temporary, bytes)?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))?;
        fs::rename(temporary, path)
    }

    fn replace_until(&self, stop: Option<Step>) -> Result<String, UpdateError> {
        lifecycle::replace_unlocked(
            &self.state,
            &self.source,
            || {
                self.write_program(&self.supervisor, &fs::read(&self.source)?)?;
                Ok(self.supervisor.clone())
            },
            |step| {
                if Some(step) == stop {
                    Err(UpdateError::Busy)
                } else {
                    Ok(())
                }
            },
        )
    }

    /// What a supervisor from before replacements would start: it reads the
    /// active record and does not know the journal.
    fn active_for_an_earlier_supervisor(&self) -> Result<Option<SlotRecord>, Error> {
        match fs::read(updates_directory(&self.state, false)?.join("active.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn limits_hold(&self) -> TestResult {
        assert_eq!(member_block::load(&self.state)?.entries().len(), 1);
        assert!(!settings::load(&self.state)?.remote_signing());
        Ok(())
    }

    /// Requires that only `digest` is left, in every place Supgang runs from.
    fn only(&self, digest: &str) -> TestResult {
        let updates = updates_directory(&self.state, false)?;
        assert_eq!(lifecycle::active_digest(&self.state)?, digest);
        assert_eq!(lifecycle::program_digest(&self.supervisor)?, digest);
        let names = |store: &str| -> std::io::Result<Vec<_>> {
            fs::read_dir(updates.join(store))?
                .map(|entry| Ok(entry?.file_name()))
                .collect()
        };
        assert_eq!(names("slots")?, [digest]);
        assert_eq!(names("fallback")?, Vec::<std::ffi::OsString>::new());
        for gone in [
            "previous.json",
            "staged.json",
            "pending.json",
            "fallback.json",
            "replacement.json",
            ".verify-0011",
        ] {
            assert!(!updates.join(gone).exists(), "{gone} is left");
        }
        assert_eq!(lifecycle::revert_target(&self.state)?, None);
        // Both the owner's revert and the one after no peer reconnects.
        assert!(lifecycle::revert_local_candidate_unlocked(&self.state, digest).is_err());
        self.limits_hold()
    }
}

#[test]
fn a_replacement_lists_and_removes_every_earlier_copy() -> TestResult {
    let computer = Computer::new()?;
    let plan = lifecycle::plan_replacement_unlocked(&computer.state, &computer.source)?;
    let roles: Vec<_> = plan.copies.iter().map(|copy| copy.role).collect();
    assert_eq!(
        roles,
        ["active", "previous", "staged", "pending", "fallback", "unlisted"]
    );
    assert!(!plan.unfinished);
    let digest = computer.replace_until(None)?;
    computer.only(&digest)?;
    // Again with the same program: nothing else is there to remove.
    let plan = lifecycle::plan_replacement_unlocked(&computer.state, &computer.source)?;
    assert_eq!(plan.copies.len(), 1);
    assert_eq!(computer.replace_until(None)?, digest);
    computer.only(&digest)
}

#[test]
fn a_failing_newer_release_returns_to_the_replaced_one_never_an_older_one() -> TestResult {
    let computer = Computer::new()?;
    let digest = computer.replace_until(None)?;
    set_version(&computer.state, "active.json", "0.0.3")?;
    let newer = signed_bytes(&computer.root, 5)?;

    // It fails its health probation: the supervisor discards it.
    lifecycle::stage_local_candidate_unlocked(&computer.state, &newer)?.ok_or("not staged")?;
    lifecycle::discard_pending(&computer.state)?;
    computer.only(&digest)?;

    // It starts, but no peer reconnects.
    let failed = lifecycle::stage_local_candidate_unlocked(&computer.state, &newer)?.ok_or("not staged")?;
    let pending = lifecycle::read_pending(&computer.state)?.ok_or("not pending")?;
    lifecycle::commit_pending(&computer.state, &pending)?;
    lifecycle::revert_local_candidate_unlocked(&computer.state, &failed)?;
    computer.only(&digest)
}

#[test]
fn an_interruption_at_any_step_leaves_one_whole_set_or_starts_nothing() -> TestResult {
    let computer = Computer::new()?;
    let old = lifecycle::active_digest(&computer.state)?;
    let old_supervisor = lifecycle::program_digest(&computer.supervisor)?;
    let new = lifecycle::program_digest(&computer.source)?;
    let aside = computer.root.join("aside");
    copy_tree(&computer.state, &aside)?;
    let second = fs::read(&computer.supervisor)?;
    for step in STEPS {
        fs::remove_dir_all(&computer.state)?;
        copy_tree(&aside, &computer.state)?;
        computer.write_program(&computer.supervisor, &second)?;
        assert!(computer.replace_until(Some(step)).is_err());

        let supervisor = lifecycle::program_digest(&computer.supervisor)?;
        match computer.active_for_an_earlier_supervisor()? {
            Some(active) if active.digest == old => assert_eq!(supervisor, old_supervisor, "{step:?}"),
            Some(active) => assert_eq!((active.digest, &supervisor), (new.clone(), &new), "{step:?}"),
            None => {}
        }
        let begun = !matches!(step, Step::Slot | Step::Journal);
        assert_eq!(lifecycle::replacement_unfinished(&computer.state)?, begun, "{step:?}");
        if begun {
            assert!(matches!(
                lifecycle::read_active(&computer.state),
                Err(UpdateError::ReplacementUnfinished)
            ));
            assert!(matches!(
                crate::platform_service::validate_state(&computer.state),
                Err(crate::platform_service::ServiceError::ReplacementUnfinished)
            ));
            assert!(matches!(
                initialize_installed(&computer.state, &computer.source),
                Err(UpdateError::ReplacementUnfinished)
            ));
        } else {
            assert_eq!(lifecycle::active_digest(&computer.state)?, old);
        }
        computer.limits_hold()?;

        let plan = lifecycle::plan_replacement_unlocked(&computer.state, &computer.source)?;
        assert_eq!(plan.unfinished, begun);
        assert_eq!(computer.replace_until(None)?, new, "{step:?}");
        computer.only(&new)?;
        crate::platform_service::validate_state(&computer.state)?;
    }
    Ok(())
}

#[test]
fn a_program_that_a_refresh_would_refuse_changes_nothing() -> TestResult {
    let computer = Computer::new()?;
    let old = lifecycle::active_digest(&computer.state)?;
    set_version(&computer.state, "pending.json", "9999.0.0")?;
    assert!(matches!(
        lifecycle::plan_replacement_unlocked(&computer.state, &computer.source),
        Err(UpdateError::Rollback)
    ));
    assert!(matches!(computer.replace_until(None), Err(UpdateError::Rollback)));
    assert_eq!(lifecycle::active_digest(&computer.state)?, old);
    set_version(&computer.state, "pending.json", crate::VERSION)?;

    // Only macOS programs carry an identity to compare.
    if cfg!(target_os = "macos") {
        computer.write_program(&computer.source, &fs::read(fixture_executable()?)?)?;
        assert!(matches!(
            computer.replace_until(None),
            Err(UpdateError::IncompatibleCodeIdentity)
        ));
        assert_eq!(lifecycle::active_digest(&computer.state)?, old);
    }
    Ok(())
}

#[test]
fn a_supervisor_that_is_not_the_checked_program_leaves_the_replacement_unfinished() -> TestResult {
    let computer = Computer::new()?;
    let result: Result<String, UpdateError> = lifecycle::replace_unlocked(
        &computer.state,
        &computer.source,
        || Ok(computer.supervisor.clone()),
        |_| Ok(()),
    );
    assert!(matches!(result, Err(UpdateError::InvalidExecutable)));
    assert!(lifecycle::read_active(&computer.state).is_err());
    let digest = computer.replace_until(None)?;
    computer.only(&digest)
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir(to)?;
    fs::set_permissions(to, fs::metadata(from)?.permissions())?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
