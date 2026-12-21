//! Replacing every copy a stopped service can run, without starting it.
//!
//! Unlike install, refresh and start, this works while the owner has disabled
//! the service, because it never enables, loads or starts anything.

use std::{
    env,
    path::{Path, PathBuf},
};

use super::{ServiceError, control_is_ready, executable, validate_owner_files};
use crate::{
    state::{self, LocalState},
    update::{self, ReplacedCopy, ReplacementPlan, UpdateError, UpdateLock},
};

/// A checked replacement that waits for the owner's word. It holds the state
/// and update locks, so nothing can start or change the update state meanwhile.
pub struct PreparedReplacement {
    state_directory: PathBuf,
    source: PathBuf,
    plan: ReplacementPlan,
    _state: LocalState,
    _update: UpdateLock,
}

/// The copies that are left after a replacement.
#[derive(Debug)]
pub struct Replaced {
    pub supervisor: PathBuf,
    pub supervisor_digest: String,
    pub active: PathBuf,
    pub active_digest: String,
    pub command: PathBuf,
    pub command_digest: String,
}

/// Checks everything that a replacement needs, and changes nothing.
///
/// # Errors
///
/// Fails if the service is loaded or running, is not installed, or if the
/// running program may not replace the installed one.
pub fn prepare(state_directory: &Path) -> Result<PreparedReplacement, ServiceError> {
    require_unloaded(state_directory)?;
    validate_owner_files(state_directory)?;
    if control_is_ready(state_directory).map_err(|_| ServiceError::NotReady)? {
        return Err(ServiceError::UnmanagedProcess);
    }
    let state = state::open(state_directory).map_err(|_| ServiceError::StateInUse)?;
    let update = UpdateLock::acquire(state_directory).map_err(not_replaced)?;
    let supervisor = executable::validate_installed()?;
    let source = env::current_exe()?.canonicalize()?;
    let _checked = executable::read_current()?;
    let mut plan = update::plan_replacement_unlocked(state_directory, &source).map_err(not_replaced)?;
    plan.copies.insert(
        0,
        ReplacedCopy {
            role: "supervisor",
            version: None,
            digest: update::program_digest(&supervisor).map_err(not_replaced)?,
        },
    );
    Ok(PreparedReplacement {
        state_directory: state_directory.to_path_buf(),
        source,
        plan,
        _state: state,
        _update: update,
    })
}

impl PreparedReplacement {
    /// What will be removed.
    pub const fn plan(&self) -> &ReplacementPlan {
        &self.plan
    }

    /// The program that will be installed.
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Replaces every copy.
    ///
    /// # Errors
    ///
    /// Says whether anything changed. Until a failed replacement is run again
    /// and finishes, this release does not start the service.
    pub fn finish(self) -> Result<Replaced, ServiceError> {
        require_unloaded(&self.state_directory)?;
        let digest = update::replace_unlocked(
            &self.state_directory,
            &self.source,
            || {
                let installed = executable::install_current()?;
                executable::remove_interrupted_copies(&installed)?;
                Ok(installed)
            },
            |_| Ok(()),
        )
        .map_err(|cause| self.explain(cause))?;
        let supervisor = executable::validate_installed()?;
        let digest_of = |program: &Path| update::program_digest(program).map_err(|_| ServiceError::UnsafeExecutable);
        let active = update::active_program(&self.state_directory).map_err(|_| ServiceError::UnsafeExecutable)?;
        Ok(Replaced {
            supervisor_digest: digest_of(&supervisor)?,
            supervisor,
            active_digest: digest_of(&active)?,
            active,
            command: self.source,
            command_digest: digest,
        })
    }

    fn explain(&self, Cause(cause): Cause) -> ServiceError {
        match update::replacement_unfinished(&self.state_directory) {
            Ok(false) => ServiceError::NotReplaced(cause),
            Ok(true) | Err(_) => ServiceError::ReplacementInterrupted(cause),
        }
    }
}

/// Why a replacement stopped, before it is known whether anything changed.
struct Cause(String);

impl From<UpdateError> for Cause {
    fn from(error: UpdateError) -> Self {
        Self(error.to_string())
    }
}

impl From<ServiceError> for Cause {
    fn from(error: ServiceError) -> Self {
        Self(error.to_string())
    }
}

fn not_replaced(error: UpdateError) -> ServiceError {
    match error {
        UpdateError::Busy => ServiceError::UpdateBusy,
        UpdateError::Rollback => ServiceError::UpdateRollback,
        other => ServiceError::NotReplaced(other.to_string()),
    }
}

/// Requires an installed service that the background manager has not loaded.
fn require_unloaded(state_directory: &Path) -> Result<(), ServiceError> {
    #[cfg(target_os = "macos")]
    {
        return super::macos::require_unloaded(state_directory);
    }
    #[cfg(target_os = "linux")]
    {
        let _any = state_directory;
        return super::linux::require_unloaded();
    }
    #[allow(unreachable_code)]
    Err(ServiceError::Unsupported)
}
