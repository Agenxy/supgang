//! Native per-user background-service installation for macOS and Linux.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use thiserror::Error;

use crate::{control, storage};

#[cfg(any(target_os = "macos", test))]
mod boot_definition;
mod definition;
mod executable;
#[cfg(any(target_os = "macos", test))]
mod guarded;
pub mod local_health;
pub mod observation;
mod refresh;
pub mod replace;
#[cfg(target_os = "macos")]
mod system_boot;
#[cfg(any(target_os = "linux", test))]
mod user_session;

const SERVICE_NAME: &str = "supgang";
/// The launchd label of the service, and the prefix of its boot job.
const LABEL: &str = "org.agenxy.supgang";
// A service re-install can briefly contend with the update supervisor while
// the active slot is revalidated, and launchd/systemd may also apply their own
// restart throttle. Keep this longer than the payload's bounded ten-second
// readiness probe so a healthy service is not reported as a failed install.
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Requested background-service operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    Install {
        endpoints: Option<&'a Path>,
        anchor: bool,
        router_mapping: bool,
    },
    Refresh,
    Status,
    Start,
    Stop,
    Restart,
    Uninstall,
}

/// Stable, non-secret result of a background-service operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub startup: &'static str,
    pub manager: &'static str,
    pub state: &'static str,
    pub installed: bool,
    pub running: bool,
    pub data_preserved: bool,
    pub observation: observation::Observation,
}

/// Background-service validation or manager failure.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// A file holding the owner's limits is missing or unusable.
    #[error("{0}")]
    OwnerLimits(String),
    // Raised only by the macOS boot-service path, so the variant follows the
    // module that constructs it: on Linux it would be dead code under
    // `-D warnings`.
    #[cfg(target_os = "macos")]
    #[error(
        "this boot service needs owner setup; run the reviewed macOS setup script to install, change, stop, or remove it"
    )]
    BootApprovalRequired,
    #[error("background service filesystem operation failed")]
    Io(#[from] io::Error),
    #[error("background service requires a safe, initialized Supgang state directory")]
    InvalidState,
    #[error("the current Supgang executable is not a safe owner-controlled regular file")]
    UnsafeExecutable,
    #[error(
        "macOS guards {0}; put the service program and data in ~/Library/Application Support/org.agenxy.supgang instead"
    )]
    #[cfg(any(target_os = "macos", test))]
    GuardedDirectory(&'static str),
    #[error(
        "the owner disabled this service in the background manager; explicitly enable it with the manager before starting it"
    )]
    DisabledByOwner,
    #[error(
        "the current Supgang command is older than protected update state and cannot replace the installed supervisor"
    )]
    UpdateRollback,
    #[error(
        "the background manager still has the service loaded, so nothing changed; stop it first with `supgang service stop`, or unload a boot job with the macOS owner setup script"
    )]
    StillLoaded,
    #[error("another Supgang process is using this computer's state, so nothing changed; stop it and try again")]
    StateInUse,
    #[error("the installed releases cannot be replaced by this program, and nothing changed: {0}")]
    NotReplaced(String),
    #[error(
        "the replacement stopped halfway, and Supgang does not start until it is finished: {0}; fix the cause, then run `supgang service replace` again"
    )]
    ReplacementInterrupted(String),
    #[error("an earlier `supgang service replace` was interrupted, so nothing is started; run it again to finish it")]
    ReplacementUnfinished,
    #[error("the installed supervisor cannot be refreshed while another update operation is in progress")]
    UpdateBusy,
    #[error(
        "the new release failed its health probation; the previous release is running again (see `supgang update status`)"
    )]
    CandidateRejected,
    #[error(
        "the new release did not reconnect any peer within its probation; the previous release is running again (see `supgang update status`)"
    )]
    CandidateReverted,
    #[error("the background service endpoint configuration is unsafe or invalid")]
    InvalidEndpoints,
    #[error("the background service directory or definition is unsafe")]
    UnsafeDefinition,
    /// The text names the folder and the command that fixes it.
    #[error("{0}")]
    UnsafeDirectory(String),
    #[cfg(target_os = "linux")]
    #[error(
        "systemd runs nothing for this account now, because the account is not logged in; log in to it, or let it run without a login: sudo loginctl enable-linger {0}"
    )]
    NoUserManager(String),
    #[cfg(target_os = "linux")]
    #[error("this computer was not started by systemd, which Supgang's background service needs on Linux")]
    NoSystemd,
    #[error("the background service is not installed; run `supgang service install`")]
    NotInstalled,
    #[error("Supgang is already running outside the background manager; stop it before installing or starting")]
    UnmanagedProcess,
    #[error("the operating-system background manager rejected the request")]
    Manager,
    #[cfg(target_os = "macos")]
    #[error(
        "macOS has no suitable login session for this service; sign in to the desktop as this account, or use the macOS owner setup script for startup at boot without login"
    )]
    NoMacosUserDomain,
    #[error("the background manager accepted the request, but Supgang did not become ready in time")]
    NotReady,
    #[error("Supgang did not stop within the bounded wait")]
    DidNotStop,
    #[error("background services are supported only on macOS and Linux")]
    Unsupported,
}

/// Runs one native background-service operation.
///
/// # Errors
///
/// Fails closed for unsafe paths, unmanaged competing processes, manager
/// failures, or a service that does not become ready within a fixed bound.
pub fn perform(state_directory: &Path, action: Action<'_>) -> Result<Report, ServiceError> {
    #[cfg(target_os = "macos")]
    {
        return macos::perform(state_directory, action);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::perform(state_directory, action);
    }
    #[allow(unreachable_code)]
    Err(ServiceError::Unsupported)
}

/// Checks that an installed service can be restarted without changing durable state.
///
/// # Errors
///
/// Fails closed when the service, executable, owner state, background-manager
/// domain, or process ownership boundary is not ready for a restart.
pub fn preflight_restart(state_directory: &Path) -> Result<(), ServiceError> {
    #[cfg(target_os = "macos")]
    {
        return macos::preflight_restart(state_directory);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::preflight_restart(state_directory);
    }
    #[allow(unreachable_code)]
    Err(ServiceError::Unsupported)
}

/// Checks everything a start reads, for the commands that start the service.
pub fn validate_state(state_directory: &Path) -> Result<(), ServiceError> {
    validate_owner_files(state_directory)?;
    match crate::update::replacement_unfinished(state_directory) {
        Ok(false) => Ok(()),
        Ok(true) => Err(ServiceError::ReplacementUnfinished),
        Err(_) => Err(ServiceError::InvalidState),
    }
}

fn validate_owner_files(state_directory: &Path) -> Result<(), ServiceError> {
    storage::validate_directory(state_directory).map_err(|error| match error {
        storage::StorageError::WritableDirectory(problem) => ServiceError::UnsafeDirectory(problem),
        _ => ServiceError::InvalidState,
    })?;
    let state = crate::state::open_read_only(state_directory).map_err(|_| ServiceError::InvalidState)?;
    if state.revocations().contains(&state.identity().device.node_id()) {
        return Err(ServiceError::InvalidState);
    }
    crate::settings::load_or_explain(state_directory).map_err(ServiceError::OwnerLimits)?;
    crate::member_block::load(state_directory).map_err(ServiceError::OwnerLimits)?;
    crate::profile::services(state_directory).map_err(|_| ServiceError::InvalidState)?;
    Ok(())
}

fn owner_home() -> Result<PathBuf, ServiceError> {
    // Other systems follow HOME, as their default state directory does, and
    // ask the account database only when it is unset.
    #[cfg(not(target_os = "macos"))]
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        return trusted_directory(Path::new(&home));
    }
    let owner = nix::unistd::User::from_uid(nix::unistd::getuid())
        .map_err(io::Error::other)?
        .ok_or(ServiceError::UnsafeDefinition)?;
    trusted_directory(&owner.dir)
}

fn trusted_directory(path: &Path) -> Result<PathBuf, ServiceError> {
    storage::validate_trusted_owner_directory(path).map_err(|error| match error {
        storage::StorageError::WritableDirectory(problem) => ServiceError::UnsafeDirectory(problem),
        error => ServiceError::UnsafeDirectory(format!(
            "the background service cannot use the folder {}: {error}",
            path.display()
        )),
    })
}

fn ensure_child_directory(parent: &Path, name: &str) -> Result<PathBuf, ServiceError> {
    validate_owner_directory(parent)?;
    let child = parent.join(name);
    match fs::symlink_metadata(&child) {
        Ok(_) => validate_owner_directory(&child)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().mode(0o700).create(&child)?;
            fs::set_permissions(&child, fs::Permissions::from_mode(0o700))?;
            supgang_acl::clear_inherited_acl(&File::open(&child)?)?;
            validate_owner_directory(&child)?;
            File::open(parent)?.sync_all()?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(child)
}

fn validate_owner_directory(path: &Path) -> Result<(), ServiceError> {
    trusted_directory(path).map(drop)
}

fn validate_definition(path: &Path) -> Result<bool, ServiceError> {
    let no_follow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).map_err(|_| ServiceError::UnsafeDefinition)?;
    let file = match OpenOptions::new().read(true).custom_flags(no_follow).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let parent = path.parent().ok_or(ServiceError::UnsafeDefinition)?;
    validate_owner_directory(parent)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || storage::Access::of(&metadata).lets_others_write()
        || supgang_acl::reject_non_owner_grants(&file).is_err()
    {
        return Err(ServiceError::UnsafeDefinition);
    }
    Ok(true)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    if bytes.is_empty() || bytes.len() > 32 * 1024 {
        return Err(ServiceError::UnsafeDefinition);
    }
    let parent = path.parent().ok_or(ServiceError::UnsafeDefinition)?;
    validate_owner_directory(parent)?;
    let _existing = validate_definition(path)?;
    let mut random = [0_u8; 8];
    getrandom::fill(&mut random).map_err(|_| ServiceError::UnsafeDefinition)?;
    let temporary = parent.join(format!(".{SERVICE_NAME}.{}.tmp", hex::encode(random)));
    let no_follow = i32::try_from((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits())
        .map_err(|_| ServiceError::UnsafeDefinition)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(no_follow)
        .open(&temporary)?;
    let result = (|| -> Result<(), ServiceError> {
        supgang_acl::clear_inherited_acl(&file)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _remove_result = fs::remove_file(&temporary);
    }
    result
}

fn remove_definition(path: &Path) -> Result<(), ServiceError> {
    if validate_definition(path)? {
        fs::remove_file(path)?;
        if let Some(parent) = path.parent() {
            File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

fn manager_status(program: &Path, arguments: &[&str]) -> Result<bool, ServiceError> {
    observation::status(program, arguments)
}

fn control_is_ready(state_directory: &Path) -> Result<bool, control::ControlError> {
    control::probe(state_directory, control::ControlRequest::Status)
        .map(|reply| matches!(reply, Some(control::ControlReply::Status { .. })))
}

fn wait_until_gone(
    mut present: impl FnMut() -> Result<bool, ServiceError>,
    timeout: Duration,
) -> Result<(), ServiceError> {
    let deadline = Instant::now() + timeout;
    loop {
        if !present()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::DidNotStop);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_control(state_directory: &Path, expected: bool, timeout: Duration) -> Result<(), ServiceError> {
    let deadline = Instant::now() + timeout;
    loop {
        match control_is_ready(state_directory) {
            Ok(ready) if ready == expected => return Ok(()),
            Ok(_) | Err(control::ControlError::Io(_) | control::ControlError::InvalidResponse) => {}
            Err(_) => return Err(ServiceError::NotReady),
        }
        if Instant::now() >= deadline {
            return Err(if expected {
                ServiceError::NotReady
            } else {
                ServiceError::DidNotStop
            });
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn ensure_no_unmanaged_process(state_directory: &Path, manager_active: bool) -> Result<(), ServiceError> {
    if !manager_active && control_is_ready(state_directory).map_err(|_| ServiceError::NotReady)? {
        return Err(ServiceError::UnmanagedProcess);
    }
    Ok(())
}

fn replace_installed_executable(state_directory: &Path, require_active: bool) -> Result<PathBuf, ServiceError> {
    let update_lock =
        crate::update::UpdateLock::acquire(state_directory).map_err(|error| service_update_error(&error))?;
    if require_active {
        crate::update::preflight_service_refresh_unlocked(state_directory)
            .map_err(|error| service_update_error(&error))?;
    } else {
        crate::update::preflight_service_install_unlocked(state_directory)
            .map_err(|error| service_update_error(&error))?;
    }
    let executable = executable::install_current()?;
    crate::update::initialize_service_installed_unlocked(state_directory, &executable)
        .map_err(|error| service_update_error(&error))?;
    drop(update_lock);
    Ok(executable)
}

const fn service_update_error(error: &crate::update::UpdateError) -> ServiceError {
    match error {
        crate::update::UpdateError::Rollback => ServiceError::UpdateRollback,
        crate::update::UpdateError::Busy => ServiceError::UpdateBusy,
        _ => ServiceError::UnsafeExecutable,
    }
}

const fn report(manager: &'static str, installed: bool, active: bool, ready: bool) -> Report {
    let state = if active && ready {
        "running"
    } else if active {
        "starting-or-unhealthy"
    } else if installed {
        "stopped"
    } else {
        "not-installed"
    };
    Report {
        startup: "user-session",
        manager,
        state,
        installed,
        running: active && ready,
        data_preserved: true,
        observation: observation::Observation::empty(),
    }
}

#[cfg(test)]
mod definition_tests;
#[cfg(test)]
mod tests;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        env,
        path::{Path, PathBuf},
    };

    use super::{
        Action, Report, START_TIMEOUT, STOP_TIMEOUT, ServiceError, control_is_ready, definition,
        ensure_child_directory, ensure_no_unmanaged_process, executable, manager_status, owner_home, remove_definition,
        replace_installed_executable, report, validate_definition, validate_owner_directory, validate_state,
        wait_for_control, write_atomic,
    };

    const MANAGER: &str = "systemd-user";
    const SYSTEMCTL: &str = "/usr/bin/systemctl";
    const UNIT: &str = "supgang.service";

    pub(super) fn perform(state_directory: &Path, action: Action<'_>) -> Result<Report, ServiceError> {
        super::user_session::require_manager()?;
        let service_definition = definition_path(matches!(action, Action::Install { .. }))?;
        match action {
            Action::Install {
                endpoints,
                anchor,
                router_mapping,
            } => install(state_directory, &service_definition, endpoints, anchor, router_mapping),
            Action::Refresh => refresh(state_directory, &service_definition),
            Action::Status => status(state_directory, &service_definition),
            Action::Start => start(state_directory, &service_definition),
            Action::Stop => stop(state_directory, &service_definition),
            Action::Restart => restart(state_directory, &service_definition),
            Action::Uninstall => uninstall(state_directory, &service_definition),
        }
    }

    pub(super) fn definition_path(create: bool) -> Result<PathBuf, ServiceError> {
        let home = owner_home()?;
        let config = match env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            Some(value) => {
                let path = PathBuf::from(value);
                validate_owner_directory(&path)?;
                path
            }
            None if create => ensure_child_directory(&home, ".config")?,
            None => home.join(".config"),
        };
        let systemd = if create {
            ensure_child_directory(&config, "systemd")?
        } else {
            config.join("systemd")
        };
        let user = if create {
            ensure_child_directory(&systemd, "user")?
        } else {
            systemd.join("user")
        };
        Ok(user.join(UNIT))
    }

    fn active() -> Result<bool, ServiceError> {
        manager_status(Path::new(SYSTEMCTL), &["--user", "is-active", "--quiet", UNIT])
    }

    fn manager(arguments: &[&str]) -> Result<(), ServiceError> {
        if manager_status(Path::new(SYSTEMCTL), arguments)? {
            Ok(())
        } else {
            Err(ServiceError::Manager)
        }
    }

    fn require_startable() -> Result<(), ServiceError> {
        let (_, text) = super::observation::command(Path::new(SYSTEMCTL), &["--user", "is-enabled", UNIT])?;
        if matches!(text.trim(), "masked" | "masked-runtime") {
            return Err(ServiceError::DisabledByOwner);
        }
        Ok(())
    }

    /// Requires an installed unit that systemd is not running or about to run.
    pub(super) fn require_unloaded(_state_directory: &Path) -> Result<(), ServiceError> {
        super::user_session::require_manager()?;
        if !validate_definition(&definition_path(false)?)? {
            return Err(ServiceError::NotInstalled);
        }
        let (_, text) = super::observation::command(Path::new(SYSTEMCTL), &["--user", "is-active", UNIT])?;
        if matches!(text.trim(), "inactive" | "failed") {
            Ok(())
        } else {
            Err(ServiceError::StillLoaded)
        }
    }

    fn install(
        state_directory: &Path,
        service_definition: &Path,
        endpoints: Option<&Path>,
        anchor: bool,
        router_mapping: bool,
    ) -> Result<Report, ServiceError> {
        validate_state(state_directory)?;
        definition::validate_policy(endpoints, router_mapping)?;
        require_startable()?;
        let endpoints = definition::validated_endpoints(endpoints)?;
        let manager_active = active()?;
        ensure_no_unmanaged_process(state_directory, manager_active)?;
        let executable = replace_installed_executable(state_directory, false)?;
        write_atomic(
            service_definition,
            definition::render_systemd(
                &executable,
                state_directory,
                endpoints.as_deref(),
                anchor,
                router_mapping,
            )?
            .as_bytes(),
        )?;
        if manager_active {
            manager(&["--user", "stop", UNIT])?;
            super::wait_until_gone(active, STOP_TIMEOUT)?;
            wait_for_control(state_directory, false, STOP_TIMEOUT)?;
        }
        manager(&["--user", "daemon-reload"])?;
        manager(&["--user", "start", UNIT])?;
        wait_for_control(state_directory, true, START_TIMEOUT)?;
        status(state_directory, service_definition)
    }

    fn refresh(state_directory: &Path, service_definition: &Path) -> Result<Report, ServiceError> {
        preflight_restart_with_definition(state_directory, service_definition)?;
        let refreshed = super::refresh::install(state_directory)?;
        let restarted = restart(state_directory, service_definition);
        super::refresh::settle(state_directory, refreshed, restarted, || {
            status(state_directory, service_definition)
        })
    }

    pub(super) fn preflight_restart(state_directory: &Path) -> Result<(), ServiceError> {
        preflight_restart_with_definition(state_directory, &definition_path(false)?)
    }

    fn preflight_restart_with_definition(
        state_directory: &Path,
        service_definition: &Path,
    ) -> Result<(), ServiceError> {
        require_startable()?;
        if !validate_definition(service_definition)? {
            return Err(ServiceError::NotInstalled);
        }
        let _executable = executable::validate_installed()?;
        validate_state(state_directory)?;
        let manager_active = active()?;
        ensure_no_unmanaged_process(state_directory, manager_active)
    }

    fn status(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
        let installed = validate_definition(definition)?;
        if installed {
            let _executable = executable::validate_installed()?;
        }
        let manager_active = active()?;
        let ready = manager_active && control_is_ready(state_directory).unwrap_or(false);
        let mut result = report(MANAGER, installed, manager_active, ready);
        super::observation::observe_systemd(&mut result, state_directory, definition)?;
        Ok(result)
    }

    fn start(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
        require_startable()?;
        if !validate_definition(definition)? {
            return Err(ServiceError::NotInstalled);
        }
        let _executable = executable::validate_installed()?;
        validate_state(state_directory)?;
        let manager_active = active()?;
        ensure_no_unmanaged_process(state_directory, manager_active)?;
        if !manager_active {
            manager(&["--user", "start", UNIT])?;
        }
        wait_for_control(state_directory, true, START_TIMEOUT)?;
        status(state_directory, definition)
    }

    fn stop(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
        let installed = validate_definition(definition)?;
        if active()? {
            manager(&["--user", "stop", UNIT])?;
            super::wait_until_gone(active, STOP_TIMEOUT)?;
            wait_for_control(state_directory, false, STOP_TIMEOUT)?;
        }
        Ok(report(MANAGER, installed, false, false))
    }

    fn restart(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
        preflight_restart_with_definition(state_directory, definition)?;
        manager(&["--user", "restart", UNIT])?;
        wait_for_control(state_directory, true, START_TIMEOUT)?;
        status(state_directory, definition)
    }

    fn uninstall(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
        if active()? {
            manager(&["--user", "disable", "--now", UNIT])?;
            wait_for_control(state_directory, false, STOP_TIMEOUT)?;
        } else {
            let _disabled = manager_status(Path::new(SYSTEMCTL), &["--user", "disable", UNIT])?;
        }
        remove_definition(definition)?;
        manager(&["--user", "daemon-reload"])?;
        Ok(report(MANAGER, false, false, false))
    }
}
