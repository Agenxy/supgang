use std::path::{Path, PathBuf};

use super::{
    Action, Report, START_TIMEOUT, STOP_TIMEOUT, ServiceError, control_is_ready, definition, ensure_child_directory,
    ensure_no_unmanaged_process, executable, manager_status, owner_home, remove_definition,
    replace_installed_executable, report, validate_definition, validate_state, wait_for_control, write_atomic,
};

const MANAGER: &str = "launchd";
const LABEL: &str = "org.agenxy.supgang";
const LAUNCHCTL: &str = "/bin/launchctl";

pub(super) fn perform(state_directory: &Path, action: Action<'_>) -> Result<Report, ServiceError> {
    if super::system_boot::installed(state_directory)? {
        return super::system_boot::perform(state_directory, action);
    }
    if matches!(
        action,
        Action::Install { .. } | Action::Refresh | Action::Start | Action::Restart
    ) {
        require_user_domain()?;
    }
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
    let library = if create {
        ensure_child_directory(&home, "Library")?
    } else {
        home.join("Library")
    };
    let agents = if create {
        ensure_child_directory(&library, "LaunchAgents")?
    } else {
        library.join("LaunchAgents")
    };
    Ok(agents.join(format!("{LABEL}.plist")))
}

fn loaded_target() -> Result<Option<String>, ServiceError> {
    let uid = rustix::process::getuid().as_raw();
    let mut found = None;
    for domain in ["gui", "user"] {
        let target = format!("{domain}/{uid}/{LABEL}");
        if manager_status(Path::new(LAUNCHCTL), &["print", &target])? {
            if found.is_some() {
                return Err(ServiceError::UnmanagedProcess);
            }
            found = Some(target);
        }
    }
    Ok(found)
}

pub(super) fn domain() -> Result<String, ServiceError> {
    let path = definition_path(false)?;
    let legacy = if validate_definition(&path)? {
        read_definition(&path)?
            .as_dictionary()
            .and_then(|dict| dict.get("LimitLoadToSessionType"))
            .and_then(plist::Value::as_string)
            == Some("Background")
    } else {
        false
    };
    Ok(format!(
        "{}/{}",
        if legacy { "user" } else { "gui" },
        rustix::process::getuid().as_raw()
    ))
}

pub(super) fn read_definition(path: &Path) -> Result<plist::Value, ServiceError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > 32 * 1024 {
        return Err(ServiceError::UnsafeDefinition);
    }
    let mut bytes = Vec::new();
    file.take(32 * 1024 + 1).read_to_end(&mut bytes)?;
    plist::Value::from_reader(std::io::Cursor::new(bytes)).map_err(|_| ServiceError::UnsafeDefinition)
}

/// Rewrites only a legacy scheduling class, keeping every owner setting, so
/// the restart that follows runs the service in the class it needs.
fn upgrade_definition(service_definition: &Path) -> Result<(), ServiceError> {
    let Some(upgraded) = definition::upgraded_process_type(&read_definition(service_definition)?) else {
        return Ok(());
    };
    let mut bytes = Vec::new();
    upgraded
        .to_writer_xml(&mut bytes)
        .map_err(|_| ServiceError::UnsafeDefinition)?;
    write_atomic(service_definition, &bytes)
}

fn active() -> Result<bool, ServiceError> {
    loaded_target().map(|target| target.is_some())
}

fn install(
    state_directory: &Path,
    service_definition: &Path,
    endpoints: Option<&Path>,
    anchor: bool,
    router_mapping: bool,
) -> Result<Report, ServiceError> {
    let gui = format!("gui/{}", rustix::process::getuid().as_raw());
    if !manager_status(Path::new(LAUNCHCTL), &["print", &gui])? {
        return Err(ServiceError::NoMacosUserDomain);
    }
    validate_state(state_directory)?;
    super::guarded::validate(&state_directory.canonicalize()?, &owner_home()?)?;
    definition::validate_policy(endpoints, router_mapping)?;
    let endpoints = definition::validated_endpoints(endpoints)?;
    if let Some(path) = &endpoints {
        super::guarded::validate(path, &owner_home()?)?;
    }
    require_enabled(&gui)?;
    let was_active = active()?;
    ensure_no_unmanaged_process(state_directory, was_active)?;
    let executable = replace_installed_executable(state_directory, false)?;
    write_atomic(
        service_definition,
        definition::render_launchd(
            &executable,
            state_directory,
            endpoints.as_deref(),
            anchor,
            router_mapping,
        )?
        .as_bytes(),
    )?;
    if was_active {
        bootout()?;
        wait_for_control(state_directory, false, STOP_TIMEOUT)?;
    }
    bootstrap(service_definition)?;
    wait_for_control(state_directory, true, START_TIMEOUT)?;
    status(state_directory, service_definition)
}

fn refresh(state_directory: &Path, service_definition: &Path) -> Result<Report, ServiceError> {
    preflight_restart_with_definition(state_directory, service_definition)?;
    let refreshed = super::refresh::install(state_directory)?;
    upgrade_definition(service_definition)?;
    let restarted = restart(state_directory, service_definition);
    super::refresh::settle(state_directory, refreshed, restarted, || {
        status(state_directory, service_definition)
    })
}

pub(super) fn preflight_restart(state_directory: &Path) -> Result<(), ServiceError> {
    if super::system_boot::installed(state_directory)? {
        return super::system_boot::preflight_restart(state_directory);
    }
    require_user_domain()?;
    preflight_restart_with_definition(state_directory, &definition_path(false)?)
}

fn preflight_restart_with_definition(state_directory: &Path, service_definition: &Path) -> Result<(), ServiceError> {
    if !validate_definition(service_definition)? {
        return Err(ServiceError::NotInstalled);
    }
    let _executable = executable::validate_installed()?;
    require_enabled(&domain()?)?;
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
    let domain = domain()?;
    let target = loaded_target()?.unwrap_or_else(|| format!("{domain}/{LABEL}"));
    super::observation::observe_launchd(&mut result, state_directory, definition, &target)?;
    result.startup = if domain.starts_with("user/") {
        "manual-session-only"
    } else {
        "graphical-login"
    };
    Ok(result)
}

fn start(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
    require_enabled(&domain()?)?;
    if !validate_definition(definition)? {
        return Err(ServiceError::NotInstalled);
    }
    let _executable = executable::validate_installed()?;
    validate_state(state_directory)?;
    let manager_active = active()?;
    ensure_no_unmanaged_process(state_directory, manager_active)?;
    if !manager_active {
        bootstrap(definition)?;
    }
    wait_for_control(state_directory, true, START_TIMEOUT)?;
    status(state_directory, definition)
}

fn stop(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
    let installed = validate_definition(definition)?;
    if active()? {
        bootout()?;
        wait_for_control(state_directory, false, STOP_TIMEOUT)?;
    }
    Ok(report(MANAGER, installed, false, false))
}

fn restart(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
    preflight_restart_with_definition(state_directory, definition)?;
    let manager_active = active()?;
    if manager_active {
        bootout()?;
        wait_for_control(state_directory, false, STOP_TIMEOUT)?;
    }
    bootstrap(definition)?;
    wait_for_control(state_directory, true, START_TIMEOUT)?;
    status(state_directory, definition)
}

fn uninstall(state_directory: &Path, definition: &Path) -> Result<Report, ServiceError> {
    if active()? {
        bootout()?;
        wait_for_control(state_directory, false, STOP_TIMEOUT)?;
    }
    remove_definition(definition)?;
    Ok(report(MANAGER, false, false, false))
}

/// Requires an installed service that launchd has not loaded in any domain. A
/// service the owner disabled counts, since nothing here starts it.
pub(super) fn require_unloaded(state_directory: &Path) -> Result<(), ServiceError> {
    let boot = super::system_boot::installed(state_directory)?;
    if !boot && !validate_definition(&definition_path(false)?)? {
        return Err(ServiceError::NotInstalled);
    }
    if active()? || (boot && super::system_boot::active()?) {
        return Err(ServiceError::StillLoaded);
    }
    Ok(())
}

fn bootout() -> Result<(), ServiceError> {
    let target = loaded_target()?.ok_or(ServiceError::NotInstalled)?;
    if !manager_status(Path::new(LAUNCHCTL), &["bootout", &target])? {
        return Err(ServiceError::Manager);
    }
    super::wait_until_gone(
        || manager_status(Path::new(LAUNCHCTL), &["print", &target]),
        STOP_TIMEOUT,
    )
}

fn bootstrap(definition: &Path) -> Result<(), ServiceError> {
    let path = definition.to_str().ok_or(ServiceError::UnsafeDefinition)?;
    require_user_domain()?;
    require_enabled(&domain()?)?;
    if !manager_status(Path::new(LAUNCHCTL), &["bootstrap", &domain()?, path])? {
        return Err(ServiceError::Manager);
    }
    Ok(())
}

fn require_enabled(domain: &str) -> Result<(), ServiceError> {
    if super::observation::launchd_disabled(domain, LABEL)? {
        return Err(ServiceError::DisabledByOwner);
    }
    Ok(())
}

fn require_user_domain() -> Result<(), ServiceError> {
    if manager_status(Path::new(LAUNCHCTL), &["print", &domain()?])? {
        Ok(())
    } else {
        Err(ServiceError::NoMacosUserDomain)
    }
}
