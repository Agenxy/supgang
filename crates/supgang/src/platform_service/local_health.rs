//! Whether this computer's own background service is running, and if not, why
//! and how to start it, for `status`, `doctor` and the MCP `status` tool.
//!
//! The check only reads: the service definition, then at most two bounded
//! manager queries (`launchctl print` and `print-disabled`, or one
//! `systemctl --user show`). It never starts, stops, enables or loads anything,
//! and asks the manager nothing unless the installed definition names this
//! state directory.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::service_hold::{self, Hold};

/// Time allowed for the manager queries of one check.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    deadline: Instant,
    per_call: Duration,
}

impl Budget {
    /// For `status` and the MCP `status` tool: about three seconds in all.
    #[must_use]
    pub fn quick() -> Self {
        Self::new(Duration::from_secs(3), Duration::from_secs(2))
    }

    /// For `doctor`, which may wait for a slow manager.
    #[must_use]
    pub fn thorough() -> Self {
        Self::new(Duration::from_secs(12), Duration::from_secs(5))
    }

    fn new(total: Duration, per_call: Duration) -> Self {
        Self {
            deadline: Instant::now() + total,
            per_call,
        }
    }

    /// Runs one manager query within what is left of the budget, returning its
    /// exit code (`None` if it was ended by a signal) and output.
    fn query(&self, program: &str, arguments: &[&str]) -> Result<(Option<i32>, String), String> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the time allowed for asking the service manager ran out".to_owned());
        }
        let (status, text) = super::observation::bounded_output(Path::new(program), arguments, left.min(self.per_call))
            .map_err(|_| format!("`{program}` did not answer in time or could not be run"))?;
        Ok((status.code(), text))
    }
}

/// Which manager runs the installed service.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "each platform's probe builds only its own managers")
)]
pub enum Manager {
    /// A launchd agent in `domain`, such as `gui/501`.
    LaunchdAgent { domain: String },
    /// The administrator-installed launchd boot job for this account.
    LaunchdBoot,
    /// A systemd user unit.
    SystemdUser,
}

/// What the manager says about the installed service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Facts {
    NotInstalled,
    /// The installed service keeps its state in another directory.
    OtherStateDirectory,
    /// The manager could not be read; why.
    Unknown(String),
    Installed {
        manager: Manager,
        /// Loaded by launchd, or active, activating or deactivating in systemd.
        loaded: bool,
        /// launchd disabled it, or systemd has it masked: it cannot start.
        blocked: bool,
        /// systemd only: whether the unit is enabled to start at login.
        login_startup: Option<bool>,
        /// systemd only: this account's name, if it does not linger, so that
        /// its services run only while it is logged in.
        not_lingering: Option<String>,
    },
}

/// The result shown to the owner and to MCP clients.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalService {
    /// `running`, `held`, `stopped`, `disabled`, `starting-or-unhealthy`,
    /// `not-installed`, `other-state-directory` or `unknown`.
    pub state: &'static str,
    /// `ok`, `note` or `warning`.
    pub level: &'static str,
    /// `launchd`, `launchd-system-boot`, `systemd-user`, or none.
    pub manager: Option<&'static str>,
    /// One plain sentence.
    pub detail: String,
    /// The exact command that starts or repairs the service, if one helps.
    pub start_command: Option<String>,
    /// The owner's local hold, shown while the service is not running.
    pub hold: Option<Hold>,
}

/// Checks the service for the state in `state_directory`. `running` is
/// whether its control socket answered.
#[must_use]
pub fn check(state_directory: &Path, running: bool, budget: Budget) -> LocalService {
    let hold = service_hold::load(state_directory);
    assess(
        &probe(state_directory, &budget),
        running,
        hold,
        &command_prefix(state_directory),
    )
}

/// `supgang`, with `--state-dir` when the state is not in the default place.
fn command_prefix(state_directory: &Path) -> String {
    let default = crate::storage::default_state_directory().ok();
    if default.is_some_and(|default| same_directory(&default, state_directory)) {
        return "supgang".to_owned();
    }
    let text = state_directory.display().to_string();
    format!("supgang --state-dir '{}'", text.replace('\'', "'\\''"))
}

fn same_directory(left: &Path, right: &Path) -> bool {
    left == right
        || matches!(
            (std::fs::canonicalize(left), std::fs::canonicalize(right)),
            (Ok(left), Ok(right)) if left == right
        )
}

const fn manager_name(manager: &Manager) -> &'static str {
    match manager {
        Manager::LaunchdAgent { .. } => "launchd",
        Manager::LaunchdBoot => "launchd-system-boot",
        Manager::SystemdUser => "systemd-user",
    }
}

const BOOT_SETUP: &str = "uv run --script tools/setup_macos.py --apply (from a Supgang checkout)";
const SYSTEMD_ENABLE: &str = "systemctl --user enable supgang.service";

/// What keeps an installed systemd unit from running whenever the computer
/// does, and the commands that change it. launchd needs neither step.
fn systemd_gaps(login_startup: Option<bool>, not_lingering: Option<&str>) -> Option<(&'static str, String)> {
    let linger = not_lingering.map(|account| format!("sudo loginctl enable-linger {account}"));
    match (login_startup == Some(false), linger) {
        (true, Some(linger)) => Some((
            "its unit is not enabled and this account does not linger, so it stops when you log out and does not start again after logout or reboot",
            format!("{SYSTEMD_ENABLE}, then {linger}"),
        )),
        (true, None) => Some((
            "its unit is not enabled, so it does not start again after a reboot",
            SYSTEMD_ENABLE.to_owned(),
        )),
        (false, Some(linger)) => Some((
            "this account does not linger, so it stops when you log out and does not start before you log in",
            linger,
        )),
        (false, None) => None,
    }
}

/// Turns the manager's facts, the control socket and the hold into what to
/// show. Pure, so every case is tested without a manager.
#[must_use]
pub fn assess(facts: &Facts, running: bool, hold: Result<Option<Hold>, String>, supgang: &str) -> LocalService {
    let manager = match facts {
        Facts::Installed { manager, .. } => Some(manager_name(manager)),
        _ => None,
    };
    let make = |state, level, detail: String, start_command: Option<String>| LocalService {
        state,
        level,
        manager,
        detail,
        start_command,
        hold: None,
    };
    if running {
        return match facts {
            Facts::Installed {
                manager: Manager::SystemdUser,
                login_startup,
                not_lingering,
                ..
            } => match systemd_gaps(*login_startup, not_lingering.as_deref()) {
                Some((gap, command)) => make(
                    "running",
                    "note",
                    format!("Supgang is running, but {gap}"),
                    Some(command),
                ),
                None => make("running", "ok", "Supgang is running".to_owned(), None),
            },
            Facts::Installed {
                manager: Manager::LaunchdAgent { domain },
                blocked: true,
                ..
            } => make(
                "running",
                "note",
                "Supgang is running, but launchd has it disabled, so it does not start at the next login".to_owned(),
                Some(format!("launchctl enable {domain}/{}", super::LABEL)),
            ),
            _ => make("running", "ok", "Supgang is running".to_owned(), None),
        };
    }
    let start = format!("{supgang} service start");
    let problem = match hold {
        Ok(Some(hold)) => {
            return LocalService {
                state: "held",
                level: "ok",
                manager,
                detail: format!("held: {}, since {}", hold.reason, service_hold::human_time(hold.since)),
                start_command: Some(match facts {
                    Facts::Installed {
                        manager: Manager::LaunchdBoot,
                        ..
                    } => BOOT_SETUP.to_owned(),
                    _ => start,
                }),
                hold: Some(hold),
            };
        }
        Ok(None) => None,
        Err(problem) => Some(problem),
    };
    let mut result = match facts {
        Facts::NotInstalled => make(
            "not-installed",
            "note",
            "Supgang is not installed as a background service".to_owned(),
            Some(format!("{supgang} service install")),
        ),
        Facts::OtherStateDirectory => make(
            "other-state-directory",
            "note",
            "the installed background service keeps its state in another directory".to_owned(),
            None,
        ),
        Facts::Unknown(reason) => make(
            "unknown",
            "warning",
            format!("Supgang is not running here, and the service manager could not be checked: {reason}"),
            Some(format!("{supgang} service status")),
        ),
        Facts::Installed {
            manager,
            loaded,
            blocked,
            login_startup,
            not_lingering,
        } => {
            let gaps = systemd_gaps(*login_startup, not_lingering.as_deref());
            installed(manager, *loaded, *blocked, gaps, &start, make)
        }
    };
    if let Some(problem) = problem {
        result.level = "warning";
        result.detail = format!("{}; {problem}", result.detail);
    }
    result
}

fn installed(
    manager: &Manager,
    loaded: bool,
    blocked: bool,
    gaps: Option<(&'static str, String)>,
    start: &str,
    make: impl Fn(&'static str, &'static str, String, Option<String>) -> LocalService,
) -> LocalService {
    if blocked {
        let (who, command) = match manager {
            Manager::LaunchdAgent { domain } => (
                "launchd has it disabled",
                format!("launchctl enable {domain}/{}, then {start}", super::LABEL),
            ),
            Manager::LaunchdBoot => ("launchd has the boot job disabled", BOOT_SETUP.to_owned()),
            Manager::SystemdUser => (
                "its systemd unit is masked",
                format!("systemctl --user unmask supgang.service, then {start}"),
            ),
        };
        return make(
            "disabled",
            "warning",
            format!("Supgang is stopped and cannot start: {who}"),
            Some(command),
        );
    }
    let boot = matches!(manager, Manager::LaunchdBoot);
    if loaded {
        return make(
            "starting-or-unhealthy",
            "warning",
            "the service manager has Supgang loaded, but it is not answering".to_owned(),
            Some(if boot {
                BOOT_SETUP.to_owned()
            } else {
                start.replace(" service start", " service restart")
            }),
        );
    }
    let mut detail = "Supgang is installed but stopped, so this computer is silent to its peers".to_owned();
    if let Some((gap, command)) = gaps {
        detail.push_str("; also, ");
        detail.push_str(gap);
        detail.push_str(" (");
        detail.push_str(&command);
        detail.push(')');
    }
    make(
        "stopped",
        "warning",
        detail,
        Some(if boot { BOOT_SETUP.to_owned() } else { start.to_owned() }),
    )
}

/// What `launchctl print` says: exit 0 for a loaded job, 113 for none.
#[cfg(any(target_os = "macos", test))]
fn launchd_loaded(code: Option<i32>) -> Result<bool, String> {
    match code {
        Some(0) => Ok(true),
        Some(113) => Ok(false),
        _ => Err("launchd would not say whether the job is loaded (it may need administrator rights)".to_owned()),
    }
}

/// Reads `systemctl show --property=ActiveState,UnitFileState` output.
#[cfg(any(target_os = "linux", test))]
fn systemd_facts(text: &str, not_lingering: Option<String>) -> Result<Facts, String> {
    let active = super::observation::systemd_field(text, "ActiveState")
        .ok_or_else(|| "systemd did not report the unit's state".to_owned())?;
    let file = super::observation::systemd_field(text, "UnitFileState")
        .ok_or_else(|| "systemd did not report the unit's enablement".to_owned())?;
    Ok(Facts::Installed {
        manager: Manager::SystemdUser,
        loaded: matches!(active, "active" | "activating" | "deactivating" | "reloading"),
        blocked: super::observation::systemd_blocked(file),
        login_startup: Some(!matches!(file, "disabled" | "masked" | "masked-runtime")),
        not_lingering,
    })
}

/// The directory after `--state-dir` in a launchd job's arguments.
#[cfg(any(target_os = "macos", test))]
fn launchd_state_directory(value: &plist::Value) -> Option<&str> {
    let arguments = value
        .as_dictionary()?
        .get("ProgramArguments")?
        .as_array()?
        .iter()
        .map(plist::Value::as_string)
        .collect::<Option<Vec<_>>>()?;
    let position = arguments.iter().position(|argument| *argument == "--state-dir")?;
    arguments.get(position + 1).copied()
}

#[cfg(test)]
const fn probe(_state_directory: &Path, _budget: &Budget) -> Facts {
    // Tests never ask the real manager of the computer running them.
    Facts::NotInstalled
}

#[cfg(all(target_os = "macos", not(test)))]
fn probe(state_directory: &Path, budget: &Budget) -> Facts {
    macos_probe(state_directory, budget).unwrap_or_else(Facts::Unknown)
}

#[cfg(all(target_os = "macos", not(test)))]
fn macos_probe(state_directory: &Path, budget: &Budget) -> Result<Facts, String> {
    const LAUNCHCTL: &str = "/bin/launchctl";
    let uid = rustix::process::getuid().as_raw();
    let boot_definition = Path::new("/Library/LaunchDaemons").join(format!("{}.{uid}.plist", super::LABEL));
    // A boot job for another state directory leaves the agent to be checked.
    let elsewhere = match std::fs::symlink_metadata(&boot_definition) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err("the boot job's definition could not be examined".to_owned()),
        Ok(_) => {
            let value = super::macos::read_definition(&boot_definition)
                .map_err(|_| "the boot job's definition is unreadable".to_owned())?;
            if launchd_state_directory(&value)
                .is_some_and(|installed| same_directory(Path::new(installed), state_directory))
            {
                if !super::system_boot::installed(state_directory)
                    .map_err(|_| "the boot job's definition could not be verified".to_owned())?
                {
                    return Err("the boot job's definition changed while it was read".to_owned());
                }
                let label = format!("{}.{uid}", super::LABEL);
                return launchd_facts(budget, LAUNCHCTL, "system", &label, Manager::LaunchdBoot);
            }
            true
        }
    };
    let definition = super::macos::definition_path(false).map_err(|_| "the home directory is unsafe".to_owned())?;
    match super::validate_definition(&definition) {
        Ok(false) if elsewhere => return Ok(Facts::OtherStateDirectory),
        Ok(false) => return Ok(Facts::NotInstalled),
        Ok(true) => {}
        Err(_) => return Err("the service definition is unsafe".to_owned()),
    }
    let value =
        super::macos::read_definition(&definition).map_err(|_| "the service definition is unreadable".to_owned())?;
    match launchd_state_directory(&value) {
        Some(installed) if same_directory(Path::new(installed), state_directory) => {}
        _ => return Ok(Facts::OtherStateDirectory),
    }
    let domain = super::macos::domain().map_err(|_| "the service definition is unreadable".to_owned())?;
    launchd_facts(
        budget,
        LAUNCHCTL,
        &domain,
        super::LABEL,
        Manager::LaunchdAgent { domain: domain.clone() },
    )
}

#[cfg(all(target_os = "macos", not(test)))]
fn launchd_facts(
    budget: &Budget,
    launchctl: &str,
    domain: &str,
    label: &str,
    manager: Manager,
) -> Result<Facts, String> {
    let (code, text) = budget.query(launchctl, &["print-disabled", domain])?;
    if code != Some(0) {
        return Err("launchd would not list its disabled jobs (it may need administrator rights)".to_owned());
    }
    let blocked = super::observation::disabled_field(&text, label)
        .map_err(|_| "launchd's list of disabled jobs is unreadable".to_owned())?;
    let (code, _) = budget.query(launchctl, &["print", &format!("{domain}/{label}")])?;
    Ok(Facts::Installed {
        manager,
        loaded: launchd_loaded(code)?,
        blocked,
        login_startup: None,
        not_lingering: None,
    })
}

#[cfg(all(target_os = "linux", not(test)))]
fn probe(state_directory: &Path, budget: &Budget) -> Facts {
    linux_probe(state_directory, budget).unwrap_or_else(Facts::Unknown)
}

#[cfg(all(target_os = "linux", not(test)))]
fn linux_probe(state_directory: &Path, budget: &Budget) -> Result<Facts, String> {
    let definition = super::linux::definition_path(false).map_err(|error| error.to_string())?;
    match super::validate_definition(&definition) {
        Ok(false) => return Ok(Facts::NotInstalled),
        Ok(true) => {}
        Err(error) => return Err(error.to_string()),
    }
    let unit = read_unit(&definition).ok_or_else(|| "the service unit is unreadable".to_owned())?;
    if !unit_names_state(&unit, state_directory) {
        return Ok(Facts::OtherStateDirectory);
    }
    super::user_session::require_manager().map_err(|error| error.to_string())?;
    let (code, text) = budget.query(
        "/usr/bin/systemctl",
        &[
            "--user",
            "show",
            "supgang.service",
            "--property=ActiveState,UnitFileState",
        ],
    )?;
    if code != Some(0) {
        return Err("systemd would not report the unit".to_owned());
    }
    let not_lingering = (super::user_session::lingering() == Some(false))
        .then(super::user_session::account)
        .flatten();
    systemd_facts(&text, not_lingering)
}

/// Reads at most 32 KiB of a unit file that is already validated.
#[cfg(all(target_os = "linux", not(test)))]
fn read_unit(path: &Path) -> Option<String> {
    use std::io::Read as _;
    const MAX_UNIT: u64 = 32 * 1024;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    let count = file.take(MAX_UNIT + 1).read_to_end(&mut bytes).ok()?;
    if u64::try_from(count).ok()? > MAX_UNIT {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Whether a unit's `ExecStart` runs Supgang on `state_directory`, spelled as
/// given or as its canonical path.
#[cfg(any(target_os = "linux", test))]
fn unit_names_state(unit: &str, state_directory: &Path) -> bool {
    let Some(exec) = unit.lines().find_map(|line| line.strip_prefix("ExecStart=")) else {
        return false;
    };
    let canonical = std::fs::canonicalize(state_directory).ok();
    [Some(state_directory), canonical.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|path| super::definition::systemd_argument(path).ok())
        .any(|argument| exec.contains(&format!(" --state-dir {} supervise", argument.replace('$', "$$"))))
}

#[cfg(test)]
mod tests;
