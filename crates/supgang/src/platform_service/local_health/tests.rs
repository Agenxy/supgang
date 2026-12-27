use std::{path::Path, time::Duration};

use super::{
    Budget, Facts, Manager, assess, command_prefix, launchd_loaded, launchd_state_directory, systemd_facts,
    unit_names_state,
};
use crate::service_hold::Hold;

const SUPGANG: &str = "supgang";

fn installed(manager: Manager, loaded: bool, blocked: bool, login_startup: Option<bool>) -> Facts {
    Facts::Installed {
        manager,
        loaded,
        blocked,
        login_startup,
        not_lingering: None,
    }
}

fn unit(loaded: bool, enabled: bool, lingers: bool) -> Facts {
    Facts::Installed {
        manager: Manager::SystemdUser,
        loaded,
        blocked: false,
        login_startup: Some(enabled),
        not_lingering: (!lingers).then(|| "ana".to_owned()),
    }
}

fn agent() -> Manager {
    Manager::LaunchdAgent {
        domain: "gui/501".to_owned(),
    }
}

fn hold() -> Hold {
    Hold {
        reason: "moving house".to_owned(),
        since: 1_766_400_000,
    }
}

#[test]
fn a_stopped_or_disabled_service_warns_with_the_command_that_starts_it() {
    let stopped = assess(&installed(agent(), false, false, None), false, Ok(None), SUPGANG);
    assert_eq!((stopped.state, stopped.level), ("stopped", "warning"));
    assert_eq!(stopped.manager, Some("launchd"));
    assert_eq!(stopped.start_command.as_deref(), Some("supgang service start"));

    let disabled = assess(&installed(agent(), false, true, None), false, Ok(None), SUPGANG);
    assert_eq!((disabled.state, disabled.level), ("disabled", "warning"));
    assert_eq!(
        disabled.start_command.as_deref(),
        Some("launchctl enable gui/501/org.agenxy.supgang, then supgang service start")
    );

    let masked = assess(
        &installed(Manager::SystemdUser, false, true, Some(false)),
        false,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((masked.state, masked.level), ("disabled", "warning"));
    assert_eq!(
        masked.start_command.as_deref(),
        Some("systemctl --user unmask supgang.service, then supgang service start")
    );

    let inactive = assess(
        &installed(Manager::SystemdUser, false, false, Some(false)),
        false,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((inactive.state, inactive.level), ("stopped", "warning"));
    assert!(inactive.detail.contains("systemctl --user enable supgang.service"));

    let unhealthy = assess(&installed(agent(), true, false, None), false, Ok(None), SUPGANG);
    assert_eq!(unhealthy.state, "starting-or-unhealthy");
    assert_eq!(unhealthy.start_command.as_deref(), Some("supgang service restart"));

    let boot = assess(
        &installed(Manager::LaunchdBoot, false, false, None),
        false,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((boot.state, boot.manager), ("stopped", Some("launchd-system-boot")));
    assert!(
        boot.start_command
            .is_some_and(|command| command.contains("setup_macos.py --apply"))
    );
}

#[test]
fn a_hold_replaces_the_warning_until_the_service_runs() {
    let held = assess(&installed(agent(), false, true, None), false, Ok(Some(hold())), SUPGANG);
    assert_eq!((held.state, held.level), ("held", "ok"));
    assert_eq!(held.detail, "held: moving house, since 2025-12-22 10:40 UTC");
    assert_eq!(held.hold, Some(hold()));
    let unknown = assess(&Facts::Unknown("slow".to_owned()), false, Ok(Some(hold())), SUPGANG);
    assert_eq!(unknown.state, "held");
    let running = assess(&installed(agent(), true, false, None), true, Ok(Some(hold())), SUPGANG);
    assert_eq!((running.state, running.level, running.hold), ("running", "ok", None));
    let unreadable = assess(
        &installed(agent(), false, false, None),
        false,
        Err("the marker is malformed".to_owned()),
        SUPGANG,
    );
    assert_eq!((unreadable.state, unreadable.level), ("stopped", "warning"));
    assert!(unreadable.detail.ends_with("the marker is malformed"));
}

#[test]
fn notes_are_not_warnings() {
    let absent = assess(&Facts::NotInstalled, false, Ok(None), SUPGANG);
    assert_eq!((absent.state, absent.level), ("not-installed", "note"));
    assert_eq!(absent.start_command.as_deref(), Some("supgang service install"));
    let other = assess(&Facts::OtherStateDirectory, false, Ok(None), SUPGANG);
    assert_eq!((other.state, other.level), ("other-state-directory", "note"));
    let not_enabled = assess(
        &installed(Manager::SystemdUser, true, false, Some(false)),
        true,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((not_enabled.state, not_enabled.level), ("running", "note"));
    assert_eq!(
        not_enabled.start_command.as_deref(),
        Some("systemctl --user enable supgang.service")
    );
    let enabled = assess(
        &installed(Manager::SystemdUser, true, false, Some(true)),
        true,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((enabled.state, enabled.level), ("running", "ok"));
}

#[test]
fn an_unreadable_manager_is_unknown_never_stopped() {
    let unknown = assess(
        &Facts::Unknown("the time allowed for asking the service manager ran out".to_owned()),
        false,
        Ok(None),
        SUPGANG,
    );
    assert_eq!((unknown.state, unknown.level), ("unknown", "warning"));
    assert!(unknown.detail.contains("ran out"));
    assert_eq!(launchd_loaded(Some(0)), Ok(true));
    assert_eq!(launchd_loaded(Some(113)), Ok(false));
    assert!(launchd_loaded(Some(1)).is_err(), "a refused print is not a stopped job");
    assert!(launchd_loaded(None).is_err());
}

#[test]
fn an_exhausted_budget_asks_nothing() {
    let budget = Budget::new(Duration::ZERO, Duration::from_secs(2));
    let refused = budget.query("/nonexistent/launchctl", &["print"]);
    assert_eq!(
        refused,
        Err("the time allowed for asking the service manager ran out".to_owned())
    );
    let budget = Budget::new(Duration::from_secs(2), Duration::from_secs(2));
    assert!(budget.query("/nonexistent/launchctl", &["print"]).is_err());
}

#[test]
fn systemd_states_are_read_exactly() -> Result<(), String> {
    assert_eq!(
        systemd_facts("ActiveState=inactive\nUnitFileState=disabled\n", None)?,
        installed(Manager::SystemdUser, false, false, Some(false))
    );
    assert_eq!(
        systemd_facts("ActiveState=failed\nUnitFileState=masked\n", None)?,
        installed(Manager::SystemdUser, false, true, Some(false))
    );
    assert_eq!(
        systemd_facts("ActiveState=active\nUnitFileState=enabled\n", None)?,
        installed(Manager::SystemdUser, true, false, Some(true))
    );
    assert!(systemd_facts("ActiveState=active\n", None).is_err());
    assert!(
        systemd_facts(
            "ActiveState=active\nActiveState=inactive\nUnitFileState=enabled\n",
            None
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn the_definition_must_name_this_state_directory() {
    let mut job = plist::Dictionary::new();
    job.insert(
        "ProgramArguments".to_owned(),
        plist::Value::Array(
            ["/bin/supgang", "--json", "--state-dir", "/Users/a/state", "supervise"]
                .into_iter()
                .map(|argument| plist::Value::String(argument.to_owned()))
                .collect(),
        ),
    );
    assert_eq!(
        launchd_state_directory(&plist::Value::Dictionary(job)),
        Some("/Users/a/state")
    );
    assert_eq!(
        launchd_state_directory(&plist::Value::Dictionary(plist::Dictionary::new())),
        None
    );

    let unit = "[Service]\nExecStart=\"/home/a/sg\" --json --state-dir \"/home/a/$$S\" supervise --anchor\n";
    assert!(unit_names_state(unit, Path::new("/home/a/$S")));
    assert!(!unit_names_state(unit, Path::new("/home/a/other")));
    assert!(!unit_names_state("[Service]\n", Path::new("/home/a/$S")));
}

#[test]
fn the_command_names_a_state_directory_that_is_not_the_default() {
    assert_eq!(
        command_prefix(Path::new("/tmp/it's here")),
        "supgang --state-dir '/tmp/it'\\''s here'"
    );
}

#[test]
fn a_running_unit_that_would_not_return_says_why_and_how_to_fix_it() {
    const ENABLE: &str = "systemctl --user enable supgang.service";
    const LINGER: &str = "sudo loginctl enable-linger ana";
    let both = format!("{ENABLE}, then {LINGER}");
    for (enabled, lingers, command, words) in [
        (false, false, Some(both.as_str()), "stops when you log out"),
        (false, true, Some(ENABLE), "not enabled"),
        (true, false, Some(LINGER), "does not start before you log in"),
        (true, true, None, "Supgang is running"),
    ] {
        let running = assess(&unit(true, enabled, lingers), true, Ok(None), SUPGANG);
        assert_eq!(running.state, "running");
        assert_eq!(running.level, if command.is_some() { "note" } else { "ok" });
        assert_eq!(running.start_command.as_deref(), command);
        assert!(running.detail.contains(words), "{}", running.detail);

        // A stopped service first needs a start; the gaps come after it.
        let stopped = assess(&unit(false, enabled, lingers), false, Ok(None), SUPGANG);
        assert_eq!((stopped.state, stopped.level), ("stopped", "warning"));
        assert_eq!(stopped.start_command.as_deref(), Some("supgang service start"));
        assert_eq!(
            command.is_some_and(|command| stopped.detail.contains(command)),
            command.is_some()
        );
    }
}
