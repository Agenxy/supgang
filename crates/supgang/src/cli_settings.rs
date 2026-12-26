//! CLI rendering for bounded owner-only local settings.

use std::{io::Write, path::Path, process::ExitCode};

use serde::Serialize;

use crate::{
    cli::{ConfigCommand, render_error, render_json},
    control::{self, ControlReply, ControlRequest},
    settings::{self, Settings},
};

#[derive(Debug, Serialize)]
struct SettingsOutput {
    schema: &'static str,
    status: &'static str,
    address_history: usize,
    relay_serving: &'static str,
    /// Whether other members may ask this computer to sign or create keys.
    remote_signing: &'static str,
    /// When `remote_signing` is in force.
    remote_signing_applies: &'static str,
    source: &'static str,
    /// What became of the earlier limits, when the saved settings were missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    lost_limits: Option<&'static str>,
    applies_on: &'static str,
}

mod silence;

const LIMITS_FORGOTTEN: &str = "the saved settings were missing, so every earlier choice in them is forgotten and \
     nobody can tell what it was; what you did not set in this command has its default, so check both limits";

pub fn config(
    state_directory: &Path,
    command: Option<&ConfigCommand>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let (result, source) = match command {
        Some(ConfigCommand::Silence {
            after_hours,
            default,
            member,
        }) => {
            return silence::config(
                state_directory,
                (*after_hours, *default),
                member.as_deref(),
                json,
                output,
                error,
            );
        }
        None => match settings::load(state_directory) {
            Ok(settings) => (settings, "settings-or-default"),
            Err(settings_error) => {
                return render_error(
                    json,
                    &settings::explain(state_directory, &settings_error),
                    output,
                    error,
                );
            }
        },
        Some(ConfigCommand::Set {
            address_history,
            relay_serving,
            remote_signing,
            forget_lost_limits,
        }) => match settings::update(
            state_directory,
            address_history.map(usize::from),
            *relay_serving,
            *remote_signing,
            (*forget_lost_limits).into(),
        ) {
            Ok(settings) => (settings, "settings.toml"),
            Err(settings_error) => {
                return render_error(
                    json,
                    &settings::explain(state_directory, &settings_error),
                    output,
                    error,
                );
            }
        },
    };
    let forgotten = matches!(
        command,
        Some(ConfigCommand::Set {
            forget_lost_limits: true,
            ..
        })
    );
    render_settings(
        result,
        source,
        forgotten.then_some(LIMITS_FORGOTTEN),
        remote_signing_applies(state_directory),
        json,
        output,
        error,
    )
}

/// When the saved remote-signing setting is in force. An older service still
/// running does not know the setting, so the owner must not be told that it
/// applies.
fn remote_signing_applies(state_directory: &Path) -> &'static str {
    match control::request(state_directory, ControlRequest::Status) {
        Ok(Some(ControlReply::Status { value })) if value.obeys_remote_signing => "now",
        Ok(Some(ControlReply::Status { .. })) => "after-service-restart",
        Ok(None) => "next-service-start",
        Ok(Some(_)) | Err(_) => "unknown",
    }
}

fn render_settings(
    settings: Settings,
    source: &'static str,
    lost_limits: Option<&'static str>,
    remote_signing_applies: &'static str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = SettingsOutput {
        schema: "supgang.settings/v1",
        status: "ok",
        address_history: settings.address_history(),
        relay_serving: if settings.relay_serving() { "on" } else { "off" },
        remote_signing: if settings.remote_signing() { "on" } else { "off" },
        remote_signing_applies,
        source,
        lost_limits,
        applies_on: "next-service-start",
    };
    if json {
        render_json(&result, output, error)
    } else if writeln!(
        output,
        "Saved peer address history: {}\nRelay serving: {} (applies at once)\nSigning and key creation for other members: {} ({})\nRestart the service to apply the address history.{}",
        result.address_history,
        result.relay_serving,
        result.remote_signing,
        match result.remote_signing_applies {
            "now" => "in force now",
            "next-service-start" => "the service is stopped; in force from its first session",
            "after-service-restart" => "NOT in force: the running service is older and ignores it; restart the service",
            _ => "the running service could not be asked; check `supgang status`",
        },
        result.lost_limits.map_or_else(String::new, |lost| format!("\nWarning: {lost}."))
    )
    .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
