//! Plain-language service and Internet-reachability status.

use std::{io::Write, path::Path, process::ExitCode};

use serde::Serialize;

use crate::{
    VERSION,
    cli::{render_error, render_json},
    control::{self, ControlReply, ControlRequest, ControlStatus},
    member_silence::human_duration,
    platform_service::local_health::{self, LocalService},
    state,
};

const EXIT_FAILURE: u8 = 3;

#[derive(Debug, Serialize)]
struct StatusOutput {
    schema: &'static str,
    status: &'static str,
    version: &'static str,
    commit: &'static str,
    running_version: Option<String>,
    running_commit: Option<String>,
    version_note: Option<&'static str>,
    update_notice: Option<crate::release::UpdateNotice>,
    name: String,
    hive_id: String,
    node_id: String,
    service: &'static str,
    listen: Option<String>,
    active_peers: Option<usize>,
    known_peers: Option<usize>,
    router_mapping: Option<String>,
    internet_reachability: Option<String>,
    connection_recovery: Option<String>,
    mode: Option<String>,
    recent_connections: Option<Vec<crate::control::ConnectionEvent>>,
    /// Members the owner blocked on this computer, by node identity.
    blocked_members: Vec<String>,
    /// Whether other members' signing and key requests are admitted: `on`,
    /// `off`, `unreadable` (refused), or `not-enforced` by an older service.
    remote_signing: &'static str,
    /// Files of the owner's limits that are missing or unusable, and what to do.
    limit_problems: Vec<String>,
    /// Files of the owner's limits that are not what Supgang last wrote to
    /// them, as when an older copy was put back. Supgang still uses them.
    limit_warnings: Vec<String>,
    /// Whether the running service keeps its tunnel record.
    tunnel_log: Option<crate::tunnel_log::Health>,
    /// Exposures limited to named members; `supgang exposures` lists who.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    limited_exposures: Vec<String>,
    /// What the background-service manager says, the owner's local hold, and
    /// the command that starts a stopped service.
    local_service: LocalService,
    /// Members this computer has heard nothing from for longer than the
    /// owner's limit, counted only while its service ran.
    silent_members: Vec<SilentMember>,
}

/// A member past its silence limit. Says how long nothing was heard, never
/// whether the member is on or off.
#[derive(Debug, Serialize)]
struct SilentMember {
    name: String,
    node_id: String,
    unheard_seconds: u64,
    silent_after_seconds: u64,
}

/// The silent members, or none when the fleet cannot be read: status reports
/// that failure elsewhere, and silence is never worth failing for.
fn silent_members(state_directory: &Path) -> Vec<SilentMember> {
    let Ok(peers) = super::peers_snapshot(state_directory) else {
        return Vec::new();
    };
    crate::member_silence::silent(&peers)
        .into_iter()
        .filter_map(|row| {
            let silence = row.silence.as_ref()?;
            Some(SilentMember {
                name: row.gang_name.as_deref().unwrap_or(&row.name).to_owned(),
                node_id: row.node_id.clone(),
                unheard_seconds: silence.unheard_seconds,
                silent_after_seconds: silence.silent_after_seconds,
            })
        })
        .collect()
}

pub fn status(state_directory: &Path, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let setting = crate::settings::load_or_explain(state_directory).map(crate::settings::Settings::remote_signing);
    let blocks = crate::member_block::load(state_directory);
    let warnings = (
        crate::settings::limit_file_warnings(state_directory),
        silent_members(state_directory),
    );
    match control::request(state_directory, ControlRequest::Status) {
        Ok(Some(ControlReply::Status { value })) => {
            return render_status(
                (&value.name, &value.hive_id, &value.node_id),
                RuntimeView::Running(&value, setting, blocks.err()),
                (
                    warnings,
                    local_health::check(state_directory, true, local_health::Budget::quick()),
                ),
                json,
                output,
                error,
            );
        }
        Ok(Some(ControlReply::Error { message, .. })) => return render_error(json, &message, output, error),
        Ok(Some(_)) => return render_error(json, "local service returned an unexpected response", output, error),
        Ok(None) => {}
        Err(control_error) => return render_error(json, &control_error.to_string(), output, error),
    }
    match state::open_read_only(state_directory) {
        Ok(state) => {
            let blocked = match blocks {
                Ok(blocked) => blocked.node_ids(),
                Err(message) => return render_error(json, &message, output, error),
            };
            let node_id = state.identity().device.node_id();
            let name = match crate::profile::load(state_directory) {
                Ok(name) => name,
                Err(profile_error) => return render_error(json, &profile_error.to_string(), output, error),
            };
            render_status(
                (
                    name.as_str(),
                    &state.identity().hive_id.to_string(),
                    &node_id.to_string(),
                ),
                RuntimeView::Stopped { blocked, setting },
                (
                    warnings,
                    local_health::check(state_directory, false, local_health::Budget::quick()),
                ),
                json,
                output,
                error,
            )
        }
        Err(storage_error) => render_error(json, &storage_error.to_string(), output, error),
    }
}

/// What is known of the service: its own report, or what its saved state says.
/// `setting` is the saved remote-signing setting, or why it cannot be read. A
/// running service also has the reason its saved block list is unusable.
enum RuntimeView<'a> {
    Running(&'a ControlStatus, Result<bool, String>, Option<String>),
    Stopped {
        blocked: Vec<String>,
        setting: Result<bool, String>,
    },
}

/// `who` is the computer's name, hive and node; `limit_warnings` what
/// [`crate::settings::limit_file_warnings`] says, with the silent members,
/// and `local_service` what [`local_health::check`] found.
fn render_status(
    (name, hive_id, node_id): (&str, &str, &str),
    view: RuntimeView<'_>,
    ((limit_warnings, silent_members), local_service): ((Vec<String>, Vec<SilentMember>), LocalService),
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let (runtime, blocked_members, setting, list_problem) = match view {
        RuntimeView::Running(value, setting, list) => (Some(value), value.blocked_members.clone(), setting, list),
        RuntimeView::Stopped { blocked, setting } => (None, blocked, setting, None),
    };
    let remote_signing = setting.as_ref().ok().copied();
    let result = StatusOutput {
        schema: "supgang.status/v4",
        status: "ok",
        version: VERSION,
        commit: crate::SOURCE_COMMIT,
        running_version: runtime.map(|value| value.version.clone()),
        running_commit: runtime.and_then(|value| (!value.commit.is_empty()).then(|| value.commit.clone())),
        version_note: runtime.and_then(|value| crate::platform_service::observation::version_note(&value.version)),
        update_notice: runtime.and_then(|value| value.update_notice.clone()),
        name: name.to_owned(),
        hive_id: hive_id.to_owned(),
        node_id: node_id.to_owned(),
        service: if runtime.is_some() { "running" } else { "stopped" },
        listen: runtime.map(|value| value.listen.clone()),
        active_peers: runtime.map(|value| value.active_peers),
        known_peers: runtime.map(|value| value.known_peers),
        router_mapping: runtime.map(|value| value.router_mapping.clone()),
        internet_reachability: runtime.map(|value| value.internet_reachability.clone()),
        connection_recovery: runtime.map(|value| value.connection_recovery.clone()),
        mode: runtime.map(|value| value.mode.clone()),
        recent_connections: runtime.map(|value| value.recent_connections.clone()),
        blocked_members,
        remote_signing: match (remote_signing, runtime) {
            (Some(true), _) => "on",
            (_, Some(value)) if !value.obeys_remote_signing => "not-enforced",
            (Some(false), _) => "off",
            (None, _) => "unreadable",
        },
        limit_problems: setting.err().into_iter().chain(list_problem).collect(),
        limit_warnings,
        tunnel_log: runtime.and_then(|value| value.tunnel_log.clone()),
        limited_exposures: runtime.map_or_else(Vec::new, |value| value.limited_exposures.clone()),
        local_service,
        silent_members,
    };
    if json {
        render_json(&result, output, error)
    } else {
        render_status_human(&result, output)
    }
}

fn render_status_human(result: &StatusOutput, output: &mut dyn Write) -> ExitCode {
    if let Some(note) = result.version_note
        && writeln!(
            output,
            "Client version: {}; running version: {}. {note}",
            result.version,
            result
                .running_version
                .as_deref()
                .filter(|version| !version.is_empty())
                .unwrap_or("unknown (older service)")
        )
        .is_err()
    {
        return ExitCode::from(EXIT_FAILURE);
    }
    let header = writeln!(
        output,
        "Version: {} ({})\nHive: {}\nThis computer: {} [{}]\nService: {}",
        result.version,
        crate::release::short_commit(result.commit),
        result.hive_id,
        result.name,
        result.node_id.chars().take(8).collect::<String>(),
        if result.local_service.state == "held" {
            result.local_service.detail.as_str()
        } else {
            result.service
        }
    );
    if header.is_err() || render_local_service(&result.local_service, output).is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    if let Some(notice) = &result.update_notice {
        let label = if notice.kind == "update-available" {
            "Update notice"
        } else {
            "Build notice"
        };
        if writeln!(output, "{label}: {}", notice.summary).is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    let runtime = result
        .listen
        .as_ref()
        .zip(result.active_peers)
        .zip(result.known_peers)
        .zip(result.router_mapping.as_deref())
        .zip(result.internet_reachability.as_deref())
        .zip(result.connection_recovery.as_deref())
        .zip(result.mode.as_deref());
    if runtime.is_some_and(|((((((listen, active), known), mapping), reachability), recovery), mode)| {
            writeln!(
                output,
                "Role: {}\nListening: {listen}\nPeers connected now: {active} of {known}\nRouter mapping: {}\nInternet reachability: {}\nConnection recovery: {}",
                human_mode(mode),
                human_router_mapping(mapping),
                human_reachability(reachability),
                human_connection_recovery(recovery)
            )
            .is_err()
        })
    {
        return ExitCode::from(EXIT_FAILURE);
    }
    if render_access(result, output).is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    render_recent_connections(result.recent_connections.as_deref().unwrap_or_default(), output)
}

/// A warning or note about the background service, with what to run.
fn render_local_service(service: &LocalService, output: &mut dyn Write) -> std::io::Result<()> {
    let label = match service.level {
        "warning" => "Warning",
        "note" => "Note",
        _ => return Ok(()),
    };
    match &service.start_command {
        Some(command) => writeln!(output, "{label}: {}. Run: {command}", service.detail),
        None => writeln!(output, "{label}: {}.", service.detail),
    }
}

/// Who is blocked here and whether tunnel use is being recorded.
fn render_access(result: &StatusOutput, output: &mut dyn Write) -> std::io::Result<()> {
    if !result.blocked_members.is_empty() {
        writeln!(
            output,
            "Blocked on this computer: {} (supgang blocked)",
            result.blocked_members.len()
        )?;
    }
    let requests = "Signing and key creation for other members";
    match result.remote_signing {
        "off" => writeln!(output, "{requests}: refused (supgang config)")?,
        "unreadable" => writeln!(
            output,
            "{requests}: refused, because the settings file is missing or cannot be read"
        )?,
        "not-enforced" => writeln!(
            output,
            "{requests}: turned off, but the running service is older and still admits them; restart the service"
        )?,
        _ => {}
    }
    if !result.limited_exposures.is_empty() {
        writeln!(
            output,
            "Limited to named members: {} (supgang exposures)",
            result.limited_exposures.join(", ")
        )?;
    }
    if !result.silent_members.is_empty() {
        let names = result
            .silent_members
            .iter()
            .map(|member| format!("{} ({})", member.name, human_duration(member.unheard_seconds)))
            .collect::<Vec<_>>();
        writeln!(
            output,
            "Nothing heard for longer than their limit, while this computer's service ran: {} (supgang peers)",
            names.join(", ")
        )?;
    }
    for problem in &result.limit_problems {
        writeln!(output, "Problem: {problem}")?;
    }
    for warning in &result.limit_warnings {
        writeln!(output, "Warning: {warning}")?;
    }
    let Some(log) = &result.tunnel_log else {
        return Ok(());
    };
    match (&log.failure, log.lost) {
        (Some(failure), lost) => writeln!(
            output,
            "Tunnel record: NOT being written ({failure}); {lost} events lost; tunnels are unaffected, and Supgang keeps \
             retrying. Check free space and the permissions of the state directory."
        ),
        (None, 0) => writeln!(output, "Tunnel record: being kept (supgang tunnel-log)"),
        (None, lost) => writeln!(
            output,
            "Tunnel record: being kept (supgang tunnel-log); {lost} events were lost since the service started"
        ),
    }
}

/// Shows the last few connection changes, newest last, by age and path kind.
fn render_recent_connections(events: &[crate::control::ConnectionEvent], output: &mut dyn Write) -> ExitCode {
    const SHOWN: usize = 8;
    if events.is_empty() {
        return ExitCode::SUCCESS;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let mut written = writeln!(output, "Recent connections:");
    for event in events.iter().skip(events.len().saturating_sub(SHOWN)) {
        let age = now.saturating_sub(event.at);
        let ago = if age < 120 {
            format!("{age} s ago")
        } else if age < 7_200 {
            format!("{} min ago", age / 60)
        } else {
            format!("{} h ago", age / 3_600)
        };
        let reason = if event.reason.is_empty() {
            String::new()
        } else {
            format!(": {}", event.reason)
        };
        written = written.and_then(|()| {
            writeln!(
                output,
                "  {ago}  {} [{}] over {}{reason}",
                event.event, event.peer, event.path
            )
        });
    }
    if written.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

fn human_mode(mode: &str) -> &str {
    match mode {
        "anchor" => "user-owned gang meeting point",
        "device" => "computer",
        _ => "unknown",
    }
}

fn human_connection_recovery(recovery: &str) -> &str {
    match recovery {
        "automatic-multi-path" => "automatic direct attempts, synchronized retries, and help from connected peers",
        "remembered-addresses-only" => "remembered addresses only; restart the service to enable newer methods",
        _ => "unknown",
    }
}

fn human_router_mapping(mapping: &str) -> &str {
    match mapping {
        "checking" => "checking the local gateway",
        "mapped-unverified" => "active; the gateway reported an address that is not yet verified",
        "unavailable" => "not available on this network",
        "disabled" => "not enabled for this service",
        _ => "unknown",
    }
}

fn human_reachability(reachability: &str) -> &str {
    match reachability {
        "gateway-reported-address" => "the gateway reported a public address; Supgang has not proved it works",
        "direct-address-unverified" => "a public interface is configured; no peer has confirmed it",
        "peer-reported-address" => "another authenticated computer reported this address; return traffic is unproved",
        "device-claimed-address" => "this computer claims a public address; independent reachability is unproved",
        "local-only" => "no public address learned yet; outgoing connections may still work",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_public_address_does_not_claim_internet_is_unavailable() {
        assert_eq!(
            super::human_reachability("local-only"),
            "no public address learned yet; outgoing connections may still work"
        );
    }
}
