//! `supgang relay`: owner grants of the member-relay role (ADR 0016).

use std::{io::Write, path::Path, process::ExitCode, str::FromStr, time::SystemTime};

use serde::Serialize;

use crate::{
    cli::{render_error, render_json},
    cli_args::RelayCommand,
    cli_control,
    control::{self, ControlReply, ControlRequest},
    ids::NodeId,
    peer_directory::PeerDirectory,
    relay_grant::{self, GrantRequest, MemberStanding, store},
    state::{self, LocalState},
};

const EXIT_FAILURE: u8 = 3;

#[derive(Debug, Serialize)]
struct ChangeOutput {
    schema: &'static str,
    status: &'static str,
    action: &'static str,
    node_id: String,
    serial: u64,
    changed: bool,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    schema: &'static str,
    status: &'static str,
    serial: u64,
    issued_at: Option<u64>,
    grants: Vec<GrantRow>,
    /// The owner's local switch, `on` or `off`; no remote input changes it.
    relay_serving_setting: &'static str,
    /// Whether this computer relays now: `on`, `no-grant`, or `off`.
    serving: String,
    /// Live counters from the running service; absent while it is stopped.
    runtime: Option<control::RelayRuntime>,
}

#[derive(Debug, Serialize)]
struct GrantRow {
    node_id: String,
    name: Option<String>,
    this_computer: bool,
    not_after: u64,
    max_flows: u16,
    max_bytes_per_second: u64,
    current: bool,
}

/// Runs one `supgang relay` subcommand.
pub fn relay(
    state_directory: &Path,
    command: &RelayCommand,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = match command {
        RelayCommand::Grant {
            peer,
            days,
            max_flows,
            max_mbit,
        } => select(state_directory, peer).and_then(|node_id| {
            let request = GrantRequest::Grant {
                node_id,
                days: *days,
                max_flows: *max_flows,
                max_mbit: *max_mbit,
            };
            request.validate().map_err(str::to_owned)?;
            change(state_directory, request, node_id, "grant")
        }),
        RelayCommand::Revoke { peer } => select(state_directory, peer)
            .and_then(|node_id| change(state_directory, GrantRequest::Revoke(node_id), node_id, "revoke")),
        RelayCommand::Status => return status(state_directory, json, output, error),
    };
    match result {
        Ok(result) => render_change(&result, json, output, error),
        Err(message) => render_error(json, &message, output, error),
    }
}

/// Accepts an exact node ID, including this computer's, or a unique peer selector.
fn select(state_directory: &Path, selector: &str) -> Result<NodeId, String> {
    if let Ok(node_id) = NodeId::from_str(selector) {
        return Ok(node_id);
    }
    Ok(cli_control::resolve_peer_node(state_directory, selector)?)
}

fn change(
    state_directory: &Path,
    request: GrantRequest,
    node_id: NodeId,
    action: &'static str,
) -> Result<ChangeOutput, String> {
    let (serial, changed) = match control::request(state_directory, ControlRequest::Relay(request)) {
        Ok(Some(ControlReply::RelayGrants { serial, changed })) => (serial, changed),
        Ok(Some(ControlReply::Error { message, .. })) => return Err(message),
        Ok(Some(_)) => return Err("local service returned an unexpected response".to_owned()),
        Ok(None) => change_offline(state_directory, request)?,
        Err(control_error) => return Err(control_error.to_string()),
    };
    Ok(ChangeOutput {
        schema: "supgang.relay-grant/v1",
        status: "ok",
        action,
        node_id: node_id.to_string(),
        serial,
        changed,
    })
}

/// Issues a change while no service runs, holding the exclusive state lock.
fn change_offline(state_directory: &Path, request: GrantRequest) -> Result<(u64, bool), String> {
    let local_state = state::open(state_directory).map_err(|error| error.to_string())?;
    let root = local_state
        .identity()
        .root
        .as_ref()
        .ok_or("this computer does not hold hive admission authority")?;
    let root_key = local_state.identity().root_verifying_key;
    let now = unix_time()?;
    let change = request.into_change(now);
    if let relay_grant::GrantChange::Grant(grant) = change {
        grantable(&local_state, &grant, now).map_err(str::to_owned)?;
    }
    let held = store::load(state_directory, &root_key)?;
    let issued = relay_grant::issue(held.as_ref(), root, change, now).map_err(|error| error.to_string())?;
    let serial = issued.signed.as_ref().map_or(0, |signed| signed.list.serial);
    if issued.changed
        && let Some(signed) = &issued.signed
    {
        store::save(state_directory, &root_key, signed)?;
    }
    Ok((serial, issued.changed))
}

fn status(state_directory: &Path, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result = match read_status(state_directory) {
        Ok(result) => result,
        Err(message) => return render_error(json, &message, output, error),
    };
    if json {
        return render_json(&result, output, error);
    }
    let written = (|| -> std::io::Result<()> {
        writeln!(
            output,
            "Relay serving here: {} (local setting {}).",
            result.serving, result.relay_serving_setting
        )?;
        if let Some(runtime) = &result.runtime {
            writeln!(
                output,
                "  {}/{} flows, {} relayed inbound, {} shed{}{}",
                runtime.active_flows,
                runtime.flow_limit,
                runtime.relayed_inbound_flows,
                runtime.shed,
                if runtime.shedding { ", shedding" } else { "" },
                if runtime.load_guard_tripped {
                    ", load guard tripped"
                } else {
                    ""
                },
            )?;
            for (code, count) in &runtime.refusals {
                writeln!(output, "  refused {count} with {code}")?;
            }
        }
        if result.grants.is_empty() {
            writeln!(
                output,
                "No computer holds the relay role (grant serial {}).",
                result.serial
            )?;
            return Ok(());
        }
        writeln!(output, "Relay grants at serial {}:", result.serial)?;
        for grant in &result.grants {
            writeln!(
                output,
                "  {} {}: up to {} flows, {} Mbit/s, until {}{}",
                grant.name.as_deref().unwrap_or("unnamed computer"),
                grant.node_id.get(..16).unwrap_or(&grant.node_id),
                grant.max_flows,
                grant.max_bytes_per_second / 125_000,
                grant.not_after,
                if grant.current { "" } else { " (not current)" },
            )?;
        }
        Ok(())
    })();
    if written.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

fn read_status(state_directory: &Path) -> Result<StatusOutput, String> {
    let local_state = state::open_read_only(state_directory).map_err(|error| error.to_string())?;
    let root_key = local_state.identity().root_verifying_key;
    let local_node = local_state.identity().device.node_id();
    let held = store::load(state_directory, &root_key)?;
    let directory = PeerDirectory::open_read_only(state_directory, root_key, local_node, local_state.revocations())
        .map_err(|error| error.to_string())?;
    let names = cli_control::peers_snapshot(state_directory).ok();
    let now = unix_time()?;
    let grants: Vec<GrantRow> = held.as_ref().map_or_default(|signed| {
        signed
            .list
            .grants
            .iter()
            .map(|grant| {
                let standing = standing(&local_state, &directory, &grant.node_id);
                let name = names.as_ref().and_then(|names| {
                    names
                        .peers
                        .iter()
                        .chain(names.this_computer.iter())
                        .find(|row| row.node_id == grant.node_id.to_string())
                        .map(|row| row.name.clone())
                });
                GrantRow {
                    node_id: grant.node_id.to_string(),
                    name,
                    this_computer: grant.node_id == local_node,
                    not_after: grant.not_after,
                    max_flows: grant.max_flows,
                    max_bytes_per_second: grant.max_bytes_per_second,
                    current: signed.current_grant(&root_key, &grant.node_id, standing, now).is_some(),
                }
            })
            .collect()
    });
    let setting = crate::settings::load(state_directory)
        .map_err(|error| error.to_string())?
        .relay_serving();
    let runtime = match control::request(state_directory, ControlRequest::RelayStatus) {
        Ok(Some(ControlReply::RelayRuntime { value })) => Some(value),
        Ok(Some(ControlReply::Error { message, .. })) => return Err(message),
        Ok(Some(_)) => return Err("local service returned an unexpected response".to_owned()),
        Ok(None) => None,
        Err(control_error) => return Err(control_error.to_string()),
    };
    let held_here = grants.iter().any(|grant| grant.this_computer && grant.current);
    let serving = runtime.as_ref().map_or_else(
        || match (setting, held_here) {
            (false, _) => "off".to_owned(),
            (true, false) => "no-grant".to_owned(),
            (true, true) => "on".to_owned(),
        },
        |runtime| runtime.serving.clone(),
    );
    Ok(StatusOutput {
        schema: "supgang.relay-status/v1",
        status: "ok",
        serial: held.as_ref().map_or(0, |signed| signed.list.serial),
        issued_at: held.as_ref().map(|signed| signed.list.issued_at),
        grants,
        relay_serving_setting: if setting { "on" } else { "off" },
        serving,
        runtime,
    })
}

/// Refuses a grant to anything but a current, unrevoked member. Only a root
/// holder grants, and it holds every membership it issued.
pub fn grantable(local_state: &LocalState, grant: &relay_grant::RelayGrant, now: u64) -> Result<(), &'static str> {
    if local_state.revocations().contains(&grant.node_id) {
        return Err("a revoked computer cannot be granted the relay role");
    }
    let Some(membership) = local_state.membership(&grant.node_id) else {
        return Err("only a hive member can be granted the relay role");
    };
    if membership.certificate.validate_time(now).is_err() {
        return Err("that computer's membership has expired; renew it before granting the relay role");
    }
    Ok(())
}

/// A member's standing from local verified state: this computer's own
/// membership, a root holder's issued membership, or the peer cache.
pub fn standing(local_state: &LocalState, directory: &PeerDirectory, node_id: &NodeId) -> MemberStanding {
    let membership_expires_at = local_state
        .membership(node_id)
        .map(|membership| membership.certificate.expires_at)
        .or_else(|| {
            directory
                .entries()
                .get(node_id)
                .map(|entry| entry.current().membership.certificate.expires_at)
        });
    MemberStanding {
        membership_expires_at,
        revoked: local_state.revocations().contains(node_id) || directory.is_revoked(node_id),
    }
}

fn render_change(result: &ChangeOutput, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    if json {
        return render_json(result, output, error);
    }
    let verb = if result.action == "grant" {
        "holds"
    } else {
        "no longer holds"
    };
    let suffix = if result.changed { "" } else { " (unchanged)" };
    if writeln!(
        output,
        "Computer {} {verb} the relay role at grant serial {}{suffix}.",
        result.node_id, result.serial
    )
    .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

fn unix_time() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the UNIX epoch".to_owned())
}

#[cfg(test)]
mod tests;
