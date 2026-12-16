//! Owner-assigned, root-signed gang names: set, remove, and list.

use std::{io::Write, path::Path, process::ExitCode};

use serde::Serialize;

use super::{EXIT_FAILURE, fleet_snapshot, unexpected, unix_time};
use crate::{
    cli::{render_error, render_json},
    control::{self, ControlReply, ControlRequest},
    gang_name::{GangName, GangNameUpdate},
    ids::NodeId,
    state,
};

#[derive(Debug, Serialize)]
struct GangNameOutput {
    schema: &'static str,
    status: &'static str,
    action: &'static str,
    name: String,
    node_id: Option<String>,
    fingerprint: Option<String>,
    serial: u64,
    changed: bool,
}

/// Root-signs one gang name for the computer `selector` names.
pub fn gang_name_set(
    state_directory: &Path,
    name: &str,
    selector: &str,
    replace: bool,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let name = match GangName::parse(name) {
        Ok(name) => name,
        Err(name_error) => return render_error(json, &name_error.to_string(), output, error),
    };
    let node_id = match target_node(state_directory, selector) {
        Ok(node_id) => node_id,
        Err(message) => return render_error(json, &message, output, error),
    };
    change(
        state_directory,
        &GangNameUpdate::Set { name, node_id, replace },
        json,
        output,
        error,
    )
}

/// Root-signs the removal of one gang name, which stays reserved.
pub fn gang_name_remove(
    state_directory: &Path,
    name: &str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match GangName::parse(name) {
        Ok(name) => change(state_directory, &GangNameUpdate::Remove { name }, json, output, error),
        Err(name_error) => render_error(json, &name_error.to_string(), output, error),
    }
}

/// Lists every gang name in the verified map: from the running service's
/// snapshot, or read-only from durable state while no service runs.
pub fn gang_names(state_directory: &Path, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result = match control::request(state_directory, ControlRequest::GangNames) {
        Ok(Some(ControlReply::GangNames { value })) => value,
        Ok(Some(ControlReply::Error { message, .. })) => return render_error(json, &message, output, error),
        Ok(Some(_)) => return unexpected(json, output, error),
        Ok(None) => match crate::cli_peer::gang_name_book(state_directory) {
            Ok(book) => crate::cli_peer::gang_names_output(&book),
            Err(message) => return render_error(json, &message, output, error),
        },
        Err(control_error) => return render_error(json, &control_error.to_string(), output, error),
    };
    if json {
        return render_json(&result, output, error);
    }
    if result.names.is_empty() {
        return write_line(output, "No gang names are assigned.");
    }
    for row in &result.names {
        let line = match (row.status.as_str(), &row.fingerprint) {
            ("bound", Some(fingerprint)) => format!("{:<24} [{fingerprint}]", row.name),
            ("revoked", Some(fingerprint)) => format!("{:<24} [{fingerprint}]  revoked, refused", row.name),
            _ => format!("{:<24} removed, refused", row.name),
        };
        if writeln!(output, "{line}").is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    ExitCode::SUCCESS
}

fn change(
    state_directory: &Path,
    update: &GangNameUpdate,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let request = match update {
        GangNameUpdate::Set { name, node_id, replace } => ControlRequest::GangNameSet {
            name: name.clone(),
            target: *node_id,
            replace: *replace,
        },
        GangNameUpdate::Remove { name } => ControlRequest::GangNameRemove(name.clone()),
    };
    let (name, node_id, serial, changed) = match control::request(state_directory, request) {
        Ok(Some(ControlReply::GangNameChanged {
            name,
            node_id,
            serial,
            changed,
        })) => (name, node_id, serial, changed),
        Ok(Some(ControlReply::Error { message, .. })) => return render_error(json, &message, output, error),
        Ok(Some(_)) => return unexpected(json, output, error),
        Ok(None) => match change_offline(state_directory, update) {
            Ok(result) => result,
            Err(message) => return render_error(json, &message, output, error),
        },
        Err(control_error) => return render_error(json, &control_error.to_string(), output, error),
    };
    let node = node_id.as_deref().and_then(|text| text.parse::<NodeId>().ok());
    let result = GangNameOutput {
        schema: "supgang.gang-name/v1",
        status: "ok",
        action: match update {
            GangNameUpdate::Set { .. } => "set",
            GangNameUpdate::Remove { .. } => "remove",
        },
        name,
        node_id,
        fingerprint: node.map(fingerprint),
        serial,
        changed,
    };
    if json {
        return render_json(&result, output, error);
    }
    let line = match (&result.fingerprint, result.changed) {
        (Some(fingerprint), true) => format!(
            "Gang name {} now names computer [{fingerprint}] (root serial {}).",
            result.name, result.serial
        ),
        (Some(fingerprint), false) => format!("Gang name {} already names computer [{fingerprint}].", result.name),
        (None, true) => format!(
            "Removed gang name {} (root serial {}); it stays reserved and selectors refuse it.",
            result.name, result.serial
        ),
        (None, false) => format!("Gang name {} was already removed.", result.name),
    };
    write_line(output, &line)
}

fn change_offline(
    state_directory: &Path,
    update: &GangNameUpdate,
) -> Result<(String, Option<String>, u64, bool), String> {
    let mut local_state = state::open(state_directory).map_err(|state_error| state_error.to_string())?;
    let now = unix_time().map_err(ToOwned::to_owned)?;
    let (signed, changed) = local_state
        .update_gang_names(update, now)
        .map_err(|state_error| state_error.to_string())?;
    let name = match update {
        GangNameUpdate::Set { name, .. } | GangNameUpdate::Remove { name } => name,
    };
    let node_id = signed
        .as_ref()
        .and_then(|signed| signed.map.get(name))
        .and_then(|entry| entry.node_id)
        .map(|node_id| node_id.to_string());
    Ok((
        name.to_string(),
        node_id,
        signed.map_or(0, |signed| signed.map.serial),
        changed,
    ))
}

fn fingerprint(node_id: NodeId) -> String {
    node_id.to_string().chars().take(8).collect()
}

fn write_line(output: &mut dyn Write, line: &str) -> ExitCode {
    if writeln!(output, "{line}").is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

/// Resolves the computer a gang name is assigned to. Unlike routing, this
/// computer itself is a valid target: the root holder names itself too.
fn target_node(state_directory: &Path, selector: &str) -> Result<crate::ids::NodeId, String> {
    let (peers, book) = fleet_snapshot(state_directory)?;
    let mut rows = peers.peers;
    rows.extend(peers.this_computer);
    Ok(crate::cli_peer::resolve_peer_selector(&rows, &book, selector)?)
}
