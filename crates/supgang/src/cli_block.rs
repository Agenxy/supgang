//! `supgang block`, `unblock` and `blocked`: one computer's own refusal of a
//! member (ADR 0018).

use std::{io::Write, path::Path, process::ExitCode, str::FromStr};

use serde::Serialize;

use crate::{
    cli::{render_command_error, render_json},
    cli_control, cli_peer,
    control::{self, ControlReply, ControlRequest},
    error_class::{CommandError, ErrorClass},
    ids::NodeId,
    member_block::{self, BlockedMember},
    state,
};

const EXIT_FAILURE: u8 = 3;

#[derive(Debug, Serialize)]
struct BlockOutput {
    schema: &'static str,
    status: &'static str,
    node_id: String,
    fingerprint: String,
    /// The member's signed name, or null when this computer has no record of it.
    name: Option<String>,
    blocked: bool,
    changed: bool,
    /// `running` when it took effect at once, `stopped` when it applies at start.
    service: &'static str,
}

#[derive(Debug, Serialize)]
struct BlockedOutput {
    schema: &'static str,
    status: &'static str,
    service: &'static str,
    members: Vec<BlockedRow>,
}

#[derive(Debug, Serialize)]
struct BlockedRow {
    node_id: String,
    fingerprint: String,
    name: Option<String>,
    blocked_at: u64,
}

fn fingerprint(node_id: &str) -> String {
    node_id.chars().take(8).collect()
}

/// The member's name if this computer can read one. The names are a courtesy:
/// a damaged fleet view must not keep the owner from blocking someone.
fn name_of(fleet: Option<&cli_peer::PeersOutput>, node_id: &str) -> Option<String> {
    fleet?
        .peers
        .iter()
        .find(|row| row.node_id == node_id)
        .map(|row| row.name.clone())
}

/// Blocks or unblocks one member, through the running service or, when it is
/// stopped, in protected state.
pub fn change(
    state_directory: &Path,
    selector: &str,
    blocked: bool,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match apply(state_directory, selector, blocked) {
        Ok(result) if json => render_json(&result, output, error),
        Ok(result) => render_change(&result, output),
        Err(failure) => render_command_error(json, &failure, output, error),
    }
}

fn apply(directory: &Path, selector: &str, blocked: bool) -> Result<BlockOutput, CommandError> {
    // A full node ID also names a member this computer has no record of.
    let node = NodeId::from_str(selector).or_else(|_| cli_control::resolve_peer_node(directory, selector))?;
    let node_id = node.to_string();
    let (changed, service) = match control::request_root(directory, ControlRequest::Block { target: node, blocked })? {
        Some(ControlReply::BlockChanged { changed, .. }) => (changed, "running"),
        Some(ControlReply::Error { message, .. }) if message == control::BLOCK_SELF => return Err(blocks_itself()),
        Some(ControlReply::Error { code, message }) => return Err(CommandError::from_reply(code, message)),
        Some(_) => return Err(CommandError::unexpected_reply()),
        None => (change_stopped(directory, node, blocked)?, "stopped"),
    };
    Ok(BlockOutput {
        schema: "supgang.block/v1",
        status: "ok",
        fingerprint: fingerprint(&node_id),
        name: name_of(cli_control::peers_snapshot(directory).ok().as_ref(), &node_id),
        node_id,
        blocked,
        changed,
        service,
    })
}

fn blocks_itself() -> CommandError {
    CommandError::new(ErrorClass::SelectorInvalid, control::BLOCK_SELF)
}

fn change_stopped(directory: &Path, node: NodeId, blocked: bool) -> Result<bool, CommandError> {
    // Holding the state lock keeps a starting service from reading the list
    // while it changes.
    let local_state = state::open(directory).map_err(CommandError::local_state)?;
    if node == local_state.identity().device.node_id() {
        return Err(blocks_itself());
    }
    let mut list = member_block::load(directory).map_err(CommandError::local_state)?;
    let changed = if blocked {
        list.block(node, cli_control::unix_time()?)?
    } else {
        list.unblock(&node)
    };
    if changed {
        member_block::save(directory, &list).map_err(CommandError::local_state)?;
    }
    Ok(changed)
}

fn render_change(result: &BlockOutput, output: &mut dyn Write) -> ExitCode {
    let member = result.name.as_deref().map_or_else(
        || format!("member [{}], of which this computer has no record,", result.fingerprint),
        |name| format!("{name} [{}]", result.fingerprint),
    );
    let effect = match (result.blocked, result.service) {
        (true, "running") => "Its sessions here have ended and it cannot reconnect.",
        (true, _) => "It is refused when Supgang next starts.",
        (false, "running") => "Supgang will reconnect to it.",
        (false, _) => "It is admitted when Supgang next starts.",
    };
    let state = match (result.blocked, result.changed) {
        (true, true) => "Blocked",
        (true, false) => "Already blocked:",
        (false, true) => "Unblocked",
        (false, false) => "Was not blocked:",
    };
    let scope = if result.blocked {
        " Other computers still admit it; `supgang revoke` removes it from the hive."
    } else {
        ""
    };
    finish(writeln!(output, "{state} {member} on this computer. {effect}{scope}"))
}

fn finish(written: std::io::Result<()>) -> ExitCode {
    written.map_or_else(|_| ExitCode::from(EXIT_FAILURE), |()| ExitCode::SUCCESS)
}

/// Lists the members blocked on this computer.
pub fn list(state_directory: &Path, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    match listed(state_directory) {
        Ok(result) if json => render_json(&result, output, error),
        Ok(result) => finish(render_list(&result, output)),
        Err(failure) => render_command_error(json, &failure, output, error),
    }
}

fn listed(directory: &Path) -> Result<BlockedOutput, CommandError> {
    let (members, service): (Vec<BlockedMember>, _) =
        match control::request_root(directory, ControlRequest::BlockedMembers)? {
            Some(ControlReply::BlockedMembers { members }) => (members, "running"),
            Some(ControlReply::Error { code, message }) => return Err(CommandError::from_reply(code, message)),
            Some(_) => return Err(CommandError::unexpected_reply()),
            None => {
                let list = member_block::load(directory).map_err(CommandError::local_state)?;
                (list.entries(), "stopped")
            }
        };
    let fleet = cli_control::peers_snapshot(directory).ok();
    Ok(BlockedOutput {
        schema: "supgang.blocked/v1",
        status: "ok",
        service,
        members: members
            .into_iter()
            .map(|member| {
                let node_id = member.node_id.to_string();
                BlockedRow {
                    fingerprint: fingerprint(&node_id),
                    name: name_of(fleet.as_ref(), &node_id),
                    node_id,
                    blocked_at: member.blocked_at,
                }
            })
            .collect(),
    })
}

fn render_list(result: &BlockedOutput, output: &mut dyn Write) -> std::io::Result<()> {
    if result.members.is_empty() {
        return writeln!(output, "No member is blocked on this computer.");
    }
    for member in &result.members {
        let since = jiff::Timestamp::from_second(i64::try_from(member.blocked_at).unwrap_or(i64::MAX))
            .map_or_else(|_| "an unknown time".to_owned(), |at| at.to_string());
        writeln!(
            output,
            "{} [{}]  blocked here since {since}",
            member.name.as_deref().unwrap_or("(no record)"),
            member.fingerprint
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
