//! `supgang config silence`: the owner's limits on how long a member may go
//! unheard before local status commands point it out (#120).

use std::{io::Write, path::Path, process::ExitCode};

use serde::Serialize;

use crate::{
    cli::{render_command_error, render_error, render_json},
    member_silence::{self, DEFAULT_AFTER_SECONDS, EXEMPT_TAGS, Limits},
};

#[derive(Debug, Serialize)]
struct SilenceOutput {
    schema: &'static str,
    status: &'static str,
    /// The limit for every member without its own, in hours.
    fleet_hours: u64,
    /// Whether `fleet_hours` is the default.
    fleet_default: bool,
    /// Members with their own limit.
    members: Vec<MemberLimit>,
    /// Local tags whose members are never pointed out.
    exempt_tags: [&'static str; 2],
    /// The limits are read by each status command, so a change applies at once.
    applies: &'static str,
}

#[derive(Debug, Serialize)]
struct MemberLimit {
    node_id: String,
    hours: u16,
}

/// Shows the limits, or first sets `after_hours`, or returns to the default
/// with `default`, for the fleet or for `member`.
pub(super) fn config(
    state_directory: &Path,
    (after_hours, default): (Option<u16>, bool),
    member: Option<&str>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let mut limits = match member_silence::load_limits(state_directory) {
        Ok(limits) => limits,
        // A file it cannot read is replaced by the fleet-wide `--default`
        // its own error names; anything else keeps the refusal.
        Err(_) if default && member.is_none() => Limits::default(),
        Err(message) => return render_error(json, &message, output, error),
    };
    if after_hours.is_some() || default {
        let node = match member.map(|selector| crate::cli_control::resolve_peer_node(state_directory, selector)) {
            None => None,
            Some(Ok(node)) => Some(node),
            Some(Err(failure)) => return render_command_error(json, &failure, output, error),
        };
        if let Err(message) = limits
            .set(node, after_hours)
            .and_then(|()| member_silence::save_limits(state_directory, &limits))
        {
            return render_error(json, &message, output, error);
        }
    }
    render(&limits, json, output, error)
}

fn render(limits: &Limits, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result = SilenceOutput {
        schema: "supgang.silence-limits/v1",
        status: "ok",
        fleet_hours: limits.fleet_hours.map_or(DEFAULT_AFTER_SECONDS / 3600, u64::from),
        fleet_default: limits.fleet_hours.is_none(),
        members: limits
            .members
            .iter()
            .map(|(node, hours)| MemberLimit {
                node_id: node.to_string(),
                hours: *hours,
            })
            .collect(),
        exempt_tags: EXEMPT_TAGS,
        applies: "now",
    };
    if json {
        return render_json(&result, output, error);
    }
    let mut lines = vec![format!(
        "Point out a member after nothing is heard from it for: {} h{}",
        result.fleet_hours,
        if result.fleet_default { " (the default)" } else { "" }
    )];
    lines.extend(result.members.iter().map(|member| {
        format!(
            "  [{}]: {} h",
            member.node_id.chars().take(8).collect::<String>(),
            member.hours
        )
    }));
    lines.push(
        "Only time this computer's service ran counts. Members tagged away or occasional are never pointed out. \
         Applies at once."
            .to_owned(),
    );
    if writeln!(output, "{}", lines.join("\n")).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
