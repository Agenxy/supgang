//! `vault limit-members`: shorten a key's member list for good.

use std::{io::Write, path::Path, process::ExitCode, str::FromStr as _};

use serde::Serialize;

use super::{confirm::confirm, render_json, vault};
use crate::{
    cli_control,
    cli_peer::{self, PeerRow},
    error_class::CommandError,
    ids::NodeId,
};

#[derive(Serialize)]
struct MemberOutput {
    node_id: String,
    /// Absent if this computer has no record of the member.
    name: Option<String>,
    this_computer: bool,
}

#[derive(Serialize)]
struct LimitOutput {
    schema: &'static str,
    status: &'static str,
    name: String,
    public_key: String,
    fingerprint: String,
    /// Null means every current member.
    previous_members: Option<Vec<MemberOutput>>,
    members: Vec<MemberOutput>,
    changed: bool,
    reversible: bool,
}

/// What the owner asked for on the command line.
pub(super) struct Request<'a> {
    pub(super) name: &'a str,
    pub(super) expected_fingerprint: &'a str,
    pub(super) members: &'a [String],
    /// The owner accepts the permanent change without a terminal.
    pub(super) accepted: bool,
    /// Whether the owner can be asked.
    pub(super) owner_present: bool,
}

pub(super) fn run(
    state_directory: &Path,
    request: &Request<'_>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> Result<ExitCode, CommandError> {
    let names = Names::load(state_directory)?;
    let members = request
        .members
        .iter()
        .map(|selector| names.resolve(state_directory, selector))
        .collect::<Result<Vec<_>, _>>()?;
    let limit = vault::preview_member_limit(state_directory, request.name, request.expected_fingerprint, &members)
        .map_err(|problem| problem.to_string())?;
    if limit.changes() {
        show_preview(&limit, &names, error).map_err(|_| "could not show the change to confirm")?;
        if !request.accepted {
            if !request.owner_present {
                return Err(
                    "this change cannot be undone, so it needs the owner at a terminal; without one, check the lists above and add --accept-permanent-limit; nothing changed"
                        .into(),
                );
            }
            confirm(error, &format!("LIMIT {}", request.name))?;
        }
        vault::limit_members(state_directory, &vault::ServiceEnclave, &limit).map_err(|problem| problem.to_string())?;
    }
    let result = LimitOutput {
        schema: "supgang.vault-limit-members/v1",
        status: "ok",
        name: limit.name().to_owned(),
        public_key: hex::encode(limit.identity().public_key),
        fingerprint: limit.identity().fingerprint.clone(),
        previous_members: limit.current().map(|members| names.describe(members)),
        members: names.describe(limit.limited()),
        changed: limit.changes(),
        reversible: false,
    };
    if json {
        return Ok(render_json(&result, output, error));
    }
    if result.changed {
        writeln!(
            output,
            "{} now signs only for the members listed above. This cannot be undone.\nPublic key: {}\nFingerprint: {}",
            result.name, result.public_key, result.fingerprint
        )
    } else {
        writeln!(output, "{} already signs only for these members.", result.name)
    }
    .map_err(|_| "could not write the result")?;
    Ok(ExitCode::SUCCESS)
}

fn show_preview(limit: &vault::MemberLimit, names: &Names, error: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        error,
        "Key: {}\nFingerprint: {}\nMembers that can use it now:",
        limit.name(),
        limit.identity().fingerprint
    )?;
    match limit.current() {
        Some(members) => names.write(members, error)?,
        None => writeln!(error, "  every current member of the hive, and every later one")?,
    }
    writeln!(error, "Members that can use it afterwards:")?;
    names.write(limit.limited(), error)?;
    writeln!(
        error,
        "This cannot be undone: no command adds a member to the list again. To admit another member, create a new key."
    )
}

/// The computers this one can put a name to, itself included.
struct Names {
    local: NodeId,
    rows: Vec<PeerRow>,
}

impl Names {
    fn load(state_directory: &Path) -> Result<Self, CommandError> {
        let local = crate::state::open_read_only(state_directory)
            .map_err(CommandError::local_state)?
            .identity()
            .device
            .node_id();
        // Names only help the owner read the lists. A damaged fleet view must
        // not keep a key from being limited by node ID.
        let rows = cli_control::peers_snapshot(state_directory).map_or_else(
            |_| Vec::new(),
            |mut fleet| {
                fleet.peers.extend(fleet.this_computer.take());
                fleet.peers
            },
        );
        Ok(Self { local, rows })
    }

    /// A full node ID needs no record, so it also names this computer.
    fn resolve(&self, state_directory: &Path, selector: &str) -> Result<NodeId, CommandError> {
        if let Ok(node) = NodeId::from_str(selector) {
            return Ok(node);
        }
        let book = cli_peer::gang_name_book(state_directory).map_err(CommandError::local_state)?;
        cli_peer::resolve_peer_selector(&self.rows, &book, selector)
    }

    fn describe(&self, members: &[NodeId]) -> Vec<MemberOutput> {
        members
            .iter()
            .map(|member| {
                let node_id = member.to_string();
                MemberOutput {
                    name: self
                        .rows
                        .iter()
                        .find(|row| row.node_id == node_id)
                        .map(|row| row.name.clone()),
                    this_computer: *member == self.local,
                    node_id,
                }
            })
            .collect()
    }

    fn write(&self, members: &[NodeId], error: &mut dyn Write) -> std::io::Result<()> {
        for member in self.describe(members) {
            writeln!(
                error,
                "  {} {}{}",
                member.node_id,
                member.name.as_deref().unwrap_or("(no record of this computer)"),
                if member.this_computer { " (this computer)" } else { "" }
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
