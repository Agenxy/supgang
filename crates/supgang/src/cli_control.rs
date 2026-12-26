//! CLI routing and rendering through the running service's private socket.

use std::str::FromStr;
use std::{io::Write, path::Path, process::ExitCode, time::SystemTime};

use serde::Serialize;

use crate::{
    cli::{render_command_error, render_error, render_json},
    cli_peer,
    control::{self, ControlReply, ControlRequest},
    error_class::{CommandError, ErrorClass},
    gang_name::GangNameBook,
    ids::NodeId,
    peer_tag::{self, PeerTag},
    state,
};

mod gang_names;
mod status;

pub use gang_names::{gang_name_remove, gang_name_set, gang_names};
pub use status::status;

const EXIT_FAILURE: u8 = 3;

#[derive(Debug, Serialize)]
struct RevokeOutput {
    schema: &'static str,
    status: &'static str,
    node_id: String,
    revocation_serial: u64,
    changed: bool,
}

#[derive(Debug, Serialize)]
struct PeerSearchOutput<'a> {
    schema: &'static str,
    status: &'static str,
    query: &'a str,
    matches: Vec<PeerMatchOutput<'a>>,
}

#[derive(Debug, Serialize)]
struct PeerMatchOutput<'a> {
    score: u8,
    matched_by: &'static str,
    exact: bool,
    peer: &'a cli_peer::PeerRow,
}

#[derive(Debug, Serialize)]
struct PeerTagOutput {
    schema: &'static str,
    status: &'static str,
    action: &'static str,
    node_id: String,
    fingerprint: String,
    name: Option<String>,
    tag: String,
    tags: Vec<String>,
    changed: bool,
}

pub fn peers(state_directory: &Path, json: bool, all: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    match peers_snapshot(state_directory) {
        Ok(result) => render_peers(&result, json, all, output, error),
        Err(failure) => render_command_error(json, &failure, output, error),
    }
}

/// Shows one peer selected by its stable or human-readable identity.
pub fn peer(
    state_directory: &Path,
    selector: &str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let mut result = match peers_snapshot(state_directory) {
        Ok(result) => result,
        Err(failure) => return render_command_error(json, &failure, output, error),
    };
    result.peers.extend(result.this_computer.take());
    let matches = match cli_peer::selector_matches_from_rows(&result.peers, selector) {
        Ok(matches) if !matches.is_empty() => matches,
        Ok(_) => {
            let unknown = CommandError::new(ErrorClass::PeerUnknown, cli_peer::NO_SIGNIFICANT_MATCH);
            return render_command_error(json, &unknown, output, error);
        }
        Err(failure) => return render_command_error(json, &failure, output, error),
    };
    let rows = matches
        .iter()
        .filter_map(|matched| {
            result
                .peers
                .iter()
                .find(|row| row.node_id == matched.node_id.to_string())
                .map(|peer| PeerMatchOutput {
                    score: matched.score,
                    matched_by: matched.matched_by,
                    exact: matched.exact,
                    peer,
                })
        })
        .collect::<Vec<_>>();
    if rows.len() != matches.len() {
        return render_error(
            json,
            "selected peer disappeared from the local snapshot; retry",
            output,
            error,
        );
    }
    if json {
        render_json(
            &PeerSearchOutput {
                schema: "supgang.peer-search/v2",
                status: "ok",
                query: selector,
                matches: rows,
            },
            output,
            error,
        )
    } else {
        render_peer_matches_human(selector, &rows, output)
    }
}

pub fn resolve(
    state_directory: &Path,
    selector: &str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    if let Ok(node_id) = NodeId::from_str(selector) {
        return match cli_peer::gang_name_book(state_directory) {
            Ok(book) => resolve_node(state_directory, node_id, &book, json, output, error),
            Err(message) => render_command_error(json, &CommandError::local_state(message), output, error),
        };
    }
    // This computer is a peer a name may select too: its own row is among those
    // the selector is read against.
    match fleet_snapshot(state_directory).and_then(|(value, book)| {
        let mut rows = value.peers;
        rows.extend(value.this_computer);
        cli_peer::resolve_peer_selector(&rows, &book, selector).map(|node_id| (node_id, book))
    }) {
        Ok((node_id, book)) => resolve_node(state_directory, node_id, &book, json, output, error),
        Err(failure) => render_command_error(json, &failure, output, error),
    }
}

/// Adds one local peer nickname after resolving its cryptographic identity.
pub fn tag(
    state_directory: &Path,
    selector: &str,
    tag: PeerTag,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let peers = match peers_snapshot(state_directory) {
        Ok(peers) => peers,
        Err(failure) => return render_command_error(json, &failure, output, error),
    };
    let node_id = match cli_peer::resolve_selector_from_rows(&peers.peers, selector) {
        Ok(node_id) => node_id,
        Err(failure) => return render_command_error(json, &failure, output, error),
    };
    if peers.peers.iter().any(|peer| {
        peer.gang_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(tag.as_str()))
    }) {
        return render_error(
            json,
            "that tag is already an owner-assigned gang name; choose a different nickname",
            output,
            error,
        );
    }
    let Some(peer) = peers.peers.iter().find(|peer| peer.node_id == node_id.to_string()) else {
        return render_error(
            json,
            "selected peer disappeared from the local snapshot; retry",
            output,
            error,
        );
    };
    if peer.name.eq_ignore_ascii_case(tag.as_str()) {
        return render_error(
            json,
            "that tag is already the computer's signed name; choose a different nickname",
            output,
            error,
        );
    }
    match peer_tag::add(state_directory, node_id, tag) {
        Ok(mutation) => render_peer_tag(&mutation, Some(&peer.name), "added", json, output, error),
        Err(tag_error) => render_error(json, &tag_error.to_string(), output, error),
    }
}

/// Removes one exact local peer nickname without changing signed peer state.
pub fn untag(
    state_directory: &Path,
    tag: PeerTag,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match peer_tag::remove(state_directory, tag) {
        Ok(mutation) => render_peer_tag(&mutation, None, "removed", json, output, error),
        Err(tag_error) => render_error(json, &tag_error.to_string(), output, error),
    }
}

fn resolve_node(
    state_directory: &Path,
    node_id: NodeId,
    book: &GangNameBook,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match control::request(state_directory, ControlRequest::Resolve(node_id)) {
        Ok(Some(ControlReply::Resolve { mut value })) => {
            if let Err(message) = cli_peer::apply_tags_to_resolve(state_directory, &mut value) {
                render_command_error(json, &CommandError::local_state(message), output, error)
            } else {
                cli_peer::apply_gang_name_to_resolve(book, &mut value);
                render_resolve(&value, json, output, error)
            }
        }
        Ok(Some(ControlReply::Error { code, message })) => {
            render_command_error(json, &CommandError::from_reply(code, message), output, error)
        }
        Ok(Some(_)) => render_command_error(json, &CommandError::unexpected_reply(), output, error),
        Ok(None) => match cli_peer::resolve(state_directory, &node_id.to_string()) {
            Ok(result) => render_resolve(&result, json, output, error),
            Err(failure) => render_command_error(json, &failure, output, error),
        },
        Err(control_error) => render_command_error(json, &control_error.into(), output, error),
    }
}

pub fn peers_snapshot(state_directory: &Path) -> Result<cli_peer::PeersOutput, CommandError> {
    fleet_snapshot(state_directory).map(|(result, _book)| result)
}

/// The fleet with local tags and owner-assigned gang names applied, and the
/// verified gang names a selector is read against.
pub fn fleet_snapshot(state_directory: &Path) -> Result<(cli_peer::PeersOutput, GangNameBook), CommandError> {
    let mut result = match control::request(state_directory, ControlRequest::Peers) {
        Ok(Some(ControlReply::Peers { value })) => value,
        Ok(Some(ControlReply::Error { code, message })) => return Err(CommandError::from_reply(code, message)),
        Ok(Some(_)) => return Err(CommandError::unexpected_reply()),
        Ok(None) => cli_peer::peers_read_only(state_directory).map_err(CommandError::local_state)?,
        Err(control_error) => return Err(control_error.into()),
    };
    cli_peer::apply_tags(state_directory, &mut result).map_err(CommandError::local_state)?;
    let book = cli_peer::gang_name_book(state_directory).map_err(CommandError::local_state)?;
    cli_peer::apply_gang_names(&book, &mut result);
    Ok((result, book))
}

/// Resolves the computer a routing command names, with gang names first.
pub fn resolve_peer_node(state_directory: &Path, selector: &str) -> Result<NodeId, CommandError> {
    let (peers, book) = fleet_snapshot(state_directory)?;
    cli_peer::resolve_peer_selector(&peers.peers, &book, selector)
}

pub fn revoke(
    state_directory: &Path,
    node_id: NodeId,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match control::request(state_directory, ControlRequest::Revoke(node_id)) {
        Ok(Some(ControlReply::Revoked {
            node_id,
            serial,
            changed,
        })) => render_revoke(&node_id, serial, changed, json, output, error),
        Ok(Some(ControlReply::Error { message, .. })) => render_error(json, &message, output, error),
        Ok(Some(_)) => unexpected(json, output, error),
        Ok(None) => {
            let mut local_state = match state::open(state_directory) {
                Ok(state) => state,
                Err(state_error) => return render_error(json, &state_error.to_string(), output, error),
            };
            let before = local_state.revocations().list.serial;
            let now = match unix_time() {
                Ok(now) => now,
                Err(message) => return render_error(json, message, output, error),
            };
            match local_state.revoke(node_id, now) {
                Ok(revocations) => render_revoke(
                    &node_id.to_string(),
                    revocations.list.serial,
                    revocations.list.serial > before,
                    json,
                    output,
                    error,
                ),
                Err(state_error) => render_error(json, &state_error.to_string(), output, error),
            }
        }
        Err(control_error) => render_error(json, &control_error.to_string(), output, error),
    }
}

fn render_peers(
    result: &cli_peer::PeersOutput,
    json: bool,
    all: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    if json {
        return render_json(result, output, error);
    }
    let mut hidden = 0_usize;
    if let Some(this_computer) = &result.this_computer
        && render_computer(this_computer, true, all, output, &mut hidden).is_err()
    {
        return ExitCode::from(EXIT_FAILURE);
    }
    for peer in &result.peers {
        if render_computer(peer, false, all, output, &mut hidden).is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    if result.peers.is_empty() && writeln!(output, "No other computers are known.").is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    for line in cli_peer::revoked_without_contact_lines(result) {
        if writeln!(output, "{line}").is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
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
    if !all && hidden > 0 && writeln!(output, "More addresses: supgang peers --all").is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    ExitCode::SUCCESS
}

fn render_peer_matches_human(selector: &str, matches: &[PeerMatchOutput<'_>], output: &mut dyn Write) -> ExitCode {
    if matches.len() > 1 && writeln!(output, "{} matches for {selector}:\n", matches.len()).is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    let mut hidden = 0;
    for matched in matches {
        if render_computer(
            matched.peer,
            matches!(matched.peer.status.as_str(), "running" | "stopped"),
            false,
            output,
            &mut hidden,
        )
        .is_err()
        {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    if matches.len() == 1 && hidden > 0 {
        let Some(single) = matches.first() else {
            return ExitCode::from(EXIT_FAILURE);
        };
        if writeln!(output, "More addresses: supgang resolve {}", single.peer.fingerprint).is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    ExitCode::SUCCESS
}

fn render_computer(
    computer: &cli_peer::PeerRow,
    is_local: bool,
    all: bool,
    output: &mut dyn Write,
    hidden: &mut usize,
) -> std::io::Result<()> {
    let label = if is_local {
        "this computer"
    } else {
        peer_status_label(computer)
    };
    let tags = if computer.tags.is_empty() {
        String::new()
    } else {
        format!(" ({})", computer.tags.join(", "))
    };
    let gang = computer
        .gang_name
        .as_ref()
        .map_or_else(String::new, |name| format!(" = {name}"));
    writeln!(
        output,
        "{}{gang}{} [{}]  {}",
        computer.name, tags, computer.fingerprint, label
    )?;
    if all {
        return render_all_addresses(computer, output);
    }
    let shown = compact_addresses(&computer.addresses);
    if computer.connected == Some(true)
        && let Some(connection) = &computer.connection
    {
        write_connection_line(connection, output)?;
    } else if shown.is_empty() {
        if computer.addresses.is_empty() {
            writeln!(output, "  no current address")?;
        } else {
            writeln!(output, "  no address can be tried from this network")?;
        }
    } else {
        for candidate in &shown {
            writeln!(
                output,
                "  {:<6} {}{}",
                candidate.scope,
                candidate.address,
                if candidate.preferred { "  preferred" } else { "" }
            )?;
        }
    }
    *hidden = hidden.saturating_add(computer.addresses.len().saturating_sub(shown.len()));
    render_services(computer, output)?;
    writeln!(output)
}

/// One line per advertised service: what the computer says it runs and
/// where, never whether it answers.
fn render_services(computer: &cli_peer::PeerRow, output: &mut dyn Write) -> std::io::Result<()> {
    for service in &computer.services {
        writeln!(output, "  {:<6} {} on port {}", "runs", service.name, service.port)?;
    }
    Ok(())
}

fn peer_status_label(computer: &cli_peer::PeerRow) -> &str {
    match computer.status.as_str() {
        "revoked" => return "revoked",
        _ if computer.blocked => return "blocked here",
        "equivocation" => return "conflicting signed records",
        "expired" => return "saved address expired",
        _ => {}
    }
    match computer.connected {
        Some(true) => "connected",
        Some(false) => "not connected",
        None => "connection unknown",
    }
}

fn write_connection_line(
    connection: &crate::cli_peer_types::PeerConnection,
    output: &mut dyn Write,
) -> std::io::Result<()> {
    let path = match (&connection.route, &connection.remote_address) {
        (Some(crate::cli_peer_types::PeerRoute::Relayed { relay }), _) => format!(
            "relay {} (relayed connection)",
            relay.name.as_deref().unwrap_or(&relay.node_id)
        ),
        (_, Some(address)) => format!("{address} (current connection)"),
        (_, None) => "current connection".to_owned(),
    };
    if let (Some(active), Some(limit)) = (connection.active_tunnels, connection.tunnel_limit) {
        writeln!(output, "  using  {path}, {active}/{limit} tunnels")
    } else {
        writeln!(output, "  using  {path}")
    }
}

fn render_all_addresses(computer: &cli_peer::PeerRow, output: &mut dyn Write) -> std::io::Result<()> {
    if computer.connected == Some(true)
        && let Some(connection) = &computer.connection
    {
        write_connection_line(connection, output)?;
    }
    if computer.addresses.is_empty() {
        writeln!(output, "  no signed addresses")?;
    }
    for candidate in &computer.addresses {
        writeln!(
            output,
            "  {:<6} {:<52} {:<11} {}{}",
            candidate.scope,
            candidate.address,
            human_candidate_kind(&candidate.kind),
            candidate.provenance,
            if candidate.preferred {
                "  preferred"
            } else if !candidate.route_compatible {
                "  unavailable from this network"
            } else {
                ""
            }
        )?;
    }
    render_services(computer, output)?;
    writeln!(output)
}

fn compact_addresses(addresses: &[cli_peer::ResolvedCandidate]) -> Vec<&cli_peer::ResolvedCandidate> {
    let Some(preferred) = addresses.iter().find(|candidate| candidate.preferred) else {
        return Vec::new();
    };
    let mut selected = vec![preferred];
    if preferred.scope == "local" {
        let public = addresses
            .iter()
            .filter(|candidate| candidate.scope == "public")
            .min_by_key(|candidate| (public_kind_rank(&candidate.kind), !address_is_ipv4(&candidate.address)));
        if let Some(public) = public {
            selected.push(public);
        }
    }
    selected
}

const fn public_kind_rank(kind: &str) -> u8 {
    match kind.as_bytes() {
        b"owned-relay" => 0,
        b"mapped" => 1,
        b"reflexive" => 2,
        b"direct" => 3,
        _ => 4,
    }
}

fn address_is_ipv4(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|value| value.is_ipv4())
}

fn render_resolve(
    result: &cli_peer::ResolveOutput,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    if json {
        return render_json(result, output, error);
    }
    if writeln!(
        output,
        "{}{} [{}]: generation {}, sequence {}, expires {}",
        result.name,
        if result.tags.is_empty() {
            String::new()
        } else {
            format!(" ({})", result.tags.join(", "))
        },
        result.fingerprint,
        result.generation,
        result.sequence,
        result.expires_at
    )
    .is_err()
    {
        return ExitCode::from(EXIT_FAILURE);
    }
    for candidate in &result.candidates {
        if writeln!(
            output,
            "{} {} {} {}{}",
            candidate.scope,
            human_candidate_kind(&candidate.kind),
            candidate.transport,
            candidate.address,
            if candidate.preferred {
                " preferred"
            } else if !candidate.route_compatible {
                " unavailable-from-this-network"
            } else {
                ""
            }
        )
        .is_err()
        {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    ExitCode::SUCCESS
}

fn render_peer_tag(
    mutation: &peer_tag::PeerTagMutation,
    name: Option<&str>,
    action: &'static str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let node_id = mutation.node_id.to_string();
    let result = PeerTagOutput {
        schema: "supgang.peer-tag/v1",
        status: "ok",
        action,
        fingerprint: node_id.chars().take(8).collect(),
        node_id,
        name: name.map(ToOwned::to_owned),
        tag: mutation.tag.to_string(),
        tags: mutation.tags.clone(),
        changed: mutation.changed,
    };
    if json {
        return render_json(&result, output, error);
    }
    let peer = result.name.as_deref().map_or_else(
        || format!("peer [{}]", result.fingerprint),
        |name| format!("{name} [{}]", result.fingerprint),
    );
    let message = match (action, result.changed) {
        ("added", true) => format!("Tagged {peer} as {}.", result.tag),
        ("added", false) => format!("{peer} already has tag {}.", result.tag),
        _ => format!("Removed tag {} from {peer}.", result.tag),
    };
    if writeln!(output, "{message}").is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

fn human_candidate_kind(kind: &str) -> &str {
    match kind {
        "local" => "interface",
        "device-claimed" => "device claim",
        "peer-reported" => "peer report",
        "gateway-reported" => "gateway report",
        "mapped" => "router-map",
        value => value,
    }
}

fn unexpected(json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    render_command_error(json, &CommandError::unexpected_reply(), output, error)
}

fn render_revoke(
    node_id: &str,
    serial: u64,
    changed: bool,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = RevokeOutput {
        schema: "supgang.revoke/v1",
        status: "ok",
        node_id: node_id.to_owned(),
        revocation_serial: serial,
        changed,
    };
    if json {
        render_json(&result, output, error)
    } else if writeln!(
        output,
        "Device {} is revoked at root serial {}{}.",
        result.node_id,
        result.revocation_serial,
        if changed { "" } else { " (already committed)" }
    )
    .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

pub fn unix_time() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the UNIX epoch")
}

#[cfg(test)]
mod tests;
