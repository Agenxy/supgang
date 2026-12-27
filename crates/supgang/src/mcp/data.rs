//! Read-only data behind the MCP tools.

use std::{path::Path, str::FromStr};

use serde::Serialize;

use crate::{
    VERSION, cli_peer,
    control::{self, ControlReply, ControlRequest, ControlStatus},
    ids::NodeId,
    platform_service::local_health::{self, LocalService},
    profile, state,
};

#[derive(Debug, Serialize)]
pub(super) struct McpStatusOutput {
    schema: &'static str,
    status: &'static str,
    version: &'static str,
    commit: String,
    name: String,
    hive_id: String,
    node_id: String,
    service: &'static str,
    listen: Option<String>,
    active_peers: Option<usize>,
    known_peers: Option<usize>,
    router_mapping: Option<String>,
    internet_reachability: Option<String>,
    member_count: usize,
    event_count: usize,
    update_notice: Option<crate::release::UpdateNotice>,
    /// Members the owner blocked on this computer, by node identity.
    blocked_members: Vec<String>,
    /// Whether this computer's background service runs, is held, stopped or
    /// disabled, and the command that starts it. Read within about 3 s.
    local_service: LocalService,
}

pub(super) fn fleet_data(state_directory: &Path) -> Result<cli_peer::PeersOutput, String> {
    let mut fleet = match control::request(state_directory, ControlRequest::Peers) {
        Ok(Some(ControlReply::Peers { value })) => Ok(value),
        Ok(Some(ControlReply::Error { message, .. })) => Err(message),
        Ok(Some(_)) => Err("Supgang's local service returned an unexpected response".to_owned()),
        Ok(None) => {
            let mut fleet = cli_peer::peers_read_only(state_directory)?;
            crate::member_silence::apply(state_directory, &mut fleet);
            return Ok(fleet);
        }
        Err(error) => Err(error.to_string()),
    }?;
    cli_peer::apply_tags(state_directory, &mut fleet)?;
    crate::member_silence::apply(state_directory, &mut fleet);
    cli_peer::apply_gang_names(&cli_peer::gang_name_book(state_directory)?, &mut fleet);
    Ok(fleet)
}

pub(super) fn status_data(state_directory: &Path) -> Result<McpStatusOutput, String> {
    match control::request(state_directory, ControlRequest::Status) {
        Ok(Some(ControlReply::Status { value })) => {
            return Ok(running_status(
                value,
                local_health::check(state_directory, true, local_health::Budget::quick()),
            ));
        }
        Ok(Some(ControlReply::Error { message, .. })) => return Err(message),
        Ok(Some(_)) => return Err("Supgang's local service returned an unexpected response".to_owned()),
        Ok(None) => {}
        Err(error) => return Err(error.to_string()),
    }
    let local = state::open_read_only(state_directory).map_err(|error| error.to_string())?;
    let node_id = local.identity().device.node_id();
    let name = profile::load(state_directory).map_err(|error| error.to_string())?;
    Ok(McpStatusOutput {
        schema: "supgang.mcp.status/v2",
        status: "ok",
        version: VERSION,
        commit: crate::SOURCE_COMMIT.to_owned(),
        name: name.to_string(),
        hive_id: local.identity().hive_id.to_string(),
        node_id: node_id.to_string(),
        service: "stopped",
        listen: None,
        active_peers: None,
        known_peers: None,
        router_mapping: None,
        internet_reachability: None,
        member_count: local.member_count(),
        event_count: local.event_count(),
        update_notice: None,
        blocked_members: crate::member_block::load(state_directory)?.node_ids(),
        local_service: local_health::check(state_directory, false, local_health::Budget::quick()),
    })
}

fn running_status(value: ControlStatus, local_service: LocalService) -> McpStatusOutput {
    let commit = if value.commit.is_empty() {
        crate::release::UNKNOWN_COMMIT.to_owned()
    } else {
        value.commit
    };
    McpStatusOutput {
        schema: "supgang.mcp.status/v2",
        status: "ok",
        version: VERSION,
        commit,
        name: value.name,
        hive_id: value.hive_id,
        node_id: value.node_id,
        service: "running",
        listen: Some(value.listen),
        active_peers: Some(value.active_peers),
        known_peers: Some(value.known_peers),
        router_mapping: Some(value.router_mapping),
        internet_reachability: Some(value.internet_reachability),
        member_count: value.member_count,
        event_count: value.event_count,
        update_notice: value.update_notice,
        blocked_members: value.blocked_members,
        local_service,
    }
}

pub(super) fn resolve_data(state_directory: &Path, selector: &str) -> Result<cli_peer::ResolveOutput, String> {
    let book = cli_peer::gang_name_book(state_directory)?;
    let node_id = if let Ok(node_id) = NodeId::from_str(selector) {
        node_id
    } else {
        let mut fleet = fleet_data(state_directory)?;
        fleet.peers.extend(fleet.this_computer.take());
        cli_peer::resolve_peer_selector(&fleet.peers, &book, selector)?
    };
    let mut resolution = match control::request(state_directory, ControlRequest::Resolve(node_id)) {
        Ok(Some(ControlReply::Resolve { value })) => Ok(value),
        Ok(Some(ControlReply::Error { message, .. })) => Err(message),
        Ok(Some(_)) => Err("Supgang's local service returned an unexpected response".to_owned()),
        Ok(None) => return Ok(cli_peer::resolve_read_only(state_directory, &node_id.to_string())?),
        Err(error) => Err(error.to_string()),
    }?;
    cli_peer::apply_tags_to_resolve(state_directory, &mut resolution)?;
    cli_peer::apply_gang_name_to_resolve(&book, &mut resolution);
    Ok(resolution)
}
