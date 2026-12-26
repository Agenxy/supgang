//! Peer-contact CLI operations kept separate from argument and rendering policy.

use std::{path::Path, str::FromStr, time::SystemTime};

use ed25519_dalek::VerifyingKey;
use serde::Serialize;

use crate::{
    artifact,
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    contact::{MAX_CONTACT_BYTES, PeerContact, decode_contact, encode_contact},
    endpoint_config::EndpointConfig,
    error_class::{CommandError, ErrorClass},
    gang_name::GangNameBook,
    ids::NodeId,
    network::InterfaceNetwork,
    peer_directory::{ImportDecision, PeerDirectory},
    peer_tag, profile,
    record::{Capabilities, EndpointClaims},
    state, transport_storage,
};

pub use crate::cli_peer_types::{PeerRow, PeersOutput, ResolveOutput, ResolvedCandidate, RevokedMemberRow, ServiceRow};

/// Peer summary schema; v7 added the owner-assigned `gang_name` and each
/// connection's `route` (direct or relayed).
pub const PEERS_SCHEMA: &str = "supgang.peers/v7";

mod resolution;
mod selector;

#[cfg(test)]
use resolution::resolved_candidates;
use resolution::{resolved_peer_candidates, resolved_with_preference};
pub use selector::{
    NO_SIGNIFICANT_MATCH, resolve_peer_selector, resolve_selector_from_rows, selector_matches_from_rows,
};

/// Machine-readable result of publishing this computer's signed contact.
#[derive(Debug, Serialize)]
pub struct PublishOutput {
    pub schema: &'static str,
    pub status: &'static str,
    pub node_id: String,
    pub sequence: u64,
    pub expires_at: u64,
    pub candidate_count: usize,
}

/// Machine-readable result of importing one signed peer contact.
#[derive(Debug, Serialize)]
pub struct ImportOutput {
    pub schema: &'static str,
    pub status: &'static str,
    pub node_id: String,
    pub decision: &'static str,
}

pub fn publish(
    state_directory: &Path,
    output_path: &Path,
    endpoint_path: Option<&Path>,
    port: u16,
    lifetime_hours: u16,
) -> Result<PublishOutput, String> {
    if !(1..=168).contains(&lifetime_hours) {
        return Err("contact lifetime must be from 1 through 168 hours".to_owned());
    }
    match crate::cli_root::publish(
        state_directory,
        output_path,
        endpoint_path.is_some(),
        port,
        lifetime_hours,
    ) {
        crate::cli_root::Live::Done(result) => return result,
        crate::cli_root::Live::Stopped => {}
    }
    let endpoints = endpoint_path.map_or_else(|| EndpointConfig::automatic(port), EndpointConfig::read)?;
    let mut candidates = Vec::with_capacity(endpoints.local().len().saturating_add(endpoints.direct().len()));
    for address in endpoints.local() {
        candidates.push(
            EndpointCandidate::new(CandidateKind::Local, CandidateTransport::QuicV1, *address)
                .map_err(|error| error.to_string())?,
        );
    }
    for address in endpoints.direct() {
        candidates.push(
            EndpointCandidate::new(CandidateKind::Direct, CandidateTransport::QuicV1, *address)
                .map_err(|error| error.to_string())?,
        );
    }
    for address in endpoints.mapped() {
        candidates.push(
            EndpointCandidate::new(CandidateKind::Mapped, CandidateTransport::QuicV1, *address)
                .map_err(|error| error.to_string())?,
        );
    }
    let now = unix_time()?;
    let expires_at = now.saturating_add(u64::from(lifetime_hours) * 60 * 60);
    let mut local_state = state::open(state_directory).map_err(|error| error.to_string())?;
    let transport = transport_storage::load_or_create(state_directory).map_err(|error| error.to_string())?;
    let display_name = profile::load_or_create(state_directory, local_state.identity().device.node_id())
        .map_err(|error| error.to_string())?;
    let membership = local_state
        .local_membership()
        .cloned()
        .ok_or_else(|| "local membership is missing".to_owned())?;
    let endpoint = local_state
        .sign_endpoint_record(
            display_name,
            transport.key_id(),
            EndpointClaims {
                candidates,
                capabilities: Capabilities::NONE,
                services: profile::services(state_directory).map_err(|error| error.to_string())?,
            },
            now,
            expires_at,
        )
        .map_err(|error| error.to_string())?;
    let contact = PeerContact { membership, endpoint };
    contact
        .verify(&local_state.identity().root_verifying_key, now)
        .map_err(|error| error.to_string())?;
    let encoded = encode_contact(&contact).map_err(|error| error.to_string())?;
    artifact::write_new(output_path, &encoded, MAX_CONTACT_BYTES).map_err(|error| error.to_string())?;
    Ok(PublishOutput {
        schema: "supgang.publish/v1",
        status: "ok",
        node_id: contact.endpoint.record.node_id.to_string(),
        sequence: contact.endpoint.record.sequence,
        expires_at,
        candidate_count: contact.endpoint.record.candidates.len(),
    })
}

pub fn import(state_directory: &Path, input_path: &Path) -> Result<ImportOutput, String> {
    let bytes = artifact::read(input_path, MAX_CONTACT_BYTES).map_err(|error| error.to_string())?;
    let contact = decode_contact(&bytes).map_err(|error| error.to_string())?;
    match crate::cli_root::import(state_directory, bytes) {
        crate::cli_root::Live::Done(result) => return result,
        crate::cli_root::Live::Stopped => {}
    }
    let local_state = state::open(state_directory).map_err(|error| error.to_string())?;
    let node_id = contact.endpoint.record.node_id;
    let mut directory = PeerDirectory::open(
        state_directory,
        local_state.identity().root_verifying_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )
    .map_err(|error| error.to_string())?;
    let decision = directory
        .import(contact, unix_time()?)
        .map_err(|error| error.to_string())?;
    Ok(ImportOutput {
        schema: "supgang.import/v1",
        status: "ok",
        node_id: node_id.to_string(),
        decision: decision_name(decision),
    })
}

/// Reads the peer summary without creating a missing local profile.
pub fn peers_read_only(state_directory: &Path) -> Result<PeersOutput, String> {
    let local_state = state::open_read_only(state_directory).map_err(|error| error.to_string())?;
    let root_key = local_state.identity().root_verifying_key;
    let this_computer = stopped_local_row_read_only(state_directory, &local_state)?;
    let directory = PeerDirectory::open_read_only(
        state_directory,
        root_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )
    .map_err(|error| error.to_string())?;
    let mut result = peers_from_directory(&directory, &root_key, unix_time()?, this_computer);
    apply_tags(state_directory, &mut result)?;
    apply_blocks(&crate::member_block::load(state_directory)?, &mut result);
    apply_gang_names(&book_from_state(&local_state), &mut result);
    Ok(result)
}

/// Resolves a peer from validating snapshots without repairing durable state.
pub fn resolve_read_only(state_directory: &Path, selector: &str) -> Result<ResolveOutput, CommandError> {
    let local_state = state::open_read_only(state_directory).map_err(CommandError::local_state)?;
    let directory = PeerDirectory::open_read_only(
        state_directory,
        local_state.identity().root_verifying_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )
    .map_err(CommandError::local_state)?;
    let mut rows = peer_rows_from_directory(&directory, &local_state.identity().root_verifying_key, unix_time()?);
    rows.push(stopped_local_row_read_only(state_directory, &local_state).map_err(CommandError::local_state)?);
    apply_tags_to_rows(state_directory, &mut rows).map_err(CommandError::local_state)?;
    let book = book_from_state(&local_state);
    apply_gang_names_to_rows(&book, &mut rows);
    let node_id = resolve_peer_selector(&rows, &book, selector)?;
    if node_id == local_state.identity().device.node_id() {
        return Err(CommandError::new(
            ErrorClass::ServiceUnavailable,
            "this computer's service is stopped; start it to resolve its advertised addresses",
        ));
    }
    let mut result = resolve_from_directory(&directory, node_id, unix_time()?)?;
    apply_tags_to_resolve(state_directory, &mut result).map_err(CommandError::local_state)?;
    apply_gang_name_to_resolve(&book, &mut result);
    Ok(result)
}

pub fn peers_from_directory(
    directory: &PeerDirectory,
    root_key: &VerifyingKey,
    now: u64,
    this_computer: PeerRow,
) -> PeersOutput {
    PeersOutput {
        schema: PEERS_SCHEMA.to_owned(),
        status: "ok".to_owned(),
        this_computer: Some(this_computer),
        peers: peer_rows_from_directory(directory, root_key, now),
        update_notice: None,
        revocation_serial: None,
        revoked_without_contact: Vec::new(),
    }
}

fn peer_rows_from_directory(directory: &PeerDirectory, root_key: &VerifyingKey, now: u64) -> Vec<PeerRow> {
    let local_networks = crate::network::interface_networks().unwrap_or_default();
    directory
        .entries()
        .iter()
        .map(|(node_id, entry)| {
            let record = &entry.current().endpoint.record;
            let (name, name_source) = display_name(record.display_name.as_ref(), *node_id);
            let status = if directory.is_revoked(node_id) {
                "revoked"
            } else if entry.is_conflicted() {
                "equivocation"
            } else if entry.current().verify(root_key, now).is_ok() {
                "fresh"
            } else {
                "expired"
            };
            let addresses = resolved_peer_candidates(
                directory,
                *node_id,
                &record.candidates,
                &local_networks,
                now,
                status == "fresh" && !entry.is_conflicted(),
            );
            PeerRow {
                name,
                name_source: name_source.to_owned(),
                gang_name: None,
                tags: Vec::new(),
                fingerprint: short_fingerprint(*node_id),
                node_id: node_id.to_string(),
                connected: None,
                connection: None,
                blocked: false,
                status: status.to_owned(),
                generation: record.generation,
                sequence: record.sequence,
                expires_at: record.expires_at,
                candidate_count: addresses.len(),
                addresses,
                services: record.services.iter().map(Into::into).collect(),
                release: None,
                silence: None,
            }
        })
        .collect()
}

pub fn running_local_row(contact: &PeerContact, directory: &PeerDirectory, now: u64) -> PeerRow {
    let record = &contact.endpoint.record;
    let local_networks = crate::network::interface_networks().unwrap_or_default();
    let addresses = resolved_peer_candidates(
        directory,
        record.node_id,
        &record.candidates,
        &local_networks,
        now,
        true,
    );
    PeerRow {
        name: record.display_name.as_ref().map_or_else(
            || format!("computer-{}", short_fingerprint(record.node_id)),
            ToString::to_string,
        ),
        name_source: "device-signed".to_owned(),
        gang_name: None,
        tags: Vec::new(),
        fingerprint: short_fingerprint(record.node_id),
        node_id: record.node_id.to_string(),
        connected: Some(true),
        connection: None,
        blocked: false,
        status: "running".to_owned(),
        generation: record.generation,
        sequence: record.sequence,
        expires_at: record.expires_at,
        candidate_count: addresses.len(),
        addresses,
        services: record.services.iter().map(Into::into).collect(),
        release: Some(crate::release::ReleaseInfo::from(
            &crate::release::ReleaseIdentity::local(),
        )),
        silence: None,
    }
}

/// This computer, resolved from its own signed record (what the running service
/// signs and exchanges). A service on this computer is reached by the same
/// contract as one on any other member, so a name routed to it here answers.
pub fn resolve_local(contact: &PeerContact) -> ResolveOutput {
    let record = &contact.endpoint.record;
    let local_networks = crate::network::interface_networks().unwrap_or_default();
    let preferred_index = self_preferred_index(&record.candidates, &local_networks);
    let (name, _source) = display_name(record.display_name.as_ref(), record.node_id);
    ResolveOutput {
        schema: "supgang.resolve/v5".to_owned(),
        status: "ok".to_owned(),
        node_id: record.node_id.to_string(),
        name,
        gang_name: None,
        tags: Vec::new(),
        fingerprint: short_fingerprint(record.node_id),
        generation: record.generation,
        sequence: record.sequence,
        issued_at: record.issued_at,
        expires_at: record.expires_at,
        candidates: resolved_with_preference(&record.candidates, preferred_index, "device-signed", &local_networks),
        services: record.services.iter().map(Into::into).collect(),
    }
}

pub fn resolve_local_live(contact: &PeerContact, directory: &PeerDirectory, now: u64) -> ResolveOutput {
    let mut result = resolve_local(contact);
    result.candidates = running_local_row(contact, directory, now).addresses;
    result
}

pub fn resolve(state_directory: &Path, selector: &str) -> Result<ResolveOutput, CommandError> {
    resolve_read_only(state_directory, selector)
}

/// Resolves one peer's fresh signed record.
///
/// # Errors
///
/// Tells a revoked peer, one no verified record names, and one whose record
/// is stale or conflicted apart, each by its class.
pub fn resolve_from_directory(
    directory: &PeerDirectory,
    node_id: NodeId,
    now: u64,
) -> Result<ResolveOutput, CommandError> {
    let contact = directory.usable(&node_id, now).ok_or_else(|| {
        if directory.is_revoked(&node_id) {
            CommandError::new(ErrorClass::PeerRevoked, "the peer is revoked")
        } else if directory.entries().contains_key(&node_id) {
            CommandError::new(
                ErrorClass::PeerRecordUnavailable,
                "peer has no fresh, non-conflicted signed endpoint record",
            )
        } else {
            CommandError::new(ErrorClass::PeerUnknown, "no known peer matches that node ID")
        }
    })?;
    let record = &contact.endpoint.record;
    let local_networks = crate::network::interface_networks().unwrap_or_default();
    let candidates = resolved_peer_candidates(directory, node_id, &record.candidates, &local_networks, now, true);
    let (name, _source) = display_name(record.display_name.as_ref(), node_id);
    Ok(ResolveOutput {
        schema: "supgang.resolve/v5".to_owned(),
        status: "ok".to_owned(),
        node_id: node_id.to_string(),
        name,
        gang_name: None,
        tags: Vec::new(),
        fingerprint: short_fingerprint(node_id),
        generation: record.generation,
        sequence: record.sequence,
        issued_at: record.issued_at,
        expires_at: record.expires_at,
        candidates,
        services: record.services.iter().map(Into::into).collect(),
    })
}

/// Reads the verified gang names and revocations from local authority state.
///
/// # Errors
///
/// Returns state that fails replay or verification.
pub fn gang_name_book(state_directory: &Path) -> Result<GangNameBook, String> {
    let local_state = state::open_read_only(state_directory).map_err(|error| error.to_string())?;
    Ok(book_from_state(&local_state))
}

/// Builds the gang-name book from verified local authority state.
pub fn book_from_state(local_state: &state::LocalState) -> GangNameBook {
    GangNameBook::new(
        local_state.gang_names().map(|signed| &signed.map),
        &local_state.revocations().list,
    )
}

/// Lists every gang name in a verified book, with what a selector does with it.
pub fn gang_names_output(book: &GangNameBook) -> crate::cli_peer_types::GangNamesOutput {
    let map = book.map();
    let names = map.map_or_else(Vec::new, |map| {
        map.entries
            .iter()
            .map(|entry| crate::cli_peer_types::GangNameRow {
                name: entry.name.to_string(),
                status: match entry.node_id {
                    None => "removed",
                    Some(node_id) if book.is_revoked(&node_id) => "revoked",
                    Some(_) => "bound",
                }
                .to_owned(),
                node_id: entry.node_id.map(|node_id| node_id.to_string()),
                fingerprint: entry.node_id.map(short_fingerprint),
            })
            .collect()
    });
    crate::cli_peer_types::GangNamesOutput {
        schema: "supgang.gang-names/v1".to_owned(),
        status: "ok".to_owned(),
        serial: map.map_or(0, |map| map.serial),
        issued_at: map.map(|map| map.issued_at),
        names,
    }
}

/// Applies owner-assigned gang names and the verified revocation list to a
/// fleet snapshot from any source. A revoked member with no row, because no
/// contact for it is saved here, is listed in `revoked_without_contact`.
pub fn apply_gang_names(book: &GangNameBook, result: &mut PeersOutput) {
    PEERS_SCHEMA.clone_into(&mut result.schema);
    apply_gang_names_to_rows(book, &mut result.peers);
    if let Some(this_computer) = result.this_computer.as_mut() {
        apply_gang_names_to_rows(book, std::slice::from_mut(this_computer));
    }
    result.revocation_serial = Some(book.revocation_serial());
    let listed = result
        .peers
        .iter()
        .chain(result.this_computer.as_ref())
        .map(|row| row.node_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    result.revoked_without_contact = book
        .revoked()
        .iter()
        .map(|node_id| (node_id.to_string(), *node_id))
        .filter(|(text, _)| !listed.contains(text.as_str()))
        .map(|(node_id, node)| RevokedMemberRow {
            node_id,
            fingerprint: short_fingerprint(node),
            status: "revoked".to_owned(),
        })
        .collect();
}

/// Text lines for the revoked members that have no row in `peers`.
pub fn revoked_without_contact_lines(result: &PeersOutput) -> Vec<String> {
    if result.revoked_without_contact.is_empty() {
        return Vec::new();
    }
    let header = format!(
        "Revoked, with no saved contact here (revocation list serial {}):",
        result.revocation_serial.unwrap_or_default()
    );
    std::iter::once(header)
        .chain(
            result
                .revoked_without_contact
                .iter()
                .map(|row| format!("  {}  revoked", row.node_id)),
        )
        .collect()
}

/// Marks the members this computer's owner blocked here.
pub fn apply_blocks(blocked: &crate::member_block::BlockedMembers, result: &mut PeersOutput) {
    for row in &mut result.peers {
        row.blocked = NodeId::from_str(&row.node_id).is_ok_and(|node| blocked.contains(&node));
    }
}

/// Applies owner-assigned gang names to peer rows.
pub fn apply_gang_names_to_rows(book: &GangNameBook, rows: &mut [PeerRow]) {
    for row in rows {
        row.gang_name = NodeId::from_str(&row.node_id)
            .ok()
            .and_then(|node_id| book.name_of(&node_id))
            .map(|name| name.to_string().into_boxed_str());
    }
}

/// Applies the owner-assigned gang name to a resolved peer.
pub fn apply_gang_name_to_resolve(book: &GangNameBook, result: &mut ResolveOutput) {
    result.gang_name = NodeId::from_str(&result.node_id)
        .ok()
        .and_then(|node_id| book.name_of(&node_id))
        .map(ToString::to_string);
}

/// Applies validated local tags to a fleet snapshot from any source.
pub fn apply_tags(state_directory: &Path, result: &mut PeersOutput) -> Result<(), String> {
    apply_tags_to_rows(state_directory, &mut result.peers)
}

/// Applies validated local tags to peer rows from a daemon or immutable snapshot.
pub fn apply_tags_to_rows(state_directory: &Path, rows: &mut [PeerRow]) -> Result<(), String> {
    let tags = peer_tag::load(state_directory).map_err(|error| error.to_string())?;
    for row in rows {
        let node_id = NodeId::from_str(&row.node_id).map_err(|_| "peer row contains an invalid node ID".to_owned())?;
        row.tags = tags.for_peer(&node_id);
    }
    Ok(())
}

/// Applies validated local tags to a resolved peer from any source.
pub fn apply_tags_to_resolve(state_directory: &Path, result: &mut ResolveOutput) -> Result<(), String> {
    let node_id =
        NodeId::from_str(&result.node_id).map_err(|_| "resolved peer contains an invalid node ID".to_owned())?;
    result.tags = peer_tag::load(state_directory)
        .map_err(|error| error.to_string())?
        .for_peer(&node_id);
    Ok(())
}

fn stopped_local_row_read_only(state_directory: &Path, local_state: &state::LocalState) -> Result<PeerRow, String> {
    let name = profile::load(state_directory).map_err(|error| error.to_string())?;
    let services = profile::services(state_directory).map_err(|error| error.to_string())?;
    Ok(stopped_local_row_with_name(local_state, &name, &services))
}

fn stopped_local_row_with_name(
    local_state: &state::LocalState,
    name: &profile::PeerName,
    services: &[crate::record::ServiceAdvert],
) -> PeerRow {
    let node_id = local_state.identity().device.node_id();
    PeerRow {
        name: name.to_string(),
        name_source: "local-profile".to_owned(),
        gang_name: None,
        tags: Vec::new(),
        fingerprint: short_fingerprint(node_id),
        node_id: node_id.to_string(),
        connected: None,
        connection: None,
        blocked: false,
        status: "stopped".to_owned(),
        generation: local_state.generation(),
        sequence: local_state.sequence(),
        expires_at: 0,
        candidate_count: 0,
        addresses: Vec::new(),
        services: services.iter().map(Into::into).collect(),
        release: Some(crate::release::ReleaseInfo::from(
            &crate::release::ReleaseIdentity::local(),
        )),
        silence: None,
    }
}

fn self_preferred_index(candidates: &[EndpointCandidate], local_networks: &[InterfaceNetwork]) -> Option<usize> {
    let compatible =
        |candidate: &EndpointCandidate| crate::network::candidate_is_route_compatible(candidate, local_networks);
    candidates
        .iter()
        .position(|candidate| {
            compatible(candidate)
                && candidate.kind() == CandidateKind::Local
                && matches!(candidate.address().ip(), std::net::IpAddr::V4(address) if address.is_private())
        })
        .or_else(|| {
            candidates.iter().position(|candidate| {
                compatible(candidate) && candidate.kind() == CandidateKind::Local && candidate.address().is_ipv4()
            })
        })
        .or_else(|| {
            candidates
                .iter()
                .position(|candidate| compatible(candidate) && candidate.kind() == CandidateKind::Local)
        })
        .or_else(|| {
            candidates.iter().position(|candidate| {
                compatible(candidate) && candidate.kind() != CandidateKind::Local && candidate.address().is_ipv4()
            })
        })
        .or_else(|| candidates.iter().position(compatible))
}

fn display_name(name: Option<&crate::profile::PeerName>, node_id: NodeId) -> (String, &'static str) {
    name.map_or_else(
        || (format!("computer-{}", short_fingerprint(node_id)), "fallback"),
        |value| (value.as_str().to_owned(), "device-signed"),
    )
}

fn short_fingerprint(node_id: NodeId) -> String {
    node_id.to_string().chars().take(8).collect()
}

pub const fn decision_name(decision: ImportDecision) -> &'static str {
    match decision {
        ImportDecision::AcceptedFirst => "accepted-first",
        ImportDecision::AcceptedNewer => "accepted-newer",
        ImportDecision::Duplicate => "duplicate",
        ImportDecision::RejectedStale => "rejected-stale",
    }
}

const fn candidate_kind_name(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::Local => "local",
        CandidateKind::Direct => "direct",
        CandidateKind::Reflexive => "device-claimed",
        CandidateKind::Mapped => "mapped",
        CandidateKind::OwnedRelay => "owned-relay",
    }
}

const fn candidate_scope(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::Local => "local",
        CandidateKind::Direct | CandidateKind::Reflexive | CandidateKind::Mapped | CandidateKind::OwnedRelay => {
            "public"
        }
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
