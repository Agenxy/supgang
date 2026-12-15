//! Root and state-changing operations run by the state owner while it serves.
//!
//! The client validated and read its owner-only files; the codec validated
//! the canonical bytes again. Here the running service validates once more as
//! the single state owner, appends and syncs its journals, re-signs its own
//! record when the change is to that record, and replies. Files the owner
//! asked for travel back in the bounded reply; the client writes them.

use crate::{
    contact::{MAX_CONTACT_BYTES, PeerContact, decode_contact, encode_contact},
    control::{ControlReply, MAX_ROOT_REPLY_FILE_BYTES},
    ids::NodeId,
    invitation::{JoinBundle, decode_join_request, encode_join_bundle},
    membership::MembershipRoles,
    peer_directory::{ImportDecision, PeerDirectory},
    profile::{self, PeerName},
    record::{ServiceAdvert, ServiceName},
    service::{ServiceConfig, ServiceError, make_local_contact, unix_time},
    state::LocalState,
    transport::TransportIdentity,
};

/// What a root operation changed, beyond its reply.
#[derive(Default)]
pub(super) struct RootEffect {
    /// This computer's signed record or the directory changed; gossip it.
    pub(super) gossip: bool,
    /// A peer that may never have been dialled became known or authorized.
    pub(super) fresh_peer: Option<NodeId>,
}

/// The loop state a root operation may touch.
pub(super) struct RootContext<'a> {
    pub(super) state_directory: &'a std::path::Path,
    pub(super) local_state: &'a mut LocalState,
    pub(super) directory: &'a mut PeerDirectory,
    pub(super) config: &'a mut ServiceConfig,
    pub(super) transport_identity: &'a TransportIdentity,
    pub(super) local_contact: &'a mut PeerContact,
}

type Outcome = Result<(ControlReply, RootEffect), ServiceError>;

fn refusal(message: impl Into<String>) -> (ControlReply, RootEffect) {
    (ControlReply::error(message.into()), RootEffect::default())
}

/// Keeps a journal or storage failure fatal, as the exclusive path would.
fn state_failure(error: crate::state::StateError) -> Outcome {
    let message = error.to_string();
    let error = ServiceError::State(error);
    if super::authoritative_persistence_failed(&error) {
        return Err(error);
    }
    Ok(refusal(message))
}

pub(super) fn invite(
    context: &mut RootContext<'_>,
    expected_node: NodeId,
    days: u16,
    introducer: bool,
    request: &[u8],
) -> Outcome {
    if !(1..=3_650).contains(&days) {
        return Ok(refusal("membership lifetime must be from 1 through 3650 days"));
    }
    let request = match decode_join_request(request) {
        Ok(request) => request,
        Err(error) => return Ok(refusal(error.to_string())),
    };
    if context.local_state.identity().root.is_none() {
        return Ok(refusal("this computer does not hold the hive root"));
    }
    let now = unix_time()?;
    let expires_at = now.saturating_add(u64::from(days) * 24 * 60 * 60);
    let roles = if introducer {
        MembershipRoles::DEVICE | MembershipRoles::INTRODUCER
    } else {
        MembershipRoles::DEVICE
    };
    let membership = match context
        .local_state
        .authorize_join_request(&request, expected_node, roles, now, expires_at)
    {
        Ok(membership) => membership,
        Err(error) => return state_failure(error),
    };
    let Some(root) = context.local_state.identity().root.as_ref() else {
        return Ok(refusal("this computer does not hold the hive root"));
    };
    let bundle = match JoinBundle::new(root, membership, context.local_state.revocations().clone(), now)
        .and_then(|bundle| encode_join_bundle(&bundle).map(|bytes| (bundle, bytes)))
    {
        Ok(encoded) => encoded,
        Err(error) => return Ok(refusal(error.to_string())),
    };
    let (bundle, bytes) = bundle;
    if bytes.len() > MAX_ROOT_REPLY_FILE_BYTES {
        return Ok(refusal("join bundle exceeds the local reply bound"));
    }
    let node_id = bundle.membership.certificate.node_id;
    Ok((
        ControlReply::Invited {
            hive_id: context.local_state.identity().hive_id.to_string(),
            node_id: node_id.to_string(),
            bundle: hex::encode(bytes),
        },
        RootEffect {
            gossip: false,
            fresh_peer: Some(node_id),
        },
    ))
}

pub(super) fn publish(context: &mut RootContext<'_>, hours: u16, port: u16) -> Outcome {
    if !(1..=168).contains(&hours) {
        return Ok(refusal("contact lifetime must be from 1 through 168 hours"));
    }
    if port != context.config.listen.port() {
        return Ok(refusal(format!(
            "the running service listens on UDP port {}; publish with `--port {}`, or stop the service with `supgang service stop` (or restart it on the port you want) and publish again",
            context.config.listen.port(),
            context.config.listen.port()
        )));
    }
    let mut signing = context.config.clone();
    signing.record_lifetime = std::time::Duration::from_secs(u64::from(hours) * 60 * 60);
    let contact = make_local_contact(context.local_state, context.transport_identity, &signing)?;
    let now = unix_time()?;
    if let Err(error) = contact.verify(&context.local_state.identity().root_verifying_key, now) {
        return Ok(refusal(error.to_string()));
    }
    let bytes = match encode_contact(&contact) {
        Ok(bytes) if bytes.len() <= MAX_CONTACT_BYTES => bytes,
        Ok(_) => return Ok(refusal("signed contact exceeds its bound")),
        Err(error) => return Ok(refusal(error.to_string())),
    };
    let record = &contact.endpoint.record;
    let reply = ControlReply::Published {
        node_id: record.node_id.to_string(),
        sequence: record.sequence,
        expires_at: record.expires_at,
        candidate_count: record.candidates.len(),
        contact: hex::encode(bytes),
    };
    // The file and the fleet see one record: a later sequence than anything
    // already gossiped, so no member holds two values for one sequence.
    *context.local_contact = contact;
    Ok((
        reply,
        RootEffect {
            gossip: true,
            fresh_peer: None,
        },
    ))
}

pub(super) fn import(context: &mut RootContext<'_>, bytes: &[u8]) -> Outcome {
    let contact = match decode_contact(bytes) {
        Ok(contact) => contact,
        Err(error) => return Ok(refusal(error.to_string())),
    };
    let node_id = contact.endpoint.record.node_id;
    let decision = match context.directory.import(contact, unix_time()?) {
        Ok(decision) => decision,
        Err(error) => return Ok(refusal(error.to_string())),
    };
    let changed = matches!(decision, ImportDecision::AcceptedFirst | ImportDecision::AcceptedNewer);
    Ok((
        ControlReply::Imported {
            node_id: node_id.to_string(),
            decision: crate::cli_peer::decision_name(decision).to_owned(),
        },
        RootEffect {
            gossip: changed,
            fresh_peer: changed.then_some(node_id),
        },
    ))
}

/// Re-signs this computer's record after a profile change already saved.
fn resign(context: &mut RootContext<'_>, reply: ControlReply) -> Outcome {
    *context.local_contact = make_local_contact(context.local_state, context.transport_identity, context.config)?;
    Ok((
        reply,
        RootEffect {
            gossip: true,
            fresh_peer: None,
        },
    ))
}

pub(super) fn name_set(context: &mut RootContext<'_>, name: &PeerName) -> Outcome {
    if let Err(error) = profile::set(context.state_directory, name) {
        return Ok(refusal(error.to_string()));
    }
    context.config.display_name = name.clone();
    resign(context, ControlReply::NameChanged { name: name.to_string() })
}

pub(super) fn advertise(context: &mut RootContext<'_>, change: Result<ServiceAdvert, ServiceName>) -> Outcome {
    let node_id = context.local_state.identity().device.node_id();
    let services = match change {
        Ok(advert) => profile::advertise(context.state_directory, node_id, advert),
        Err(name) => profile::unadvertise(context.state_directory, node_id, &name),
    };
    let services = match services {
        Ok(services) => services,
        Err(error) => return Ok(refusal(error.to_string())),
    };
    let rows = services.iter().map(Into::into).collect();
    *context.config = match context.config.clone().with_services(services) {
        Ok(config) => config,
        Err(_) => return Ok(refusal("service advertisements exceed the record bound")),
    };
    resign(context, ControlReply::ServicesChanged { services: rows })
}
