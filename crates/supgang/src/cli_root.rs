//! The client half of root operations through a running service (ADR 0017,
//! P1). Each command validates its arguments and reads its owner-only input
//! first, then hands canonical bytes to the running service, which commits
//! the change as the single state owner. A file the owner asked for comes
//! back in the bounded reply and is written here, owner-only, never over an
//! existing path. `Live::Stopped` means no service runs: the caller takes the
//! unchanged exclusive-lock path.

use std::path::Path;

use crate::{
    artifact,
    cli_peer::{ImportOutput, PublishOutput, ServiceRow},
    contact::{MAX_CONTACT_BYTES, decode_contact},
    control::{self, ControlReply, ControlRequest},
    ids::NodeId,
    invitation::{MAX_JOIN_BUNDLE_BYTES, decode_join_bundle},
    profile::PeerName,
    record::{ServiceAdvert, ServiceName},
};

/// The outcome of offering a root operation to the running service.
pub enum Live<T> {
    /// The running service answered: done, or refused with the owner's advice.
    Done(Result<T, String>),
    /// No service runs; the caller may take exclusive ownership of state.
    Stopped,
}

/// What a running service answered for an invite.
pub struct Invited {
    pub hive_id: String,
    pub node_id: String,
}

const UNEXPECTED: &str = "the running Supgang service returned an unexpected reply; check `supgang service status`";

fn offer(state_directory: &Path, request: ControlRequest) -> Live<ControlReply> {
    match control::request_root(state_directory, request) {
        Ok(None) => Live::Stopped,
        Ok(Some(ControlReply::Error { message, .. })) => Live::Done(Err(message)),
        Ok(Some(reply)) => Live::Done(Ok(reply)),
        Err(error) => Live::Done(Err(error.to_string())),
    }
}

fn then<T>(live: Live<ControlReply>, accept: impl FnOnce(ControlReply) -> Result<T, String>) -> Live<T> {
    match live {
        Live::Stopped => Live::Stopped,
        Live::Done(result) => Live::Done(result.and_then(accept)),
    }
}

/// Decodes a hex file body from a reply within its protocol bound.
fn file_bytes(hex_text: &str, maximum: usize) -> Result<Vec<u8>, String> {
    if hex_text.is_empty() || hex_text.len() > maximum.saturating_mul(2) {
        return Err(UNEXPECTED.to_owned());
    }
    hex::decode(hex_text).map_err(|_| UNEXPECTED.to_owned())
}

pub fn invite(
    state_directory: &Path,
    request: Vec<u8>,
    expected_node: NodeId,
    days: u16,
    introducer: bool,
    bundle_file: &Path,
) -> Live<Invited> {
    if let Err(error) = artifact::ensure_new(bundle_file) {
        return Live::Done(Err(error.to_string()));
    }
    let request = ControlRequest::Invite {
        expected_node,
        days,
        introducer,
        request,
    };
    then(offer(state_directory, request), |reply| {
        let ControlReply::Invited {
            hive_id,
            node_id,
            bundle,
        } = reply
        else {
            return Err(UNEXPECTED.to_owned());
        };
        let bytes = file_bytes(&bundle, MAX_JOIN_BUNDLE_BYTES)?;
        let decoded = decode_join_bundle(&bytes).map_err(|error| error.to_string())?;
        if decoded.membership.certificate.node_id != expected_node || node_id != expected_node.to_string() {
            return Err(UNEXPECTED.to_owned());
        }
        artifact::write_new(bundle_file, &bytes, MAX_JOIN_BUNDLE_BYTES).map_err(|error| error.to_string())?;
        Ok(Invited { hive_id, node_id })
    })
}

pub fn publish(
    state_directory: &Path,
    output_path: &Path,
    endpoints_given: bool,
    port: u16,
    hours: u16,
) -> Live<PublishOutput> {
    if let Err(error) = artifact::ensure_new(output_path) {
        return Live::Done(Err(error.to_string()));
    }
    if endpoints_given {
        // The running service signs only the endpoints it serves on.
        return match control::request(state_directory, ControlRequest::Status) {
            Ok(None) => Live::Stopped,
            Ok(Some(_)) => Live::Done(Err(
                "the running service publishes the endpoints it serves on; omit --endpoints, or stop the service with `supgang service stop` and publish again"
                    .to_owned(),
            )),
            Err(error) => Live::Done(Err(error.to_string())),
        };
    }
    then(
        offer(state_directory, ControlRequest::Publish { hours, port }),
        |reply| {
            let ControlReply::Published {
                node_id,
                sequence,
                expires_at,
                candidate_count,
                contact,
            } = reply
            else {
                return Err(UNEXPECTED.to_owned());
            };
            let bytes = file_bytes(&contact, MAX_CONTACT_BYTES)?;
            let decoded = decode_contact(&bytes).map_err(|error| error.to_string())?;
            if decoded.endpoint.record.node_id.to_string() != node_id || decoded.endpoint.record.sequence != sequence {
                return Err(UNEXPECTED.to_owned());
            }
            artifact::write_new(output_path, &bytes, MAX_CONTACT_BYTES).map_err(|error| error.to_string())?;
            Ok(PublishOutput {
                schema: "supgang.publish/v1",
                status: "ok",
                node_id,
                sequence,
                expires_at,
                candidate_count,
            })
        },
    )
}

pub fn import(state_directory: &Path, contact: Vec<u8>) -> Live<ImportOutput> {
    then(offer(state_directory, ControlRequest::Import { contact }), |reply| {
        let ControlReply::Imported { node_id, decision } = reply else {
            return Err(UNEXPECTED.to_owned());
        };
        let decision = match decision.as_str() {
            "accepted-first" => "accepted-first",
            "accepted-newer" => "accepted-newer",
            "duplicate" => "duplicate",
            "rejected-stale" => "rejected-stale",
            _ => return Err(UNEXPECTED.to_owned()),
        };
        Ok(ImportOutput {
            schema: "supgang.import/v1",
            status: "ok",
            node_id,
            decision,
        })
    })
}

pub fn name_set(state_directory: &Path, name: PeerName) -> Live<PeerName> {
    then(
        offer(state_directory, ControlRequest::NameSet { name }),
        |reply| match reply {
            ControlReply::NameChanged { name } => PeerName::new(name).map_err(|_| UNEXPECTED.to_owned()),
            _ => Err(UNEXPECTED.to_owned()),
        },
    )
}

pub fn advertise(state_directory: &Path, change: Result<ServiceAdvert, ServiceName>) -> Live<Vec<ServiceRow>> {
    let request = match change {
        Ok(advert) => ControlRequest::Advertise { advert },
        Err(name) => ControlRequest::Unadvertise { name },
    };
    then(offer(state_directory, request), |reply| match reply {
        ControlReply::ServicesChanged { services } => Ok(services),
        _ => Err(UNEXPECTED.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::Live;

    /// With no service running, every root command falls back to the
    /// unchanged exclusive-lock path, and an existing output is refused
    /// before anything is asked of a service.
    #[test]
    fn a_stopped_service_leaves_root_commands_on_the_exclusive_path() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let path = temporary.path().join("state");
        let local = crate::state::initialize(&path)?;
        let node = local.identity().device.node_id();
        drop(local);
        assert!(matches!(super::import(&path, vec![1, 2, 3]), Live::Stopped));
        assert!(matches!(
            super::name_set(&path, crate::profile::PeerName::new("Stopped")?),
            Live::Stopped
        ));
        let name = crate::record::ServiceName::new("dibs")?;
        assert!(matches!(super::advertise(&path, Err(name)), Live::Stopped));
        let contact = temporary.path().join("contact");
        assert!(matches!(
            super::publish(&path, &contact, false, 44_330, 24),
            Live::Stopped
        ));
        assert!(matches!(
            super::publish(&path, &contact, true, 44_330, 24),
            Live::Stopped
        ));
        let bundle = temporary.path().join("bundle");
        assert!(matches!(
            super::invite(&path, vec![0; 8], node, 1, false, &bundle),
            Live::Stopped
        ));
        std::fs::write(&bundle, b"taken")?;
        assert!(matches!(
            super::invite(&path, vec![0; 8], node, 1, false, &bundle),
            Live::Done(Err(_))
        ));
        Ok(())
    }
}
