//! The control snapshot answers `peers`, `resolve` and `gang-names` with the
//! owner-assigned gang name while the service runs.

use std::net::SocketAddr;

use super::{LoopState, forwarded_pair, read_reply};
use crate::{
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    contact::PeerContact,
    control::ControlReply,
    identity::DeviceIdentity,
    ids::TransportKeyId,
    membership::MembershipRoles,
    profile::PeerName,
    record::{Capabilities, ENDPOINT_RECORD_VERSION, EndpointRecord, SignedEndpointRecord},
};

#[tokio::test]
async fn snapshot_peers_resolve_and_gang_names_carry_the_assigned_gang_name() -> Result<(), Box<dyn std::error::Error>>
{
    let temporary = crate::storage::test_tempdir()?;
    let mut service = LoopState::new(&temporary.path().join("state"))?;
    // A peer whose record is fresh by the wall clock, so resolve answers.
    let now = super::super::unix_time()?;
    let fresh = DeviceIdentity::generate()?;
    let membership = service.local_state.issue_membership(
        &fresh.verifying_key(),
        MembershipRoles::DEVICE,
        [9; 32],
        now.saturating_sub(10),
        now.saturating_add(3_600),
    )?;
    let record = SignedEndpointRecord::sign(
        EndpointRecord {
            protocol_version: ENDPOINT_RECORD_VERSION,
            hive_id: service.local_state.identity().hive_id,
            node_id: fresh.node_id(),
            display_name: Some(PeerName::new("Basement")?),
            transport_key_id: TransportKeyId::from_public_material(b"fresh-transport"),
            generation: 0,
            sequence: 1,
            issued_at: now.saturating_sub(5),
            expires_at: now.saturating_add(600),
            candidates: vec![EndpointCandidate::new(
                CandidateKind::Local,
                CandidateTransport::QuicV1,
                SocketAddr::from(([127, 0, 0, 1], 44_332)),
            )?],
            capabilities: Capabilities::NONE,
            services: Vec::new(),
        },
        &fresh,
    )?;
    service.directory.import(
        PeerContact {
            membership,
            endpoint: record,
        },
        now,
    )?;
    let (publisher, snapshots) = super::super::ControlPublisher::new();
    let (sender, mut forwarded) = tokio::sync::mpsc::channel(1);
    let (request, mut client) = forwarded_pair(crate::control::ControlRequest::GangNameSet {
        name: crate::gang_name::GangName::parse("nas")?,
        target: fresh.node_id(),
        replace: false,
    })?;
    sender.try_send(request).map_err(|_| "forward queue refused")?;
    let _turn = service
        .poll(&mut forwarded, std::future::pending::<()>(), &publisher)
        .await?;
    assert!(matches!(
        read_reply(&mut client).await?,
        ControlReply::GangNameChanged { changed: true, .. }
    ));

    // The snapshot published before that reply already carries the name.
    let snapshot = snapshots.borrow().clone().ok_or("no snapshot was published")?;
    let Some(ControlReply::Peers { value }) = snapshot.answer(&crate::control::ControlRequest::Peers) else {
        return Err("snapshot did not answer peers".into());
    };
    assert_eq!(value.schema, crate::cli_peer::PEERS_SCHEMA);
    let named = value
        .peers
        .iter()
        .find(|peer| peer.node_id == fresh.node_id().to_string())
        .ok_or("the named peer is missing")?;
    assert_eq!(named.gang_name.as_deref(), Some("nas"));
    assert!(
        value
            .peers
            .iter()
            .filter(|peer| peer.node_id != fresh.node_id().to_string())
            .all(|peer| peer.gang_name.is_none())
    );
    let Some(ControlReply::Resolve { value }) =
        snapshot.answer(&crate::control::ControlRequest::Resolve(fresh.node_id()))
    else {
        return Err("snapshot did not resolve the named peer".into());
    };
    assert_eq!(value.gang_name.as_deref(), Some("nas"));
    let Some(ControlReply::GangNames { value }) = snapshot.answer(&crate::control::ControlRequest::GangNames) else {
        return Err("snapshot did not list gang names".into());
    };
    assert_eq!(value.serial, 1);
    assert_eq!(value.names.len(), 1);
    assert_eq!(value.names.first().map(|row| row.status.as_str()), Some("bound"));
    Ok(())
}
