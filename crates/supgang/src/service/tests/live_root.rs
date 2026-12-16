//! Root operations through a running service (ADR 0017, P1), and issue #85.
//!
//! The root holder keeps running throughout: the new member is invited,
//! its contact published and imported, all through control sockets, as
//! `supgang invite`, `publish` and `import` now do while a service runs.

use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use super::sim_harness::{Error, Fleet, eventually, wait_connected};
use crate::{
    control::{self, ControlReply, ControlRequest, ErrorCode},
    simnet::{Nat44, Network, SiteSpec, V4Access},
};

/// The installed service's shared retry interval.
const RETRY: Duration = Duration::from_secs(super::super::DEFAULT_RETRY_SECONDS);
/// A new member must connect by the first shared retry boundary after it
/// became known, plus a LAN handshake.
const ONE_RETRY_WINDOW: Duration = Duration::from_secs(super::super::DEFAULT_RETRY_SECONDS + 5);
/// Remembered members that are switched off, as a lab's spare machines and
/// travelling laptops are. Recovery round-robins one of them per boundary;
/// with the new member placed last in that order, its turn comes only after
/// all of them, minutes after the window the test allows.
const OFFLINE_MEMBERS: usize = 23;

fn lab_site() -> SiteSpec {
    SiteSpec {
        v4: Some(V4Access::Translated {
            public: Ipv4Addr::new(9, 9, 9, 9),
            lan: Ipv4Addr::new(192, 168, 1, 0),
            nat: Nat44::home_router(),
        }),
        v6: None,
    }
}

/// A root holder that remembers `offline` switched-off members.
fn running_root(offline: usize, seed: u64) -> Result<(Arc<Network>, crate::simnet::SiteId, Fleet), Error> {
    let network = Network::new(seed);
    let lab = network.add_site(lab_site())?;
    let mut hosts = vec![network.add_host(Some(lab))?];
    for _ in 0..offline {
        hosts.push(network.add_host(Some(lab))?);
    }
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    fleet.retry_interval = RETRY;
    fleet.start(0)?;
    Ok((network, lab, fleet))
}

/// Issue #85's order of events, with the root holder's service running: the
/// owner invites the new computer, it joins and starts knowing no one yet,
/// and the root holder imports its contact. The root holder must dial it at
/// the next shared retry boundary, not after its turn comes round behind
/// every remembered member that is switched off, and `connect` must call it
/// not yet connected rather than reconnecting.
#[test]
fn a_member_invited_and_imported_while_the_root_holder_runs_connects_within_one_retry_window() -> Result<(), Error> {
    let (network, lab, mut fleet) = running_root(OFFLINE_MEMBERS, 85)?;
    let hive = crate::state::open_read_only(&fleet.computer(0)?.path)?
        .identity()
        .hive_id;
    let (mini, request) = fleet.add_candidate(network.add_host(Some(lab))?)?;
    let bundle = fleet.live_invite(&request)?;
    fleet.install(mini, &bundle, hive)?;
    fleet.start(mini)?;
    let contact = fleet.live_publish(mini)?;
    let root = fleet.computer(0)?;
    let node = fleet.computer(mini)?.node;
    // The round robin, left alone, reaches the new member last: only the
    // prompt dial for a newly known peer can meet the window.
    fleet.dial_last(0, node)?;
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("ssh")?);
    let refusal = control::connect_service(&root.path, node, name).err();
    assert_eq!(
        refusal,
        Some(crate::error_class::CommandError::new(
            crate::error_class::ErrorClass::PeerNotConnected,
            control::PEER_NOT_YET_CONNECTED
        ))
    );
    assert_eq!(fleet.live_import(0, contact)?, "accepted-first");
    let imported = Instant::now();
    let connected = wait_connected(&fleet, 0, mini, ONE_RETRY_WINDOW)?;
    assert!(
        connected.is_some(),
        "#85: the root holder did not connect the member it imported within one retry window ({:?})",
        imported.elapsed()
    );
    Ok(())
}

/// One root operation runs at a time; a second is refused with its stable
/// code at once, not queued behind the first.
#[test]
fn a_concurrent_second_root_operation_is_refused_with_its_code() -> Result<(), Error> {
    let (_network, _lab, fleet) = running_root(0, 86)?;
    let path = fleet.computer(0)?.path.clone();
    fleet.stall(0, Duration::from_secs(3))?;
    let first_path = path.clone();
    let first = std::thread::spawn(move || {
        control::request_root(
            &first_path,
            ControlRequest::Publish {
                hours: 1,
                port: super::sim_harness::PORT,
            },
        )
        .map_err(|error| error.to_string())
    });
    // The first is accepted and waits for the stalled loop, holding the slot.
    std::thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    let second = control::request_root(
        &path,
        ControlRequest::NameSet {
            name: crate::profile::PeerName::new("Second")?,
        },
    )?;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the refusal waited for the loop"
    );
    assert!(
        matches!(
            &second,
            Some(ControlReply::Error {
                code: Some(ErrorCode::RootOperationBusy),
                ..
            })
        ),
        "{second:?}"
    );
    let first = first.join().map_err(|_| "first request panicked")??;
    assert!(matches!(first, Some(ControlReply::Published { .. })), "{first:?}");
    // Once the first has replied, the next root operation runs.
    let renamed = eventually(Duration::from_secs(10), || {
        let reply = control::request_root(
            &path,
            ControlRequest::NameSet {
                name: crate::profile::PeerName::new("Second")?,
            },
        )?;
        Ok(matches!(reply, Some(ControlReply::NameChanged { .. })).then_some(()))
    })?;
    assert!(renamed.is_some(), "the root slot was not released");
    let Some(ControlReply::Status { value }) = control::request(&path, ControlRequest::Status)? else {
        return Err("no status".into());
    };
    assert_eq!(value.name, "Second", "the running service did not sign its new name");
    Ok(())
}

/// Name and advertisement changes are signed into the running service's
/// record at once, and the profile on disk agrees with it.
#[test]
fn name_and_advertisements_change_while_the_service_runs() -> Result<(), Error> {
    let (_network, _lab, fleet) = running_root(0, 87)?;
    let path = fleet.computer(0)?.path.clone();
    let advert = crate::record::ServiceAdvert::new("dibs".to_owned(), 7_443, &"ab".repeat(32))?;
    let reply = control::request_root(&path, ControlRequest::Advertise { advert })?;
    let Some(ControlReply::ServicesChanged { services }) = reply else {
        return Err(format!("advertise refused: {reply:?}").into());
    };
    assert_eq!(services.len(), 1);
    let reply = control::request_root(
        &path,
        ControlRequest::Publish {
            hours: 2,
            port: super::sim_harness::PORT,
        },
    )?;
    let Some(ControlReply::Published { contact, .. }) = reply else {
        return Err(format!("publish refused: {reply:?}").into());
    };
    let contact = crate::contact::decode_contact(&hex::decode(contact)?)?;
    assert_eq!(contact.endpoint.record.services.len(), 1);
    let reply = control::request_root(
        &path,
        ControlRequest::Unadvertise {
            name: crate::record::ServiceName::new("dibs")?,
        },
    )?;
    assert!(
        matches!(&reply, Some(ControlReply::ServicesChanged { services }) if services.is_empty()),
        "{reply:?}"
    );
    let reply = control::request_root(
        &path,
        ControlRequest::Unadvertise {
            name: crate::record::ServiceName::new("dibs")?,
        },
    )?;
    assert!(matches!(reply, Some(ControlReply::Error { .. })), "{reply:?}");
    assert_eq!(crate::profile::services(&path)?, Vec::new());
    // A port the running service does not listen on is refused, not signed.
    let reply = control::request_root(&path, ControlRequest::Publish { hours: 2, port: 1 })?;
    assert!(matches!(reply, Some(ControlReply::Error { .. })), "{reply:?}");
    Ok(())
}

/// A relay grant is root-signed too, so it waits its turn behind an invite
/// in flight: refused at once with the stable code, then accepted.
#[test]
fn a_relay_grant_is_refused_while_an_invite_is_in_flight() -> Result<(), Error> {
    let (network, lab, mut fleet) = running_root(0, 88)?;
    let (_index, request) = fleet.add_candidate(network.add_host(Some(lab))?)?;
    let node = crate::ids::NodeId::from_verifying_key(&request.device_verifying_key);
    let path = fleet.computer(0)?.path.clone();
    let grant = || {
        ControlRequest::Relay(crate::relay_grant::GrantRequest::Grant {
            node_id: node,
            days: 30,
            max_flows: 4,
            max_mbit: 10,
        })
    };
    let first = invite_in_flight(&fleet, &request)?;
    let started = Instant::now();
    let refused = control::request_root(&path, grant())?;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the refusal waited for the loop"
    );
    assert!(
        matches!(
            &refused,
            Some(ControlReply::Error {
                code: Some(ErrorCode::RootOperationBusy),
                ..
            })
        ),
        "{refused:?}"
    );
    let first = first.join().map_err(|_| "invite panicked")??;
    assert!(matches!(first, Some(ControlReply::Invited { .. })), "{first:?}");
    // The invited member can now be granted, once the slot is free.
    let granted = eventually(Duration::from_secs(10), || {
        let reply = control::request_root(&path, grant())?;
        Ok(matches!(reply, Some(ControlReply::RelayGrants { changed: true, .. })).then_some(()))
    })?;
    assert!(granted.is_some(), "the relay grant did not run after the invite");
    Ok(())
}

/// Stalls the root holder's loop and sends an invite that holds the root
/// slot while it waits; the caller joins the handle for the invite's reply.
fn invite_in_flight(
    fleet: &Fleet,
    request: &crate::invitation::JoinRequest,
) -> Result<std::thread::JoinHandle<Result<Option<ControlReply>, String>>, Error> {
    let invite = ControlRequest::Invite {
        expected_node: crate::ids::NodeId::from_verifying_key(&request.device_verifying_key),
        days: 30,
        introducer: false,
        request: crate::invitation::encode_join_request(request)?,
    };
    let path = fleet.computer(0)?.path.clone();
    fleet.stall(0, Duration::from_secs(3))?;
    let handle = std::thread::spawn(move || control::request_root(&path, invite).map_err(|error| error.to_string()));
    // The invite is accepted and waits for the stalled loop, holding the slot.
    std::thread::sleep(Duration::from_millis(500));
    Ok(handle)
}

/// Revocation is the emergency path: an invite in flight may delay it on
/// the service loop, but never has it refused as busy.
#[test]
fn a_revoke_while_an_invite_is_in_flight_waits_and_succeeds() -> Result<(), Error> {
    let (network, lab, mut fleet) = running_root(1, 89)?;
    let member = fleet.computer(1)?.node;
    let (_index, request) = fleet.add_candidate(network.add_host(Some(lab))?)?;
    let path = fleet.computer(0)?.path.clone();
    let first = invite_in_flight(&fleet, &request)?;
    // Sent as `supgang revoke` sends it to a running service.
    let revoked = control::request(&path, ControlRequest::Revoke(member))?;
    assert!(matches!(revoked, Some(ControlReply::Revoked { .. })), "{revoked:?}");
    let first = first.join().map_err(|_| "invite panicked")??;
    assert!(matches!(first, Some(ControlReply::Invited { .. })), "{first:?}");
    assert!(
        crate::state::open_read_only(&path)?.revocations().contains(&member),
        "the revocation was not committed"
    );
    Ok(())
}

/// One client's root operations, each sent as soon as the previous one
/// replied, never find the slot still held: the slot is free before the
/// reply is written, however long the loop takes to reach its next turn.
#[test]
fn back_to_back_root_operations_from_one_client_are_never_busy() -> Result<(), Error> {
    let (_network, _lab, fleet) = running_root(0, 90)?;
    let path = fleet.computer(0)?.path.clone();
    // Hold the loop after each reply, so the next request always arrives
    // while the loop is still finishing the previous transaction.
    fleet.linger_after_control(0, Duration::from_millis(200))?;
    for round in 0..4_u8 {
        let name = crate::profile::PeerName::new(format!("Lab {round}"))?;
        let renamed = control::request_root(&path, ControlRequest::NameSet { name })?;
        assert!(matches!(renamed, Some(ControlReply::NameChanged { .. })), "{renamed:?}");
        let published = control::request_root(
            &path,
            ControlRequest::Publish {
                hours: 1,
                port: super::sim_harness::PORT,
            },
        )?;
        assert!(
            matches!(published, Some(ControlReply::Published { .. })),
            "{published:?}"
        );
    }
    Ok(())
}
