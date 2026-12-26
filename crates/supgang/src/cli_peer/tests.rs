use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
};

use super::{
    PeerRow, apply_gang_names_to_rows, resolve_peer_selector, resolve_selector_from_rows, resolved_candidates,
    selector_matches_from_rows, self_preferred_index,
};
use crate::{
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    ids::NodeId,
    network::InterfaceNetwork,
};

fn row(name: &str, byte: u8) -> PeerRow {
    let node_id = NodeId::from_bytes([byte; 32]);
    PeerRow {
        name: name.to_owned(),
        name_source: "device-signed".to_owned(),
        gang_name: None,
        tags: Vec::new(),
        fingerprint: node_id.to_string().chars().take(8).collect(),
        node_id: node_id.to_string(),
        connected: None,
        connection: None,
        blocked: false,
        status: "fresh".to_owned(),
        generation: 0,
        sequence: 1,
        expires_at: 100,
        candidate_count: 0,
        addresses: Vec::new(),
        services: Vec::new(),
        release: None,
        silence: None,
    }
}

#[test]
fn names_are_convenient_but_ambiguity_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let first = row("HomeServer", 1);
    let second = row("HomeServer", 2);
    assert_eq!(
        resolve_selector_from_rows(std::slice::from_ref(&first), "home")?,
        NodeId::from_str(&first.node_id)?
    );
    assert!(resolve_selector_from_rows(&[first.clone(), second], "HomeServer").is_err());
    assert_eq!(
        resolve_selector_from_rows(std::slice::from_ref(&first), &first.fingerprint)?,
        NodeId::from_str(&first.node_id)?
    );
    Ok(())
}

#[test]
fn tags_partial_names_and_small_typos_return_significant_ranked_matches() -> Result<(), Box<dyn std::error::Error>> {
    let mut alpha_server = row("AlphaServer", 1);
    alpha_server.tags.push("alpha".to_owned());
    let alpine = row("Alpine", 2);
    let studio = row("Studio", 3);
    let rows = [alpha_server.clone(), alpine, studio];

    assert_eq!(
        resolve_selector_from_rows(&rows, "alpha")?,
        NodeId::from_str(&alpha_server.node_id)?
    );
    let partial = selector_matches_from_rows(&rows, "alp")?;
    assert_eq!(partial.len(), 2);
    assert_eq!(
        partial.first().map(|matched| matched.node_id),
        Some(NodeId::from_str(&alpha_server.node_id)?)
    );
    assert!(partial.iter().all(|matched| !matched.exact));
    let typo = selector_matches_from_rows(&rows, "alphaserer")?;
    assert_eq!(typo.len(), 1);
    assert_eq!(
        typo.first().map(|matched| matched.node_id),
        Some(NodeId::from_str(&alpha_server.node_id)?)
    );
    assert!(selector_matches_from_rows(&rows, "x").is_err());
    assert!(selector_matches_from_rows(&rows, "unrelated").is_ok_and(|matches| matches.is_empty()));
    Ok(())
}

fn revoked(name: &str, byte: u8) -> PeerRow {
    PeerRow {
        status: "revoked".to_owned(),
        ..row(name, byte)
    }
}

#[test]
fn a_revoked_computer_does_not_make_a_loose_match_ambiguous() -> Result<(), Box<dyn std::error::Error>> {
    let current = row("alpha", 1);
    let old = revoked("alpha-old", 2);
    let current_id = NodeId::from_str(&current.node_id)?;
    let old_id = NodeId::from_str(&old.node_id)?;
    let rows = [current, old.clone()];
    // A prefix or a typo picks the one current computer.
    assert_eq!(resolve_selector_from_rows(&rows, "alp")?, current_id);
    assert_eq!(resolve_selector_from_rows(&rows, "alpa")?, current_id);
    // Exact selectors of the revoked one still find it, for the caller to refuse,
    // and a full node ID picks it out for commands such as `block`.
    assert_eq!(resolve_selector_from_rows(&rows, "alpha-old")?, old_id);
    assert_eq!(resolve_selector_from_rows(&rows, &old.fingerprint)?, old_id);
    assert_eq!(resolve_selector_from_rows(&rows, &old.node_id)?, old_id);
    // With no current match, a loose match to a revoked computer still counts.
    assert_eq!(
        resolve_selector_from_rows(std::slice::from_ref(&old), "alpha-ol")?,
        old_id
    );
    Ok(())
}

#[test]
fn ambiguity_among_current_computers_and_exact_names_still_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let rows = [row("alpha-one", 1), row("alpha-two", 2), revoked("alpha-old", 3)];
    assert_eq!(selector_matches_from_rows(&rows, "alpha")?.len(), 2);
    assert!(resolve_selector_from_rows(&rows, "alpha").is_err());
    let rows = [row("alpha", 1), revoked("Alpha", 2)];
    assert!(resolve_selector_from_rows(&rows, "alpha").is_err());
    let mut tagged = revoked("laptop", 2);
    tagged.tags.push("home".to_owned());
    let rows = [row("homeserver", 1), tagged.clone()];
    assert_eq!(
        resolve_selector_from_rows(&rows, "home")?,
        NodeId::from_str(&tagged.node_id)?
    );
    Ok(())
}

#[test]
fn exact_owner_tag_outranks_another_peers_signed_name() -> Result<(), Box<dyn std::error::Error>> {
    let mut tagged = row("Workstation", 1);
    tagged.tags.push("home".to_owned());
    let remote_name = row("HomeServer", 2);
    assert_eq!(
        resolve_selector_from_rows(&[tagged.clone(), remote_name], "home")?,
        NodeId::from_str(&tagged.node_id)?
    );
    Ok(())
}

#[test]
fn connection_diagnostics_are_optional_and_separate_from_advertised_addresses() -> Result<(), Box<dyn std::error::Error>>
{
    let mut peer = row("Workstation", 1);
    let legacy = serde_json::to_value(&peer)?;
    assert!(legacy.get("connection").is_none());
    assert!(serde_json::from_value::<PeerRow>(legacy)?.connection.is_none());
    peer.connection = Some(crate::cli_peer_types::PeerConnection {
        remote_address: Some("192.0.2.1:51000".to_owned()),
        route: Some(crate::cli_peer_types::PeerRoute::Direct),
        received_datagrams: 2,
        sent_datagrams: 3,
        path: None,
        active_tunnels: Some(1),
        tunnel_limit: Some(4),
    });
    let restored: PeerRow = serde_json::from_value(serde_json::to_value(&peer)?)?;
    assert!(restored.addresses.is_empty());
    let restored_connection = restored.connection.ok_or("missing transport diagnostics")?;
    assert_eq!(restored_connection.received_datagrams, 2);
    assert_eq!(restored_connection.active_tunnels, Some(1));
    assert_eq!(restored_connection.tunnel_limit, Some(4));
    assert_eq!(
        restored_connection.route,
        Some(crate::cli_peer_types::PeerRoute::Direct)
    );
    Ok(())
}

#[test]
fn a_relayed_connection_names_its_relay_and_shows_no_address() -> Result<(), Box<dyn std::error::Error>> {
    use crate::cli_peer_types::{PeerConnection, PeerRoute};
    let relay = crate::ids::NodeId::from_bytes([9; 32]);
    let names = std::collections::BTreeMap::from([(relay.to_string(), "pro".to_owned())]);
    let connection = PeerConnection {
        remote_address: None,
        route: Some(PeerRoute::of(crate::cli_peer_types::RouteRelay::Via(relay), &names)),
        received_datagrams: 1,
        sent_datagrams: 1,
        path: None,
        active_tunnels: None,
        tunnel_limit: None,
    };
    let value = serde_json::to_value(&connection)?;
    assert!(value.get("remote_address").is_none());
    assert_eq!(
        value.get("route"),
        Some(&serde_json::json!({"kind": "relayed", "relay": {"node_id": relay.to_string(), "name": "pro"}}))
    );
    assert_eq!(
        PeerRoute::of(crate::cli_peer_types::RouteRelay::Direct, &names),
        PeerRoute::Direct
    );
    Ok(())
}

#[test]
fn historical_addresses_are_never_recommended() -> Result<(), Box<dyn std::error::Error>> {
    let candidates = [EndpointCandidate::new(
        CandidateKind::Local,
        CandidateTransport::QuicV1,
        SocketAddr::from(([192, 168, 1, 191], 4_433)),
    )?];
    let networks = [InterfaceNetwork::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
    )];

    let addresses = resolved_candidates(&candidates, &networks, false);
    assert!(addresses.iter().all(|address| !address.preferred));
    Ok(())
}

#[test]
fn mapped_address_is_preferred_when_peer_is_off_link() -> Result<(), Box<dyn std::error::Error>> {
    let candidates = [
        EndpointCandidate::new(
            CandidateKind::Direct,
            CandidateTransport::QuicV1,
            SocketAddr::from(([8, 8, 8, 8], 4_433)),
        )?,
        EndpointCandidate::new(
            CandidateKind::Mapped,
            CandidateTransport::QuicV1,
            SocketAddr::from(([9, 9, 9, 9], 4_433)),
        )?,
    ];
    let networks = [InterfaceNetwork::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
    )];
    let addresses = resolved_candidates(&candidates, &networks, true);
    assert!(
        addresses
            .iter()
            .any(|candidate| candidate.kind == "mapped" && candidate.preferred)
    );
    Ok(())
}

#[test]
fn this_computer_prefers_a_private_ipv4_interface() -> Result<(), Box<dyn std::error::Error>> {
    let candidates = [
        EndpointCandidate::new(
            CandidateKind::Local,
            CandidateTransport::QuicV1,
            SocketAddr::from(([100, 77, 1, 2], 44_330)),
        )?,
        EndpointCandidate::new(
            CandidateKind::Local,
            CandidateTransport::QuicV1,
            SocketAddr::from(([192, 168, 1, 20], 44_330)),
        )?,
        EndpointCandidate::new(
            CandidateKind::Direct,
            CandidateTransport::QuicV1,
            SocketAddr::from(([8, 8, 8, 8], 44_330)),
        )?,
    ];
    let networks = [InterfaceNetwork::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
    )];
    assert_eq!(self_preferred_index(&candidates, &networks), Some(1));
    Ok(())
}

#[test]
fn a_stopped_computer_does_not_invent_an_advertised_port() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    let local = crate::state::initialize(&path)?;
    let row = super::stopped_local_row_with_name(&local, &crate::profile::PeerName::new("Stopped")?, &[]);
    assert_eq!(row.status, "stopped");
    assert_eq!(row.candidate_count, 0);
    assert!(row.addresses.is_empty());
    Ok(())
}

#[test]
fn this_computer_resolves_from_its_own_signed_record() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        contact::PeerContact,
        identity::{DeviceIdentity, RootIdentity},
        membership::{MEMBERSHIP_VERSION, MembershipCertificate, MembershipRoles, SignedMembership},
        record::{Capabilities, ENDPOINT_RECORD_VERSION, EndpointRecord, ServiceAdvert, SignedEndpointRecord},
    };
    let root = RootIdentity::generate()?;
    let device = DeviceIdentity::generate()?;
    let membership = SignedMembership::sign(
        MembershipCertificate {
            version: MEMBERSHIP_VERSION,
            hive_id: root.hive_id(),
            node_id: device.node_id(),
            device_verifying_key: device.verifying_key().to_bytes(),
            serial: 1,
            issued_at: 10,
            expires_at: 1_000,
            roles: MembershipRoles::DEVICE,
            admission_nonce: [1; 32],
        },
        &root,
    )?;
    let pin = "35d43a1cbf81272e0dcaeff9fe4b4747e25b7dbd1ec630f6136d23ed0ae8cd87";
    let endpoint = SignedEndpointRecord::sign(
        EndpointRecord {
            protocol_version: ENDPOINT_RECORD_VERSION,
            hive_id: root.hive_id(),
            node_id: device.node_id(),
            display_name: Some(crate::profile::PeerName::new("MacMarine")?),
            transport_key_id: crate::ids::TransportKeyId::from_public_material(b"transport"),
            generation: 2,
            sequence: 7,
            issued_at: 20,
            expires_at: 100,
            candidates: vec![EndpointCandidate::new(
                CandidateKind::Local,
                CandidateTransport::QuicV1,
                SocketAddr::from(([10, 0, 0, 25], 44_330)),
            )?],
            capabilities: Capabilities::NONE,
            services: vec![ServiceAdvert::new("compass", 8_471, pin)?],
        },
        &device,
    )?;
    let contact = PeerContact { membership, endpoint };
    // What a member would be told about this computer, told to itself: the same
    // shape, the signed expiry, the service and its pin, so a name routed here
    // to a service on this computer answers.
    let resolved = super::resolve_local(&contact);
    assert_eq!(resolved.schema, "supgang.resolve/v5");
    assert_eq!(resolved.name, "MacMarine");
    assert_eq!(resolved.node_id, device.node_id().to_string());
    assert_eq!((resolved.generation, resolved.sequence), (2, 7));
    assert_eq!((resolved.issued_at, resolved.expires_at), (20, 100));
    let addresses: Vec<(&str, &str)> = resolved
        .candidates
        .iter()
        .map(|candidate| (candidate.address.as_str(), candidate.provenance.as_str()))
        .collect();
    assert_eq!(addresses, vec![("10.0.0.25:44330", "device-signed")]);
    let services: Vec<(&str, u16, &str)> = resolved
        .services
        .iter()
        .map(|service| (service.name.as_str(), service.port, service.key_pin.as_str()))
        .collect();
    assert_eq!(services, vec![("compass", 8_471, pin)]);
    // Rendering is not authorization: the service answers for this computer only
    // after the record verifies at the time of asking, and past its expiry the same
    // record does not.
    contact.verify(&root.verifying_key(), 50)?;
    assert!(contact.verify(&root.verifying_key(), 101).is_err());
    Ok(())
}

fn gang_book(
    root: &crate::identity::RootIdentity,
    names: &[(&str, NodeId)],
    removed: &[&str],
    revoked: Vec<NodeId>,
) -> Result<crate::gang_name::GangNameBook, Box<dyn std::error::Error>> {
    use crate::gang_name::{GangName, GangNameMap, GangNameUpdate};
    let mut map: Option<GangNameMap> = None;
    for (name, node_id) in names {
        let update = GangNameUpdate::Set {
            name: GangName::parse(name)?,
            node_id: *node_id,
            replace: false,
        };
        map = GangNameMap::next(map.as_ref(), root.hive_id(), &update, 1)?.or(map);
    }
    for name in removed {
        let update = GangNameUpdate::Remove {
            name: GangName::parse(name)?,
        };
        map = GangNameMap::next(map.as_ref(), root.hive_id(), &update, 1)?.or(map);
    }
    let revocations = crate::revocation::RevocationList {
        version: crate::revocation::REVOCATION_VERSION,
        hive_id: root.hive_id(),
        serial: u64::from(!revoked.is_empty()),
        issued_at: 1,
        revoked_nodes: revoked,
    };
    Ok(crate::gang_name::GangNameBook::new(map.as_ref(), &revocations))
}

#[test]
fn a_gang_name_wins_over_another_computers_device_name_and_tag() -> Result<(), Box<dyn std::error::Error>> {
    let root = crate::identity::RootIdentity::generate()?;
    let owner_named = row("Basement", 1);
    // Another computer claims the owner's gang name as its device name and tag.
    let mut claimant = row("nas", 2);
    claimant.tags.push("nas".to_owned());
    let mut rows = [owner_named.clone(), claimant.clone()];
    let book = gang_book(
        &root,
        &[("nas", NodeId::from_str(&owner_named.node_id)?)],
        &[],
        Vec::new(),
    )?;
    apply_gang_names_to_rows(&book, &mut rows);
    assert_eq!(rows.first().and_then(|row| row.gang_name.as_deref()), Some("nas"));
    assert!(rows.get(1).is_some_and(|row| row.gang_name.is_none()));
    for selector in ["nas", "NAS"] {
        assert_eq!(
            resolve_peer_selector(&rows, &book, selector)?,
            NodeId::from_str(&owner_named.node_id)?
        );
    }
    let search = selector_matches_from_rows(&rows, "nas")?;
    assert_eq!(search.len(), 1);
    assert_eq!(search.first().map(|matched| matched.matched_by), Some("gang-name"));
    // Without a gang name the device name and tag keep working.
    assert_eq!(
        resolve_peer_selector(
            &[owner_named, claimant.clone()],
            &crate::gang_name::GangNameBook::default(),
            "nas"
        )?,
        NodeId::from_str(&claimant.node_id)?
    );
    Ok(())
}

#[test]
fn removed_and_revoked_gang_names_are_refused_without_fallback() -> Result<(), Box<dyn std::error::Error>> {
    let root = crate::identity::RootIdentity::generate()?;
    let revoked = row("old-mac", 1);
    let claimant = row("printer", 2);
    let gone = row("Gone", 3);
    let revoked_id = NodeId::from_str(&revoked.node_id)?;
    let rows = [revoked, claimant, gone.clone()];
    let book = gang_book(
        &root,
        &[("old-mac", revoked_id), ("printer", NodeId::from_str(&gone.node_id)?)],
        &["printer"],
        vec![revoked_id],
    )?;
    let refused = resolve_peer_selector(&rows, &book, "old-mac")
        .err()
        .ok_or("revoked gang name routed")?;
    assert!(refused.message.contains("revoked"), "{refused}");
    assert_eq!(refused.class, Some(crate::error_class::ErrorClass::PeerRevoked));
    // "printer" is also another computer's device name; the removed gang name
    // must not fall back to it.
    let refused = resolve_peer_selector(&rows, &book, "printer")
        .err()
        .ok_or("removed gang name routed")?;
    assert!(refused.message.contains("removed"), "{refused}");
    assert_eq!(refused.class, Some(crate::error_class::ErrorClass::GangNameRemoved));
    Ok(())
}

#[test]
fn a_removed_gang_name_never_falls_back_to_a_unique_fuzzy_match() -> Result<(), Box<dyn std::error::Error>> {
    let root = crate::identity::RootIdentity::generate()?;
    let named = row("Basement", 1);
    // "homeserver" is the only computer "home" fuzzily matches.
    let fuzzy_target = row("HomeServer", 2);
    let rows = [named.clone(), fuzzy_target.clone()];
    assert_eq!(
        resolve_peer_selector(&rows, &crate::gang_name::GangNameBook::default(), "home")?,
        NodeId::from_str(&fuzzy_target.node_id)?
    );
    let book = gang_book(
        &root,
        &[("home", NodeId::from_str(&named.node_id)?)],
        &["home"],
        Vec::new(),
    )?;
    let refused = resolve_peer_selector(&rows, &book, "home")
        .err()
        .ok_or("a removed gang name fell back to a fuzzy match")?;
    assert!(refused.message.contains("removed"), "{refused}");
    assert_eq!(refused.class, Some(crate::error_class::ErrorClass::GangNameRemoved));
    // An unrelated selector still gets the ordinary fuzzy route.
    assert_eq!(
        resolve_peer_selector(&rows, &book, "homeserv")?,
        NodeId::from_str(&fuzzy_target.node_id)?
    );
    Ok(())
}

#[test]
fn a_revoked_member_with_no_saved_contact_is_listed_as_revoked() -> Result<(), Box<dyn std::error::Error>> {
    use super::{PeersOutput, apply_gang_names, revoked_without_contact_lines};
    let root = crate::identity::RootIdentity::generate()?;
    let mut known = row("old-laptop", 1);
    known.status = "revoked".to_owned();
    let unseen = NodeId::from_bytes([2; 32]);
    let book = gang_book(&root, &[], &[], vec![NodeId::from_bytes([1; 32]), unseen])?;
    let mut result = PeersOutput {
        schema: String::new(),
        status: "ok".to_owned(),
        this_computer: Some(row("this", 9)),
        peers: vec![known, row("current", 3)],
        update_notice: None,
        revocation_serial: None,
        revoked_without_contact: Vec::new(),
    };
    apply_gang_names(&book, &mut result);
    // The member with a contact keeps its own row; only the other is added.
    let listed = result
        .revoked_without_contact
        .iter()
        .map(|row| (row.node_id.clone(), row.fingerprint.clone(), row.status.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        [(
            unseen.to_string(),
            unseen.to_string().chars().take(8).collect(),
            "revoked"
        )]
    );
    assert_eq!(result.peers.len(), 2);
    assert_eq!(result.revocation_serial, Some(1));
    let json = serde_json::to_value(&result)?;
    assert_eq!(json.pointer("/revocation_serial"), Some(&serde_json::json!(1)));
    assert_eq!(
        json.pointer("/revoked_without_contact/0/node_id"),
        Some(&serde_json::json!(unseen.to_string()))
    );
    assert_eq!(
        json.pointer("/revoked_without_contact/0/status"),
        Some(&serde_json::json!("revoked"))
    );
    // Output from an older release, without the new fields, still reads.
    let mut older = json;
    let fields = older.as_object_mut().ok_or("not an object")?;
    fields.remove("revocation_serial");
    fields.remove("revoked_without_contact");
    let older: PeersOutput = serde_json::from_value(older)?;
    assert_eq!(older.revoked_without_contact.len(), 0);
    let lines = revoked_without_contact_lines(&result);
    assert_eq!(
        lines,
        [
            "Revoked, with no saved contact here (revocation list serial 1):".to_owned(),
            format!("  {unseen}  revoked")
        ]
    );
    // With nothing revoked, the JSON gains only the serial and the text nothing.
    apply_gang_names(&gang_book(&root, &[], &[], Vec::new())?, &mut result);
    assert_eq!(result.revocation_serial, Some(0));
    assert_eq!(revoked_without_contact_lines(&result), Vec::<String>::new());
    assert!(serde_json::to_value(&result)?.get("revoked_without_contact").is_none());
    Ok(())
}
