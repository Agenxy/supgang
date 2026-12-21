//! One computer's own block of a member (ADR 0018), on production services
//! over the simulated network and driven through the command line.

use std::{
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt as _,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    sim_harness::{Computer, Error, Fleet, eventually, open_tunnel, request, wait_connected},
    trio::{
        BYSTANDER, OWNER, PAIRING, PROMPT, SUBJECT, connected_trio, echoes, ends, expose_live_echo, node, open_settled,
    },
};
use crate::{
    control::{ControlReply, ControlRequest},
    ids::NodeId,
    relay_grant::GrantRequest,
    simnet::{Nat44, Network, SiteSpec, V4Access},
};

/// Several shared retry rounds of the simulated services.
const HELD: Duration = Duration::from_secs(6);
const RELAYED: Duration = Duration::from_secs(90);

/// Runs one `supgang --json` command against a computer's own state.
pub(super) fn supgang(computer: &Computer, arguments: &[&str]) -> Result<(bool, serde_json::Value), Error> {
    let path = computer.path.to_str().ok_or("non-UTF-8 state path")?;
    let mut all = vec!["supgang", "--state-dir", path, "--json"];
    all.extend_from_slice(arguments);
    let (mut output, mut error) = (Vec::new(), Vec::new());
    let code = crate::cli::run(all, &mut output, &mut error);
    Ok((
        code == std::process::ExitCode::SUCCESS,
        serde_json::from_slice(&output)?,
    ))
}

/// One field of a command's JSON, or null when it is absent.
pub(super) fn field(value: &serde_json::Value, pointer: &str) -> serde_json::Value {
    value.pointer(pointer).cloned().unwrap_or_default()
}

pub(super) fn succeeds(computer: &Computer, arguments: &[&str]) -> Result<serde_json::Value, Error> {
    match supgang(computer, arguments)? {
        (true, value) => Ok(value),
        (false, value) => Err(format!("{arguments:?} failed: {value}").into()),
    }
}

/// Whether `from` reports a connection to `to`.
fn sees(fleet: &Fleet, from: usize, to: usize) -> Result<bool, Error> {
    Ok(peer_row(fleet, from, node(fleet, to)?)?.connected == Some(true))
}

/// Fails if `blocking` ever reports a connection to `other`. The other side
/// may take until its silence probe to see that an old session is gone; from
/// then on it must not report one either.
fn stays_apart(fleet: &Fleet, blocking: usize, other: usize) -> Result<(), Error> {
    let refused = || {
        if sees(fleet, blocking, other)? {
            Err(Error::from("the blocking computer admitted the blocked member"))
        } else {
            Ok(())
        }
    };
    eventually(RELAYED, || {
        refused()?;
        Ok((!sees(fleet, other, blocking)?).then_some(()))
    })?
    .ok_or("the blocked member still reports its session")?;
    let until = Instant::now() + HELD;
    while Instant::now() < until {
        refused()?;
        if sees(fleet, other, blocking)? {
            return Err("the blocked member reports a new session".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn peer_row(fleet: &Fleet, index: usize, peer: NodeId) -> Result<crate::cli_peer_types::PeerRow, Error> {
    let Some(ControlReply::Peers { value }) = request(&fleet.computer(index)?.path, ControlRequest::Peers)? else {
        return Err("no peer view".into());
    };
    let peer = peer.to_string();
    value
        .peers
        .into_iter()
        .find(|row| row.node_id == peer)
        .ok_or_else(|| "the peer is missing from the view".into())
}

/// Stops the owner's computer and gives it the profile an installed service
/// has, which commands read while it is stopped.
pub(super) fn stop_with_profile(fleet: &mut Fleet) -> Result<(), Error> {
    fleet.stop(OWNER)?;
    let computer = fleet.computer(OWNER)?;
    let _name = crate::profile::load_or_create(&computer.path, computer.node)?;
    Ok(())
}

/// Every local request that would use a blocked member is refused by code.
fn requests_are_refused(at_owner: &Computer, subject: NodeId) -> Result<(), Error> {
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("echo")?);
    let Err(refused) = crate::control::connect_service_by(&at_owner.path, subject, name, Instant::now() + PROMPT)
    else {
        return Err("a tunnel to a blocked member opened".into());
    };
    assert_eq!(refused.class, Some(crate::error_class::ErrorClass::PeerBlocked));
    let update = ControlRequest::Update {
        target: subject,
        digest: [7; 32],
    };
    let reply = request(&at_owner.path, update)?;
    assert!(
        matches!(&reply, Some(ControlReply::Error { code: Some(code), .. }) if *code == crate::control::ErrorCode::PeerBlocked),
        "{reply:?}"
    );
    Ok(())
}

fn views_name_the_block(fleet: &Fleet) -> Result<(), Error> {
    let (at_owner, subject) = (fleet.computer(OWNER)?, node(fleet, SUBJECT)?);
    let (bystander, selector) = (node(fleet, BYSTANDER)?, subject.to_string());
    // Every view names the block; no other computer learns of it.
    assert!(peer_row(fleet, OWNER, subject)?.blocked && !peer_row(fleet, OWNER, bystander)?.blocked);
    assert_eq!(
        field(&succeeds(at_owner, &["status"])?, "/blocked_members"),
        serde_json::json!([selector])
    );
    assert_eq!(
        field(&succeeds(at_owner, &["blocked"])?, "/members/0/node_id"),
        selector.as_str()
    );
    assert!(!peer_row(fleet, BYSTANDER, subject)?.blocked);
    assert_ne!(peer_row(fleet, BYSTANDER, subject)?.status, "revoked");
    Ok(())
}

#[test]
fn a_block_ends_the_live_session_refuses_both_ways_and_unblock_restores() -> Result<(), Error> {
    let fleet = connected_trio(0x0183)?;
    let (owner, subject) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?);
    let bystander = node(&fleet, BYSTANDER)?;
    let at_owner = fleet.computer(OWNER)?;
    for index in [OWNER, SUBJECT, BYSTANDER] {
        expose_live_echo(fleet.computer(index)?, "echo")?;
    }
    let mut inbound = open_settled(fleet.computer(SUBJECT)?, owner, "echo")?;
    let mut outbound = open_settled(at_owner, subject, "echo")?;
    let mut others = [
        open_settled(fleet.computer(BYSTANDER)?, owner, "echo")?,
        open_settled(at_owner, bystander, "echo")?,
    ];

    let selector = subject.to_string();
    let blocked = succeeds(at_owner, &["block", &selector])?;
    assert_eq!(field(&blocked, "/schema"), "supgang.block/v1");
    assert_eq!(field(&blocked, "/service"), "running");
    assert_eq!(field(&blocked, "/blocked"), true);
    assert_eq!(field(&blocked, "/changed"), true);
    // The command answers only once the session is gone.
    assert_ne!(peer_row(&fleet, OWNER, subject)?.connected, Some(true));
    assert!(
        ends(&mut inbound),
        "the blocked member's tunnel into this computer lived on"
    );
    assert!(ends(&mut outbound), "a tunnel to the blocked member lived on");
    assert!(others.iter_mut().all(echoes), "another member's tunnel was disturbed");

    // Both computers keep dialling on their own schedule; neither gets in.
    eventually(PROMPT, || {
        Ok((peer_row(&fleet, SUBJECT, owner)?.connected != Some(true)).then_some(()))
    })?
    .ok_or("the blocked member never noticed the end of its session")?;
    stays_apart(&fleet, OWNER, SUBJECT)?;
    assert!(open_tunnel(fleet.computer(SUBJECT)?, owner, "echo").is_err());
    requests_are_refused(at_owner, subject)?;
    // A tunnel lives only as long as the session it was opened on.
    assert!(others.iter_mut().all(echoes), "another member's tunnel was disturbed");

    views_name_the_block(&fleet)?;
    assert_eq!(field(&succeeds(at_owner, &["block", &selector])?, "/changed"), false);

    assert_eq!(field(&succeeds(at_owner, &["unblock", &selector])?, "/changed"), true);
    wait_connected(&fleet, OWNER, SUBJECT, PAIRING)?.ok_or("an unblocked member never reconnected")?;
    let _restored = open_settled(fleet.computer(SUBJECT)?, owner, "echo")?;
    assert!(others.iter_mut().all(echoes));
    assert_eq!(field(&succeeds(at_owner, &["unblock", &selector])?, "/changed"), false);
    Ok(())
}

#[test]
fn a_block_survives_restart_and_one_made_while_stopped_applies_at_start() -> Result<(), Error> {
    let mut fleet = connected_trio(0x0184)?;
    let (subject, bystander) = (node(&fleet, SUBJECT)?.to_string(), node(&fleet, BYSTANDER)?.to_string());
    succeeds(fleet.computer(OWNER)?, &["block", &subject])?;
    fleet.stop(OWNER)?;
    fleet.start(OWNER)?;
    wait_connected(&fleet, OWNER, BYSTANDER, PAIRING)?.ok_or("the other member never came back")?;
    stays_apart(&fleet, OWNER, SUBJECT)?;

    stop_with_profile(&mut fleet)?;
    let lifted = succeeds(fleet.computer(OWNER)?, &["unblock", &subject])?;
    assert_eq!(field(&lifted, "/service"), "stopped");
    assert_eq!(field(&lifted, "/changed"), true);
    succeeds(fleet.computer(OWNER)?, &["block", &bystander])?;
    let peers = succeeds(fleet.computer(OWNER)?, &["peers"])?;
    let marked = field(&peers, "/peers")
        .as_array()
        .ok_or("no peers")?
        .iter()
        .filter(|row| field(row, "/blocked") == true)
        .map(|row| field(row, "/node_id"))
        .collect::<Vec<_>>();
    assert_eq!(marked, [serde_json::json!(bystander)]);
    fleet.start(OWNER)?;
    wait_connected(&fleet, OWNER, SUBJECT, PAIRING)?.ok_or("the unblocked member never came back")?;
    stays_apart(&fleet, OWNER, BYSTANDER)
}

#[test]
fn a_block_that_cannot_be_saved_still_ends_the_session_and_a_repeat_saves_it() -> Result<(), Error> {
    let fleet = connected_trio(0x018a)?;
    let (at_owner, subject) = (fleet.computer(OWNER)?, node(&fleet, SUBJECT)?.to_string());
    let file = at_owner.path.join(crate::member_block::FILE_NAME);
    let damage = || {
        std::fs::write(&file, b"{")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
    };
    damage()?;
    for _ in 0..2 {
        let (ok, value) = supgang(at_owner, &["block", &subject])?;
        assert!(!ok && field(&value, "/code") == "block_not_saved", "{value}");
        let message = field(&value, "/error").to_string();
        assert!(
            message.contains("blocked now, but not saved: it will be admitted again when Supgang restarts")
                && message.contains("is malformed"),
            "{message}"
        );
        assert!(!sees(&fleet, OWNER, SUBJECT)?);
        assert_eq!(std::fs::read(&file)?, b"{", "the damaged list was overwritten");
    }
    stays_apart(&fleet, OWNER, SUBJECT)?;

    std::fs::remove_file(&file)?;
    assert_eq!(field(&succeeds(at_owner, &["block", &subject])?, "/changed"), true);
    assert_eq!(
        crate::member_block::load(&at_owner.path)?.node_ids(),
        std::slice::from_ref(&subject)
    );
    assert_eq!(field(&succeeds(at_owner, &["block", &subject])?, "/changed"), false);

    damage()?;
    let (ok, value) = supgang(at_owner, &["unblock", &subject])?;
    assert!(!ok, "{value}");
    assert_eq!(
        field(&succeeds(at_owner, &["blocked"])?, "/members/0/node_id"),
        subject.as_str()
    );
    stays_apart(&fleet, OWNER, SUBJECT)
}

#[test]
fn a_malformed_list_starts_nothing_and_every_command_says_why() -> Result<(), Error> {
    let mut fleet = connected_trio(0x0185)?;
    let subject = node(&fleet, SUBJECT)?.to_string();
    stop_with_profile(&mut fleet)?;
    let file = fleet.computer(OWNER)?.path.join(crate::member_block::FILE_NAME);
    std::fs::write(&file, b"{\"version\":1,\"blocked\":")?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    for command in [
        &["status"][..],
        &["peers"],
        &["blocked"],
        &["block", &subject],
        &["unblock", &subject],
    ] {
        let (ok, value) = supgang(fleet.computer(OWNER)?, command)?;
        let message = field(&value, "/error").to_string();
        assert!(
            !ok && message.contains(crate::member_block::FILE_NAME),
            "{command:?}: {value}"
        );
    }
    // The harness reports readiness before the loop runs, so the failure is
    // read when the computer stops; it must never have admitted anyone.
    if fleet.start(OWNER).is_ok() {
        for index in [SUBJECT, BYSTANDER] {
            eventually(RELAYED, || Ok((!sees(&fleet, index, OWNER)?).then_some(())))?
                .ok_or("a member still reports the stopped computer")?;
        }
        std::thread::sleep(HELD);
        assert!(!sees(&fleet, SUBJECT, OWNER)? && !sees(&fleet, BYSTANDER, OWNER)?);
        let Err(stopped) = fleet.stop(OWNER) else {
            return Err("the service ran without knowing who is blocked".into());
        };
        assert!(stopped.to_string().contains("admits no one"), "{stopped}");
    }
    Ok(())
}

#[test]
fn a_blocked_member_cannot_return_through_a_relay_nor_a_blocked_relay_carry_anyone() -> Result<(), Error> {
    let home = |public, lan| SiteSpec {
        v4: Some(V4Access::Translated {
            public,
            lan,
            nat: Nat44::symmetric(),
        }),
        v6: None,
    };
    let network = Network::new(0x0186);
    let lab = network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: Ipv4Addr::new(203, 0, 113, 10),
        }),
        v6: None,
    })?;
    let near = network.add_site(home(Ipv4Addr::new(198, 51, 100, 20), Ipv4Addr::new(192, 168, 10, 0)))?;
    let far = network.add_site(home(Ipv4Addr::new(9, 9, 9, 30), Ipv4Addr::new(192, 168, 20, 0)))?;
    let hosts = [
        network.add_host(Some(lab))?,
        network.add_host(Some(near))?,
        network.add_host(Some(far))?,
    ];
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    let (relay, blocking, member) = (0, 1, 2);
    fleet.start_all()?;
    for index in [blocking, member] {
        wait_connected(&fleet, index, relay, PAIRING)?.ok_or("a member never reached the relay")?;
    }
    let grant = ControlRequest::Relay(GrantRequest::Grant {
        node_id: node(&fleet, relay)?,
        days: 1,
        max_flows: 8,
        max_mbit: 20,
    });
    request(&fleet.computer(relay)?.path, grant)?.ok_or("no relay grant")?;
    let joined = |fleet: &Fleet| {
        eventually(RELAYED, || {
            let there = peer_row(fleet, blocking, node(fleet, member)?)?.connected == Some(true);
            let back = peer_row(fleet, member, node(fleet, blocking)?)?.connected == Some(true);
            Ok((there && back).then_some(()))
        })
    };
    joined(&fleet)?.ok_or("the members never met through the relay")?;

    let member_id = node(&fleet, member)?.to_string();
    succeeds(fleet.computer(blocking)?, &["block", &member_id])?;
    assert_ne!(peer_row(&fleet, blocking, node(&fleet, member)?)?.connected, Some(true));
    // It ended here at once. The far end hears of it through the relay, or
    // finds the path silent.
    eventually(RELAYED, || {
        Ok((peer_row(&fleet, member, node(&fleet, blocking)?)?.connected != Some(true)).then_some(()))
    })?
    .ok_or("the relayed session outlived the block")?;
    stays_apart(&fleet, blocking, member)?;
    // Both still hold their own sessions with the relay itself.
    wait_connected(&fleet, blocking, relay, PROMPT)?.ok_or("the relay's own session ended")?;

    succeeds(fleet.computer(blocking)?, &["unblock", &member_id])?;
    joined(&fleet)?.ok_or("the relayed session never returned after the block was lifted")?;

    let relay_id = node(&fleet, relay)?.to_string();
    succeeds(fleet.computer(blocking)?, &["block", &relay_id])?;
    assert_ne!(peer_row(&fleet, blocking, node(&fleet, member)?)?.connected, Some(true));
    eventually(RELAYED, || {
        Ok((peer_row(&fleet, member, node(&fleet, blocking)?)?.connected != Some(true)).then_some(()))
    })?
    .ok_or("a session carried by a blocked relay lived on")?;
    stays_apart(&fleet, blocking, relay)?;
    stays_apart(&fleet, blocking, member)
}

/// At start the service owes every remembered peer a prompt dial, beside the
/// round robin; a member blocked before then must not get a single datagram.
#[test]
fn a_blocked_member_is_not_sent_the_dial_owed_at_start() -> Result<(), Error> {
    let network = Network::new(0x0188);
    let site = network.add_site(SiteSpec {
        v4: Some(V4Access::Translated {
            public: Ipv4Addr::new(9, 9, 9, 9),
            lan: Ipv4Addr::new(192, 168, 1, 0),
            nat: Nat44::home_router(),
        }),
        v6: None,
    })?;
    let hosts = [
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
    ];
    let mut fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    let (blocking, blocked, other) = (0, 1, 2);
    let subject = node(&fleet, blocked)?.to_string();
    succeeds(fleet.computer(blocking)?, &["block", &subject])?;
    // Only the blocking computer runs, so it alone decides whom to dial.
    fleet.start(blocking)?;
    let dialed = |index: usize| -> Result<bool, Error> {
        let sent = network.stats()?.destinations(fleet.computer(blocking)?.host);
        Ok(network
            .host_addresses(fleet.computer(index)?.host)?
            .iter()
            .any(|address| sent.contains(address)))
    };
    eventually(HELD, || Ok(dialed(other)?.then_some(())))?.ok_or("the other member was never dialed")?;
    let reached = eventually(HELD, || Ok(dialed(blocked)?.then_some(())))?;
    assert!(reached.is_none(), "the blocked member was dialed");
    Ok(())
}
