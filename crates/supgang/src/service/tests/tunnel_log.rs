//! The tunnel record (ADR 0018) as production services keep it.

use std::path::Path;

use super::{
    sim_harness::{Computer, Error, eventually, open_tunnel, request},
    trio::{BYSTANDER, OWNER, PROMPT, SUBJECT, connected_trio, echoes, ends, expose_live_echo, node, open_settled},
};
use crate::{
    control::{ControlReply, ControlRequest},
    ids::NodeId,
    record::ServiceName,
    tunnel_log::{self, Direction, Event, Health, Outcome, Record, Scope},
    tunnel_policy::encoded_name,
};

/// How many events `records` holds for one peer, direction and outcome,
/// counting those written together.
fn count(records: &[Record], peer: NodeId, direction: Direction, scope: Scope, outcome: Outcome) -> u64 {
    records
        .iter()
        .map(|record| &record.entry)
        .filter(|entry| {
            entry.peer == Some(peer)
                && entry.direction == Some(direction)
                && entry.scope == Some(scope)
                && entry.outcome == Some(outcome)
        })
        .map(|entry| entry.count.unwrap_or(1))
        .sum()
}

fn block(computer: &Computer, target: NodeId, blocked: bool) -> Result<(), Error> {
    match request(
        &computer.path,
        ControlRequest::Block {
            target,
            blocked,
            lost: crate::settings::LostLimits::Refuse,
        },
    )? {
        Some(ControlReply::BlockChanged { changed: true, .. }) => Ok(()),
        other => Err(format!("the block did not change: {other:?}").into()),
    }
}

/// Every byte of the record as it is on disk.
fn raw(path: &Path) -> Result<String, Error> {
    let mut text = String::new();
    for segment in std::fs::read_dir(path.join(tunnel_log::DIRECTORY_NAME))? {
        text.push_str(&std::fs::read_to_string(segment?.path())?);
    }
    Ok(text)
}

#[test]
fn both_ends_record_what_opened_what_was_refused_and_who_was_blocked() -> Result<(), Error> {
    let fleet = connected_trio(0x0187)?;
    let (at_owner, at_subject) = (fleet.computer(OWNER)?, fleet.computer(SUBJECT)?);
    let (owner, subject) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?);
    expose_live_echo(at_owner, "echo")?;
    // A port nothing listens on.
    let unused = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let dead = ControlRequest::Expose {
        name: encoded_name(&ServiceName::new("dead")?),
        port: unused,
    };
    request(&at_owner.path, dead)?.ok_or("no exposure")?;

    let mut tunnel = open_settled(at_subject, owner, "echo")?;
    assert!(open_tunnel(at_subject, owner, "absent").is_err());
    assert!(open_tunnel(at_subject, owner, "dead").is_err());
    block(at_owner, subject, true)?;
    assert!(ends(&mut tunnel));
    assert!(open_tunnel(at_owner, subject, "echo").is_err());

    let expected = [
        (Direction::Inbound, Scope::Tunnel, Outcome::Opened),
        // The block cut the tunnel short, and the record says so.
        (Direction::Inbound, Scope::Tunnel, Outcome::Failed),
        (Direction::Inbound, Scope::Tunnel, Outcome::NotExposed),
        (Direction::Inbound, Scope::Tunnel, Outcome::UpstreamUnavailable),
        (Direction::Outbound, Scope::Tunnel, Outcome::Blocked),
        // The blocked member keeps dialling and is refused each time.
        (Direction::Inbound, Scope::Session, Outcome::Blocked),
    ];
    eventually(PROMPT * 3, || {
        let view = tunnel_log::read(&at_owner.path)?;
        let all = expected
            .iter()
            .all(|(direction, scope, outcome)| count(&view.records, subject, *direction, *scope, *outcome) > 0);
        Ok((all && view.damaged == 0).then_some(()))
    })?
    .ok_or_else(|| format!("{:#?}", tunnel_log::read(&at_owner.path)))?;
    eventually(PROMPT, || {
        let records = tunnel_log::read(&at_subject.path)?.records;
        let outbound = |outcome| count(&records, owner, Direction::Outbound, Scope::Tunnel, outcome) > 0;
        Ok([
            Outcome::Opened,
            Outcome::Failed,
            Outcome::NotExposed,
            Outcome::UpstreamUnavailable,
        ]
        .into_iter()
        .all(outbound)
        .then_some(()))
    })?
    .ok_or("the caller's own record is incomplete")?;

    // The simulated network's addresses, and the ports behind the services.
    let text = raw(&at_owner.path)?;
    assert!(text.contains("\"echo\"") && !text.contains("203.0.113"), "{text}");
    assert!(!text.contains("127.0.0.1") && !text.contains(&format!(":{unused}")));
    Ok(())
}

#[test]
fn a_flood_of_refused_tunnels_adds_a_few_lines_and_counts_the_rest() -> Result<(), Error> {
    const FLOOD: u64 = 300;
    let mut fleet = connected_trio(0x0188)?;
    let (owner, subject) = (node(&fleet, OWNER)?, node(&fleet, SUBJECT)?);
    expose_live_echo(fleet.computer(OWNER)?, "echo")?;
    drop(open_settled(fleet.computer(BYSTANDER)?, owner, "echo")?);
    for index in 0..FLOOD {
        let name = format!("absent-{}", index % 50);
        assert!(open_tunnel(fleet.computer(SUBJECT)?, owner, &name).is_err());
    }
    // Stopping writes the counts that were not due yet.
    fleet.stop(OWNER)?;
    let path = &fleet.computer(OWNER)?.path;
    let records = eventually(PROMPT, || {
        let records = tunnel_log::read(path)?.records;
        let refused = count(
            &records,
            subject,
            Direction::Inbound,
            Scope::Tunnel,
            Outcome::NotExposed,
        );
        Ok((refused >= FLOOD).then_some(records))
    })?
    .ok_or("refusals went missing")?;
    let theirs = records
        .iter()
        .filter(|record| record.entry.peer == Some(subject))
        .count();
    assert!(theirs <= 20, "{theirs} lines from one flood");
    let bystander = node(&fleet, BYSTANDER)?;
    assert!(count(&records, bystander, Direction::Inbound, Scope::Tunnel, Outcome::Opened) > 0);
    assert!(!records.iter().any(|record| record.entry.event == Event::Lost));
    Ok(())
}

#[test]
fn a_record_that_cannot_be_written_shows_in_status_and_ends_no_tunnel() -> Result<(), Error> {
    let mut fleet = connected_trio(0x0189)?;
    let owner = node(&fleet, OWNER)?;
    fleet.stop(OWNER)?;
    let directory = fleet.computer(OWNER)?.path.join(tunnel_log::DIRECTORY_NAME);
    // The stopped service's writer may still be finishing.
    eventually(PROMPT, || {
        let _gone = std::fs::remove_dir_all(&directory);
        std::thread::sleep(std::time::Duration::from_millis(500));
        Ok((!directory.exists()).then_some(()))
    })?
    .ok_or("the old record stayed")?;
    std::fs::write(&directory, b"")?;
    fleet.start(OWNER)?;
    let health = |state: &str| {
        eventually(PROMPT, || {
            let reply = request(&fleet.computer(OWNER)?.path, ControlRequest::Status)?;
            let Some(ControlReply::Status { value }) = reply else {
                return Err("no status".into());
            };
            Ok(value.tunnel_log.filter(|health: &Health| health.state == state))
        })
    };
    let failing = health("failing")?.ok_or("the failure never showed in status")?;
    assert!(failing.failure.is_some() && failing.failing_since.is_some());
    expose_live_echo(fleet.computer(OWNER)?, "echo")?;
    let mut tunnel = open_settled(fleet.computer(SUBJECT)?, owner, "echo")?;
    std::fs::remove_file(&directory)?;
    let recovered = health("recording")?.ok_or("recording never resumed")?;
    assert_eq!(recovered.lost, 0);
    assert!(echoes(&mut tunnel), "a failing record disturbed a tunnel");
    let records = tunnel_log::read(&fleet.computer(OWNER)?.path)?.records;
    let subject = node(&fleet, SUBJECT)?;
    assert!(
        count(&records, subject, Direction::Inbound, Scope::Tunnel, Outcome::Opened) > 0,
        "what happened while the disk failed was not kept"
    );
    Ok(())
}
