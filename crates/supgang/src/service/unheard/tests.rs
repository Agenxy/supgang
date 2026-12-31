//! Counting only the time this computer's service ran and could have heard.

use std::time::Duration;

use tokio::time::Instant;

use super::{MAX_STEP, Member, UnheardWatch, has_network};
use crate::{
    ids::NodeId,
    member_silence::{self, Ledger, Unheard},
    network::InterfaceNetwork,
};

type Error = Box<dyn std::error::Error>;

const QUIET: NodeId = NodeId::from_bytes([1; 32]);
const TALKING: NodeId = NodeId::from_bytes([2; 32]);

fn member(node: NodeId) -> Member {
    Member {
        node,
        generation: 1,
        sequence: 1,
        fresh: true,
        connected: false,
        blocked: false,
    }
}

fn seconds(watch: &UnheardWatch, node: NodeId) -> u64 {
    watch
        .ledger()
        .members
        .get(&node)
        .map_or(u64::MAX, |unheard| unheard.seconds)
}

/// Turns the loop once a second for `turns` seconds from `start`, with the
/// quiet member silent and the other connected; returns the last instant.
fn run(watch: &mut UnheardWatch, start: Instant, turns: u64, networked: bool) -> Instant {
    let mut now = start;
    for _ in 0..turns {
        now += Duration::from_secs(1);
        let talking = Member {
            connected: true,
            ..member(TALKING)
        };
        watch.observe(now, networked, [member(QUIET), talking].into_iter());
    }
    now
}

#[test]
fn a_service_that_just_started_counts_from_zero_and_only_its_own_time() {
    let mut watch = UnheardWatch::default();
    let start = Instant::now();
    // The first turn adds nothing, however long the computer was up before.
    watch.observe(start, true, std::iter::once(member(QUIET)));
    assert_eq!(seconds(&watch, QUIET), 0);
    let now = run(&mut watch, start, 30, true);
    assert_eq!(seconds(&watch, QUIET), 30);
    assert_eq!(seconds(&watch, TALKING), 0);
    // A session open now resets the count at once.
    let heard = Member {
        connected: true,
        ..member(QUIET)
    };
    watch.observe(now + Duration::from_secs(1), true, std::iter::once(heard));
    assert_eq!(seconds(&watch, QUIET), 0);
}

#[test]
fn a_restart_resumes_the_saved_counts_without_the_time_it_was_stopped() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let state = temporary.path().join("state");
    drop(crate::state::initialize(&state)?);
    let start = Instant::now();
    {
        let mut watch = UnheardWatch::load(&state);
        watch.observe(start, true, std::iter::once(member(QUIET)));
        run(&mut watch, start, 40, true);
        // Dropping the watch, as a stopping service does, saves the counts.
    }
    let saved = member_silence::load_ledger(&state)?.ok_or("nothing saved on stop")?;
    assert_eq!(saved.members.get(&QUIET).map(|unheard| unheard.seconds), Some(40));
    // The service comes back much later: its first turn adds nothing.
    let mut watch = UnheardWatch::load(&state);
    let back = start + Duration::from_hours(30);
    watch.observe(back, true, std::iter::once(member(QUIET)));
    assert_eq!(seconds(&watch, QUIET), 40);
    run(&mut watch, back, 5, true);
    assert_eq!(seconds(&watch, QUIET), 45);
    Ok(())
}

#[test]
fn a_computer_that_slept_or_stalled_adds_at_most_one_step() {
    let mut watch = UnheardWatch::default();
    let start = Instant::now();
    watch.observe(start, true, std::iter::once(member(QUIET)));
    // The monotonic clock does not count sleep on the platforms Supgang runs
    // on; should one ever jump, a single turn still adds only `MAX_STEP`.
    watch.observe(start + Duration::from_hours(9), true, std::iter::once(member(QUIET)));
    assert_eq!(seconds(&watch, QUIET), MAX_STEP.as_secs());
}

#[test]
fn nothing_is_counted_without_a_network_or_for_a_blocked_member() {
    let mut watch = UnheardWatch::default();
    let start = Instant::now();
    watch.observe(start, true, std::iter::once(member(QUIET)));
    let now = run(&mut watch, start, 20, false);
    assert_eq!(seconds(&watch, QUIET), 0, "counted while this computer had no network");
    let blocked = Member {
        blocked: true,
        ..member(QUIET)
    };
    watch.observe(now + Duration::from_secs(5), true, std::iter::once(blocked));
    assert_eq!(seconds(&watch, QUIET), 0, "counted a member blocked here");
}

#[test]
fn a_newer_unexpired_record_counts_as_heard_and_an_expired_one_does_not() {
    let mut watch = UnheardWatch::default();
    let start = Instant::now();
    watch.observe(start, true, std::iter::once(member(QUIET)));
    let now = run(&mut watch, start, 10, true);
    let stale = Member {
        sequence: 2,
        fresh: false,
        ..member(QUIET)
    };
    watch.observe(now + Duration::from_secs(1), true, std::iter::once(stale));
    assert_eq!(seconds(&watch, QUIET), 11, "an expired record reset the count");
    let fresh = Member {
        sequence: 3,
        ..member(QUIET)
    };
    watch.observe(now + Duration::from_secs(2), true, std::iter::once(fresh));
    assert_eq!(seconds(&watch, QUIET), 0);
    // The same record again is nothing new.
    watch.observe(now + Duration::from_secs(5), true, std::iter::once(fresh));
    assert_eq!(seconds(&watch, QUIET), 3);
}

/// The counts use the monotonic clock alone: setting the time of day back or
/// forward changes nothing but whether a record is judged unexpired, which the
/// service works out from the time of day before calling `observe`.
#[test]
fn changing_the_clock_changes_no_count() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let state = temporary.path().join("state");
    drop(crate::state::initialize(&state)?);
    let mut watch = UnheardWatch::load(&state);
    let start = Instant::now();
    watch.observe(start, true, std::iter::once(member(QUIET)));
    let mut now = run(&mut watch, start, 10, true);
    // A clock set a day ahead makes the unchanged record look expired, and
    // one set back makes it look unexpired again: neither is news.
    for fresh in [false, true] {
        now += Duration::from_secs(1);
        watch.observe(now, true, std::iter::once(Member { fresh, ..member(QUIET) }));
    }
    assert_eq!(seconds(&watch, QUIET), 12);
    drop(watch);
    // Nothing in the saved file is a time of day for a changed clock to move.
    let bytes = std::fs::read(state.join(member_silence::LEDGER_FILE))?;
    let saved: serde_json::Value = serde_json::from_slice(&bytes)?;
    let entry = saved.pointer("/members/0").ok_or("no entry")?;
    let mut keys = entry
        .as_object()
        .ok_or("not an object")?
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    keys.sort();
    assert_eq!(keys, ["generation", "node_id", "sequence", "unheard_seconds"]);
    assert_eq!(entry.get("unheard_seconds"), Some(&serde_json::json!(12)));
    Ok(())
}

#[test]
fn members_that_left_the_directory_are_forgotten_and_the_ledger_is_bounded() {
    let mut watch = UnheardWatch::default();
    let start = Instant::now();
    let many = (0..=crate::state::MAX_HIVE_MEMBERS).map(|index| {
        let mut bytes = [0_u8; 32];
        bytes[..2].copy_from_slice(&u16::try_from(index).unwrap_or(u16::MAX).to_be_bytes());
        member(NodeId::from_bytes(bytes))
    });
    watch.observe(start, true, many);
    assert_eq!(watch.ledger().members.len(), crate::state::MAX_HIVE_MEMBERS);
    watch.observe(start + Duration::from_secs(1), true, std::iter::once(member(QUIET)));
    assert_eq!(watch.ledger().members.len(), 1);
}

/// A Mac keeps loopback and link-local addresses with every network off, so
/// they must not make an offline computer count its members as unheard.
#[test]
fn addresses_an_interface_gives_itself_are_no_network() -> Result<(), Error> {
    let network = |address: &str, netmask: &str| -> Result<InterfaceNetwork, Error> {
        Ok(InterfaceNetwork::new(address.parse()?, netmask.parse()?))
    };
    let offline = [
        network("127.0.0.1", "255.0.0.0")?,
        network("::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")?,
        network("fe80::1", "ffff:ffff:ffff:ffff::")?,
        network("169.254.7.9", "255.255.0.0")?,
    ];
    assert!(!has_network(&[]));
    assert!(!has_network(&offline));
    for (address, netmask) in [
        ("192.168.1.20", "255.255.255.0"),
        ("2001:db8::20", "ffff:ffff:ffff:ffff::"),
        ("fd00::20", "ffff:ffff:ffff:ffff::"),
    ] {
        let mut online = offline.to_vec();
        online.push(network(address, netmask)?);
        assert!(has_network(&online), "{address} was not taken for a network");
    }
    Ok(())
}

#[test]
fn a_write_still_waiting_never_replaces_the_counts_saved_on_stop() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let state = temporary.path().join("state");
    drop(crate::state::initialize(&state)?);
    let ledger = |seconds| Ledger {
        members: std::iter::once((
            QUIET,
            Unheard {
                seconds,
                generation: 1,
                sequence: 1,
            },
        ))
        .collect(),
    };
    let writer = super::Writer::default();
    writer.write(&state, &ledger(40), 2);
    writer.write(&state, &ledger(30), 1);
    let saved = member_silence::load_ledger(&state)?.ok_or("nothing saved")?;
    assert_eq!(saved.members.get(&QUIET).map(|unheard| unheard.seconds), Some(40));
    writer.write(&state, &ledger(50), 3);
    let saved = member_silence::load_ledger(&state)?.ok_or("nothing saved")?;
    assert_eq!(saved.members.get(&QUIET).map(|unheard| unheard.seconds), Some(50));
    Ok(())
}
