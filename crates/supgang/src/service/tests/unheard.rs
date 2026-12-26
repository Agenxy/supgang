//! The service's count of time with nothing heard from a member (#120), on
//! production services over the simulated network: counted while the service
//! runs, not while it is stopped, kept across a restart, reset when the member
//! is heard again, and shown by `peers` with the owner's limit.

use std::{
    thread,
    time::{Duration, Instant},
};

use super::{
    member_block::{field, succeeds},
    sim_harness::{Error, Fleet, connection, eventually, wait_connected},
    trio::{BYSTANDER, OWNER, PAIRING, PROMPT, SUBJECT, connected_trio, node},
};
use crate::member_silence;

/// Long enough for several saved turns of the counting.
const COUNTING: Duration = Duration::from_secs(20);
/// A stopped member sends no close in the simulation; the owner learns of it
/// from silence on the path or QUIC's 45-second idle timeout.
const SESSION_END: Duration = Duration::from_secs(70);
/// How long the owner's service stays stopped: longer than anything the
/// restarted service can have counted when it is first read.
const STOPPED: Duration = Duration::from_secs(12);

/// What the owner's saved ledger says of `member`, if anything.
fn unheard(fleet: &Fleet, member: usize) -> Result<Option<u64>, Error> {
    let member = node(fleet, member)?;
    Ok(member_silence::load_ledger(&fleet.computer(OWNER)?.path)?
        .and_then(|ledger| ledger.members.get(&member).map(|count| count.seconds)))
}

/// The owner's `peers --json` row for `member`.
fn row(fleet: &Fleet, member: usize) -> Result<serde_json::Value, Error> {
    let member = node(fleet, member)?.to_string();
    let peers = succeeds(fleet.computer(OWNER)?, &["peers"])?;
    field(&peers, "/peers")
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| field(row, "/node_id") == member.as_str())
                .cloned()
        })
        .ok_or_else(|| "the member is missing from peers".into())
}

#[test]
fn only_the_services_running_time_counts_and_a_member_heard_again_starts_over() -> Result<(), Error> {
    let mut fleet = connected_trio(0x5_11e7)?;
    let both_heard = eventually(PROMPT, || {
        Ok((unheard(&fleet, SUBJECT)? == Some(0) && unheard(&fleet, BYSTANDER)? == Some(0)).then_some(()))
    })?;
    assert!(both_heard.is_some(), "the owner never saved both members as heard");

    fleet.stop(SUBJECT)?;
    let subject = node(&fleet, SUBJECT)?;
    let ended = eventually(SESSION_END, || {
        Ok(connection(fleet.computer(OWNER)?, subject)?.is_none().then_some(()))
    })?;
    assert!(ended.is_some(), "the owner kept a session with a stopped member");
    let counted = eventually(COUNTING, || {
        Ok(unheard(&fleet, SUBJECT)?.filter(|seconds| *seconds >= 3))
    })?;
    assert!(
        counted.is_some(),
        "nothing was counted for a stopped member: {:?}",
        unheard(&fleet, SUBJECT)?
    );
    assert_eq!(unheard(&fleet, BYSTANDER)?, Some(0), "a connected member was counted");

    // Stopping saves the count; none of the time stopped is added to it.
    fleet.stop(OWNER)?;
    let saved = unheard(&fleet, SUBJECT)?.ok_or("nothing saved when the service stopped")?;
    thread::sleep(STOPPED);
    assert_eq!(
        unheard(&fleet, SUBJECT)?,
        Some(saved),
        "the count moved while the service was stopped"
    );
    let restarted = Instant::now();
    fleet.start(OWNER)?;
    let resumed = eventually(COUNTING, || {
        Ok(unheard(&fleet, SUBJECT)?.filter(|seconds| *seconds > saved))
    })?
    .ok_or("the restarted service did not resume counting")?;
    let running = restarted.elapsed().as_secs();
    assert!(
        resumed <= saved + running + 1,
        "the restarted service counted the time it was stopped: {saved} s saved, {resumed} s after running {running} s"
    );

    // Silence is shown with the owner's limit, and never as on or off.
    let silence = field(&row(&fleet, SUBJECT)?, "/silence");
    assert_eq!(field(&silence, "/silent"), false);
    assert_eq!(
        field(&silence, "/silent_after_seconds"),
        member_silence::DEFAULT_AFTER_SECONDS
    );
    let subject_id = subject.to_string();
    succeeds(
        fleet.computer(OWNER)?,
        &["config", "silence", "--after-hours", "36", "--member", &subject_id],
    )?;
    assert_eq!(
        field(&row(&fleet, SUBJECT)?, "/silence/silent_after_seconds"),
        36 * 3600
    );
    assert_eq!(
        field(&row(&fleet, BYSTANDER)?, "/silence/silent_after_seconds"),
        member_silence::DEFAULT_AFTER_SECONDS
    );

    fleet.start(SUBJECT)?;
    assert!(
        wait_connected(&fleet, OWNER, SUBJECT, PAIRING)?.is_some(),
        "the member did not reconnect"
    );
    let reset = eventually(PROMPT, || Ok((unheard(&fleet, SUBJECT)? == Some(0)).then_some(())))?;
    assert!(reset.is_some(), "hearing the member again did not reset its count");
    assert_eq!(field(&row(&fleet, SUBJECT)?, "/silence/unheard_seconds"), 0);
    Ok(())
}
