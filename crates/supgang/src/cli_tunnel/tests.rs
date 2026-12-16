use std::{
    cell::Cell,
    process::ExitCode,
    time::{Duration, Instant},
};

use super::{LimitChanges, connect_failure_code, limits, wait_for_peer, waiting_announcement};
use crate::{
    control,
    error_class::{CommandError, ErrorClass},
    state, tunnel_policy,
};

const SHORT: Duration = Duration::from_millis(1);

fn coded(class: ErrorClass, message: &str) -> CommandError {
    CommandError::new(class, message)
}

/// An unclassed refusal, as a service older than coded refusals sends.
fn legacy(message: &str) -> CommandError {
    CommandError::from(message)
}

#[test]
fn connect_waits_through_a_reconnect_and_announces_once() {
    let attempts = Cell::new(0);
    let announcements = Cell::new(0);
    let result = wait_for_peer(
        Instant::now() + Duration::from_secs(5),
        SHORT,
        || {
            attempts.set(attempts.get() + 1);
            match attempts.get() {
                1 => Err(coded(ErrorClass::PeerNotConnected, control::PEER_NOT_YET_CONNECTED)),
                2 => Err(coded(
                    ErrorClass::AuthorizationLapsed,
                    control::PEER_AUTHORIZATION_LAPSED,
                )),
                3 => Err(coded(ErrorClass::SessionFailed, control::PEER_SESSION_FAILED)),
                4 => Err(legacy(control::LEGACY_SETUP_FAILED)),
                5 => Err(legacy(control::PEER_NOT_CONNECTED)),
                _ => Ok("stream"),
            }
        },
        |_| announcements.set(announcements.get() + 1),
    );
    assert_eq!(result, Ok("stream"));
    assert_eq!((attempts.get(), announcements.get()), (6, 1));
}

#[test]
fn a_never_connected_peer_is_announced_as_not_yet_connected() {
    assert_eq!(
        waiting_announcement("mini", control::PEER_NOT_YET_CONNECTED),
        "mini is not yet connected; waiting up to 45 s"
    );
    assert_eq!(
        waiting_announcement("mini", control::PEER_NOT_CONNECTED),
        "mini is reconnecting; waiting up to 45 s"
    );
    assert_eq!(
        connect_failure_code(&coded(ErrorClass::PeerNotConnected, control::PEER_NOT_YET_CONNECTED)),
        ExitCode::from(75)
    );
}

#[test]
fn legacy_setup_reply_is_transient_even_when_the_old_service_cannot_disambiguate_it() {
    assert_eq!(
        connect_failure_code(&legacy(control::LEGACY_SETUP_FAILED)),
        ExitCode::from(75)
    );
}

#[test]
fn connect_exit_codes_follow_the_class_not_the_text() {
    for failure in [
        coded(ErrorClass::PeerNotConnected, "x"),
        coded(ErrorClass::AuthorizationLapsed, "x"),
        coded(ErrorClass::SessionFailed, "x"),
        coded(ErrorClass::ServiceUnavailable, "x"),
        CommandError::from(control::ControlError::Unresponsive { seconds: 10 }),
        legacy(control::PEER_NOT_CONNECTED),
        legacy(control::PEER_AUTHORIZATION_LAPSED),
        legacy(control::PEER_SESSION_FAILED),
        legacy(control::LEGACY_SETUP_FAILED),
    ] {
        assert_eq!(connect_failure_code(&failure), ExitCode::from(75), "{failure:?}");
    }
    for failure in [
        coded(ErrorClass::Refused, "x"),
        coded(ErrorClass::PeerAtCapacity, control::PEER_AT_CAPACITY),
        coded(ErrorClass::UpstreamUnavailable, control::PEER_UPSTREAM_UNAVAILABLE),
        coded(ErrorClass::PeerRevoked, "x"),
        coded(ErrorClass::PeerFull, "x"),
        coded(ErrorClass::PeerUnknown, "x"),
        coded(ErrorClass::LocalStateInvalid, "x"),
        // A classed refusal is never read by its text, even a reconnect message.
        coded(ErrorClass::Refused, control::PEER_NOT_CONNECTED),
        legacy("service name is invalid"),
    ] {
        assert_eq!(connect_failure_code(&failure), ExitCode::from(3), "{failure:?}");
    }
}

#[test]
fn connect_returns_any_other_refusal_at_once() {
    for refusal in [
        coded(
            ErrorClass::PeerRevoked,
            "the peer is revoked; tunnels to it are refused",
        ),
        coded(ErrorClass::PeerAtCapacity, control::PEER_AT_CAPACITY),
        legacy("the peer is revoked; tunnels to it are refused"),
    ] {
        let attempts = Cell::new(0);
        let result: Result<(), _> = wait_for_peer(
            Instant::now() + Duration::from_secs(5),
            SHORT,
            || {
                attempts.set(attempts.get() + 1);
                Err(refusal.clone())
            },
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1, "{refusal:?}");
    }
}

#[test]
fn connect_stops_waiting_at_its_bound() {
    let attempts = Cell::new(0_u32);
    let refusal = coded(ErrorClass::PeerNotConnected, control::PEER_NOT_CONNECTED);
    let result: Result<(), _> = wait_for_peer(
        Instant::now() + Duration::from_millis(30),
        Duration::from_millis(5),
        || {
            attempts.set(attempts.get() + 1);
            Err(refusal.clone())
        },
        |_| {},
    );
    assert_eq!(result, Err(refusal));
    assert!((2..=8).contains(&attempts.get()), "{}", attempts.get());
}

#[test]
fn tunnel_limits_without_changes_keeps_the_saved_limits() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let directory = temporary.path().join("state");
    drop(state::initialize(&directory)?);
    let mut sink = Vec::new();
    let set = |changes, sink: &mut Vec<u8>| limits(&directory, changes, true, &mut Vec::new(), sink);
    let raised = LimitChanges {
        per_peer: Some(40),
        total: Some(64),
        idle_seconds: Some(86_400),
    };
    assert_eq!(set(raised, &mut sink), ExitCode::SUCCESS);
    assert_eq!(set(LimitChanges::default(), &mut sink), ExitCode::SUCCESS);
    let policy = tunnel_policy::load(&directory)?;
    assert_eq!((policy.per_peer, policy.total, policy.idle_seconds), (40, 64, 86_400));
    let total_only = LimitChanges {
        total: Some(32),
        ..LimitChanges::default()
    };
    assert_eq!(set(total_only, &mut sink), ExitCode::SUCCESS);
    let policy = tunnel_policy::load(&directory)?;
    assert_eq!((policy.per_peer, policy.total, policy.idle_seconds), (40, 32, 86_400));
    Ok(())
}
