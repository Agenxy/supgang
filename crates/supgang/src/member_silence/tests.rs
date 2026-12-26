//! The saved counts and limits, and how a peer's silence is judged and shown.

use std::os::unix::fs::PermissionsExt as _;

use super::{
    DEFAULT_AFTER_SECONDS, LEDGER_FILE, LIMITS_FILE, Ledger, Limits, Unheard, apply_to_rows, describe, human_duration,
    load_ledger, load_limits, save_ledger, save_limits, silent,
};
use crate::{
    cli_peer_types::{PeerRow, PeersOutput},
    ids::NodeId,
};

type Error = Box<dyn std::error::Error>;

const HOUR: u64 = 3600;

fn state() -> Result<(tempfile::TempDir, std::path::PathBuf), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    Ok((temporary, path))
}

fn node(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn row(byte: u8) -> PeerRow {
    let node_id = node(byte);
    PeerRow {
        name: format!("member-{byte}"),
        name_source: "device-signed".to_owned(),
        gang_name: None,
        tags: Vec::new(),
        fingerprint: node_id.to_string().chars().take(8).collect(),
        node_id: node_id.to_string(),
        connected: Some(false),
        connection: None,
        blocked: false,
        status: "expired".to_owned(),
        generation: 1,
        sequence: 1,
        expires_at: 0,
        candidate_count: 0,
        addresses: Vec::new(),
        services: Vec::new(),
        release: None,
        silence: None,
    }
}

fn ledger(entries: &[(u8, u64)]) -> Ledger {
    Ledger {
        members: entries
            .iter()
            .map(|(byte, seconds)| {
                let unheard = Unheard {
                    seconds: *seconds,
                    generation: 1,
                    sequence: 1,
                };
                (node(*byte), unheard)
            })
            .collect(),
    }
}

#[test]
fn counts_and_limits_round_trip_owner_only() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    assert_eq!(load_ledger(&path)?, None);
    assert_eq!(load_limits(&path)?, Limits::default());
    let counts = ledger(&[(1, 5), (2, 50_000)]);
    save_ledger(&path, &counts)?;
    assert_eq!(load_ledger(&path)?, Some(counts));
    let mut limits = Limits::default();
    limits.set(None, Some(24))?;
    limits.set(Some(node(2)), Some(72))?;
    save_limits(&path, &limits)?;
    assert_eq!(load_limits(&path)?, limits);
    for name in [LEDGER_FILE, LIMITS_FILE] {
        let mode = std::fs::metadata(path.join(name))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name} is not owner-only");
    }
    Ok(())
}

#[test]
fn limits_are_bounded_and_fall_back_to_twice_the_record_lifetime() -> Result<(), Error> {
    assert_eq!(DEFAULT_AFTER_SECONDS, 12 * HOUR);
    let mut limits = Limits::default();
    assert_eq!(limits.after_seconds(&node(1)), 12 * HOUR);
    assert!(limits.set(None, Some(0)).is_err());
    assert!(limits.set(None, Some(721)).is_err());
    limits.set(None, Some(720))?;
    limits.set(Some(node(1)), Some(1))?;
    assert_eq!(limits.after_seconds(&node(1)), HOUR);
    assert_eq!(limits.after_seconds(&node(2)), 720 * HOUR);
    limits.set(Some(node(1)), None)?;
    limits.set(None, None)?;
    assert_eq!(limits, Limits::default());
    for index in 0..crate::state::MAX_HIVE_MEMBERS {
        let mut bytes = [0_u8; 32];
        bytes[..2].copy_from_slice(&u16::try_from(index)?.to_be_bytes());
        limits.set(Some(NodeId::from_bytes(bytes)), Some(24))?;
    }
    assert!(
        limits.set(Some(node(0xff)), Some(24)).is_err(),
        "more limits than members"
    );
    Ok(())
}

#[test]
fn unusable_files_are_refused_with_the_way_out() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    let write = |name: &str, bytes: &[u8]| -> Result<(), Error> {
        let file = path.join(name);
        std::fs::write(&file, bytes)?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    write(LIMITS_FILE, br#"{"version":1,"fleet_hours":0}"#)?;
    let refused = load_limits(&path).err().ok_or("accepted a limit of zero hours")?;
    assert!(refused.contains("config silence --default"), "{refused}");
    write(LIMITS_FILE, br#"{"version":2}"#)?;
    assert!(load_limits(&path).is_err());
    write(LEDGER_FILE, br#"{"version":1,"members":[],"held_since":5}"#)?;
    assert!(load_ledger(&path).is_err());
    std::fs::set_permissions(path.join(LEDGER_FILE), std::fs::Permissions::from_mode(0o644))?;
    assert!(load_ledger(&path).is_err(), "read a file others can read");
    Ok(())
}

#[test]
fn a_member_is_silent_only_past_its_limit_and_never_when_exempt() -> Result<(), Error> {
    let counts = ledger(&[
        (1, 13 * HOUR),
        (2, 11 * HOUR),
        (3, 40 * HOUR),
        (4, 40 * HOUR),
        (5, 40 * HOUR),
    ]);
    let mut limits = Limits::default();
    limits.set(Some(node(5)), Some(48))?;
    let mut rows = vec![row(1), row(2), row(3), row(4), row(5), row(6), row(7)];
    if let [_, _, away, blocked, _, connected, revoked] = rows.as_mut_slice() {
        away.tags = vec!["Away".to_owned()];
        blocked.blocked = true;
        connected.connected = Some(true);
        revoked.status = "revoked".to_owned();
    }
    let counts = Ledger {
        members: counts
            .members
            .into_iter()
            .chain([(
                node(6),
                Unheard {
                    seconds: 20 * HOUR,
                    ..Unheard::default()
                },
            )])
            .chain([(
                node(7),
                Unheard {
                    seconds: 20 * HOUR,
                    ..Unheard::default()
                },
            )])
            .collect(),
    };
    apply_to_rows(&counts, &limits, &mut rows);
    let judged = rows
        .iter()
        .map(|row| {
            row.silence
                .as_ref()
                .map(|silence| (silence.silent, silence.exempt.clone()))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        judged,
        [
            Some((true, None)),
            Some((false, None)),
            Some((false, Some("tagged Away".to_owned()))),
            Some((false, Some("blocked here".to_owned()))),
            Some((false, None)),
            Some((false, None)),
            None,
        ]
    );
    assert_eq!(
        rows.get(5)
            .and_then(|row| row.silence.as_ref())
            .map(|silence| silence.unheard_seconds),
        Some(0)
    );
    let output = PeersOutput {
        schema: String::new(),
        status: "ok".to_owned(),
        this_computer: None,
        peers: rows,
        update_notice: None,
        revocation_serial: None,
        revoked_without_contact: Vec::new(),
    };
    let names = silent(&output).iter().map(|row| row.name.clone()).collect::<Vec<_>>();
    assert_eq!(names, ["member-1"]);
    Ok(())
}

#[test]
fn nothing_counted_means_nothing_shown() {
    let mut rows = vec![row(1)];
    apply_to_rows(&Ledger::default(), &Limits::default(), &mut rows);
    assert!(rows.iter().all(|row| row.silence.is_none()));
}

#[test]
fn the_wording_says_how_long_nothing_was_heard_and_never_online_or_offline() {
    let counts = ledger(&[(1, 14 * HOUR), (2, 30 * 60), (3, 3 * HOUR), (4, 50 * HOUR)]);
    let mut rows = vec![row(1), row(2), row(3), row(4)];
    if let Some(away) = rows.get_mut(3) {
        away.tags = vec!["occasional".to_owned()];
    }
    apply_to_rows(&counts, &Limits::default(), &mut rows);
    let lines = rows
        .iter()
        .map(|row| row.silence.as_ref().and_then(describe))
        .collect::<Vec<_>>();
    assert_eq!(
        lines,
        [
            Some("nothing heard for 14 h while this computer's service ran, past the 12 h limit".to_owned()),
            None,
            Some("nothing heard for 3 h while this computer's service ran".to_owned()),
            Some(
                "nothing heard for 2 d 2 h while this computer's service ran (not flagged: tagged occasional)"
                    .to_owned()
            ),
        ]
    );
    for line in lines.iter().flatten() {
        let lower = line.to_lowercase();
        assert!(!lower.contains("online") && !lower.contains("offline"), "{line}");
    }
    assert_eq!(human_duration(59), "0 min");
    assert_eq!(human_duration(48 * HOUR), "2 d");
}
