use std::os::unix::fs::PermissionsExt as _;

use super::{FILE_NAME, Hold, MAX_REASON_CHARS, clear, human_time, load, save, validate_reason};

type Error = Box<dyn std::error::Error>;

fn state() -> Result<(tempfile::TempDir, std::path::PathBuf), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    Ok((temporary, path))
}

fn write_marker(path: &std::path::Path, bytes: &[u8]) -> Result<(), Error> {
    let marker = path.join(FILE_NAME);
    std::fs::write(&marker, bytes)?;
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn a_hold_round_trips_owner_only_and_start_clears_it() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    assert_eq!(load(&path)?, None);
    let hold = save(&path, "  moving house  ", 1_766_400_000)?;
    assert_eq!(hold.reason, "moving house");
    assert_eq!(load(&path)?, Some(hold));
    let mode = std::fs::metadata(path.join(FILE_NAME))?.permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let replaced = save(&path, "away", 1_766_400_060)?;
    assert_eq!(load(&path)?, Some(replaced));
    assert!(clear(&path)?);
    assert!(!clear(&path)?);
    assert_eq!(load(&path)?, None);
    Ok(())
}

/// The exact bytes `tools/older_release_refuses.py` writes for an older
/// release to ignore; the format must not drift from them.
#[test]
fn the_marker_format_is_the_one_the_older_release_check_writes() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    write_marker(
        &path,
        br#"{"version":1,"reason":"older release check","since":1766400000}"#,
    )?;
    assert_eq!(
        load(&path)?,
        Some(Hold {
            reason: "older release check".to_owned(),
            since: 1_766_400_000
        })
    );
    save(&path, "older release check", 1_766_400_000)?;
    assert_eq!(
        std::fs::read(path.join(FILE_NAME))?,
        br#"{"version":1,"reason":"older release check","since":1766400000}"#
    );
    Ok(())
}

#[test]
fn an_unusable_marker_is_reported_and_never_read_as_no_hold() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    for bytes in [
        &b"not json"[..],
        br#"{"version":2,"reason":"x","since":1}"#,
        br#"{"version":1,"reason":"x","since":1,"peer":"y"}"#,
        br#"{"version":1,"reason":"   ","since":1}"#,
        br#"{"version":1,"reason":"two\nlines","since":1}"#,
    ] {
        write_marker(&path, bytes)?;
        let problem = load(&path).err().ok_or("an unusable marker was accepted")?;
        assert!(problem.contains(FILE_NAME), "{problem}");
    }
    write_marker(&path, &vec![b' '; 5 * 1024])?;
    assert!(load(&path).is_err(), "an oversized marker was read");
    write_marker(&path, br#"{"version":1,"reason":"x","since":1}"#)?;
    std::fs::set_permissions(path.join(FILE_NAME), std::fs::Permissions::from_mode(0o644))?;
    assert!(load(&path).is_err(), "a marker others can read was accepted");
    Ok(())
}

#[test]
fn reasons_are_one_bounded_line() {
    assert!(validate_reason("").is_err());
    assert!(validate_reason("tab\there").is_err());
    assert!(validate_reason(&"é".repeat(MAX_REASON_CHARS)).is_ok());
    assert!(validate_reason(&"é".repeat(MAX_REASON_CHARS + 1)).is_err());
}

#[test]
fn the_hold_time_is_shown_in_utc_minutes() {
    assert_eq!(human_time(1_766_400_000), "2025-12-22 10:40 UTC");
    assert_eq!(human_time(u64::MAX), format!("Unix time {}", u64::MAX));
}
