use std::{
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use super::{DIRECTORY_NAME, MAX_SEGMENT_BYTES, MAX_SEGMENTS, Store, read, segments};
use crate::{
    ids::NodeId,
    record::ServiceName,
    tunnel_log::record::{Direction, Entry, Event, MAX_RECORD_BYTES, Outcome, Record, Scope},
};

type Error = Box<dyn std::error::Error>;

fn state() -> Result<(tempfile::TempDir, PathBuf), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    Ok((temporary, path))
}

/// The largest entry the format can hold.
fn largest(at: u64) -> Result<Entry, Error> {
    Ok(Entry {
        scope: Some(Scope::Session),
        direction: Some(Direction::Outbound),
        peer: Some(NodeId::from_bytes([0xff; 32])),
        service: Some(ServiceName::new("a".repeat(crate::record::MAX_SERVICE_NAME_BYTES))?),
        outcome: Some(Outcome::UpstreamUnavailable),
        tunnel: Some(u64::MAX),
        duration_seconds: Some(u64::MAX),
        first_at: Some(u64::MAX),
        ..Entry::note(at, Event::Repeated, Some(u64::MAX))
    })
}

fn only_segment(path: &Path) -> Result<PathBuf, Error> {
    let found = segments(&path.join(DIRECTORY_NAME))?;
    found.into_values().next().ok_or_else(|| "no segment".into())
}

#[test]
fn the_largest_record_fits_its_bound() -> Result<(), Error> {
    let (record, _) = Record::new(u64::MAX, [0xff; 32], largest(u64::MAX)?).ok_or("not encoded")?;
    let length = record.encode().ok_or("the largest record exceeds its bound")?.len();
    assert!(length <= MAX_RECORD_BYTES, "{length}");
    Ok(())
}

#[test]
fn the_record_is_owner_only_and_its_chain_continues_across_restarts() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    assert_eq!(read(&path)?.records, []);
    for at in 0..3 {
        Store::open(&path)?.append(&[largest(at)?, largest(at)?])?;
    }
    let view = read(&path)?;
    assert_eq!((view.records.len(), view.damaged), (6, 0));
    assert_eq!(view.records.last().map(|record| record.sequence), Some(6));
    let mode = |path: &Path| fs::metadata(path).map(|metadata| metadata.permissions().mode() & 0o777);
    assert_eq!(mode(&path.join(DIRECTORY_NAME))?, 0o700);
    assert_eq!(mode(&only_segment(&path)?)?, 0o600);
    Ok(())
}

#[test]
fn rotation_keeps_the_newest_records_within_the_disk_bound() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    let mut store = Store::open(&path)?;
    let batch = vec![largest(1)?; 256];
    let mut written = 0_u64;
    while segments(&path.join(DIRECTORY_NAME))?
        .keys()
        .next()
        .is_none_or(|first| *first == 1)
    {
        store.append(&batch)?;
        written += 256;
    }
    store.append(&batch)?;
    written += 256;
    let found = segments(&path.join(DIRECTORY_NAME))?;
    assert_eq!(found.len(), MAX_SEGMENTS);
    for segment in found.values() {
        assert!(fs::metadata(segment)?.size() <= MAX_SEGMENT_BYTES);
    }
    let view = read(&path)?;
    assert_eq!(view.damaged, 0, "rotation reads as damage");
    assert_eq!(view.records.last().map(|record| record.sequence), Some(written));
    Ok(())
}

#[test]
fn a_line_cut_short_is_dropped_and_recording_goes_on() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    Store::open(&path)?.append(&[largest(1)?, largest(2)?])?;
    let segment = only_segment(&path)?;
    let bytes = fs::read(&segment)?;
    fs::write(&segment, bytes.get(..bytes.len() - 20).ok_or("short segment")?)?;
    assert_eq!(read(&path)?.records.len(), 1);
    Store::open(&path)?.append(&[largest(3)?])?;
    let view = read(&path)?;
    assert_eq!(view.damaged, 0);
    assert_eq!(
        view.records.iter().map(|record| record.entry.at).collect::<Vec<_>>(),
        [1, 3]
    );
    Ok(())
}

#[test]
fn an_altered_or_removed_line_is_reported_and_never_rewritten() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    Store::open(&path)?.append(&[largest(1)?, largest(2)?, largest(3)?])?;
    let segment = only_segment(&path)?;
    let text = fs::read_to_string(&segment)?;
    let altered = text.replacen("\"at\":2", "\"at\":9", 1);
    fs::write(&segment, &altered)?;
    let view = read(&path)?;
    assert_eq!((view.records.len(), view.damaged), (2, 1));

    let kept = text.lines().enumerate().filter(|(index, _)| *index != 1);
    let mut without_second = kept.map(|(_, line)| line).collect::<Vec<_>>().join("\n");
    without_second.push('\n');
    fs::write(&segment, &without_second)?;
    assert_eq!(read(&path)?.damaged, 1);

    // Recording goes on in a new segment, and the evidence stays as it is.
    Store::open(&path)?.append(&[largest(4)?])?;
    assert_eq!(fs::read_to_string(&segment)?, without_second);
    let view = read(&path)?;
    assert_eq!(view.records.last().map(|record| record.entry.at), Some(4));
    assert!(view.damaged >= 1);
    Ok(())
}

#[test]
fn links_and_readable_segments_are_refused() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    Store::open(&path)?.append(&[largest(1)?])?;
    let segment = only_segment(&path)?;
    fs::set_permissions(&segment, fs::Permissions::from_mode(0o644))?;
    assert!(read(&path).is_err() && Store::open(&path).is_err());
    let elsewhere = path.join("elsewhere");
    fs::rename(&segment, &elsewhere)?;
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::symlink(&elsewhere, &segment)?;
    assert!(read(&path).is_err() && Store::open(&path).is_err());
    Ok(())
}

#[test]
fn a_segment_removed_while_recording_fails_the_write_instead_of_losing_it() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    let mut store = Store::open(&path)?;
    store.append(&[largest(1)?])?;
    fs::remove_file(only_segment(&path)?)?;
    assert!(store.append(&[largest(2)?]).is_err());
    Store::open(&path)?.append(&[largest(2)?])?;
    assert_eq!(read(&path)?.records.len(), 1);
    Ok(())
}
