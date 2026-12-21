//! The tunnel record on disk: owner-only, append-only segments, a fixed
//! number of them, each line chained to the one before.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use super::record::{CHAIN_START, Entry, Record};
use crate::storage::{self, StorageError};

/// Directory of the record inside protected state.
pub const DIRECTORY_NAME: &str = "tunnel-log";
/// Largest segment before a new one starts.
pub(super) const MAX_SEGMENT_BYTES: u64 = 1024 * 1024;
/// Segments kept; the oldest is removed to make room for a new one.
pub(super) const MAX_SEGMENTS: usize = 32;
const SUFFIX: &str = ".jsonl";
const SEQUENCE_DIGITS: usize = 20;

fn io_error(error: StorageError) -> io::Error {
    match error {
        StorageError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::PermissionDenied, other.to_string()),
    }
}

/// Every segment by the sequence of its first record.
fn segments(directory: &Path) -> io::Result<BTreeMap<u64, PathBuf>> {
    let mut found = BTreeMap::new();
    for item in fs::read_dir(directory)? {
        let item = item?;
        let name = item.file_name();
        let first = name
            .to_str()
            .and_then(|name| name.strip_suffix(SUFFIX))
            .filter(|digits| digits.len() == SEQUENCE_DIGITS)
            .and_then(|digits| digits.parse::<u64>().ok());
        if let Some(first) = first {
            found.insert(first, item.path());
        }
    }
    Ok(found)
}

fn open_segment(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let file = options
        .custom_flags(storage::no_follow_flag().map_err(io_error)?)
        .open(path)?;
    storage::validate_owner_file_metadata(&file).map_err(io_error)?;
    Ok(file)
}

fn read_segment(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_segment(path, OpenOptions::new().read(true))?;
    let mut bytes = Vec::new();
    file.take(MAX_SEGMENT_BYTES + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_SEGMENT_BYTES) {
        Ok(bytes)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a segment exceeds its bound",
        ))
    }
}

/// The whole lines of a segment, and how many bytes they take. What follows
/// the last newline is a line whose write was cut short.
fn whole_lines(bytes: &[u8]) -> (impl Iterator<Item = &[u8]>, usize) {
    let length = bytes.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1);
    let whole = bytes.get(..length.saturating_sub(1)).unwrap_or(&[]);
    (
        whole.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()),
        length,
    )
}

struct Segment {
    path: PathBuf,
    file: File,
    length: u64,
}

/// The single writer's position in the record.
pub(super) struct Store {
    directory: PathBuf,
    current: Option<Segment>,
    sequence: u64,
    previous: [u8; 32],
}

impl Store {
    /// Opens the record and finds its end.
    ///
    /// A line cut short by a crash is removed. If the last segment holds a
    /// line that does not verify, it is left exactly as it is and a new chain
    /// starts in a new segment, so damage stays visible to a reader.
    pub(super) fn open(state_directory: &Path) -> io::Result<Self> {
        let state = storage::validate_directory(state_directory).map_err(io_error)?;
        let directory = storage::prepare_directory(&state.join(DIRECTORY_NAME)).map_err(io_error)?;
        let mut store = Self {
            directory,
            current: None,
            sequence: 1,
            previous: CHAIN_START,
        };
        let Some((first, path)) = segments(&store.directory)?.pop_last() else {
            return Ok(store);
        };
        store.sequence = first;
        let bytes = read_segment(&path)?;
        let (lines, length) = whole_lines(&bytes);
        let mut intact = true;
        for (index, line) in lines.enumerate() {
            store.sequence = store.sequence.saturating_add(1);
            let Some((record, hash)) = Record::decode(line) else {
                intact = false;
                continue;
            };
            intact &= (index == 0 || record.follows(store.previous)) && record.sequence + 1 == store.sequence;
            store.previous = hash;
        }
        if !intact {
            store.previous = CHAIN_START;
            return Ok(store);
        }
        let file = open_segment(&path, OpenOptions::new().append(true))?;
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        if u64::try_from(bytes.len()) != Ok(length) {
            file.set_len(length)?;
            file.sync_all()?;
        }
        store.current = Some(Segment { path, file, length });
        Ok(store)
    }

    /// Appends a batch and syncs it. On failure nothing of it is kept, and
    /// the store must be opened again.
    pub(super) fn append(&mut self, entries: &[Entry]) -> io::Result<()> {
        for chunk in entries.chunks(256) {
            self.append_chunk(chunk)?;
        }
        Ok(())
    }

    fn append_chunk(&mut self, entries: &[Entry]) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "a record could not be encoded");
        let (mut sequence, mut previous) = (self.sequence, self.previous);
        let mut bytes = Vec::new();
        for entry in entries {
            let (record, hash) = Record::new(sequence, previous, entry.clone()).ok_or_else(invalid)?;
            bytes.extend_from_slice(&record.encode().ok_or_else(invalid)?);
            sequence = sequence.saturating_add(1);
            previous = hash;
        }
        let added = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let segment = self.segment_for(added)?;
        if let Err(error) = segment.file.write_all(&bytes).and_then(|()| segment.file.sync_data()) {
            let _undone = segment.file.set_len(segment.length);
            self.current = None;
            return Err(error);
        }
        segment.length = segment.length.saturating_add(added);
        self.sequence = sequence;
        self.previous = previous;
        Ok(())
    }

    /// The segment the next `added` bytes go to, starting a new one when the
    /// current one is full.
    fn segment_for(&mut self, added: u64) -> io::Result<&mut Segment> {
        if let Some(segment) = &self.current {
            // A segment removed or replaced underneath would swallow writes.
            let (named, held) = (fs::symlink_metadata(&segment.path)?, segment.file.metadata()?);
            if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "the segment was replaced"));
            }
            if segment.length.saturating_add(added) > MAX_SEGMENT_BYTES {
                self.current = None;
            }
        }
        if self.current.is_none() {
            let mut kept = segments(&self.directory)?;
            while kept.len() >= MAX_SEGMENTS {
                if let Some((_, oldest)) = kept.pop_first() {
                    fs::remove_file(oldest)?;
                }
            }
            let path = self
                .directory
                .join(format!("{:0width$}{SUFFIX}", self.sequence, width = SEQUENCE_DIGITS));
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(storage::no_follow_flag().map_err(io_error)?)
                .open(&path)?;
            supgang_acl::clear_inherited_acl(&file)?;
            storage::validate_owner_file_metadata(&file).map_err(io_error)?;
            storage::sync_directory(&self.directory).map_err(io_error)?;
            self.current = Some(Segment { path, file, length: 0 });
        }
        self.current
            .as_mut()
            .ok_or_else(|| io::Error::other("no segment is open"))
    }
}

/// What a read of the record found.
#[derive(Debug, Default)]
pub struct View {
    /// Every record that verifies on its own, oldest first.
    pub records: Vec<Record>,
    /// Lines that do not verify, or do not follow the line before them.
    pub damaged: usize,
}

/// Reads the whole record, bounded by its segment budget. Safe while the
/// service writes: a line still being written is not read.
///
/// # Errors
///
/// Fails for an unsafe directory or segment and for I/O errors. A record that
/// does not exist yet is empty.
pub fn read(state_directory: &Path) -> io::Result<View> {
    let state = storage::validate_directory(state_directory).map_err(io_error)?;
    let directory = state.join(DIRECTORY_NAME);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(View::default()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let directory = storage::validate_directory(&directory).map_err(io_error)?;
    let mut view = View::default();
    // The oldest kept segment follows one that rotation removed.
    let mut expected: Option<(u64, [u8; 32])> = None;
    for path in segments(&directory)?.into_values() {
        let bytes = match read_segment(&path) {
            Ok(bytes) => bytes,
            // Rotated away since it was listed.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for line in whole_lines(&bytes).0 {
            let Some((record, hash)) = Record::decode(line) else {
                view.damaged += 1;
                expected = None;
                continue;
            };
            if expected.is_some_and(|(sequence, previous)| record.sequence != sequence || !record.follows(previous)) {
                view.damaged += 1;
            }
            expected = Some((record.sequence.saturating_add(1), hash));
            view.records.push(record);
        }
    }
    Ok(view)
}

#[cfg(test)]
mod tests;
