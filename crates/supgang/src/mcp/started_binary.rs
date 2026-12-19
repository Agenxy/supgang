//! Notices when the executable an MCP server started from has since been replaced.
//!
//! An MCP client keeps one `supgang mcp` process for its whole session, so an
//! upgrade leaves it running the old code with the old tool schemas. Rather
//! than answer with output that a newer service shapes differently, the server
//! says it is stale and asks to be reconnected.

use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub(super) const STALE_MESSAGE: &str = "This Supgang MCP server is older than the installed supgang: the binary was \
     replaced after the server started. Reconnect the supgang MCP server to load the installed version.";

#[derive(Debug, PartialEq, Eq)]
struct Identity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
    modified: Option<SystemTime>,
}

fn identity_of(path: &Path) -> Option<Identity> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;
    let metadata = fs::metadata(path).ok()?;
    Some(Identity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        length: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

/// The executable as it was when this server started.
#[derive(Debug)]
pub(super) struct StartedBinary {
    started: Option<(PathBuf, Identity)>,
}

impl StartedBinary {
    /// Records the running executable; an unreadable one is never reported stale.
    pub(super) fn current() -> Self {
        std::env::current_exe().map_or(Self { started: None }, Self::at)
    }

    pub(super) fn at(path: PathBuf) -> Self {
        let started = identity_of(&path).map(|identity| (path, identity));
        Self { started }
    }

    /// True once a different file stands at the path the server started from.
    /// A missing file is not a replacement: an install may be mid-rename.
    pub(super) fn replaced(&self) -> bool {
        self.started
            .as_ref()
            .is_some_and(|(path, identity)| identity_of(path).is_some_and(|now| now != *identity))
    }
}
