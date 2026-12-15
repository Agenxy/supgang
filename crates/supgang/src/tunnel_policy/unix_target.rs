//! Owner-chosen Unix socket targets and the checks made before each connect.
//!
//! A Unix socket is the recommended target when the local server authorizes
//! by the caller-identity preamble: on loopback TCP any local process can
//! connect and forge one, while this socket admits only processes the file
//! permissions allow and Supgang connects only to a server running as its
//! own user.

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

use serde::{Deserialize, Serialize};

/// The longest accepted socket path in bytes. macOS limits `sun_path` to 104
/// bytes including its terminator; this leaves margin and bounds the policy.
pub const MAX_PATH_BYTES: usize = 100;
const WORLD_WRITABLE: u32 = 0o002;

/// A validated absolute path naming a Unix stream socket.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct UnixTarget(String);

impl TryFrom<String> for UnixTarget {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<UnixTarget> for String {
    fn from(target: UnixTarget) -> Self {
        target.0
    }
}

impl UnixTarget {
    /// Validates the path's form without touching the filesystem.
    ///
    /// # Errors
    ///
    /// Rejects a relative, overlong or non-normal path, and control characters.
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let Some(relative) = value.strip_prefix('/') else {
            return Err("a Unix socket target must be an absolute path");
        };
        if value.len() > MAX_PATH_BYTES {
            return Err("a Unix socket target path is at most 100 bytes");
        }
        if value.chars().any(char::is_control)
            || relative
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
        {
            return Err("a Unix socket target must be a normal path without control characters");
        }
        Ok(Self(value))
    }

    /// The path text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Checks the target before an owner's exposure is saved. The socket may
    /// not exist yet, since its server can start later; when it does, it
    /// must already meet the checks made before every connect.
    ///
    /// # Errors
    ///
    /// Rejects a missing or world-writable parent directory, and an existing
    /// path that is not a socket owned by this user, or is world-writable.
    pub fn check_configurable(&self) -> Result<(), &'static str> {
        check_parent(self.path())?;
        match fs::symlink_metadata(self.path()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("the Unix socket target could not be inspected"),
            Ok(metadata) => check_socket(&metadata),
        }
    }

    /// Connects after checking the path again, then refuses a server that
    /// runs as another user, whatever happened to the path in between.
    ///
    /// # Errors
    ///
    /// Returns an error for any failed check or connect.
    pub async fn connect(&self) -> io::Result<tokio::net::UnixStream> {
        let refused = |message: &'static str| io::Error::new(io::ErrorKind::PermissionDenied, message);
        check_parent(self.path()).map_err(refused)?;
        let metadata = tokio::fs::symlink_metadata(self.path()).await?;
        check_socket(&metadata).map_err(refused)?;
        let stream = tokio::net::UnixStream::connect(self.path()).await?;
        crate::control::validate_server(&stream)
            .map_err(|_| refused("the Unix socket target's server runs as another user"))?;
        Ok(stream)
    }
}

fn check_parent(path: &Path) -> Result<(), &'static str> {
    let parent = path.parent().ok_or("a Unix socket target needs a parent directory")?;
    let metadata = fs::metadata(parent).map_err(|_| "the Unix socket target's parent directory does not exist")?;
    if !metadata.is_dir() || metadata.mode() & WORLD_WRITABLE != 0 {
        return Err("the Unix socket target's parent must be a directory other users cannot write");
    }
    Ok(())
}

fn check_socket(metadata: &fs::Metadata) -> Result<(), &'static str> {
    if !metadata.file_type().is_socket() {
        return Err("the Unix socket target exists but is not a socket");
    }
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err("the Unix socket target must be owned by the user Supgang runs as");
    }
    if metadata.mode() & WORLD_WRITABLE != 0 {
        return Err("the Unix socket target must not be world-writable");
    }
    Ok(())
}
