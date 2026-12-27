//! Ancestor-chain validation for protected per-user storage.

use std::{
    env, fs,
    fs::{DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use super::StorageError;

pub(super) fn normalized_absolute(path: &Path) -> Result<PathBuf, StorageError> {
    let source = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in source.components() {
        match component {
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(StorageError::UnsafeAncestor);
                }
            }
            Component::Normal(value) => normalized.push(value),
            Component::Prefix(_) => return Err(StorageError::UnsafeAncestor),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(StorageError::UnsafeAncestor);
    }
    Ok(normalized)
}

pub(super) fn nearest_existing_ancestor(path: &Path) -> Result<PathBuf, StorageError> {
    let mut candidate = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !candidate.pop() {
                    return Err(StorageError::UnsafeAncestor);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn validate_ancestor_chain(path: &Path, final_must_be_owner: bool) -> Result<(), StorageError> {
    let current_uid = rustix::process::getuid().as_raw();
    let mut current = PathBuf::from("/");
    super::validate_ancestor_acl(&File::open(&current)?)?;
    let components = path.components().filter_map(|component| match component {
        Component::Normal(value) => Some(value),
        _ => None,
    });
    let component_count = components.clone().count();
    for (index, component) in components.enumerate() {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            if metadata.uid() == 0 && index + 1 < component_count {
                continue;
            }
            return Err(StorageError::UnsafeAncestor);
        }
        if !metadata.file_type().is_dir() {
            return Err(StorageError::UnsafeAncestor);
        }
        let owner = metadata.uid();
        validate_ancestor_access(&current, &File::open(&current)?, Access::of(&metadata), current_uid)?;
        if final_must_be_owner && index + 1 == component_count && owner != current_uid {
            return Err(StorageError::WrongOwner);
        }
    }
    let resolved = fs::canonicalize(path)?;
    validate_resolved_chain(&resolved, final_must_be_owner, current_uid)
}

fn validate_resolved_chain(path: &Path, final_must_be_owner: bool, current_uid: u32) -> Result<(), StorageError> {
    let mut current = PathBuf::from("/");
    super::validate_ancestor_acl(&File::open(&current)?)?;
    let components = path.components().filter_map(|component| match component {
        Component::Normal(value) => Some(value),
        _ => None,
    });
    let component_count = components.clone().count();
    for (index, component) in components.enumerate() {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(StorageError::UnsafeAncestor);
        }
        let owner = metadata.uid();
        validate_ancestor_access(&current, &File::open(&current)?, Access::of(&metadata), current_uid)?;
        if final_must_be_owner && index + 1 == component_count && owner != current_uid {
            return Err(StorageError::WrongOwner);
        }
    }
    Ok(())
}

pub(super) fn create_private_directories(existing: &Path, target: &Path) -> Result<(), StorageError> {
    let suffix = target
        .strip_prefix(existing)
        .map_err(|_| StorageError::UnsafeAncestor)?;
    let mut current = existing.to_path_buf();
    for component in suffix.components() {
        let Component::Normal(segment) = component else {
            return Err(StorageError::UnsafeAncestor);
        };
        current.push(segment);
        DirBuilder::new().mode(0o700).create(&current)?;
        fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
        let directory = File::open(&current)?;
        supgang_acl::clear_inherited_acl(&directory)?;
    }
    Ok(())
}

/// Creates a `0o700` temporary directory for tests so storage ancestor checks
/// do not fail on Linux systems whose default `umask` is `0002`.
#[cfg(test)]
pub fn test_tempdir() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
}

/// Who owns a file or directory, and its permission bits.
#[derive(Clone, Copy)]
pub struct Access {
    owner: u32,
    group: u32,
    mode: u32,
}

impl Access {
    pub fn of(metadata: &fs::Metadata) -> Self {
        Self {
            owner: metadata.uid(),
            group: metadata.gid(),
            mode: metadata.mode(),
        }
    }

    /// Whether an account other than the owner can write, by these bits.
    /// Group write counts, unless the group is the current account's own and
    /// nobody else is in it.
    pub fn lets_others_write(self) -> bool {
        let current_uid = rustix::process::getuid().as_raw();
        self.mode & 0o002 != 0
            || (self.mode & 0o020 != 0
                && !(self.owner == current_uid && super::private_group::is_private(self.group, current_uid)))
    }
}

fn validate_ancestor_access(path: &Path, file: &File, access: Access, current_uid: u32) -> Result<(), StorageError> {
    if access.owner != 0 && access.owner != current_uid {
        return Err(StorageError::UnsafeAncestor);
    }
    if access.lets_others_write() {
        return Err(StorageError::WritableDirectory(writable_directory(
            path,
            access.owner == current_uid,
        )));
    }
    // Root ownership does not override ACL grants to another account.
    name_acl(path, access.owner == current_uid, super::validate_ancestor_acl(file))
}

/// Replaces a refused access control list with one that names the folder.
pub(super) fn name_acl(path: &Path, own: bool, checked: Result<(), StorageError>) -> Result<(), StorageError> {
    checked.map_err(|error| match error {
        StorageError::InsecureAcl => StorageError::WritableDirectory(listed_directory(path, own)),
        other => other,
    })
}

fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// Names the folder whose access control list lets others in, and the way out.
fn listed_directory(path: &Path, own: bool) -> String {
    let remove = if cfg!(target_os = "macos") {
        "chmod -N"
    } else {
        "setfacl -b"
    };
    let sudo = if own { "" } else { "sudo " };
    format!(
        "the folder {} has an access control list that can let other accounts in; if nothing needs it, run: {sudo}{remove} {}",
        path.display(),
        quoted(path)
    )
}

/// Names the folder that others can write to, and the way out.
fn writable_directory(path: &Path, own: bool) -> String {
    let name = path.display();
    if own {
        format!(
            "other accounts on this computer can write to the folder {name}, so they could replace Supgang's files; run: chmod go-w {}",
            quoted(path)
        )
    } else {
        format!(
            "other accounts can write to the folder {name}, so Supgang keeps nothing below it; use a folder in your home directory"
        )
    }
}

#[cfg(test)]
mod umask_tests {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    };

    use super::{
        Access, StorageError, create_private_directories, name_acl, test_tempdir, validate_ancestor_chain,
        writable_directory,
    };
    use crate::storage::initialize;

    #[test]
    fn write_access_for_a_shared_group_or_for_everyone_is_never_accepted() {
        let owner = rustix::process::getuid().as_raw();
        let lets = |group, mode| Access { owner, group, mode }.lets_others_write();
        // Group 0 is nobody's own group here; the tests do not run as root.
        for mode in [0o775, 0o770, 0o757, 0o777, 0o1777] {
            assert!(lets(0, mode), "{mode:o}");
        }
        for mode in [0o700, 0o755, 0o750] {
            assert!(!lets(0, mode), "{mode:o}");
        }
        let own = writable_directory(std::path::Path::new("/home/a'b/.config"), true);
        assert!(own.ends_with("run: chmod go-w '/home/a'\\''b/.config'"), "{own}");
        let system = writable_directory(std::path::Path::new("/tmp"), false);
        assert!(!system.contains("chmod"), "not the owner's to change: {system}");
        let listed = name_acl(std::path::Path::new("/home"), false, Err(StorageError::InsecureAcl));
        assert!(
            matches!(listed, Err(StorageError::WritableDirectory(text)) if text.contains("run: sudo ") && text.ends_with(" '/home'"))
        );
    }

    #[test]
    fn private_directories_and_test_tempdir_are_created_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = test_tempdir()?;
        assert_eq!(fs::symlink_metadata(temporary.path())?.mode() & 0o777, 0o700);
        let nested = temporary.path().join("first").join("second").join("state");
        create_private_directories(temporary.path(), &nested)?;
        for relative in ["first", "first/second", "first/second/state"] {
            let path = temporary.path().join(relative);
            assert_eq!(
                fs::symlink_metadata(&path)?.mode() & 0o777,
                0o700,
                "newly created directory {relative} must be 0o700 regardless of umask"
            );
        }
        validate_ancestor_chain(&nested, true)?;
        Ok(())
    }

    #[test]
    fn state_creation_rejects_cross_user_writable_or_symlinked_ancestors() -> Result<(), Box<dyn std::error::Error>> {
        let parent = crate::storage::test_tempdir()?;
        let shared = parent.path().join("shared");
        fs::create_dir(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))?;
        let refused = initialize(shared.join("state"))
            .err()
            .ok_or("a shared parent was accepted")?;
        assert!(matches!(refused, StorageError::WritableDirectory(_)));
        // The owner needs the folder and the command, not only a refusal.
        let command = format!("run: chmod go-w '{}'", shared.display());
        assert!(refused.to_string().ends_with(&command), "{refused}");
        // `supgang init` and `status` show these two, not the storage error.
        let state = crate::state::StateError::from(refused);
        assert!(state.to_string().ends_with(&command), "{state}");

        let target = parent.path().join("target");
        fs::create_dir(&target)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
        let alias = parent.path().join("alias");
        symlink(&target, &alias)?;
        assert!(matches!(
            initialize(alias.join("state")),
            Err(StorageError::UnsafeAncestor)
        ));
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::{Access, validate_ancestor_access, validate_ancestor_chain, validate_resolved_chain};
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    #[test]
    fn both_ancestor_walks_reject_acl_grants_and_accept_deny_only() -> Result<(), Box<dyn std::error::Error>> {
        let temporary = crate::storage::test_tempdir()?;
        let path = fs::canonicalize(temporary.path())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let uid = rustix::process::getuid().as_raw();
        for entry in ["everyone allow add_file,delete_child", "everyone deny delete"] {
            assert!(
                Command::new("/bin/chmod")
                    .args(["+a", entry])
                    .arg(&path)
                    .status()?
                    .success()
            );
            let allowed = entry.contains("deny");
            // Exercise both ownership branches with a real ACL descriptor.
            // Simulating UID 0 here avoids modifying any system-owned directory.
            for owner in [0, uid] {
                let access = Access {
                    owner,
                    group: 0,
                    mode: 0o755,
                };
                assert_eq!(
                    validate_ancestor_access(&path, &fs::File::open(&path)?, access, uid).is_ok(),
                    allowed
                );
            }
            assert_eq!(validate_ancestor_chain(&path, true).is_ok(), allowed);
            assert_eq!(validate_resolved_chain(&path, true, uid).is_ok(), allowed);
            assert!(Command::new("/bin/chmod").arg("-N").arg(&path).status()?.success());
        }
        // Exercise real, root-owned platform ancestors without privilege or mutation.
        validate_ancestor_chain(std::path::Path::new("/private/var"), false)?;
        Ok(())
    }
}
