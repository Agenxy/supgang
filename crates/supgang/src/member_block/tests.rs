use std::os::unix::fs::PermissionsExt as _;

use super::{BlockedMembers, FILE_NAME, MAX_BLOCKED, load, save};
use crate::{ids::NodeId, settings::LostLimits};

type Error = Box<dyn std::error::Error>;

fn node(index: usize) -> NodeId {
    let mut bytes = [0_u8; 32];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    NodeId::from_bytes(bytes)
}

fn state() -> Result<(tempfile::TempDir, std::path::PathBuf), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    Ok((temporary, path))
}

#[test]
fn an_absent_list_blocks_no_one_and_a_saved_one_round_trips_owner_only() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    assert_eq!(load(&path)?, BlockedMembers::default());
    let mut blocked = BlockedMembers::default();
    assert!(blocked.block(node(1), 10)?);
    assert!(!blocked.block(node(1), 99)?);
    save(&path, &blocked, LostLimits::Refuse)?;
    let read = load(&path)?;
    assert!(read.contains(&node(1)) && !read.contains(&node(2)));
    assert_eq!(
        read.entries().first().map(|entry| entry.blocked_at),
        Some(10),
        "blocking again moved the time"
    );
    let mode = std::fs::metadata(path.join(FILE_NAME))?.permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(blocked.unblock(&node(1)) && !blocked.unblock(&node(1)));
    save(&path, &blocked, LostLimits::Refuse)?;
    assert_eq!(load(&path)?, BlockedMembers::default());
    Ok(())
}

#[test]
fn the_list_is_bounded_and_its_largest_encoding_fits_the_file_bound() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    let mut blocked = BlockedMembers::default();
    for index in 0..MAX_BLOCKED {
        blocked.block(node(index), u64::MAX)?;
    }
    save(&path, &blocked, LostLimits::Refuse)?;
    assert_eq!(load(&path)?.entries().len(), MAX_BLOCKED);
    assert!(blocked.block(node(MAX_BLOCKED), 1).is_err());
    Ok(())
}

#[test]
fn an_unusable_list_fails_closed_says_so_and_is_never_overwritten() -> Result<(), Error> {
    let (_temporary, path) = state()?;
    let file = path.join(FILE_NAME);
    let twice = format!(
        r#"{{"version":1,"blocked":[{{"node_id":"{0}","blocked_at":1}},{{"node_id":"{0}","blocked_at":2}}]}}"#,
        node(1)
    );
    for content in [
        "",
        "{",
        "[]",
        r#"{"version":2,"blocked":[]}"#,
        r#"{"version":1,"blocked":[],"extra":true}"#,
        r#"{"version":1,"blocked":[{"node_id":"zz","blocked_at":1}]}"#,
        &twice,
        &" ".repeat(super::MAX_BYTES + 1),
    ] {
        std::fs::write(&file, content)?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        let Err(message) = load(&path) else {
            return Err(format!("accepted {content:.40}").into());
        };
        assert!(
            message.contains(FILE_NAME) && message.contains("admits no one"),
            "{message}"
        );
        assert!(save(&path, &BlockedMembers::default(), LostLimits::Refuse).is_err());
        assert_eq!(std::fs::read_to_string(&file)?, content);
    }
    std::fs::write(&file, r#"{"version":1,"blocked":[]}"#)?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
    assert!(load(&path).is_err(), "a list others can read was trusted");
    std::fs::remove_file(&file)?;
    std::os::unix::fs::symlink(path.join("elsewhere"), &file)?;
    assert!(load(&path).is_err(), "a symlink was read as an absent list");
    Ok(())
}
