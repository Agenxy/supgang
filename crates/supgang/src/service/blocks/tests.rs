use std::os::unix::fs::PermissionsExt as _;

use super::{BlockError, Blocks};
use crate::{ids::NodeId, member_block, settings::LostLimits, tunnel_log::TunnelLog};

type Error = Box<dyn std::error::Error>;

#[test]
fn a_block_applies_before_it_is_saved_and_an_unblock_only_after() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    let (one, two) = (NodeId::from_bytes([1; 32]), NodeId::from_bytes([2; 32]));
    let blocks = Blocks::load(&path, TunnelLog::default())?;
    let writable = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));

    // A directory that takes no new file fails every save.
    writable(0o500)?;
    for _ in 0..2 {
        assert!(matches!(
            blocks.block(&path, one, 1, LostLimits::Refuse),
            Err(BlockError::NotSaved(_))
        ));
        assert!(blocks.contains(&one));
    }
    writable(0o700)?;
    assert!(!member_block::load(&path)?.contains(&one));
    // Saving any block saves the earlier one too.
    assert!(matches!(blocks.block(&path, two, 2, LostLimits::Refuse), Ok(true)));
    assert!(member_block::load(&path)?.contains(&one));
    assert!(matches!(blocks.block(&path, one, 3, LostLimits::Refuse), Ok(false)));

    writable(0o500)?;
    assert!(blocks.unblock(&path, &one, LostLimits::Refuse).is_err());
    assert!(blocks.contains(&one), "a failed save lifted the block");
    writable(0o700)?;
    assert!(
        matches!(blocks.block(&path, one, 4, LostLimits::Refuse), Ok(true)),
        "the list was not saved again"
    );
    assert!(blocks.unblock(&path, &one, LostLimits::Refuse)?);
    assert!(!blocks.contains(&one) && !member_block::load(&path)?.contains(&one));
    Ok(())
}
