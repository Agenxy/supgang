//! A server whose executable was replaced after it started says it is stale.

use std::{error::Error, fs};

use crate::mcp::started_binary::StartedBinary;

#[test]
fn an_untouched_binary_is_current_and_a_renamed_over_one_is_stale() -> Result<(), Box<dyn Error>> {
    let directory = crate::storage::test_tempdir()?;
    let installed = directory.path().join("supgang");
    fs::write(&installed, b"old release")?;
    let started = StartedBinary::at(installed.clone());
    assert!(!started.replaced(), "an unchanged binary is not stale");

    // `make install` and a manual roll-out both write beside it and rename over it.
    let staged = directory.path().join("supgang.new");
    fs::write(&staged, b"new release")?;
    fs::rename(&staged, &installed)?;
    assert!(started.replaced(), "a binary renamed over the started one is stale");
    Ok(())
}

#[test]
fn a_missing_binary_is_not_reported_stale() -> Result<(), Box<dyn Error>> {
    let directory = crate::storage::test_tempdir()?;
    let installed = directory.path().join("supgang");
    fs::write(&installed, b"release")?;
    let started = StartedBinary::at(installed.clone());
    fs::remove_file(&installed)?;
    assert!(
        !started.replaced(),
        "an install between unlink and rename is not a replacement"
    );
    Ok(())
}
