//! The held relay-grant list in protected state.
//!
//! The list is one canonical signed file, authenticated by its root signature
//! rather than by its location. It is deliberately not an authoritative
//! journal event, so a downgraded binary still opens its state.

use std::{fs, path::Path};

use ed25519_dalek::VerifyingKey;

use super::{
    MAX_SIGNED_RELAY_GRANTS_BYTES, MergeOutcome, SignedRelayGrants, decode_signed_relay_grants,
    encode_signed_relay_grants, merge_decision,
};
use crate::{artifact, storage};

/// File name of the held signed relay-grant list.
pub const FILE_NAME: &str = "relay-grants.cbor";

/// Loads and verifies the held list; `None` when no list has been received.
///
/// # Errors
///
/// Rejects an unsafe directory or file, and a list that is malformed, from
/// another hive, or not signed by `root_key`.
pub fn load(directory: &Path, root_key: &VerifyingKey) -> Result<Option<SignedRelayGrants>, String> {
    let directory = storage::validate_directory(directory).map_err(|_| "relay grant state directory is unsafe")?;
    let path = directory.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("relay grant metadata could not be read".to_owned()),
        Ok(_) => {}
    }
    let bytes = artifact::read(&path, MAX_SIGNED_RELAY_GRANTS_BYTES)
        .map_err(|_| "relay grants are not a bounded owner-only file")?;
    let signed = decode_signed_relay_grants(&bytes).map_err(|error| format!("held relay grants: {error}"))?;
    signed
        .verify(root_key)
        .map_err(|error| format!("held relay grants: {error}"))?;
    Ok(Some(signed))
}

/// Atomically replaces the held list with a newer verified list.
///
/// # Errors
///
/// Rejects an unverified list, one that does not replace the currently held
/// list, and filesystem failures.
pub fn save(directory: &Path, root_key: &VerifyingKey, signed: &SignedRelayGrants) -> Result<(), String> {
    let directory = storage::validate_directory(directory).map_err(|_| "relay grant state directory is unsafe")?;
    let held = load(&directory, root_key).unwrap_or(None);
    match merge_decision(held.as_ref(), signed, root_key).map_err(|error| error.to_string())? {
        MergeOutcome::Replace => {}
        MergeOutcome::Unchanged => return Ok(()),
        MergeOutcome::Stale => return Err("relay grant list is older than the held list".to_owned()),
    }
    let bytes = encode_signed_relay_grants(signed).map_err(|error| error.to_string())?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| "relay grant replacement allocation failed")?;
    let temporary = directory.join(format!(".relay-grants-{}.tmp", hex::encode(random)));
    artifact::write_new(&temporary, &bytes, MAX_SIGNED_RELAY_GRANTS_BYTES)
        .map_err(|_| "relay grant replacement write failed")?;
    let result = (|| {
        fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|_| "relay grant commit failed")?;
        storage::sync_directory(&directory).map_err(|_| "relay grant directory sync failed")?;
        Ok(())
    })();
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}
