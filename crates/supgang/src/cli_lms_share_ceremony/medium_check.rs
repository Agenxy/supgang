//! Single-medium custody check for the unattended ceremony.
//!
//! A custody host proves, with only its own identity, that its medium holds the
//! share files the receipt describes and that each opens to a well-formed share
//! of the right root and member. The ceremony already proved every 2-of-3 subset
//! recombines before wrapping, and age's AEAD makes a share that decrypts
//! byte-identical to the one wrapped, so no second identity is needed here.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{MEDIA_LABELS, ROLES, media, share_file_name, unattended::RECEIPT_SCHEMA};
use crate::{
    age_scrypt,
    age_x25519::{Identity, Recipient},
    cli::render_error,
    cli_lms_escrow::disable_core_dumps,
    slip39,
    vault::MASTER_LEN,
};

/// Public output schema of a medium check.
pub const CHECK_SCHEMA: &str = "supgang.nc0-lms-share-medium-check/v1";
const MAX_RECEIPT: usize = 64 * 1024;

/// Arguments of `lms-share-check-medium`.
#[derive(Args, Clone, Debug)]
pub struct MediumCheckArgs {
    /// Directory of the medium to check.
    #[arg(long = "medium", value_name = "DIR")]
    pub medium: PathBuf,
    /// This custody host's age X25519 identity file (`age-keygen` output, mode 0600).
    #[arg(long = "age-identity", value_name = "FILE")]
    pub age_identity: PathBuf,
    /// The ceremony's canonical JSON receipt.
    #[arg(long = "receipt", value_name = "FILE")]
    pub receipt: PathBuf,
}

#[derive(Deserialize)]
struct ReceiptShare {
    role: String,
    file: String,
    sha256: String,
    slip39_identifier: u16,
    member_index: u8,
}

#[derive(Deserialize)]
struct ReceiptMedium {
    medium: String,
    recipient: String,
    shares: Vec<ReceiptShare>,
}

#[derive(Deserialize)]
struct ReceiptSharing {
    group_threshold: u8,
    member_threshold: u8,
    member_count: u8,
    extendable: bool,
    iteration_exponent: u8,
}

#[derive(Deserialize)]
struct ReceiptView {
    schema: String,
    status: String,
    wrapping: String,
    sharing: ReceiptSharing,
    media: Vec<ReceiptMedium>,
}

#[derive(Serialize)]
struct CheckedShare {
    role: &'static str,
    file: &'static str,
    sha256: String,
    slip39_identifier: u16,
    member_index: u8,
}

#[derive(Serialize)]
struct CheckOutput {
    schema: &'static str,
    status: &'static str,
    medium: &'static str,
    recipient: String,
    shares: Vec<CheckedShare>,
}

fn load_receipt(path: &Path) -> Result<ReceiptView, String> {
    let bytes = media::read_share_file(path, MAX_RECEIPT).map_err(|err| format!("receipt: {err}"))?;
    let receipt: ReceiptView = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{}: not an unattended ceremony receipt", path.display()))?;
    if receipt.schema != RECEIPT_SCHEMA || receipt.status != "ok" || receipt.wrapping != "age-v1-x25519" {
        return Err(format!(
            "{}: receipt schema must be {RECEIPT_SCHEMA} with status ok and age-v1-x25519 wrapping",
            path.display()
        ));
    }
    let sharing = &receipt.sharing;
    if (
        sharing.group_threshold,
        sharing.member_threshold,
        sharing.member_count,
        sharing.extendable,
        sharing.iteration_exponent,
    ) != (1, 2, 3, true, slip39::DEFAULT_ITERATION_EXPONENT)
    {
        return Err("receipt does not describe a one-group 2-of-3 SLIP-39 split".to_owned());
    }
    if receipt.media.len() != MEDIA_LABELS.len()
        || receipt
            .media
            .iter()
            .zip(MEDIA_LABELS)
            .any(|(medium, label)| medium.medium != label)
    {
        return Err("receipt must list media A, B and C in order".to_owned());
    }
    // One split per root: the identifier agrees across media and member indices are distinct.
    for (role_idx, role) in ROLES.iter().enumerate() {
        let entries: Vec<&ReceiptShare> = receipt
            .media
            .iter()
            .filter_map(|medium| medium.shares.get(role_idx))
            .collect();
        let consistent = entries.len() == 3
            && entries.iter().all(|entry| entry.role == role.as_str())
            && entries
                .windows(2)
                .all(|pair| pair.first().map(|e| e.slip39_identifier) == pair.get(1).map(|e| e.slip39_identifier));
        let mut members: Vec<u8> = entries.iter().map(|entry| entry.member_index).collect();
        members.sort_unstable();
        if !consistent || members != [0, 1, 2] {
            return Err(format!("receipt shares for role {} are inconsistent", role.as_str()));
        }
    }
    Ok(receipt)
}

fn check_share(dir: &Path, role_idx: usize, entry: &ReceiptShare, identity: &Identity) -> Result<CheckedShare, String> {
    let role = *ROLES.get(role_idx).ok_or("internal role error")?;
    let file = share_file_name(role);
    if entry.role != role.as_str() || entry.file != file {
        return Err(format!("receipt share {role_idx} is not {file}"));
    }
    let path = dir.join(file);
    let blob = Zeroizing::new(media::read_share_file(&path, age_scrypt::MAX_FILE)?);
    let sha256 = hex::encode(Sha256::digest(blob.as_slice()));
    if sha256 != entry.sha256 {
        return Err(format!(
            "{}: SHA-256 does not match the receipt (tampered file or another medium)",
            path.display()
        ));
    }
    let plain = identity
        .decrypt(&blob)
        .map_err(|problem| format!("{}: {problem}", path.display()))?;
    let text = Zeroizing::new(
        String::from_utf8(plain.to_vec()).map_err(|_| format!("{}: share is not UTF-8", path.display()))?,
    );
    drop(plain);
    let mnemonic = text
        .strip_suffix('\n')
        .filter(|body| !body.contains('\n'))
        .ok_or_else(|| format!("{}: share is not one mnemonic line", path.display()))?;
    let meta = slip39::share_metadata(mnemonic).map_err(|err| format!("{}: {err}", path.display()))?;
    drop(text);
    let expected = (
        entry.slip39_identifier,
        true,
        slip39::DEFAULT_ITERATION_EXPONENT,
        0,
        1,
        1,
        entry.member_index,
        2,
        MASTER_LEN,
    );
    let found = (
        meta.identifier,
        meta.extendable,
        meta.iteration_exponent,
        meta.group_index,
        meta.group_threshold,
        meta.group_count,
        meta.member_index,
        meta.member_threshold,
        meta.value_len,
    );
    if found != expected {
        return Err(format!(
            "{}: SLIP-39 share metadata does not match the receipt for role {}",
            path.display(),
            role.as_str()
        ));
    }
    Ok(CheckedShare {
        role: role.as_str(),
        file,
        sha256,
        slip39_identifier: meta.identifier,
        member_index: meta.member_index,
    })
}

/// Check one medium against the receipt with its own identity; returns public data only.
/// The receipt medium whose primary share is the one in this directory, by the
/// SHA-256 of the ciphertext. `None` when the file is missing, unreadable, or
/// matches no medium; the per-file checks then report the precise failure.
fn medium_of_directory(medium_dir: &Path, receipt: &ReceiptView) -> Option<usize> {
    let file = share_file_name(*ROLES.first()?);
    let blob = media::read_share_file(&medium_dir.join(file), age_scrypt::MAX_FILE).ok()?;
    let digest = hex::encode(Sha256::digest(&blob));
    receipt
        .media
        .iter()
        .position(|medium| medium.shares.first().is_some_and(|share| share.sha256 == digest))
}

fn check(medium_dir: &Path, identity_path: &Path, receipt_path: &Path) -> Result<CheckOutput, String> {
    let receipt = load_receipt(receipt_path)?;
    let identity = Identity::read_file(identity_path)?;
    let recipient = identity.recipient().map_err(str::to_owned)?;
    let position = receipt
        .media
        .iter()
        .position(|medium| {
            Recipient::parse(&medium.recipient).is_ok_and(|listed| listed.canonical_key() == recipient.canonical_key())
        })
        .ok_or("this identity is not a recipient in this receipt")?;
    let entry = receipt.media.get(position).ok_or("internal medium error")?;
    let label = *MEDIA_LABELS.get(position).ok_or("internal medium error")?;
    if let Some(found) = medium_of_directory(medium_dir, &receipt)
        && found != position
    {
        let assigned = MEDIA_LABELS.get(found).ok_or("internal medium error")?;
        return Err(format!(
            "this identity belongs to medium {label}, not the medium this receipt assigns to this directory \
             (medium {assigned})"
        ));
    }
    if entry.shares.len() != ROLES.len() {
        return Err(format!("receipt medium {label} must list exactly two shares"));
    }
    let mut shares = Vec::with_capacity(2);
    for (role_idx, share) in entry.shares.iter().enumerate() {
        let checked = check_share(medium_dir, role_idx, share, &identity)?;
        if usize::from(checked.member_index) != position {
            return Err(format!(
                "medium {label} holds member {}, not its own share",
                checked.member_index
            ));
        }
        shares.push(checked);
    }
    drop(identity);
    Ok(CheckOutput {
        schema: CHECK_SCHEMA,
        status: "ok",
        medium: label,
        recipient: recipient.as_str().to_owned(),
        shares,
    })
}

fn render(result: &CheckOutput, medium_dir: &Path, json: bool, output: &mut dyn Write) -> Result<(), String> {
    if json {
        serde_json::to_writer(&mut *output, result).map_err(|_| "could not write JSON result")?;
        writeln!(output).map_err(|_| "could not finish JSON result")?;
        return Ok(());
    }
    writeln!(
        output,
        "Medium {} ({}) opens with recipient {} and matches the receipt.",
        result.medium,
        medium_dir.display(),
        result.recipient
    )
    .map_err(|_| "could not write result")?;
    for share in &result.shares {
        writeln!(
            output,
            "Share {} SHA-256: {}  {} (SLIP-39 identifier {}, member index {})",
            share.role, share.sha256, share.file, share.slip39_identifier, share.member_index
        )
        .map_err(|_| "could not write result")?;
    }
    Ok(())
}

pub(super) fn run_check(
    medium_dir: &Path,
    identity_path: &Path,
    receipt_path: &Path,
    json: bool,
    output: &mut dyn Write,
) -> Result<(), String> {
    let result = check(medium_dir, identity_path, receipt_path)?;
    render(&result, medium_dir, json, output)
}

/// Command entry: no terminal is needed because nothing is prompted.
pub fn run(args: &MediumCheckArgs, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result =
        disable_core_dumps().and_then(|()| run_check(&args.medium, &args.age_identity, &args.receipt, json, output));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => render_error(json, &problem, output, error),
    }
}
