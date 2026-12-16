//! Unattended NC0 share ceremony: each SLIP-39 share is wrapped to an age X25519
//! recipient, so no passphrase exists anywhere and no terminal is needed.
//!
//! Every secret stays in zeroizing process memory. Before anything is wrapped,
//! every 2-of-3 subset is recombined, compared with the master, and rebuilt into
//! the public key. Only ciphertext and public receipts are written.

use std::{
    fmt::Write as _,
    fs,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    MEDIA_LABELS, MediaBlobs, ROLES, RootReceipt, VERIFY_PAIRS, build_root_receipt, check_offline_guard, media,
    share_file_name,
};
use crate::{
    age_scrypt,
    age_x25519::{self, Recipient},
    cli::render_error,
    cli_lms_escrow::disable_core_dumps,
    slip39,
    vault::{self, LmsPublic, MASTER_LEN, RootRole},
};

/// Public receipt schema for an unattended ceremony.
pub const RECEIPT_SCHEMA: &str = "supgang.nc0-lms-share-ceremony-unattended/v1";
const MAX_RECEIPT: usize = 64 * 1024;

/// Command-line inputs, all public.
pub struct Inputs<'a> {
    pub media: [&'a Path; 3],
    pub recipients: [Option<&'a str>; 3],
    pub receipt: Option<&'a Path>,
    pub i_confirm_offline: bool,
}

#[derive(Serialize)]
struct BinaryInfo {
    version: &'static str,
    version_display: &'static str,
    source_commit: &'static str,
}

#[derive(Serialize)]
struct KdfInfo {
    spec: &'static str,
    algorithm: &'static str,
    salt: &'static str,
    info_template: &'static str,
    okm_bytes: usize,
    master_bytes: usize,
}

#[derive(Serialize)]
struct SharingInfo {
    scheme: &'static str,
    group_threshold: u8,
    member_threshold: u8,
    member_count: u8,
    extendable: bool,
    iteration_exponent: u8,
    passphrase: &'static str,
}

#[derive(Serialize)]
struct ShareEntry {
    role: &'static str,
    root: &'static str,
    file: &'static str,
    sha256: String,
    slip39_identifier: u16,
    member_index: u8,
}

#[derive(Serialize)]
struct MediumReceipt {
    medium: &'static str,
    directory: String,
    recipient: String,
    shares: Vec<ShareEntry>,
}

#[derive(Serialize)]
struct Receipt {
    schema: &'static str,
    status: &'static str,
    binary: BinaryInfo,
    kdf: KdfInfo,
    sharing: SharingInfo,
    wrapping: &'static str,
    roots: Vec<RootReceipt>,
    media: Vec<MediumReceipt>,
}

/// Public keys, the six ciphertexts, and each share's public SLIP-39 metadata,
/// both indexed `[medium][role]`.
pub(super) struct Generated {
    pub(super) roots: [LmsPublic; 2],
    pub(super) blobs: MediaBlobs,
    pub(super) metadata: [[slip39::ShareMetadata; 2]; 3],
}

pub(super) fn parse_recipients(texts: [Option<&str>; 3]) -> Result<[Recipient; 3], String> {
    let mut parsed: Vec<Recipient> = Vec::with_capacity(3);
    for (text, label) in texts.into_iter().zip(MEDIA_LABELS) {
        let flag = label.to_ascii_lowercase();
        let text = text.ok_or_else(|| format!("--unattended requires --recipient-{flag} AGE_RECIPIENT"))?;
        let recipient = Recipient::parse(text).map_err(|cause| format!("--recipient-{flag}: {cause}"))?;
        if parsed
            .iter()
            .any(|earlier| earlier.canonical_key() == recipient.canonical_key())
        {
            return Err(format!(
                "--recipient-{flag} repeats another medium's recipient; each medium needs its own custody key"
            ));
        }
        parsed.push(recipient);
    }
    parsed
        .try_into()
        .map_err(|_| "internal recipient count error".to_owned())
}

fn absent(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!("{}: already exists", path.display())),
        Err(problem) if problem.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(format!("{}: cannot inspect destination", path.display())),
    }
}

/// Validate the receipt destination and return the JSON and text paths.
///
/// The receipt names every recipient, so it must not land on any medium.
pub(super) fn receipt_paths(
    receipt: &Path,
    media_dirs: &[PathBuf; 3],
    require_distinct_devices: bool,
) -> Result<(PathBuf, PathBuf), String> {
    if receipt.extension().and_then(|value| value.to_str()) != Some("json") {
        return Err(
            "--receipt must name a new FILE.json; the text receipt is written beside it as FILE.txt".to_owned(),
        );
    }
    let text = receipt.with_extension("txt");
    absent(receipt)?;
    absent(&text)?;
    let parent = match receipt.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent_meta =
        fs::metadata(parent).map_err(|_| format!("{}: receipt directory unavailable", parent.display()))?;
    if !parent_meta.is_dir() {
        return Err(format!("{}: receipt directory is not a directory", parent.display()));
    }
    let parent_canonical =
        fs::canonicalize(parent).map_err(|_| format!("{}: cannot canonicalize", parent.display()))?;
    for (dir, label) in media_dirs.iter().zip(MEDIA_LABELS) {
        let canonical = fs::canonicalize(dir).map_err(|_| format!("medium {label}: cannot canonicalize"))?;
        if parent_canonical.starts_with(&canonical) {
            return Err(format!(
                "--receipt is inside medium {label}; the receipt lists every recipient and must stay off the media"
            ));
        }
        let medium_dev = fs::metadata(dir)
            .map_err(|_| format!("medium {label}: directory unavailable"))?
            .dev();
        if require_distinct_devices && medium_dev == parent_meta.dev() {
            return Err(format!(
                "--receipt is on medium {label}'s storage device; write it to a separate disk"
            ));
        }
    }
    Ok((receipt.to_path_buf(), text))
}

fn draw_master() -> Result<Zeroizing<[u8; MASTER_LEN]>, String> {
    let mut master = Zeroizing::new([0_u8; MASTER_LEN]);
    getrandom::fill(master.as_mut()).map_err(|_| "could not obtain operating-system randomness")?;
    Ok(master)
}

fn self_check<D>(
    masters: &[Zeroizing<[u8; MASTER_LEN]>; 2],
    shares: &[[Zeroizing<String>; 3]; 2],
    roots: &[LmsPublic; 2],
    derive: &mut D,
    error: &mut dyn Write,
) -> Result<(), String>
where
    D: FnMut(&[u8], RootRole, &str, &mut dyn Write) -> Result<LmsPublic, String>,
{
    for (((role, master), role_shares), expected) in ROLES.iter().zip(masters).zip(shares).zip(roots) {
        let name = role.as_str();
        for share in role_shares {
            if slip39::combine_mnemonics(&[share.as_str()], b"").is_ok() {
                return Err(format!(
                    "self-check ({name}): a single share recombined below threshold"
                ));
            }
        }
        for (left, right, pair) in VERIFY_PAIRS {
            let left = role_shares.get(left).ok_or("missing share")?;
            let right = role_shares.get(right).ok_or("missing share")?;
            let recovered = slip39::combine_mnemonics(&[left.as_str(), right.as_str()], b"")
                .map_err(|err| format!("self-check ({name}) {pair}: {err}"))?;
            if recovered.len() != MASTER_LEN || recovered.as_slice() != master.as_slice() {
                return Err(format!("self-check ({name}) {pair}: recombined master differs"));
            }
            let rebuilt = derive(recovered.as_slice(), *role, pair, error)?;
            drop(recovered);
            if rebuilt != *expected {
                return Err(format!(
                    "self-check ({name}) {pair}: rebuilt public key does not match the generated root"
                ));
            }
        }
    }
    Ok(())
}

/// Draw both masters, derive both roots, split, self-check, wipe, and wrap.
///
/// Medium `i` receives only share `i` of each root, wrapped to recipient `i`.
pub(super) fn generate<D, E>(
    recipients: &[Recipient; 3],
    mut derive: D,
    mut encrypt: E,
    error: &mut dyn Write,
) -> Result<Generated, String>
where
    D: FnMut(&[u8], RootRole, &str, &mut dyn Write) -> Result<LmsPublic, String>,
    E: FnMut(&[u8], &Recipient) -> Result<Zeroizing<Vec<u8>>, &'static str>,
{
    let masters = [draw_master()?, draw_master()?];
    let started = Instant::now();
    let mut roots = Vec::with_capacity(2);
    let mut shares = Vec::with_capacity(2);
    for (role, master) in ROLES.iter().zip(&masters) {
        roots.push(derive(master.as_slice(), *role, "generate", error)?);
        shares.push(slip39::split_2_of_3(master.as_slice()).map_err(|err| err.to_string())?);
    }
    let roots: [LmsPublic; 2] = roots.try_into().map_err(|_| "internal root count error")?;
    let shares: [[Zeroizing<String>; 3]; 2] = shares.try_into().map_err(|_| "internal share count error")?;
    self_check(&masters, &shares, &roots, &mut derive, error)?;
    drop(masters);
    let _ = writeln!(
        error,
        "Both roots generated and all 6 subset rebuilds verified in {:.1}s; nothing was signed.",
        started.elapsed().as_secs_f64()
    );

    let mut blobs: Vec<[Zeroizing<Vec<u8>>; 2]> = Vec::with_capacity(3);
    let mut metadata = Vec::with_capacity(3);
    for (medium_idx, recipient) in recipients.iter().enumerate() {
        let mut pair = Vec::with_capacity(2);
        let mut pair_metadata = Vec::with_capacity(2);
        for role_shares in &shares {
            let share = role_shares.get(medium_idx).ok_or("missing share")?;
            pair_metadata.push(slip39::share_metadata(share.as_str()).map_err(|err| err.to_string())?);
            // Sized up front so the share text is never copied by a reallocation.
            let mut text = Zeroizing::new(String::with_capacity(share.len() + 1));
            text.push_str(share.as_str());
            text.push('\n');
            pair.push(encrypt(text.as_bytes(), recipient).map_err(str::to_owned)?);
        }
        blobs.push(pair.try_into().map_err(|_| "internal blob count error")?);
        let pair_metadata: [slip39::ShareMetadata; 2] =
            pair_metadata.try_into().map_err(|_| "internal metadata count error")?;
        metadata.push(pair_metadata);
    }
    drop(shares);
    let blobs: MediaBlobs = blobs.try_into().map_err(|_| "internal blob count error")?;
    let metadata = metadata.try_into().map_err(|_| "internal metadata count error")?;
    Ok(Generated { roots, blobs, metadata })
}

fn build_receipt(
    media_dirs: &[PathBuf; 3],
    recipients: &[Recipient; 3],
    generated: &Generated,
) -> Result<Receipt, String> {
    let mut roots = Vec::with_capacity(2);
    for (role, root) in ROLES.iter().zip(&generated.roots) {
        roots.push(build_root_receipt(*role, root)?);
    }
    let mut media_receipts = Vec::with_capacity(3);
    for ((((dir, label), recipient), pair), pair_metadata) in media_dirs
        .iter()
        .zip(MEDIA_LABELS)
        .zip(recipients)
        .zip(&generated.blobs)
        .zip(&generated.metadata)
    {
        let shares = ROLES
            .iter()
            .zip(pair)
            .zip(pair_metadata)
            .map(|((role, blob), meta)| ShareEntry {
                role: role.as_str(),
                root: role.root_name(),
                file: share_file_name(*role),
                sha256: hex::encode(Sha256::digest(blob.as_slice())),
                slip39_identifier: meta.identifier,
                member_index: meta.member_index,
            })
            .collect();
        media_receipts.push(MediumReceipt {
            medium: label,
            directory: dir.display().to_string(),
            recipient: recipient.as_str().to_owned(),
            shares,
        });
    }
    Ok(Receipt {
        schema: RECEIPT_SCHEMA,
        status: "ok",
        binary: BinaryInfo {
            version: crate::VERSION,
            version_display: crate::VERSION_DISPLAY,
            source_commit: crate::SOURCE_COMMIT,
        },
        kdf: KdfInfo {
            spec: "Agenxy Labs NC0-Q KDF-SPEC rev 2",
            algorithm: "HKDF-SHA256 (RFC 5869); SEED = OKM[0..32], I = OKM[32..48]",
            salt: "agenxy-nc0-root-kdf-v1",
            info_template: "NC0-Q LMS root v1|role=<ROLE>|lms=8|lmots=1|levels=1",
            okm_bytes: 48,
            master_bytes: MASTER_LEN,
        },
        sharing: SharingInfo {
            scheme: "SLIP-39",
            group_threshold: 1,
            member_threshold: 2,
            member_count: 3,
            extendable: true,
            iteration_exponent: slip39::DEFAULT_ITERATION_EXPONENT,
            passphrase: "empty",
        },
        wrapping: "age-v1-x25519",
        roots,
        media: media_receipts,
    })
}

/// Canonical JSON: object keys sorted, no insignificant whitespace, ASCII only.
fn canonical_json(receipt: &Receipt) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(receipt).map_err(|_| "could not encode receipt")?;
    let bytes = serde_json::to_vec(&value).map_err(|_| "could not encode receipt")?;
    if !bytes.is_ascii() {
        return Err("receipt is not ASCII".to_owned());
    }
    Ok(bytes)
}

fn render_text(receipt: &Receipt) -> String {
    let mut text = format!(
        "NC0 product-root unattended share ceremony receipt\nSchema: {}\nBinary: supgang {} (commit {})\nKDF: {}\nSharing: SLIP-39 2-of-3, one group, empty passphrase, extendable, iteration exponent {}\nWrapping: age v1 X25519, one recipient per medium\n",
        receipt.schema,
        receipt.binary.version_display,
        receipt.binary.source_commit,
        receipt.kdf.spec,
        receipt.sharing.iteration_exponent,
    );
    for root in &receipt.roots {
        let _ = write!(
            text,
            "\nRoot: {} (role {})\nPublic key: {}\nLMS I: {}\nRoot T[1]: {}\nFingerprint (SHA-256 of the 56-byte public key): {}\nSignatures made: {} (q=0 unused)\nVerified subsets: {}\n",
            root.name,
            root.role,
            root.public_key,
            root.lms_identifier,
            root.root_t1,
            root.fingerprint,
            root.signatures_made,
            root.pairs_verified.join(", "),
        );
    }
    for medium in &receipt.media {
        let _ = write!(
            text,
            "\nMedium {} ({})\nRecipient: {}\n",
            medium.medium, medium.directory, medium.recipient
        );
        for share in &medium.shares {
            let _ = writeln!(
                text,
                "Share {} SHA-256: {}  {} (SLIP-39 identifier {}, member index {})",
                share.role, share.sha256, share.file, share.slip39_identifier, share.member_index
            );
        }
    }
    text
}

/// Write six share files, then both receipts; any failure removes everything this run wrote.
pub(super) fn commit<W>(
    media_dirs: &[PathBuf; 3],
    blobs: &MediaBlobs,
    receipts: [(&Path, &[u8]); 2],
    mut writer: W,
) -> Result<(), String>
where
    W: FnMut(&Path, &[u8], usize) -> Result<(), String>,
{
    let mut created: Vec<PathBuf> = Vec::with_capacity(8);
    for (dir, pair) in media_dirs.iter().zip(blobs) {
        for (role, blob) in ROLES.iter().zip(pair) {
            let path = dir.join(share_file_name(*role));
            if let Err(cause) = writer(&path, blob, age_scrypt::MAX_FILE) {
                return Err(media::rollback_partial_shares(media_dirs, &created, &cause));
            }
            created.push(path);
        }
    }
    for (path, bytes) in receipts {
        if let Err(cause) = writer(path, bytes, MAX_RECEIPT) {
            let message = media::rollback_partial_shares(media_dirs, &created, &cause);
            if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                let _ = media::sync_dir(parent);
            }
            return Err(message);
        }
        created.push(path.to_path_buf());
    }
    Ok(())
}

/// The whole unattended ceremony with injectable derivation, for tests at small height.
pub(super) fn ceremony_with<D>(
    inputs: &Inputs<'_>,
    require_distinct_devices: bool,
    derive: D,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> Result<(), String>
where
    D: FnMut(&[u8], RootRole, &str, &mut dyn Write) -> Result<LmsPublic, String>,
{
    let recipients = parse_recipients(inputs.recipients)?;
    let receipt = inputs.receipt.ok_or("--unattended requires --receipt FILE.json")?;
    let [medium_a, medium_b, medium_c] = inputs.media;
    let requested = [medium_a.to_path_buf(), medium_b.to_path_buf(), medium_c.to_path_buf()];
    let (json_path, text_path) = receipt_paths(receipt, &requested, require_distinct_devices)?;
    check_offline_guard(inputs.i_confirm_offline, error)?;
    let media_dirs = media::preflight_media(medium_a, medium_b, medium_c, require_distinct_devices)?;

    let generated = generate(&recipients, derive, age_x25519::encrypt, error)?;
    let receipt = build_receipt(&media_dirs, &recipients, &generated)?;
    let receipt_json = canonical_json(&receipt)?;
    let receipt_text = render_text(&receipt);
    commit(
        &media_dirs,
        &generated.blobs,
        [(&json_path, &receipt_json), (&text_path, receipt_text.as_bytes())],
        media::write_share_file,
    )?;
    drop(generated);

    if json {
        output
            .write_all(&receipt_json)
            .map_err(|_| "could not write JSON result")?;
        writeln!(output).map_err(|_| "could not finish JSON result")?;
    } else {
        output
            .write_all(receipt_text.as_bytes())
            .map_err(|_| "could not write receipt")?;
        writeln!(
            output,
            "\nReceipts: {} and {}",
            json_path.display(),
            text_path.display()
        )
        .map_err(|_| "could not write receipt")?;
    }
    Ok(())
}

fn production_derive(master: &[u8], role: RootRole, step: &str, error: &mut dyn Write) -> Result<LmsPublic, String> {
    let _ = writeln!(error, "{step} ({}): computing 1,048,576 leaves.", role.as_str());
    vault::derive_lms_public(master, role, |done, total| {
        if done % 262_144 == 0 || done == total {
            let _ = writeln!(error, "{step} ({}): {done}/{total}", role.as_str());
        }
    })
    .map_err(|problem| problem.to_string())
}

pub fn run(inputs: &Inputs<'_>, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result =
        disable_core_dumps().and_then(|()| ceremony_with(inputs, true, production_derive, json, output, error));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => render_error(json, &problem, output, error),
    }
}
