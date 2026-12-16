use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    PRIMARY_SHARE_FILE, RECOVERY_SHARE_FILE,
    unattended::{Inputs, RECEIPT_SCHEMA, ceremony_with, commit, generate, parse_recipients},
};
use crate::{
    age_x25519::{Identity, Recipient},
    slip39,
    vault::{self, LmsPublic, MASTER_LEN, RootRole},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn h5(master: &[u8], role: RootRole, _: &str, _: &mut dyn Write) -> Result<LmsPublic, String> {
    vault::derive_public_h5_for_test(master, role).map_err(|err| err.to_string())
}

struct Bench {
    _root: tempfile::TempDir,
    media: [PathBuf; 3],
    receipt_dir: PathBuf,
    identities: [Identity; 3],
    recipients: [String; 3],
}

impl Bench {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let root = crate::storage::test_tempdir()?;
        let media = ["a", "b", "c"].map(|name| root.path().join(name));
        for dir in &media {
            fs::create_dir(dir)?;
        }
        let receipt_dir = root.path().join("receipt");
        fs::create_dir(&receipt_dir)?;
        let identities = [Identity::generate()?, Identity::generate()?, Identity::generate()?];
        let recipients = [
            identities[0].recipient()?.as_str().to_owned(),
            identities[1].recipient()?.as_str().to_owned(),
            identities[2].recipient()?.as_str().to_owned(),
        ];
        Ok(Self {
            _root: root,
            media,
            receipt_dir,
            identities,
            recipients,
        })
    }

    fn receipt(&self) -> PathBuf {
        self.receipt_dir.join("nc0-ceremony.json")
    }

    fn inputs<'a>(&'a self, recipients: [Option<&'a str>; 3], receipt: Option<&'a Path>) -> Inputs<'a> {
        Inputs {
            media: [&self.media[0], &self.media[1], &self.media[2]],
            recipients,
            receipt,
            i_confirm_offline: true,
        }
    }

    fn all(&self) -> [Option<&str>; 3] {
        [
            Some(self.recipients[0].as_str()),
            Some(self.recipients[1].as_str()),
            Some(self.recipients[2].as_str()),
        ]
    }

    fn media_are_empty(&self) -> Result<bool, std::io::Error> {
        for dir in &self.media {
            if fs::read_dir(dir)?.next().is_some() {
                return Ok(false);
            }
        }
        Ok(fs::read_dir(&self.receipt_dir)?.next().is_none())
    }
}

fn run(inputs: &Inputs<'_>, json: bool) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut output = Vec::new();
    let mut error = Vec::new();
    ceremony_with(inputs, false, h5, json, &mut output, &mut error)?;
    Ok((output, error))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

fn at<'a>(value: &'a Value, pointer: &str) -> Result<&'a Value, String> {
    value
        .pointer(pointer)
        .ok_or_else(|| format!("receipt is missing {pointer}"))
}

type Mnemonics = Vec<[Zeroizing<String>; 2]>;

/// Medium i holds only its two files, opens only with identity i, and names no recipient.
fn open_media(bench: &Bench) -> Result<Mnemonics, Box<dyn std::error::Error>> {
    let mut mnemonics = Vec::new();
    for (index, (dir, own)) in bench.media.iter().zip(&bench.identities).enumerate() {
        let mut names: Vec<String> = fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        names.sort();
        assert_eq!(names, [PRIMARY_SHARE_FILE, RECOVERY_SHARE_FILE]);
        let mut pair = Vec::new();
        for file in [PRIMARY_SHARE_FILE, RECOVERY_SHARE_FILE] {
            let blob = fs::read(dir.join(file))?;
            let foreign = bench.identities.iter().enumerate().filter(|(other, _)| *other != index);
            for (other, identity) in foreign {
                assert!(
                    identity.decrypt(&blob).is_err(),
                    "medium {index} opened by identity {other}"
                );
            }
            for recipient in &bench.recipients {
                assert!(!contains(&blob, recipient.as_bytes()));
                assert!(!contains(&blob, Recipient::parse(recipient)?.key()));
            }
            let text = String::from_utf8(own.decrypt(&blob)?.to_vec())?;
            pair.push(Zeroizing::new(text.trim_end_matches('\n').to_owned()));
        }
        mnemonics.push(pair.try_into().map_err(|_| "pair")?);
    }
    Ok(mnemonics)
}

/// Any two media recombine to one 32-byte master whose root the receipt publishes.
fn recombine(mnemonics: &Mnemonics, receipt: &Value) -> Result<Vec<Zeroizing<Vec<u8>>>, Box<dyn std::error::Error>> {
    let mut masters = Vec::new();
    for (role_idx, role) in [RootRole::Primary, RootRole::Recovery].into_iter().enumerate() {
        let share = |medium: usize| -> Result<&str, &'static str> {
            Ok(mnemonics
                .get(medium)
                .and_then(|pair| pair.get(role_idx))
                .ok_or("share")?
                .as_str())
        };
        let ab = slip39::combine_mnemonics(&[share(0)?, share(1)?], b"")?;
        let ac = slip39::combine_mnemonics(&[share(0)?, share(2)?], b"")?;
        let bc = slip39::combine_mnemonics(&[share(2)?, share(1)?], b"")?;
        assert_eq!(ab.len(), MASTER_LEN);
        assert_eq!(ab.as_slice(), ac.as_slice());
        assert_eq!(ab.as_slice(), bc.as_slice());
        assert!(slip39::combine_mnemonics(&[share(1)?], b"").is_err());
        let public = vault::derive_public_h5_for_test(&ab, role)?;
        let root = at(receipt, &format!("/roots/{role_idx}"))?;
        assert_eq!(at(root, "/role")?, role.as_str());
        assert_eq!(at(root, "/name")?, role.root_name());
        assert_eq!(at(root, "/public_key")?, &hex::encode(public.public_key));
        assert_eq!(at(root, "/fingerprint")?, &public.fingerprint);
        assert_eq!(at(root, "/signatures_made")?, 0);
        masters.push(ab);
    }
    Ok(masters)
}

fn check_receipt(bench: &Bench, receipt: &Value, bytes: &[u8], text: &str) -> TestResult {
    assert_eq!(serde_json::to_vec(receipt)?, bytes, "receipt is canonical JSON");
    assert_eq!(at(receipt, "/schema")?, RECEIPT_SCHEMA);
    assert_eq!(at(receipt, "/status")?, "ok");
    assert_eq!(at(receipt, "/wrapping")?, "age-v1-x25519");
    assert_eq!(at(receipt, "/binary/version")?, crate::VERSION);
    assert_eq!(at(receipt, "/binary/source_commit")?, crate::SOURCE_COMMIT);
    assert_eq!(at(receipt, "/kdf/salt")?, "agenxy-nc0-root-kdf-v1");
    assert_eq!(at(receipt, "/sharing/member_threshold")?, 2);
    let media = ["A", "B", "C"]
        .iter()
        .zip(&bench.media)
        .zip(&bench.recipients)
        .enumerate();
    for (index, ((label, dir), recipient)) in media {
        let medium = at(receipt, &format!("/media/{index}"))?;
        assert_eq!(at(medium, "/medium")?, *label);
        assert_eq!(at(medium, "/recipient")?, recipient);
        assert_eq!(at(medium, "/directory")?, &dir.display().to_string());
        assert!(text.contains(recipient.as_str()));
        for (role_idx, file) in [PRIMARY_SHARE_FILE, RECOVERY_SHARE_FILE].into_iter().enumerate() {
            let entry = at(medium, &format!("/shares/{role_idx}"))?;
            assert_eq!(at(entry, "/file")?, file);
            let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(fs::read(dir.join(file))?));
            assert_eq!(at(entry, "/sha256")?, &digest);
            assert!(text.contains(&digest));
        }
    }
    for role_idx in 0..2 {
        let fingerprint = at(receipt, &format!("/roots/{role_idx}/fingerprint"))?;
        assert!(text.contains(fingerprint.as_str().ok_or("fingerprint")?));
    }
    Ok(())
}

fn assert_no_secret(outputs: &[&[u8]], masters: &[Zeroizing<Vec<u8>>], mnemonics: &Mnemonics) -> TestResult {
    for output in outputs {
        for master in masters {
            assert!(!contains(output, hex::encode(master.as_slice()).as_bytes()));
            assert!(!contains(output, master.as_slice()));
        }
        for mnemonic in mnemonics.iter().flatten() {
            let words: Vec<&str> = mnemonic.split(' ').collect();
            let probe = words.get(4..8).ok_or("short mnemonic")?.join(" ");
            assert!(!contains(output, mnemonic.as_bytes()));
            assert!(!contains(output, probe.as_bytes()));
        }
    }
    Ok(())
}

#[test]
fn unattended_run_wraps_one_share_per_medium_to_its_own_recipient_and_writes_receipts() -> TestResult {
    let bench = Bench::new()?;
    let receipt_path = bench.receipt();
    let (stdout, stderr) = run(&bench.inputs(bench.all(), Some(&receipt_path)), true)?;
    let mnemonics = open_media(&bench)?;
    let bytes = fs::read(&receipt_path)?;
    let receipt: Value = serde_json::from_slice(&bytes)?;
    let masters = recombine(&mnemonics, &receipt)?;
    assert_ne!(
        masters.first().ok_or("master")?.as_slice(),
        masters.get(1).ok_or("master")?.as_slice()
    );
    let text = fs::read_to_string(receipt_path.with_extension("txt"))?;
    check_receipt(&bench, &receipt, &bytes, &text)?;
    assert_eq!(stdout, [bytes.as_slice(), b"\n"].concat());
    assert_no_secret(&[&bytes, text.as_bytes(), &stdout, &stderr], &masters, &mnemonics)
}

#[test]
fn unattended_text_output_matches_the_text_receipt() -> TestResult {
    let bench = Bench::new()?;
    let receipt_path = bench.receipt();
    let (stdout, _) = run(&bench.inputs(bench.all(), Some(&receipt_path)), false)?;
    let text = fs::read_to_string(receipt_path.with_extension("txt"))?;
    assert!(String::from_utf8(stdout)?.starts_with(&text));
    Ok(())
}

#[test]
fn unattended_refuses_malformed_missing_and_duplicate_recipients_before_writing() -> TestResult {
    let bench = Bench::new()?;
    let receipt = bench.receipt();
    let [a, b, c] = [
        bench.recipients[0].as_str(),
        bench.recipients[1].as_str(),
        bench.recipients[2].as_str(),
    ];
    let upper = a.to_ascii_uppercase();
    let truncated = a.get(..a.len() - 1).ok_or("short")?;
    let cases: [([Option<&str>; 3], &str); 7] = [
        ([Some("age1notarecipient"), Some(b), Some(c)], "--recipient-a"),
        ([Some(a), Some(upper.as_str()), Some(c)], "--recipient-b"),
        ([Some(a), Some(b), Some(truncated)], "--recipient-c"),
        ([Some(a), Some(b), Some("AGE-SECRET-KEY-1QQQQ")], "--recipient-c"),
        ([Some(a), None, Some(c)], "requires --recipient-b"),
        ([Some(a), Some(b), Some(a)], "repeats another medium's recipient"),
        ([Some(a), Some(a), Some(c)], "repeats another medium's recipient"),
    ];
    for (recipients, expected) in cases {
        let problem = run(&bench.inputs(recipients, Some(&receipt)), false)
            .err()
            .ok_or("expected refusal")?;
        assert!(problem.contains(expected), "{problem}");
        assert!(bench.media_are_empty()?);
    }
    let problem = run(&bench.inputs([Some(a), Some(b), Some(c)], None), false)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("--receipt"));
    assert!(parse_recipients([Some(a), Some(b), Some(c)]).is_ok());
    Ok(())
}

#[test]
fn a_second_encoding_of_another_medium_s_point_is_refused() -> TestResult {
    let bench = Bench::new()?;
    let receipt = bench.receipt();
    let first = Recipient::parse(&bench.recipients[0])?;
    let mut alias = *first.key();
    *alias.last_mut().ok_or("key")? |= 0x80;
    let alias = crate::age_x25519::encode_recipient_for_test(&alias)?;
    assert_ne!(alias, bench.recipients[0]);
    assert_eq!(crate::age_x25519::canonical_u(first.key()), first.canonical_key());
    let recipients = [
        Some(bench.recipients[0].as_str()),
        Some(alias.as_str()),
        Some(bench.recipients[2].as_str()),
    ];
    let problem = run(&bench.inputs(recipients, Some(&receipt)), false)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("--recipient-b"), "{problem}");
    assert!(bench.media_are_empty()?);
    Ok(())
}

#[test]
fn unattended_refuses_receipts_on_media_existing_or_without_json_extension() -> TestResult {
    let bench = Bench::new()?;
    let recipients = bench.all();
    let on_medium = bench.media[1].join("receipt.json");
    let not_json = bench.receipt_dir.join("receipt.txt");
    let existing = bench.receipt();
    for (receipt, expected) in [
        (on_medium.as_path(), "inside medium B"),
        (not_json.as_path(), "FILE.json"),
    ] {
        let problem = run(&bench.inputs(recipients, Some(receipt)), false)
            .err()
            .ok_or("expected refusal")?;
        assert!(problem.contains(expected), "{problem}");
        assert!(bench.media_are_empty()?);
    }
    fs::write(existing.with_extension("txt"), b"earlier")?;
    let problem = run(&bench.inputs(recipients, Some(&existing)), false)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("already exists"), "{problem}");
    for dir in &bench.media {
        assert_eq!(fs::read_dir(dir)?.count(), 0);
    }
    Ok(())
}

#[test]
fn a_failed_receipt_write_removes_every_share_this_run_wrote() -> TestResult {
    let bench = Bench::new()?;
    let recipients = parse_recipients(bench.all())?;
    let generated = generate(&recipients, h5, crate::age_x25519::encrypt, &mut Vec::new())?;
    let json = bench.receipt();
    let text = json.with_extension("txt");
    let problem = commit(
        &bench.media,
        &generated.blobs,
        [(&json, b"{}"), (&text, b"text")],
        |path: &Path, bytes: &[u8], maximum: usize| {
            if path.extension().and_then(|value| value.to_str()) == Some("txt") {
                return Err("simulated receipt failure".to_owned());
            }
            super::media::write_share_file(path, bytes, maximum)
        },
    )
    .err()
    .ok_or("expected failure")?;
    assert!(problem.contains("simulated receipt failure"));
    assert!(bench.media_are_empty()?);
    Ok(())
}

#[test]
fn a_self_check_mismatch_stops_before_any_share_is_wrapped() -> TestResult {
    let bench = Bench::new()?;
    let recipients = parse_recipients(bench.all())?;
    let mut calls = 0_u32;
    let mut wrapped = false;
    let problem = generate(
        &recipients,
        |master: &[u8], role: RootRole, step: &str, error: &mut dyn Write| {
            calls += 1;
            let mut public = h5(master, role, step, error)?;
            if calls == 4 {
                public.fingerprint = "0".repeat(64);
            }
            Ok(public)
        },
        |_: &[u8], _: &Recipient| {
            wrapped = true;
            Err("must not wrap")
        },
        &mut Vec::new(),
    )
    .err()
    .ok_or("expected self-check failure")?;
    assert!(problem.contains("rebuilt public key does not match"), "{problem}");
    assert!(!wrapped);
    Ok(())
}

/// The unattended path derives public keys only and never signs with a product root.
#[test]
fn unattended_source_never_signs_and_derives_through_one_production_call() {
    let source = include_str!("unattended.rs");
    for forbidden in ["known_answer", "sign_with_path", "lms_sign", "keygen", "passphrase("] {
        assert!(!source.contains(forbidden), "unattended source references {forbidden}");
    }
    assert_eq!(source.matches("vault::derive_lms_public(").count(), 1);
}

fn write_identity(dir: &Path, name: &str, identity: &Identity) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt};
    let path = dir.join(name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(identity.to_file_text()?.as_bytes())?;
    Ok(path)
}

fn check_medium(medium: &Path, identity: &Path, receipt: &Path) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    super::medium_check::run_check(medium, identity, receipt, true, &mut output)?;
    Ok(output)
}

/// A finished ceremony plus each custody host's identity file.
fn ceremony_with_identity_files() -> Result<(Bench, PathBuf, [PathBuf; 3]), Box<dyn std::error::Error>> {
    let bench = Bench::new()?;
    let receipt = bench.receipt();
    run(&bench.inputs(bench.all(), Some(&receipt)), true)?;
    let keys = bench.receipt_dir.join("keys");
    fs::create_dir(&keys)?;
    let files = [
        write_identity(&keys, "a.agekey", &bench.identities[0])?,
        write_identity(&keys, "b.agekey", &bench.identities[1])?,
        write_identity(&keys, "c.agekey", &bench.identities[2])?,
    ];
    Ok((bench, receipt, files))
}

#[test]
fn each_medium_opens_with_its_own_identity_and_matches_the_receipt() -> TestResult {
    let (bench, receipt, keys) = ceremony_with_identity_files()?;
    let receipt_value: Value = serde_json::from_slice(&fs::read(&receipt)?)?;
    for (index, ((medium, key), label)) in bench.media.iter().zip(&keys).zip(["A", "B", "C"]).enumerate() {
        let output = check_medium(medium, key, &receipt)?;
        let parsed: Value = serde_json::from_slice(&output)?;
        assert_eq!(at(&parsed, "/schema")?, super::medium_check::CHECK_SCHEMA);
        assert_eq!(at(&parsed, "/status")?, "ok");
        assert_eq!(at(&parsed, "/medium")?, label);
        assert_eq!(
            at(&parsed, "/recipient")?,
            bench.recipients.get(index).ok_or("recipient")?
        );
        for role_idx in 0..2 {
            let receipt_share = at(&receipt_value, &format!("/media/{index}/shares/{role_idx}"))?;
            let checked = at(&parsed, &format!("/shares/{role_idx}"))?;
            assert_eq!(at(checked, "/sha256")?, at(receipt_share, "/sha256")?);
            assert_eq!(
                at(checked, "/slip39_identifier")?,
                at(receipt_share, "/slip39_identifier")?
            );
            assert_eq!(at(checked, "/member_index")?, index);
        }
        // Public data only: no word of either decrypted share appears.
        let mnemonics = open_media(&bench)?;
        for mnemonic in mnemonics.iter().flatten() {
            let probe = mnemonic.split(' ').skip(4).take(4).collect::<Vec<_>>().join(" ");
            assert!(!contains(&output, probe.as_bytes()));
        }
    }
    Ok(())
}

#[test]
fn a_wrong_identity_is_refused_by_the_medium_check() -> TestResult {
    let (bench, receipt, keys) = ceremony_with_identity_files()?;
    let medium_a = bench.media.first().ok_or("medium")?;
    let stranger = Identity::generate()?;
    let stranger_file = write_identity(&bench.receipt_dir, "stranger.agekey", &stranger)?;
    let problem = check_medium(medium_a, &stranger_file, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert_eq!(problem, "this identity is not a recipient in this receipt");
    let problem = check_medium(medium_a, keys.get(1).ok_or("key")?, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert!(
        problem.starts_with("this identity belongs to medium B, not the medium this receipt assigns to this directory"),
        "{problem}"
    );

    // A receipt that names the stranger for medium A reaches decryption, which refuses.
    let text = fs::read_to_string(&receipt)?;
    let forged = bench.receipt_dir.join("forged.json");
    fs::write(
        &forged,
        text.replace(&bench.recipients[0], stranger.recipient()?.as_str()),
    )?;
    let problem = check_medium(medium_a, &stranger_file, &forged)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("age identity does not match this file"), "{problem}");
    Ok(())
}

#[test]
fn a_tampered_share_or_another_ceremony_s_receipt_is_refused() -> TestResult {
    let (bench, receipt, keys) = ceremony_with_identity_files()?;
    let medium_b = bench.media.get(1).ok_or("medium")?;
    let key_b = keys.get(1).ok_or("key")?;
    let target = medium_b.join(RECOVERY_SHARE_FILE);
    let mut bytes = fs::read(&target)?;
    *bytes.last_mut().ok_or("empty")? ^= 1;
    fs::write(&target, &bytes)?;
    let problem = check_medium(medium_b, key_b, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("SHA-256 does not match the receipt"), "{problem}");

    // Another ceremony's receipt and media for the same custody keys do not match these media.
    let (other, other_receipt, _) = ceremony_with_identity_files()?;
    let medium_c = bench.media.get(2).ok_or("medium")?;
    let other_key_c = write_identity(&other.receipt_dir, "own-c.agekey", &bench.identities[2])?;
    let problem = check_medium(medium_c, &other_key_c, &other_receipt)
        .err()
        .ok_or("expected refusal")?;
    assert_eq!(problem, "this identity is not a recipient in this receipt");
    let problem = check_medium(other.media.get(2).ok_or("medium")?, keys.get(2).ok_or("key")?, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("does not match the receipt"), "{problem}");

    // A receipt that is not an unattended ceremony receipt is refused.
    let wrong_schema = bench.receipt_dir.join("wrong.json");
    fs::write(
        &wrong_schema,
        fs::read_to_string(&receipt)?.replace(RECEIPT_SCHEMA, "other/v1"),
    )?;
    assert!(check_medium(medium_c, keys.get(2).ok_or("key")?, &wrong_schema).is_err());
    Ok(())
}

#[test]
fn every_wrong_identity_and_medium_pairing_names_both_media_before_any_hash_check() -> TestResult {
    let (bench, receipt, keys) = ceremony_with_identity_files()?;
    let labels = ["A", "B", "C"];
    for (dir_idx, medium) in bench.media.iter().enumerate() {
        for (key_idx, key) in keys.iter().enumerate() {
            if dir_idx == key_idx {
                continue;
            }
            let problem = check_medium(medium, key, &receipt).err().ok_or("expected refusal")?;
            let expected = format!(
                "this identity belongs to medium {}, not the medium this receipt assigns to this directory (medium {})",
                labels.get(key_idx).ok_or("label")?,
                labels.get(dir_idx).ok_or("label")?
            );
            assert_eq!(problem, expected);
        }
    }

    // A directory that matches no medium falls through to the precise per-file failure.
    let medium_a = bench.media.first().ok_or("medium")?;
    let target = medium_a.join(PRIMARY_SHARE_FILE);
    let mut bytes = fs::read(&target)?;
    *bytes.last_mut().ok_or("empty")? ^= 1;
    fs::write(&target, &bytes)?;
    let problem = check_medium(medium_a, keys.first().ok_or("key")?, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("SHA-256 does not match the receipt"), "{problem}");
    let problem = check_medium(medium_a, keys.get(1).ok_or("key")?, &receipt)
        .err()
        .ok_or("expected refusal")?;
    assert!(problem.contains("SHA-256 does not match the receipt"), "{problem}");
    Ok(())
}
