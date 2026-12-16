//! The escrow command must refuse a process without an owner terminal before creating files.

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use supgang_core as _;

struct TestDirectory(PathBuf);

/// Tests in this binary share one process ID, and macOS clocks resolve only
/// microseconds, so the counter keeps concurrent directories distinct.
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

impl TestDirectory {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "supgang-lms-nonterminal-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn escrow_refuses_nonterminal_input_without_writing_files() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let first = directory.0.join("first.age");
    let second = directory.0.join("second.age");
    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "lms-keygen",
            "--escrow-only",
            "nonterminal-test",
            "--to",
            first.to_str().ok_or("non-UTF-8 test path")?,
            "--to",
            second.to_str().ok_or("non-UTF-8 test path")?,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("interactive owner terminal"));
    assert!(!first.exists());
    assert!(!second.exists());
    Ok(())
}

#[test]
fn escrow_verify_refuses_nonterminal_input() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let file = directory.0.join("missing.age");
    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "lms-escrow-verify",
            "test-root",
            "--from",
            file.to_str().ok_or("non-UTF-8 test path")?,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("interactive owner terminal"));
    Ok(())
}

#[test]
fn derive_public_refuses_nonterminal_input_and_state_dir() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args(["lms-derive-public", "primary"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("interactive owner terminal"));

    let directory = TestDirectory::new()?;
    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "--state-dir",
            directory.0.to_str().ok_or("non-UTF-8 test path")?,
            "lms-derive-public",
            "recovery",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("takes no peer or state directory"));
    Ok(())
}

#[test]
fn share_ceremony_and_verify_refuse_nonterminal_and_state_dir() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let a = directory.0.join("a");
    let b = directory.0.join("b");
    let c = directory.0.join("c");
    DirBuilder::new().mode(0o700).create(&a)?;
    DirBuilder::new().mode(0o700).create(&b)?;
    DirBuilder::new().mode(0o700).create(&c)?;

    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "lms-share-ceremony",
            "--medium-a",
            a.to_str().ok_or("non-UTF-8 path")?,
            "--medium-b",
            b.to_str().ok_or("non-UTF-8 path")?,
            "--medium-c",
            c.to_str().ok_or("non-UTF-8 path")?,
            "--i-confirm-offline",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("interactive owner terminal"));
    assert!(!a.join("nc0-product-primary.share.age").exists());
    assert!(!b.join("nc0-product-primary.share.age").exists());
    assert!(!c.join("nc0-product-primary.share.age").exists());

    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "--state-dir",
            directory.0.to_str().ok_or("non-UTF-8 path")?,
            "lms-share-verify",
            "primary",
            "--share",
            a.to_str().ok_or("non-UTF-8 path")?,
            "--share",
            b.to_str().ok_or("non-UTF-8 path")?,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("takes no peer or state directory"));

    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args([
            "lms-share-verify",
            "primary",
            "--share",
            a.to_str().ok_or("non-UTF-8 path")?,
            "--share",
            b.to_str().ok_or("non-UTF-8 path")?,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("interactive owner terminal"));
    Ok(())
}

/// Recipients of throwaway age keys whose secret halves were discarded at creation.
const RECIPIENTS: [&str; 3] = [
    "age1s6tdrt7pwk0crpa988pklhntqh7f7g82npfxe4e9m26efjfydgcs9s6xlp",
    "age1f5k4h48e7p9268esyc2x0xn05x9tcts8f6eek0cey903nvqfkefs74jhzm",
    "age1s650e3daxqx2fjew7syq4772wng6r3v4k06q6kuwqq260ut3gyuqr8c0tq",
];

fn ceremony_media(directory: &TestDirectory) -> Result<[PathBuf; 3], Box<dyn std::error::Error>> {
    let media = ["a", "b", "c"].map(|name| directory.0.join(name));
    for medium in &media {
        DirBuilder::new().mode(0o700).create(medium)?;
    }
    Ok(media)
}

fn unattended(media: &[PathBuf; 3], extra: &[&str]) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_supgang"));
    command.arg("lms-share-ceremony");
    for (flag, medium) in ["--medium-a", "--medium-b", "--medium-c"].iter().zip(media) {
        command.arg(flag).arg(medium);
    }
    Ok(command
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn assert_no_share_written(media: &[PathBuf; 3]) -> Result<(), Box<dyn std::error::Error>> {
    for medium in media {
        assert_eq!(std::fs::read_dir(medium)?.count(), 0, "{}", medium.display());
    }
    Ok(())
}

#[test]
fn share_ceremony_recipients_without_unattended_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let media = ceremony_media(&directory)?;
    let receipt = directory.0.join("receipt.json");
    let receipt = receipt.to_str().ok_or("non-UTF-8 path")?;
    let output = unattended(
        &media,
        &[
            "--i-confirm-offline",
            "--recipient-a",
            RECIPIENTS[0],
            "--recipient-b",
            RECIPIENTS[1],
            "--recipient-c",
            RECIPIENTS[2],
            "--receipt",
            receipt,
        ],
    )?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("require --unattended"));
    assert_no_share_written(&media)?;
    assert!(!directory.0.join("receipt.json").exists());
    Ok(())
}

#[test]
fn unattended_share_ceremony_refuses_malformed_duplicate_and_missing_inputs() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = TestDirectory::new()?;
    let media = ceremony_media(&directory)?;
    let receipt = directory.0.join("receipt.json");
    let receipt = receipt.to_str().ok_or("non-UTF-8 path")?;
    let upper = RECIPIENTS[1].to_ascii_uppercase();
    // `age-keygen` 1.3+ writes post-quantum hybrid recipients by default.
    let post_quantum = format!("age1pq1{}", "q".repeat(1953));
    let cases: [([&str; 3], &str); 6] = [
        (
            [RECIPIENTS[0], post_quantum.as_str(), RECIPIENTS[2]],
            "--recipient-b: post-quantum age1pq recipients are not supported; generate the identity with \
             `age-keygen -pq=false`",
        ),
        (["age1bogus", RECIPIENTS[1], RECIPIENTS[2]], "--recipient-a"),
        ([RECIPIENTS[0], upper.as_str(), RECIPIENTS[2]], "--recipient-b"),
        ([RECIPIENTS[0], RECIPIENTS[1], "ssh-ed25519 AAAA"], "--recipient-c"),
        (
            [RECIPIENTS[0], RECIPIENTS[1], RECIPIENTS[0]],
            "repeats another medium's recipient",
        ),
        (
            [RECIPIENTS[2], RECIPIENTS[2], RECIPIENTS[1]],
            "repeats another medium's recipient",
        ),
    ];
    for ([a, b, c], expected) in cases {
        let output = unattended(
            &media,
            &[
                "--unattended",
                "--i-confirm-offline",
                "--recipient-a",
                a,
                "--recipient-b",
                b,
                "--recipient-c",
                c,
                "--receipt",
                receipt,
            ],
        )?;
        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains(expected), "{stderr}");
        assert_eq!(output.stdout, Vec::<u8>::new());
        assert_no_share_written(&media)?;
    }
    let output = unattended(
        &media,
        &[
            "--unattended",
            "--i-confirm-offline",
            "--recipient-a",
            RECIPIENTS[0],
            "--receipt",
            receipt,
        ],
    )?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("--recipient-b"));
    let output = unattended(
        &media,
        &[
            "--unattended",
            "--i-confirm-offline",
            "--recipient-a",
            RECIPIENTS[0],
            "--recipient-b",
            RECIPIENTS[1],
            "--recipient-c",
            RECIPIENTS[2],
        ],
    )?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("--receipt"));
    assert_no_share_written(&media)?;
    assert!(!directory.0.join("receipt.json").exists());
    Ok(())
}

/// Labs KDF-SPEC rev 2 known answer: SHA-256 of the TEST master's primary public key.
const TEST_PRIMARY_FINGERPRINT: &str = "e150742e94bff4a7ae2c6b41e8367c19162127e166a76cc3e4985984cd202932";

fn unhex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let digits = text.trim().as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    digits
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

/// Write the TEST shares and identities; identity files get `mode`.
fn identity_restore_kit(directory: &TestDirectory, mode: u32) -> Result<[PathBuf; 4], Box<dyn std::error::Error>> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let items = [
        (
            "a.share.age",
            include_str!("fixtures/nc0-test-master-primary-share-a.hex"),
            0o600,
        ),
        (
            "b.share.age",
            include_str!("fixtures/nc0-test-master-primary-share-b.hex"),
            0o600,
        ),
        ("a.agekey", include_str!("fixtures/nc0-test-identity-a.hex"), mode),
        ("b.agekey", include_str!("fixtures/nc0-test-identity-b.hex"), mode),
    ];
    let mut paths = Vec::new();
    for (name, hex, file_mode) in items {
        let path = directory.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&unhex(hex)?)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode))?;
        paths.push(path);
    }
    paths.try_into().map_err(|_| "kit".into())
}

fn verify_with_identities(
    kit: &[PathBuf; 4],
    identities: [usize; 2],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let [share_a, share_b, ..] = kit;
    let identity = |index: usize| kit.get(index).ok_or("identity");
    Ok(Command::new(env!("CARGO_BIN_EXE_supgang"))
        .arg("--json")
        .args(["lms-share-verify", "primary", "--share"])
        .arg(share_a)
        .arg("--age-identity")
        .arg(identity(identities[0])?)
        .arg("--share")
        .arg(share_b)
        .arg("--age-identity")
        .arg(identity(identities[1])?)
        .args(["--expect-fingerprint", TEST_PRIMARY_FINGERPRINT])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

/// Identity mode prompts for nothing, so it must run with no terminal at all, as in the ceremony VM.
#[test]
fn share_verify_with_age_identities_runs_without_a_terminal() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let kit = identity_restore_kit(&directory, 0o600)?;
    let output = verify_with_identities(&kit, [2, 3])?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("\"fingerprint\":\"{TEST_PRIMARY_FINGERPRINT}\"")),
        "{stdout}"
    );
    assert!(stdout.contains("\"schema\":\"supgang.nc0-lms-share-verify/v1\""));
    for text in [&stdout, &stderr] {
        assert!(!text.contains("AGE-SECRET-KEY"));
        assert!(!text.contains("000102030405060708090a0b0c0d0e0f"));
    }
    Ok(())
}

#[test]
fn share_verify_without_a_terminal_refuses_wrong_and_permissive_identities() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let kit = identity_restore_kit(&directory, 0o600)?;
    let output = verify_with_identities(&kit, [3, 2])?;
    assert_eq!(output.status.code(), Some(3));
    // With --json the refusal is a JSON error on standard output.
    assert!(String::from_utf8(output.stdout)?.contains("age identity does not match this file"));

    let permissive = TestDirectory::new()?;
    let kit = identity_restore_kit(&permissive, 0o644)?;
    let output = verify_with_identities(&kit, [2, 3])?;
    assert_eq!(output.status.code(), Some(3));
    let refusal = String::from_utf8([output.stdout, output.stderr].concat())?;
    assert!(refusal.contains("group or others"), "{refusal}");
    assert!(!refusal.contains("AGE-SECRET-KEY"));
    Ok(())
}

fn medium_check_kit(directory: &TestDirectory) -> Result<[PathBuf; 3], Box<dyn std::error::Error>> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt};
    let medium = ceremony_media(directory)?[0].clone();
    let items = [
        (
            medium.join("nc0-product-primary.share.age"),
            unhex(include_str!("fixtures/unattended-medium-a-primary.hex"))?,
        ),
        (
            medium.join("nc0-product-recovery.share.age"),
            unhex(include_str!("fixtures/unattended-medium-a-recovery.hex"))?,
        ),
        (
            directory.0.join("a.agekey"),
            unhex(include_str!("fixtures/unattended-identity-a.hex"))?,
        ),
        (
            directory.0.join("receipt.json"),
            include_bytes!("fixtures/unattended-receipt.json").to_vec(),
        ),
    ];
    for (path, bytes) in &items {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
    }
    Ok([medium, directory.0.join("a.agekey"), directory.0.join("receipt.json")])
}

fn check_medium(kit: &[PathBuf; 3]) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let [medium, identity, receipt] = kit;
    Ok(Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args(["--json", "lms-share-check-medium", "--medium"])
        .arg(medium)
        .arg("--age-identity")
        .arg(identity)
        .arg("--receipt")
        .arg(receipt)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

/// A custody host checks its own medium with only its own identity and no terminal.
#[test]
fn medium_check_runs_without_a_terminal_and_refuses_a_tampered_share() -> Result<(), Box<dyn std::error::Error>> {
    let directory = TestDirectory::new()?;
    let kit = medium_check_kit(&directory)?;
    let output = check_medium(&kit)?;
    let stdout = String::from_utf8(output.stdout)?;
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("\"schema\":\"supgang.nc0-lms-share-medium-check/v1\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"medium\":\"A\""));
    assert!(stdout.contains("\"status\":\"ok\""));
    assert!(!stdout.contains("AGE-SECRET-KEY"));

    let share = kit[0].join("nc0-product-recovery.share.age");
    let mut bytes = std::fs::read(&share)?;
    *bytes.last_mut().ok_or("empty share")? ^= 1;
    std::fs::write(&share, bytes)?;
    let output = check_medium(&kit)?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stdout)?.contains("SHA-256 does not match the receipt"));
    Ok(())
}

/// Offline LMS commands refuse `--state-dir`, so their help must not offer it.
#[test]
fn offline_lms_help_hides_the_refused_state_directory() -> Result<(), Box<dyn std::error::Error>> {
    let help = |command: &str| -> Result<String, Box<dyn std::error::Error>> {
        let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
            .args([command, "--help"])
            .stdin(Stdio::null())
            .output()?;
        assert_eq!(output.status.code(), Some(0), "{command}");
        Ok(String::from_utf8(output.stdout)?)
    };
    for command in [
        "lms-keygen",
        "lms-escrow-verify",
        "lms-derive-public",
        "lms-share-ceremony",
        "lms-share-check-medium",
        "lms-share-verify",
    ] {
        let text = help(command)?;
        assert!(!text.contains("--state-dir"), "{command}: {text}");
        assert!(text.contains("--json"), "{command}: {text}");
    }
    assert!(help("status")?.contains("--state-dir"));

    let output = Command::new(env!("CARGO_BIN_EXE_supgang"))
        .args(["lms-share-verify", "primary", "--state-dir", "/nonexistent"])
        .args(["--share", "a", "--share", "b"])
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8(output.stderr)?.contains("takes no peer or state directory"));
    Ok(())
}
