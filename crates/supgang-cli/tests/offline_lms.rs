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
    let cases: [([&str; 3], &str); 5] = [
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
