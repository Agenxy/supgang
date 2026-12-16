use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use super::{read_identities, recombine_with_identities, verify_expected_fingerprint};
use crate::{
    age_x25519::{self, Identity},
    slip39,
    vault::{self, LmsPublic, MASTER_LEN, RootRole},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn h5(master: &[u8], role: RootRole) -> Result<LmsPublic, String> {
    vault::derive_public_h5_for_test(master, role).map_err(|err| err.to_string())
}

fn write_private(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Three media of one root, each share wrapped to its own throwaway identity,
/// with the identity files written `0600` the way `age-keygen` writes them.
struct Custody {
    dir: tempfile::TempDir,
    expected: LmsPublic,
    shares: [Vec<u8>; 3],
    identity_files: [PathBuf; 3],
}

impl Custody {
    fn new(role: RootRole) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = crate::storage::test_tempdir()?;
        let mut master = [0_u8; MASTER_LEN];
        getrandom::fill(&mut master).map_err(|_| "randomness")?;
        let expected = vault::derive_public_h5_for_test(&master, role)?;
        let mnemonics = slip39::split_2_of_3(&master)?;
        let mut shares = Vec::new();
        let mut identity_files = Vec::new();
        for (index, mnemonic) in mnemonics.iter().enumerate() {
            let identity = Identity::generate()?;
            let blob = age_x25519::encrypt(format!("{}\n", mnemonic.as_str()).as_bytes(), &identity.recipient()?)?;
            shares.push(blob.to_vec());
            let path = dir.path().join(format!("custody-{index}.agekey"));
            write_private(&path, &identity.to_file_text()?, 0o600)?;
            identity_files.push(path);
        }
        Ok(Self {
            dir,
            expected,
            shares: shares.try_into().map_err(|_| "shares")?,
            identity_files: identity_files.try_into().map_err(|_| "identities")?,
        })
    }

    fn verify(&self, role: RootRole, first: usize, second: usize, keys: [usize; 2]) -> Result<LmsPublic, String> {
        let mut paths = Vec::with_capacity(2);
        for index in keys {
            paths.push(self.identity_files.get(index).ok_or("identity")?.clone());
        }
        let identities = read_identities(&paths)?;
        let blob = |index: usize| self.shares.get(index).ok_or("share").map(Vec::as_slice);
        recombine_with_identities(role, blob(first)?, blob(second)?, &identities, h5)
    }
}

#[test]
fn any_two_custody_identities_verify_the_expected_fingerprint() -> TestResult {
    for role in [RootRole::Primary, RootRole::Recovery] {
        let custody = Custody::new(role)?;
        for (first, second) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            let derived = custody.verify(role, first, second, [first, second])?;
            assert_eq!(derived, custody.expected);
            verify_expected_fingerprint(role, &derived, Some(&custody.expected.fingerprint))?;
        }
    }
    Ok(())
}

#[test]
fn a_wrong_identity_is_refused() -> TestResult {
    let custody = Custody::new(RootRole::Primary)?;
    for keys in [[1, 0], [0, 2], [2, 2]] {
        let problem = custody
            .verify(RootRole::Primary, 0, 1, keys)
            .err()
            .ok_or("expected refusal")?;
        assert!(problem.contains("age identity does not match this file"), "{problem}");
    }
    let stranger = custody.dir.path().join("stranger.agekey");
    write_private(&stranger, &Identity::generate()?.to_file_text()?, 0o600)?;
    let identities = read_identities(&[custody.identity_files[0].clone(), stranger])?;
    assert!(
        recombine_with_identities(
            RootRole::Primary,
            &custody.shares[0],
            &custody.shares[1],
            &identities,
            h5
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn permissive_malformed_and_miscounted_identity_files_are_refused() -> TestResult {
    let custody = Custody::new(RootRole::Recovery)?;
    let good = custody.identity_files[0].clone();
    let text = fs::read_to_string(&good)?;
    let secret_line = text.lines().last().ok_or("identity line")?.to_owned();
    for (name, mode) in [
        ("group-read", 0o640),
        ("world-read", 0o604),
        ("group-write", 0o620),
        ("exec", 0o610),
    ] {
        let path = custody.dir.path().join(name);
        write_private(&path, &text, mode)?;
        let problem = read_identities(&[path, custody.identity_files[1].clone()])
            .err()
            .ok_or("expected refusal")?;
        assert!(problem.contains("group or others"), "{problem}");
        assert!(!problem.contains(&secret_line));
    }
    let cases = [
        ("empty", String::new()),
        ("comments-only", "# public key: age1x\n".to_owned()),
        ("two", format!("{text}{secret_line}\n")),
        ("garbage", "not an identity\n".to_owned()),
        ("recipient", format!("{}\n", custody_recipient(&text)?)),
        ("oversized", format!("{text}{}", "#".repeat(5000))),
    ];
    for (name, content) in cases {
        let path = custody.dir.path().join(name);
        write_private(&path, &content, 0o600)?;
        let problem = read_identities(&[path, custody.identity_files[1].clone()])
            .err()
            .ok_or("expected refusal")?;
        assert!(!problem.contains(&secret_line), "{name}");
    }
    let link = custody.dir.path().join("link.agekey");
    std::os::unix::fs::symlink(&good, &link)?;
    assert!(read_identities(&[link, custody.identity_files[1].clone()]).is_err());
    assert!(read_identities(std::slice::from_ref(&good)).is_err());
    assert!(read_identities(&[good.clone(), good.clone(), good]).is_err());
    Ok(())
}

fn custody_recipient(text: &str) -> Result<String, &'static str> {
    text.lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .map(str::to_owned)
        .ok_or("recipient")
}
