//! The whole vault on a software TPM 2.0. Run by `supgang-quality -- ci-tpm`.

use std::fs;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::{
    VAULT_FILE_NAME, VaultError, add, keygen, list, lms_keygen, public_key, remove, reveal, sign, ssh_keygen,
    ssh_public_key, ssh_sign,
    tests::{Software, state_directory},
};
use crate::device_key::{
    custody::{CustodyError, UnavailableReason},
    tpm2::swtpm::Swtpm,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const fn changed(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::Enclave(CustodyError::Unavailable(UnavailableReason::TpmChanged))
    )
}

#[test]
#[ignore = "requires swtpm"]
fn secrets_signing_and_ssh_keys_work_and_survive_a_restart() -> TestResult {
    let mut swtpm = Swtpm::start()?;
    let tpm = swtpm.engine();
    let (_temporary, path) = state_directory()?;
    add(&path, &tpm, "github", "for agents", b"ghp_example", false)?;
    let signing = keygen(&path, &tpm, "launcher", "")?;
    let ssh = ssh_keygen(&path, &tpm, "login", "")?;
    swtpm.restart()?;
    assert_eq!(
        reveal(&path, &tpm, "github", Some("/usr/bin/gh"))?.as_slice(),
        b"ghp_example"
    );
    add(&path, &tpm, "github", "", b"replaced", true)?;
    assert_eq!(reveal(&path, &tpm, "github", None)?.as_slice(), b"replaced");

    assert_eq!(public_key(&path, &tpm, "launcher")?.public_key, signing.public_key);
    let digest = [7_u8; 32];
    let signed = sign(&path, &tpm, "launcher", "build.stage", &digest)?;
    let message = [&b"supgang-sign/v1\0build.stage\0"[..], &digest].concat();
    VerifyingKey::from_bytes(&signing.public_key)?.verify(&message, &Signature::from_bytes(&signed.signature))?;

    assert_eq!(ssh_public_key(&path, &tpm, "login")?.line, ssh.line);
    let signed = ssh_sign(&path, &tpm, "login", b"session")?;
    VerifyingKey::from_bytes(&ssh.public_key)?.verify(b"session", &Signature::from_bytes(&signed.signature))?;
    for sealed in ["launcher", "login"] {
        assert!(reveal(&path, &tpm, sealed, None).is_err());
    }
    remove(&path, "github")?;
    assert_eq!(list(&path)?.len(), 2);
    Ok(())
}

#[test]
#[ignore = "requires swtpm"]
fn after_a_clear_nothing_is_read_and_nothing_more_is_sealed_to_the_dead_key() -> TestResult {
    let swtpm = Swtpm::start()?;
    let tpm = swtpm.engine();
    let (_temporary, path) = state_directory()?;
    add(&path, &tpm, "token", "", b"value", false)?;
    swtpm.clear()?;
    let before = fs::read(path.join(VAULT_FILE_NAME))?;
    assert!(reveal(&path, &tpm, "token", None).is_err_and(|error| changed(&error)));
    assert!(add(&path, &tpm, "other", "", b"value", false).is_err_and(|error| changed(&error)));
    assert!(keygen(&path, &tpm, "key", "").is_err_and(|error| changed(&error)));
    assert_eq!(fs::read(path.join(VAULT_FILE_NAME))?, before);
    // The documented way out: a new vault beside the retired file.
    fs::rename(path.join(VAULT_FILE_NAME), path.join("vault.cbor.retired"))?;
    add(&path, &tpm, "token", "", b"again", false)?;
    assert_eq!(reveal(&path, &tpm, "token", None)?.as_slice(), b"again");
    Ok(())
}

#[test]
#[ignore = "requires swtpm"]
fn an_altered_vault_is_refused() -> TestResult {
    let swtpm = Swtpm::start()?;
    let tpm = swtpm.engine();
    let (_temporary, path) = state_directory()?;
    add(&path, &tpm, "token", "", b"value", false)?;
    let file = path.join(VAULT_FILE_NAME);
    let original = fs::read(&file)?;
    let document = super::decode(&original)?;
    // The last byte of the wrapped private key, then of the ciphertext.
    let wrapped = original
        .windows(document.key.bytes.len())
        .position(|window| window == document.key.bytes)
        .ok_or("no key")?
        + document.key.bytes.len()
        - 1;
    for at in [wrapped, original.len() - 1] {
        let mut altered = original.clone();
        *altered.get_mut(at).ok_or("short")? ^= 1;
        fs::write(&file, &altered)?;
        assert!(reveal(&path, &tpm, "token", None).is_err(), "{at}");
    }
    fs::write(&file, &original)?;
    assert_eq!(reveal(&path, &tpm, "token", None)?.as_slice(), b"value");
    Ok(())
}

#[test]
#[ignore = "requires swtpm"]
fn owner_presence_is_refused_before_any_work() -> TestResult {
    let swtpm = Swtpm::start()?;
    let (_temporary, path) = state_directory()?;
    let mut leaves = 0;
    let refused = lms_keygen(&path, &swtpm.engine(), "nc0", "", |_, _| leaves += 1);
    assert!(matches!(refused, Err(VaultError::PresenceUnavailable)));
    assert_eq!(leaves, 0);
    assert!(!path.join(VAULT_FILE_NAME).exists());
    // A file-held key never opens a TPM's vault.
    add(&path, &swtpm.engine(), "token", "", b"value", false)?;
    assert!(reveal(&path, &Software, "token", None).is_err());
    Ok(())
}
