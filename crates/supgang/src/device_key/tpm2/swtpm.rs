//! The real protocol against `swtpm`, a software TPM 2.0, over its socket.
//!
//! These tests are ignored by default and run by `supgang-quality -- ci-tpm`.
//! They never look at this computer's own TPM, and fail without `swtpm`.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use super::{
    super::{custody::*, *},
    Blob, Engine, Role,
    client::{ECDH_ZGEN, FLUSH_CONTEXT, LOAD, MAX_MESSAGE_BYTES, SIGN, Tpm, Transport},
    session,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Tamper = dyn Fn(u32, &mut Vec<u8>) + Send + Sync;

const DOMAIN: &[u8] = b"supgang/custody-test/v1\0";
const LOCKOUT: u32 = 0x4000_000A;
const OWNER: u32 = 0x4000_0001;
const TPM2_CLEAR: u32 = 0x126;
const HIERARCHY_CHANGE_AUTH: u32 = 0x129;
const TRANSIENT: u32 = 0x8000_0000;
const HMAC_SESSION: u32 = 0x0200_0000;
const NV_INDEX: u32 = 0x0100_0000;
const PERSISTENT: u32 = 0x8100_0000;

/// One software TPM with its state in a temporary directory.
pub struct Swtpm {
    child: Child,
    directory: tempfile::TempDir,
    /// Every command and response, in order, as they crossed the socket.
    traffic: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Swtpm {
    pub fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = crate::storage::test_tempdir()?;
        let child = spawn(directory.path())?;
        Ok(Self {
            child,
            directory,
            traffic: Arc::default(),
        })
    }

    fn stop(&mut self) {
        let _killed = self.child.kill();
        let _reaped = self.child.wait();
    }

    /// Cuts the power and starts again from the same persistent state.
    pub fn restart(&mut self) -> TestResult {
        self.stop();
        self.child = spawn(self.directory.path())?;
        Ok(())
    }

    fn socket(&self) -> PathBuf {
        self.directory.path().join("socket")
    }

    pub fn engine(&self) -> Engine {
        self.tampering(|_, _| {})
    }

    /// An engine whose responses pass through `tamper`, with their command.
    fn tampering(&self, tamper: impl Fn(u32, &mut Vec<u8>) + Send + Sync + 'static) -> Engine {
        let (path, traffic) = (self.socket(), Arc::clone(&self.traffic));
        let tamper: Arc<Tamper> = Arc::new(tamper);
        Engine::new(move || {
            let stream = UnixStream::connect(&path).map_err(|_| UnavailableReason::TpmMissing)?;
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .map_err(|_| UnavailableReason::TpmMissing)?;
            Ok(Box::new(Socket {
                stream,
                traffic: Arc::clone(&traffic),
                tamper: Arc::clone(&tamper),
            }))
        })
    }

    fn tpm(&self) -> Result<Tpm, UnavailableReason> {
        Ok(Tpm::new(
            (self.engine().open)()?,
            Instant::now() + Duration::from_secs(20),
        ))
    }

    fn password(&self, code: u32, handle: u32, parameters: &[u8]) -> TestResult {
        self.tpm()?
            .with_sessions(code, handle, &[0x40, 0, 0, 9, 0, 0, 0, 0, 0], parameters, false)?;
        Ok(())
    }

    /// What a firmware menu's "clear TPM" does.
    pub fn clear(&self) -> TestResult {
        self.password(TPM2_CLEAR, LOCKOUT, &[])
    }

    fn assert_nothing_loaded(&self) -> TestResult {
        let mut tpm = self.tpm()?;
        for kind in [TRANSIENT, HMAC_SESSION, NV_INDEX, PERSISTENT] {
            assert_eq!(tpm.first_handle(kind)?, None, "{kind:#x}");
        }
        Ok(())
    }

    fn take_traffic(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.traffic.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

fn spawn(directory: &std::path::Path) -> Result<Child, Box<dyn std::error::Error>> {
    let socket = directory.join("socket");
    let _stale = std::fs::remove_file(&socket);
    let mut child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg("--tpmstate")
        .arg(format!("dir={}", directory.display()))
        .arg("--server")
        .arg(format!("type=unixio,path={}", socket.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("these tests need swtpm on PATH: {error}"))?;
    let until = Instant::now() + Duration::from_secs(20);
    while !socket.exists() {
        if let Some(status) = child.try_wait()? {
            return Err(format!("swtpm ended at once: {status}").into());
        }
        if Instant::now() > until {
            let _killed = child.kill();
            let _reaped = child.wait();
            return Err("swtpm opened no socket".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(child)
}

struct Socket {
    stream: UnixStream,
    traffic: Arc<Mutex<Vec<Vec<u8>>>>,
    tamper: Arc<Tamper>,
}

impl Transport for Socket {
    fn exchange(&mut self, command: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        let failed = |_: std::io::Error| UnavailableReason::TpmMissing;
        self.stream.write_all(command).map_err(failed)?;
        let mut header = [0_u8; 10];
        self.stream.read_exact(&mut header).map_err(failed)?;
        let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
        let size = usize::try_from(size).map_err(|_| UnavailableReason::TpmProtocol)?;
        assert!((10..=MAX_MESSAGE_BYTES).contains(&size));
        let mut response = header.to_vec();
        response.resize(size, 0);
        self.stream
            .read_exact(response.get_mut(10..).unwrap_or_default())
            .map_err(failed)?;
        let mut traffic = self.traffic.lock().unwrap_or_else(PoisonError::into_inner);
        traffic.push(command.to_vec());
        traffic.push(response.clone());
        drop(traffic);
        (self.tamper)(code(command), &mut response);
        Ok(Zeroizing::new(response))
    }
}

fn code(command: &[u8]) -> u32 {
    command
        .get(6..10)
        .and_then(|bytes| bytes.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

fn contains(traffic: &[Vec<u8>], secret: &[u8]) -> bool {
    traffic
        .iter()
        .any(|message| message.windows(secret.len()).any(|window| window == secret))
}

#[test]
#[ignore = "requires swtpm"]
fn a_signing_key_survives_a_restart_and_signs_with_low_s() -> TestResult {
    let mut swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    assert_eq!(engine.availability(), Availability::Ready);
    let key = CustodyProvider::generate(&engine, PresencePolicy::Unattended)?;
    assert_eq!(key.custody(), Custody::Hardware);
    let stored = key.sealed_key()?.encode()?;
    swtpm.restart()?;
    let restored = CustodyProvider::load(&engine, &SealedKey::decode(&stored)?)?;
    assert_eq!(restored.public_key(), key.public_key());
    // A TPM does not normalize: about half of these come back with a high s.
    let mut normalized = 0;
    for round in 0_u8..24 {
        swtpm.take_traffic();
        let signature = restored.sign_domain(DOMAIN, &[round])?;
        key.public_key().verify_domain(DOMAIN, &[round], &signature)?;
        let sent = signature.to_bytes();
        let low = sent.get(32..).ok_or("length")?;
        normalized += u32::from(!contains(&swtpm.take_traffic(), low));
    }
    assert!(normalized > 0, "the TPM never returned a high s");
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn agreement_matches_software_and_never_crosses_the_bus_in_clear() -> TestResult {
    let swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    let (sealed, public) = engine.generate_agreement()?;
    let recipient = p256::PublicKey::from_sec1_bytes(&public)?;
    for _round in 0..16 {
        let ephemeral = session::random_key()?;
        let peer: [u8; 33] = p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&ephemeral.public_key(), true)
            .as_bytes()
            .try_into()?;
        swtpm.take_traffic();
        let shared = engine.agree(&sealed, &peer)?;
        assert_eq!(shared, session::agreed_x(&ephemeral, &recipient));
        let traffic = swtpm.take_traffic();
        assert!(traffic.iter().any(|message| code(message) == ECDH_ZGEN));
        assert!(!contains(&traffic, shared.as_ref()));
    }
    // The control: the same command without the session does show the secret.
    let ephemeral = session::random_key()?;
    let (x, y) = super::template::coordinates(&ephemeral.public_key()).map_err(|_| "point")?;
    let blob = Blob::open(&sealed, Role::Agreement)?;
    let mut tpm = swtpm.tpm()?;
    let (parent, _) = tpm.create_primary()?;
    let key = tpm.load(parent, &blob.private, &blob.public)?.ok_or("refused")?;
    let parameters = [&[0, 68, 0, 32][..], &x, &[0, 32], &y].concat();
    tpm.with_sessions(ECDH_ZGEN, key, &[0x40, 0, 0, 9, 0, 0, 0, 0, 0], &parameters, false)?;
    drop(tpm);
    assert!(contains(
        &swtpm.take_traffic(),
        session::agreed_x(&ephemeral, &recipient).as_ref()
    ));
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn an_altered_agreement_answer_is_refused_and_leaves_nothing_loaded() -> TestResult {
    let swtpm = Swtpm::start()?;
    let (sealed, public) = swtpm.engine().generate_agreement()?;
    // The first byte of the encrypted point, the session attributes, and the
    // last byte of the response's authentication.
    for from_end in [1_usize, 35, 80] {
        let engine = swtpm.tampering(move |code, response| {
            if code == ECDH_ZGEN {
                let at = response.len() - from_end;
                if let Some(byte) = response.get_mut(at) {
                    *byte ^= 0x40;
                }
            }
        });
        assert!(
            matches!(
                engine.agree(&sealed, &public),
                Err(CustodyError::Unavailable(UnavailableReason::TpmProtocol))
            ),
            "{from_end}"
        );
        swtpm.assert_nothing_loaded()?;
    }
    // A truncated load answer still names the handle to flush.
    let engine = swtpm.tampering(|code, response| {
        if code == LOAD {
            response.truncate(20);
            if let Some(size) = response.get_mut(2..6) {
                size.copy_from_slice(&20_u32.to_be_bytes());
            }
        }
    });
    assert!(engine.agree(&sealed, &public).is_err());
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn a_false_signature_is_not_returned() -> TestResult {
    let swtpm = Swtpm::start()?;
    let key = CustodyProvider::generate(&swtpm.engine(), PresencePolicy::Unattended)?;
    let engine = swtpm.tampering(|code, response| {
        if code == SIGN {
            // The last byte of s, before the five bytes of authorization.
            let at = response.len() - 6;
            if let Some(byte) = response.get_mut(at) {
                *byte ^= 1;
            }
        }
    });
    let forged = CustodyProvider::load(&engine, &key.sealed_key()?)?;
    assert_eq!(
        forged.sign_domain(DOMAIN, b"message"),
        Err(DeviceKeyError::InvalidSignature)
    );
    // Nor is a key whose first use fails ever handed out.
    assert!(CustodyProvider::generate(&engine, PresencePolicy::Unattended).is_err());
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn altered_and_foreign_records_are_told_apart() -> TestResult {
    let swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    let (sealed, public) = engine.generate_agreement()?;
    let mut damaged = Blob::open(&sealed, Role::Agreement)?;
    *damaged.private.last_mut().ok_or("empty")? ^= 1;
    assert!(matches!(
        engine.agree(&damaged.seal()?, &public),
        Err(CustodyError::InvalidSealedKey)
    ));
    // Another key's public half with this key's private half.
    let mut mixed = Blob::open(&sealed, Role::Agreement)?;
    mixed.public = Blob::open(&engine.generate_agreement()?.0, Role::Agreement)?.public;
    assert!(matches!(
        engine.agree(&mixed.seal()?, &public),
        Err(CustodyError::InvalidSealedKey)
    ));
    // A signing key is never an agreement key, nor the reverse.
    let signing = CustodyProvider::generate(&engine, PresencePolicy::Unattended)?.sealed_key()?;
    assert!(matches!(
        engine.agree(&signing, &public),
        Err(CustodyError::InvalidSealedKey)
    ));
    assert!(matches!(
        CustodyProvider::load(&engine, &sealed),
        Err(CustodyError::InvalidSealedKey)
    ));
    // The same record on another computer.
    let other = Swtpm::start()?;
    assert!(matches!(
        other.engine().agree(&sealed, &public),
        Err(CustodyError::Unavailable(UnavailableReason::TpmChanged))
    ));
    engine.agree(&sealed, &public)?;
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn clearing_the_tpm_is_reported_and_new_keys_still_work() -> TestResult {
    let swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    let signer = CustodyProvider::generate(&engine, PresencePolicy::Unattended)?;
    swtpm.clear()?;
    let changed = UnavailableReason::TpmChanged;
    assert_eq!(
        signer.sign_domain(DOMAIN, b"message"),
        Err(DeviceKeyError::CustodyRefused(changed))
    );
    assert!(matches!(
        CustodyProvider::load(&engine, &signer.sealed_key()?),
        Err(CustodyError::Unavailable(reason)) if reason == changed
    ));
    CustodyProvider::generate(&engine, PresencePolicy::Unattended)?.sign_domain(DOMAIN, b"message")?;
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn an_owner_password_is_reported_and_left_alone() -> TestResult {
    let swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    let (sealed, public) = engine.generate_agreement()?;
    swtpm.password(HIERARCHY_CHANGE_AUTH, OWNER, b"\0\x04pass")?;
    let refused = UnavailableReason::TpmOwnerAuth;
    assert_eq!(engine.availability(), Availability::Unavailable(refused));
    assert!(matches!(
        engine.agree(&sealed, &public),
        Err(CustodyError::Unavailable(reason)) if reason == refused
    ));
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn only_the_listed_commands_are_ever_sent() -> TestResult {
    let swtpm = Swtpm::start()?;
    let engine = swtpm.engine();
    assert_eq!(engine.availability(), Availability::Ready);
    let (sealed, public) = engine.generate_agreement()?;
    engine.agree(&sealed, &public)?;
    engine.check_agreement(&sealed)?;
    CustodyProvider::generate(&engine, PresencePolicy::Unattended)?.sign_domain(DOMAIN, b"message")?;
    let mut sent: Vec<u32> = swtpm.take_traffic().iter().step_by(2).map(|c| code(c)).collect();
    sent.sort_unstable();
    sent.dedup();
    assert_eq!(
        sent,
        [
            super::client::CREATE_PRIMARY,
            super::client::CREATE,
            ECDH_ZGEN,
            LOAD,
            SIGN,
            FLUSH_CONTEXT,
            super::client::START_AUTH_SESSION,
            super::client::GET_CAPABILITY,
        ]
    );
    swtpm.assert_nothing_loaded()
}

#[test]
#[ignore = "requires swtpm"]
fn a_key_cannot_be_exported_by_the_tpm_that_made_it() -> TestResult {
    const DUPLICATE: u32 = 0x14B;
    let swtpm = Swtpm::start()?;
    let blob = Blob::open(&swtpm.engine().generate_agreement()?.0, Role::Agreement)?;
    let mut tpm = swtpm.tpm()?;
    let (parent, public) = tpm.create_primary()?;
    assert_eq!(public, blob.parent);
    let key = tpm.load(parent, &blob.private, &blob.public)?.ok_or("refused")?;
    // newParentHandle NULL, no inner key, no symmetric algorithm.
    let mut handles = 0x4000_0007_u32.to_be_bytes().to_vec();
    handles.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]);
    let mut body = key.to_be_bytes().to_vec();
    body.extend_from_slice(&handles);
    assert!(matches!(
        tpm.raw_with_sessions(DUPLICATE, &body),
        Err(UnavailableReason::TpmRefused(_))
    ));
    Ok(())
}
