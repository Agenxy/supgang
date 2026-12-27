//! Encoding, bounds and refusals, on every platform and without a TPM.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use super::{
    super::custody::*,
    Blob, Engine, Role,
    client::{FLUSH_CONTEXT, GET_CAPABILITY, MAX_MESSAGE_BYTES, Tpm, Transport},
    session,
    template::{PublicArea, coordinates},
    wire::{Malformed, Reader, put_sized},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Sent = Arc<Mutex<Vec<Vec<u8>>>>;

const SRK_TEMPLATE_PREFIX: &str = "0023000b00030472000000060080004300100003001000200000";

struct Script {
    responses: VecDeque<Vec<u8>>,
    sent: Sent,
}

impl Transport for Script {
    fn exchange(&mut self, command: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(command.to_vec());
        self.responses
            .pop_front()
            .map(Zeroizing::new)
            .ok_or(UnavailableReason::TpmDevice(5))
    }
}

fn scripted(responses: &[Vec<u8>]) -> (Tpm, Sent) {
    let sent = Sent::default();
    let script = Script {
        responses: responses.iter().cloned().collect(),
        sent: Arc::clone(&sent),
    };
    (
        Tpm::new(Box::new(script), Instant::now() + Duration::from_secs(30)),
        sent,
    )
}

fn sent(log: &Sent) -> Vec<Vec<u8>> {
    log.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

fn response(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(10 + body.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A public area for `role` around a fresh software key.
fn area(role: Role) -> Result<PublicArea, Box<dyn std::error::Error>> {
    let (x, y) = coordinates(&session::random_key()?.public_key()).map_err(|_| "point")?;
    let template = role.template().map_err(|_| "template")?;
    let mut bytes = template.get(..template.len() - 68).ok_or("length")?.to_vec();
    put_sized(&mut bytes, &x).map_err(|_| "x")?;
    put_sized(&mut bytes, &y).map_err(|_| "y")?;
    Ok(PublicArea::parse(&bytes, role).map_err(|_| "area")?)
}

fn blob(role: Role) -> Result<Blob, Box<dyn std::error::Error>> {
    Ok(Blob {
        role,
        parent: area(Role::Parent)?,
        public: area(role)?,
        private: vec![7; 126],
    })
}

#[test]
fn the_parent_is_the_standard_storage_template_byte_for_byte() -> TestResult {
    let template = hex::encode(Role::Parent.template().map_err(|_| "template")?);
    assert!(template.starts_with(SRK_TEMPLATE_PREFIX), "{template}");
    assert_eq!(template.len(), 2 * 90);
    // fixedTPM and fixedParent, bits 1 and 4, on every key.
    for role in [Role::Parent, Role::Signing, Role::Agreement] {
        let bytes = role.template().map_err(|_| "template")?;
        assert_eq!(bytes.get(7).map(|byte| byte & 0x12), Some(0x12), "{role:?}");
    }
    Ok(())
}

#[test]
fn a_public_area_must_match_its_role_exactly() -> TestResult {
    for role in [Role::Parent, Role::Signing, Role::Agreement] {
        let good = area(role)?.bytes;
        // Any other algorithm, attribute or size refuses, above all a cleared
        // fixedTPM or fixedParent.
        for at in 0..good.len() - 68 {
            let mut bad = good.clone();
            *bad.get_mut(at).ok_or("length")? ^= 2;
            assert_eq!(PublicArea::parse(&bad, role), Err(Malformed), "{role:?} {at}");
        }
        for length in 0..good.len() {
            assert!(PublicArea::parse(good.get(..length).ok_or("length")?, role).is_err());
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(PublicArea::parse(&trailing, role).is_err());
        let mut off_curve = good;
        *off_curve.last_mut().ok_or("empty")? ^= 1;
        assert!(PublicArea::parse(&off_curve, role).is_err());
    }
    Ok(())
}

#[test]
fn integers_are_padded_and_lengths_are_bounded() {
    assert_eq!(Reader::new(&[0, 1, 9]).integer().map(|v| v[31]), Ok(9));
    assert_eq!(Reader::new(&[0, 0]).integer(), Ok([0; 32]));
    assert_eq!(
        Reader::new(&[&[0, 33][..], &[1; 33]].concat()).integer(),
        Err(Malformed)
    );
    assert_eq!(Reader::new(&[0xff, 0xff, 1]).sized(65_535), Err(Malformed));
    assert_eq!(Reader::new(&[0, 2, 1, 1]).sized(1), Err(Malformed));
    assert_eq!(put_sized(&mut Vec::new(), &vec![0; 65_536]), Err(Malformed));
}

#[test]
fn records_round_trip_and_refuse_every_other_spelling() -> TestResult {
    for role in [Role::Signing, Role::Agreement] {
        let blob = blob(role)?;
        let sealed = blob.seal()?;
        assert_eq!(sealed.kind, CustodyKind::Tpm2);
        assert_eq!(Blob::open(&sealed, role)?, blob);
        let refused = |bytes: Vec<u8>| {
            matches!(
                Blob::open(
                    &SealedKey {
                        kind: CustodyKind::Tpm2,
                        bytes
                    },
                    role
                ),
                Err(CustodyError::InvalidSealedKey)
            )
        };
        for length in 0..sealed.bytes.len() {
            assert!(
                refused(sealed.bytes.get(..length).ok_or("length")?.to_vec()),
                "{length}"
            );
        }
        let mut trailing = sealed.bytes.clone();
        trailing.push(0);
        assert!(refused(trailing));
        let mut long_form = vec![0x98, 5];
        long_form.extend_from_slice(sealed.bytes.get(1..).ok_or("length")?);
        assert!(refused(long_form));
        for (at, value) in [(1, 2), (2, 3), (2, 0)] {
            let mut changed = sealed.bytes.clone();
            *changed.get_mut(at).ok_or("length")? = value;
            assert!(refused(changed), "{at} {value}");
        }
        let mut oversized = blob;
        oversized.private = vec![7; 1025];
        assert!(refused(oversized.seal()?.bytes.clone()));
        let other = if role == Role::Signing {
            Role::Agreement
        } else {
            Role::Signing
        };
        assert!(matches!(
            Blob::open(&sealed, other),
            Err(CustodyError::InvalidSealedKey)
        ));
        for kind in [CustodyKind::SecureEnclave, CustodyKind::File, CustodyKind::SecurityKey] {
            let foreign = SealedKey {
                kind,
                bytes: sealed.bytes.clone(),
            };
            assert!(matches!(Blob::open(&foreign, role), Err(CustodyError::KindMismatch)));
        }
    }
    assert!(
        Blob {
            role: Role::Parent,
            ..blob(Role::Signing)?
        }
        .seal()
        .is_err()
    );
    Ok(())
}

#[test]
fn malformed_responses_are_refused() {
    let good = response(0x8001, 0, &[1, 2, 3]);
    let (mut tpm, log) = scripted(std::slice::from_ref(&good));
    assert_eq!(
        tpm.plain(GET_CAPABILITY, &[9]).map(|body| body.to_vec()),
        Ok(vec![1, 2, 3])
    );
    assert_eq!(sent(&log), [vec![0x80, 1, 0, 0, 0, 11, 0, 0, 1, 0x7a, 9]]);

    let mut truncated = good.clone();
    truncated.pop();
    let mut trailing = good;
    trailing.push(0);
    for bad in [
        vec![],
        vec![0x80, 1, 0],
        truncated,
        trailing,
        response(0x8002, 0, &[]),
        response(0x1234, 0, &[]),
        // A refusal carries nothing after its code.
        response(0x8001, 0x101, &[0]),
        response(0x8001, 0, &vec![0; MAX_MESSAGE_BYTES]),
    ] {
        let (mut tpm, _) = scripted(&[bad]);
        assert_eq!(
            tpm.plain(GET_CAPABILITY, &[]).err(),
            Some(UnavailableReason::TpmProtocol)
        );
    }
    let (mut tpm, log) = scripted(&[]);
    assert_eq!(
        tpm.plain(GET_CAPABILITY, &vec![0; MAX_MESSAGE_BYTES]).err(),
        Some(UnavailableReason::TpmProtocol)
    );
    assert!(sent(&log).is_empty(), "an oversized command was sent");
}

#[test]
fn refusals_keep_their_meaning() {
    for (tag, code, reason) in [
        (0x8001, 0x101, UnavailableReason::TpmRefused(0x101)),
        // What a TPM 1.2 says to a tag it does not know.
        (0x00c4, 0x1e, UnavailableReason::TpmUnsupported),
    ] {
        let (mut tpm, _) = scripted(&[response(tag, code, &[])]);
        assert_eq!(tpm.plain(GET_CAPABILITY, &[]).err(), Some(reason));
    }
    // Bad authorization for the owner hierarchy, and that hierarchy disabled.
    for code in [0x9a2, 0x98e, 0x185] {
        let (mut tpm, _) = scripted(&[response(0x8001, code, &[])]);
        assert_eq!(tpm.create_primary().err(), Some(UnavailableReason::TpmOwnerAuth));
    }
}

#[test]
fn a_busy_tpm_is_asked_again_a_bounded_number_of_times() {
    let busy = response(0x8001, 0x922, &[]);
    let (mut tpm, log) = scripted(&[busy.clone(), busy.clone(), response(0x8001, 0, &[])]);
    assert!(tpm.plain(GET_CAPABILITY, &[]).is_ok());
    assert_eq!(sent(&log).len(), 3);
    let (mut tpm, log) = scripted(&vec![busy; 20]);
    assert_eq!(tpm.plain(GET_CAPABILITY, &[]).err(), Some(UnavailableReason::TpmBusy));
    assert_eq!(sent(&log).len(), 8);
}

#[test]
fn missing_algorithms_and_an_owner_password_are_found_before_any_key_is_made() {
    let algorithm = |id: u16| {
        response(
            0x8001,
            0,
            &[&[1, 0, 0, 0, 0, 0, 0, 0, 1][..], &id.to_be_bytes(), &[0; 4]].concat(),
        )
    };
    let curve = |id: u16| {
        response(
            0x8001,
            0,
            &[&[0, 0, 0, 0, 8, 0, 0, 0, 1][..], &id.to_be_bytes()].concat(),
        )
    };
    let permanent = |bits: u8| response(0x8001, 0, &[0, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 2, 0, 0, 0, 0, bits]);
    let all: Vec<_> = [0x23, 0x18, 0x19, 0x0b, 0x05, 0x0a, 0x06, 0x43]
        .into_iter()
        .map(algorithm)
        .collect();
    let check = |responses: Vec<Vec<u8>>| scripted(&responses).0.require_support();
    assert_eq!(check([&all[..], &[curve(3), permanent(0)]].concat()), Ok(()));
    assert_eq!(
        check([&all[..], &[curve(3), permanent(1)]].concat()),
        Err(UnavailableReason::TpmOwnerAuth)
    );
    // The TPM answers with the next curve it has, P-384, or with none.
    assert_eq!(
        check([&all[..], &[curve(4)]].concat()),
        Err(UnavailableReason::TpmUnsupported)
    );
    let none = response(0x8001, 0, &[0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(check(vec![none]), Err(UnavailableReason::TpmUnsupported));
    let two = response(0x8001, 0, &[&[0, 0, 0, 0, 0, 0, 0, 0, 2][..], &[0; 12]].concat());
    assert_eq!(check(vec![two]), Err(UnavailableReason::TpmProtocol));
}

#[test]
fn a_handle_is_flushed_even_when_the_rest_of_its_response_is_malformed() -> TestResult {
    let (mut tpm, log) = scripted(&[response(0x8002, 0, &[0x80, 0, 0, 1, 0xff])]);
    assert_eq!(tpm.create_primary().err(), Some(UnavailableReason::TpmProtocol));
    drop(tpm);
    let sent = sent(&log);
    let last = sent.last().ok_or("nothing sent")?;
    assert_eq!(last.get(6..10), Some(&FLUSH_CONTEXT.to_be_bytes()[..]));
    assert_eq!(last.get(10..), Some(&[0x80, 0, 0, 1][..]));
    Ok(())
}

struct Stuck(Duration);

impl Transport for Stuck {
    fn exchange(&mut self, _command: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        std::thread::sleep(self.0);
        Ok(Zeroizing::new(response(0x8001, 0, &[])))
    }
}

#[test]
fn a_silent_tpm_costs_no_more_than_the_limit() {
    let engine = Engine::new(|| Ok(Box::new(Stuck(Duration::from_secs(2)))));
    let ask = |limit| {
        let started = Instant::now();
        let result = engine.run(limit, |tpm| {
            tpm.plain(GET_CAPABILITY, &[])?;
            // Never sent: the deadline has passed by now.
            Ok(tpm.plain(GET_CAPABILITY, &[]).map(|_| ())?)
        });
        assert!(started.elapsed() < Duration::from_millis(1500));
        result
    };
    assert!(matches!(
        ask(Duration::from_millis(100)),
        Err(CustodyError::Unavailable(UnavailableReason::TpmTimedOut))
    ));
    // The first operation still occupies the TPM, so the second never starts.
    assert!(matches!(
        ask(Duration::from_millis(100)),
        Err(CustodyError::Unavailable(UnavailableReason::TpmBusy))
    ));
    // Once it has returned, the slot is free again.
    assert!(engine.run(Duration::from_secs(20), |_| Ok(())).is_ok());
}

#[test]
fn an_expired_operation_sends_nothing() {
    let sent = Sent::default();
    let script = Script {
        responses: VecDeque::from([response(0x8001, 0, &[])]),
        sent: Arc::clone(&sent),
    };
    let mut tpm = Tpm::new(Box::new(script), Instant::now());
    assert_eq!(
        tpm.plain(GET_CAPABILITY, &[]).err(),
        Some(UnavailableReason::TpmTimedOut)
    );
    assert!(sent.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
}

#[test]
fn owner_presence_is_refused_before_the_tpm_is_touched() {
    let engine = Engine::new(|| Err(UnavailableReason::TpmMissing));
    assert!(matches!(
        CustodyProvider::generate(&engine, PresencePolicy::Required),
        Err(CustodyError::PresenceUnsupported)
    ));
    assert_eq!(
        CustodyProvider::availability(&engine),
        Availability::Unavailable(UnavailableReason::TpmMissing)
    );
    assert!(matches!(
        CustodyProvider::generate(&engine, PresencePolicy::Unattended),
        Err(CustodyError::Unavailable(UnavailableReason::TpmMissing))
    ));
}

#[test]
fn key_derivation_covers_every_input_and_every_block() -> TestResult {
    let derive = |key: &[u8], label: &[u8], u: &[u8], v: &[u8], bytes| {
        session::kdf_a(key, label, u, v, bytes)
            .map(|out| out.to_vec())
            .map_err(|_| "derivation")
    };
    let base = derive(b"key", b"XOR", b"u", b"v", 68)?;
    assert_eq!(base.len(), 68);
    assert_ne!(base.get(..32), base.get(32..64));
    for other in [
        derive(b"kez", b"XOR", b"u", b"v", 68)?,
        derive(b"key", b"ATH", b"u", b"v", 68)?,
        derive(b"key", b"XOR", b"w", b"v", 68)?,
        derive(b"key", b"XOR", b"u", b"w", 68)?,
        derive(b"key", b"XOR", b"u", b"v", 67)?,
    ] {
        assert_ne!(base.get(..32), other.get(..32));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn each_reason_a_device_cannot_be_opened_is_named() -> TestResult {
    use super::device::open_at;
    use std::os::unix::fs::PermissionsExt;
    assert!(
        !rustix::process::geteuid().is_root(),
        "permission checks mean nothing as root"
    );
    let directory = crate::storage::test_tempdir()?;
    let (manager, direct) = (directory.path().join("tpmrm0"), directory.path().join("tpm0"));
    let reason = || open_at(&manager, &direct).err();
    assert_eq!(reason(), Some(UnavailableReason::TpmMissing));
    std::fs::write(&direct, b"")?;
    assert_eq!(reason(), Some(UnavailableReason::TpmUnsupported));
    std::fs::write(&manager, b"")?;
    std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o000))?;
    assert_eq!(reason(), Some(UnavailableReason::TpmPermission));
    // An ordinary file in that place is not a TPM.
    std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(reason(), Some(UnavailableReason::TpmMissing));
    assert!(UnavailableReason::TpmPermission.to_string().contains("tss"));
    Ok(())
}
