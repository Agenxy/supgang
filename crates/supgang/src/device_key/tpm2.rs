//! Linux TPM 2.0 custody, spoken straight to the kernel's resource manager.
//!
//! There is no TSS library and no `unsafe`: a small bounded command layer
//! (`tpm2/client.rs`) writes to `/dev/tpmrm0`. A key is made inside the TPM
//! under a storage parent that the TPM recreates from a fixed template, and is
//! stored only as the record in `tpm2/blob.rs`, which that TPM alone can load.
//! `fixedTPM` and `fixedParent` make it impossible to move elsewhere.
//!
//! Clearing the TPM destroys the seed the parent comes from, and with it every
//! key made before. That is reported as such, and never answered with a file key.
//!
//! A TPM has no way to ask whether the owner is there. A PIN is something a
//! program can replay, so `PresencePolicy::Required` is refused.

use std::{
    sync::{Arc, Condvar, Mutex, PoisonError, mpsc},
    time::{Duration, Instant},
};

use p256::{PublicKey, ecdsa::signature::hazmat::PrehashVerifier, elliptic_curve::sec1::ToSec1Point};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    Custody, DeviceKeyError, DevicePublicKey, DeviceSignature, DeviceSigner,
    custody::{Availability, CustodyError, CustodyKind, CustodyProvider, PresencePolicy, SealedKey, UnavailableReason},
    domain_digest, signature,
};
use blob::Blob;
use client::{Tpm, Transport};
use session::Loaded;
use template::Role;

mod blob;
mod client;
#[cfg(target_os = "linux")]
mod device;
mod session;
mod template;
mod wire;

#[cfg(test)]
pub(crate) mod swtpm;
#[cfg(test)]
mod tests;

const PROBE_LIMIT: Duration = Duration::from_secs(5);
/// Loading the parent and one key, and one use of it, on a slow discrete TPM.
const USE_LIMIT: Duration = Duration::from_secs(30);
const CREATE_LIMIT: Duration = Duration::from_mins(1);
const SELF_TEST: &[u8] = b"supgang/tpm2-self-test/v1\0";

type Opener = dyn Fn() -> Result<Box<dyn Transport>, UnavailableReason> + Send + Sync;

/// One TPM and the way to reach it. Clones share one slot, so a single
/// operation runs at a time and the others wait for it inside their own limit.
#[derive(Clone)]
pub(crate) struct Engine {
    open: Arc<Opener>,
    slot: Arc<Slot>,
}

#[derive(Default)]
struct Slot {
    busy: Mutex<bool>,
    freed: Condvar,
}

impl Slot {
    fn take(self: &Arc<Self>, limit: Duration) -> Result<Taken, UnavailableReason> {
        let (mut busy, _) = self
            .freed
            .wait_timeout_while(
                self.busy.lock().unwrap_or_else(PoisonError::into_inner),
                limit,
                |busy| *busy,
            )
            .unwrap_or_else(PoisonError::into_inner);
        if *busy {
            return Err(UnavailableReason::TpmBusy);
        }
        *busy = true;
        drop(busy);
        Ok(Taken(Arc::clone(self)))
    }
}

struct Taken(Arc<Slot>);

impl Drop for Taken {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.0.freed.notify_one();
    }
}

impl Engine {
    pub(crate) fn new(
        open: impl Fn() -> Result<Box<dyn Transport>, UnavailableReason> + Send + Sync + 'static,
    ) -> Self {
        Self {
            open: Arc::new(open),
            slot: Arc::default(),
        }
    }

    /// This computer's TPM.
    #[cfg(target_os = "linux")]
    pub(crate) fn device() -> Self {
        static DEVICE: std::sync::LazyLock<Engine> = std::sync::LazyLock::new(|| Engine::new(device::open));
        DEVICE.clone()
    }

    /// Runs `work` on its own thread, because a read from the kernel's TPM
    /// device cannot be interrupted. A thread that outlives its limit sends no
    /// further command, flushes what it loaded, and keeps the slot until then.
    fn run<T: Send + 'static>(
        &self,
        limit: Duration,
        work: impl FnOnce(&mut Tpm) -> Result<T, CustodyError> + Send + 'static,
    ) -> Result<T, CustodyError> {
        let deadline = Instant::now() + limit;
        let taken = self.slot.take(limit)?;
        let open = Arc::clone(&self.open);
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("supgang-tpm".to_owned())
            .spawn(move || {
                let result = open()
                    .map_err(CustodyError::from)
                    .and_then(|transport| work(&mut Tpm::new(transport, deadline)));
                drop(taken);
                let _abandoned = send.send(result);
            })
            .map_err(|error| UnavailableReason::TpmDevice(error.raw_os_error().unwrap_or(-1)))?;
        receive
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| {
                Err(match error {
                    mpsc::RecvTimeoutError::Timeout => UnavailableReason::TpmTimedOut,
                    mpsc::RecvTimeoutError::Disconnected => UnavailableReason::TpmProtocol,
                }
                .into())
            })
    }

    fn availability(&self) -> Availability {
        match self.run(PROBE_LIMIT, |tpm| Ok(tpm.require_support()?)) {
            Ok(()) => Availability::Ready,
            Err(CustodyError::Unavailable(reason)) => Availability::Unavailable(reason),
            Err(_) => Availability::Unavailable(UnavailableReason::TpmProtocol),
        }
    }

    /// Makes a key, then uses it once: nothing is ever sealed to a public key
    /// whose private half this TPM has not just shown that it holds.
    fn generate(&self, role: Role) -> Result<Blob, CustodyError> {
        self.run(CREATE_LIMIT, move |tpm| {
            tpm.require_support()?;
            let (handle, parent) = tpm.create_primary()?;
            let (private, public) = tpm.create(handle, role)?;
            let blob = Blob {
                role,
                parent,
                public,
                private,
            };
            let key = tpm
                .load(handle, &blob.private, &blob.public)?
                .ok_or(UnavailableReason::TpmProtocol)?;
            self_test(tpm, handle, key, &blob)?;
            Ok(blob)
        })
    }

    /// Recreates the parent, loads the key and uses it once.
    fn with_key<T: Send + 'static>(
        &self,
        sealed: &SealedKey,
        role: Role,
        work: impl FnOnce(&mut Tpm, &Loaded<'_>, &Loaded<'_>) -> Result<T, CustodyError> + Send + 'static,
    ) -> Result<T, CustodyError> {
        let blob = Blob::open(sealed, role)?;
        self.run(USE_LIMIT, move |tpm| {
            let (parent, public) = tpm.create_primary()?;
            if public != blob.parent {
                return Err(UnavailableReason::TpmChanged.into());
            }
            let handle = tpm
                .load(parent, &blob.private, &blob.public)?
                .ok_or(CustodyError::InvalidSealedKey)?;
            let parent = Loaded {
                handle: parent,
                public: &blob.parent,
            };
            let key = Loaded {
                handle,
                public: &blob.public,
            };
            work(tpm, &parent, &key)
        })
    }

    /// Creates a key-agreement key for the secret vault, returning its restore
    /// record and compressed public key.
    pub(crate) fn generate_agreement(&self) -> Result<(SealedKey, [u8; 33]), CustodyError> {
        let blob = self.generate(Role::Agreement)?;
        let public = blob.public.compressed().map_err(UnavailableReason::from)?;
        Ok((blob.seal()?, public))
    }

    /// The raw P-256 shared secret between a vault agreement key and one peer.
    pub(crate) fn agree(&self, sealed: &SealedKey, peer: &[u8; 33]) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
        let peer = PublicKey::from_sec1_bytes(peer).map_err(|_| DeviceKeyError::InvalidPublicKey)?;
        self.with_key(sealed, Role::Agreement, move |tpm, parent, key| {
            session::agree(tpm, parent, key, &peer)
        })
    }

    /// Whether this TPM can still use a vault agreement key.
    pub(crate) fn check_agreement(&self, sealed: &SealedKey) -> Result<(), CustodyError> {
        self.with_key(sealed, Role::Agreement, |_, _, _| Ok(()))
    }
}

fn self_test(tpm: &mut Tpm, parent: u32, key: u32, blob: &Blob) -> Result<(), CustodyError> {
    let proven = if blob.role == Role::Signing {
        let digest: [u8; 32] = Sha256::digest(SELF_TEST).into();
        let signature = p256::ecdsa::Signature::from_slice(&tpm.sign(key, &digest)?)
            .map_err(|_| DeviceKeyError::InvalidSignature)?;
        p256::ecdsa::VerifyingKey::from(&blob.public.key)
            .verify_prehash(&digest, &signature)
            .is_ok()
    } else {
        let ephemeral = session::random_key()?;
        let expected = session::agreed_x(&ephemeral, &blob.public.key);
        let parent = Loaded {
            handle: parent,
            public: &blob.parent,
        };
        let key = Loaded {
            handle: key,
            public: &blob.public,
        };
        session::agree(tpm, &parent, &key, &ephemeral.public_key())? == expected
    };
    if proven {
        Ok(())
    } else {
        Err(UnavailableReason::TpmProtocol.into())
    }
}

/// The owner enrolled this key as TPM-held. That label is not an attestation.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
pub struct Tpm2Provider;

#[cfg(target_os = "linux")]
impl CustodyProvider for Tpm2Provider {
    fn kind(&self) -> CustodyKind {
        CustodyKind::Tpm2
    }
    fn availability(&self) -> Availability {
        Engine::device().availability()
    }
    fn generate(&self, presence: PresencePolicy) -> Result<Box<dyn DeviceSigner>, CustodyError> {
        CustodyProvider::generate(&Engine::device(), presence)
    }
    fn load(&self, sealed: &SealedKey) -> Result<Box<dyn DeviceSigner>, CustodyError> {
        CustodyProvider::load(&Engine::device(), sealed)
    }
}

impl CustodyProvider for Engine {
    fn kind(&self) -> CustodyKind {
        CustodyKind::Tpm2
    }
    fn availability(&self) -> Availability {
        Self::availability(self)
    }
    fn generate(&self, presence: PresencePolicy) -> Result<Box<dyn DeviceSigner>, CustodyError> {
        if presence == PresencePolicy::Required {
            return Err(CustodyError::PresenceUnsupported);
        }
        let blob = Self::generate(self, Role::Signing)?;
        Ok(Box::new(TpmSigner::new(self.clone(), blob.seal()?, &blob)?))
    }
    fn load(&self, sealed: &SealedKey) -> Result<Box<dyn DeviceSigner>, CustodyError> {
        let blob = Blob::open(sealed, Role::Signing)?;
        self.with_key(sealed, Role::Signing, |_, _, _| Ok(()))?;
        Ok(Box::new(TpmSigner::new(self.clone(), sealed.clone(), &blob)?))
    }
}

struct TpmSigner {
    engine: Engine,
    sealed: SealedKey,
    public: DevicePublicKey,
}

impl TpmSigner {
    fn new(engine: Engine, sealed: SealedKey, blob: &Blob) -> Result<Self, CustodyError> {
        let public = DevicePublicKey::from_bytes(blob.public.key.to_sec1_point(true).as_bytes())?;
        Ok(Self { engine, sealed, public })
    }
}

impl DeviceSigner for TpmSigner {
    fn sealed_key(&self) -> Result<SealedKey, CustodyError> {
        Ok(self.sealed.clone())
    }
    fn public_key(&self) -> DevicePublicKey {
        self.public
    }
    fn custody(&self) -> Custody {
        Custody::Hardware
    }
    fn sign_domain(&self, domain: &'static [u8], message: &[u8]) -> Result<DeviceSignature, DeviceKeyError> {
        let digest = domain_digest(domain, message);
        let raw = self
            .engine
            .with_key(&self.sealed, Role::Signing, move |tpm, _, key| {
                Ok(tpm.sign(key.handle, &digest)?)
            })
            .map_err(|error| match error {
                CustodyError::Unavailable(reason) => DeviceKeyError::CustodyRefused(reason),
                CustodyError::Key(error) => error,
                _ => DeviceKeyError::CustodyRefused(UnavailableReason::TpmProtocol),
            })?;
        let signature = signature::from_raw(&raw)?;
        self.public.verify_domain(domain, message, &signature)?;
        Ok(signature)
    }
}
