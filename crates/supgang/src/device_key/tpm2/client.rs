//! The few TPM 2.0 commands Supgang sends, one at a time, over any transport.
//!
//! Supgang sends `GetCapability`, `CreatePrimary`, `Create`, `Load`, `Sign`,
//! `StartAuthSession`, `ECDH_ZGen` and `FlushContext`. None of them writes NV
//! storage, takes ownership, clears the TPM or changes an authorization.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::{
    super::custody::UnavailableReason,
    blob::MAX_PRIVATE_BYTES,
    template::{
        ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDH, ALG_ECDSA, ALG_HMAC, ALG_SHA256, ALG_XOR, CURVE_P256, MAX_PUBLIC_BYTES,
        PublicArea, Role,
    },
    wire::{Malformed, Reader, put_sized},
};

/// The kernel's own buffer size: no command or response is larger.
pub const MAX_MESSAGE_BYTES: usize = 4096;
const HEADER_BYTES: usize = 10;

const TAG_PLAIN: u16 = 0x8001;
const TAG_SESSIONS: u16 = 0x8002;
/// The response tag of a TPM 1.2, which understands none of these commands.
const TAG_TPM12: u16 = 0x00C4;

pub const FLUSH_CONTEXT: u32 = 0x165;
pub const CREATE_PRIMARY: u32 = 0x131;
pub const CREATE: u32 = 0x153;
pub const ECDH_ZGEN: u32 = 0x154;
pub const LOAD: u32 = 0x157;
pub const SIGN: u32 = 0x15D;
pub const START_AUTH_SESSION: u32 = 0x176;
pub const GET_CAPABILITY: u32 = 0x17A;

const OWNER_HIERARCHY: u32 = 0x4000_0001;
pub const NULL_HANDLE: u32 = 0x4000_0007;
const PASSWORD_SESSION: u32 = 0x4000_0009;
const HASH_CHECK_TICKET: u16 = 0x8024;

const CAPABILITY_ALGORITHMS: u32 = 0;
const CAPABILITY_PROPERTIES: u32 = 6;
const CAPABILITY_CURVES: u32 = 8;
const PROPERTY_PERMANENT: u32 = 0x200;
const OWNER_AUTH_SET: u32 = 1;

/// Answers that mean "send the same command again": the TPM did nothing.
const RETRY_CODES: [u32; 4] = [0x908, 0x90A, 0x920, 0x922];
const RETRY_ATTEMPTS: u32 = 8;
const RETRY_PAUSE: Duration = Duration::from_millis(10);

const CODE_AUTH_FAIL: u32 = 0x0E;
const CODE_BAD_AUTH: u32 = 0x22;
const CODE_HIERARCHY: u32 = 0x05;
const FORMAT_ONE: u32 = 0x80;
const FORMAT_ONE_PARAMETER: u32 = 0x40;

/// One command out, one whole response back.
pub trait Transport: Send {
    /// Sends exactly one command and returns at most [`MAX_MESSAGE_BYTES`].
    fn exchange(&mut self, command: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason>;
}

/// A connection that flushes every handle it opened when it is dropped, on
/// success and on every error path alike.
pub struct Tpm {
    transport: Box<dyn Transport>,
    open: Vec<u32>,
    deadline: Instant,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        while let Some(handle) = self.open.pop() {
            // Closing the device also makes the resource manager drop these.
            let _flushed = self.exchange(FLUSH_CONTEXT, TAG_PLAIN, &handle.to_be_bytes());
        }
    }
}

impl Tpm {
    pub fn new(transport: Box<dyn Transport>, deadline: Instant) -> Self {
        Self {
            transport,
            open: Vec::new(),
            deadline,
        }
    }

    fn exchange(&mut self, code: u32, tag: u16, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        let size = HEADER_BYTES + body.len();
        if size > MAX_MESSAGE_BYTES {
            return Err(Malformed.into());
        }
        let mut command = Zeroizing::new(Vec::with_capacity(size));
        command.extend_from_slice(&tag.to_be_bytes());
        command.extend_from_slice(&u32::try_from(size).map_err(|_| Malformed)?.to_be_bytes());
        command.extend_from_slice(&code.to_be_bytes());
        command.extend_from_slice(body);
        parse_response(&self.transport.exchange(&command)?, tag)
    }

    /// Runs one command inside the deadline, repeating it a bounded number of
    /// times when the TPM says that it was not ready to start.
    fn command(&mut self, code: u32, tag: u16, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        for attempt in 0..RETRY_ATTEMPTS {
            if Instant::now() >= self.deadline {
                return Err(UnavailableReason::TpmTimedOut);
            }
            match self.exchange(code, tag, body) {
                Err(UnavailableReason::TpmRefused(refusal)) if RETRY_CODES.contains(&refusal) => {
                    std::thread::sleep(RETRY_PAUSE * (1 << attempt));
                }
                other => return other,
            }
        }
        Err(UnavailableReason::TpmBusy)
    }

    pub fn plain(&mut self, code: u32, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
        self.command(code, TAG_PLAIN, body)
    }

    /// Sends a command whose authorization area the caller built, and returns
    /// the parameters and the response's authorization area.
    pub fn with_sessions(
        &mut self,
        code: u32,
        handle: u32,
        authorization: &[u8],
        parameters: &[u8],
        returns_handle: bool,
    ) -> Result<Answer, UnavailableReason> {
        let mut body = Zeroizing::new(handle.to_be_bytes().to_vec());
        body.extend_from_slice(&u32::try_from(authorization.len()).map_err(|_| Malformed)?.to_be_bytes());
        body.extend_from_slice(authorization);
        body.extend_from_slice(parameters);
        let response = self.command(code, TAG_SESSIONS, &body)?;
        let mut reader = Reader::new(&response);
        // Recorded before anything else is read, so a malformed rest of the
        // response cannot leave the object loaded.
        let handle = if returns_handle { self.opened(&mut reader)? } else { 0 };
        let length = usize::try_from(reader.u32()?).map_err(|_| Malformed)?;
        let parameters = Zeroizing::new(reader.take(length)?.to_vec());
        let nonce = reader.sized(32)?.to_vec();
        let attributes = reader.u8()?;
        let hmac = reader.sized(32)?.to_vec();
        reader.end()?;
        Ok(Answer {
            handle,
            parameters,
            nonce,
            attributes,
            hmac,
        })
    }

    pub fn opened(&mut self, reader: &mut Reader<'_>) -> Result<u32, UnavailableReason> {
        let handle = reader.u32()?;
        self.open.push(handle);
        Ok(handle)
    }

    /// A command authorized by the empty password.
    fn with_password(
        &mut self,
        code: u32,
        handle: u32,
        parameters: &[u8],
        returns_handle: bool,
    ) -> Result<Answer, UnavailableReason> {
        let mut authorization = PASSWORD_SESSION.to_be_bytes().to_vec();
        authorization.extend_from_slice(&[0; 5]);
        self.with_sessions(code, handle, &authorization, parameters, returns_handle)
    }

    /// Recreates the storage parent from its fixed template.
    pub fn create_primary(&mut self) -> Result<(u32, PublicArea), UnavailableReason> {
        let answer = self
            .with_password(CREATE_PRIMARY, OWNER_HIERARCHY, &creation(Role::Parent)?, true)
            .map_err(|reason| match reason {
                UnavailableReason::TpmRefused(code)
                    if [CODE_AUTH_FAIL, CODE_BAD_AUTH, CODE_HIERARCHY]
                        .iter()
                        .any(|refusal| is_format_one(code, *refusal)) =>
                {
                    UnavailableReason::TpmOwnerAuth
                }
                other => other,
            })?;
        let mut reader = Reader::new(&answer.parameters);
        let public = PublicArea::parse(reader.sized(MAX_PUBLIC_BYTES)?, Role::Parent)?;
        creation_evidence(&mut reader)?;
        named(&mut reader, &public)?;
        Ok((answer.handle, public))
    }

    /// Makes a new key under `parent`; its private part leaves only wrapped.
    pub fn create(&mut self, parent: u32, role: Role) -> Result<(Vec<u8>, PublicArea), UnavailableReason> {
        let answer = self.with_password(CREATE, parent, &creation(role)?, false)?;
        let mut reader = Reader::new(&answer.parameters);
        let private = reader.sized(MAX_PRIVATE_BYTES)?.to_vec();
        let public = PublicArea::parse(reader.sized(MAX_PUBLIC_BYTES)?, role)?;
        creation_evidence(&mut reader)?;
        reader.end()?;
        Ok((private, public))
    }

    /// Loads a wrapped key. `Ok(None)` means the TPM found the record altered.
    pub fn load(&mut self, parent: u32, private: &[u8], public: &PublicArea) -> Result<Option<u32>, UnavailableReason> {
        let mut parameters = Vec::with_capacity(private.len() + public.bytes.len() + 4);
        put_sized(&mut parameters, private)?;
        put_sized(&mut parameters, &public.bytes)?;
        let answer = match self.with_password(LOAD, parent, &parameters, true) {
            // The parent is already known to be the right one, so an objection
            // to either parameter is an objection to the stored bytes.
            Err(UnavailableReason::TpmRefused(code))
                if code & (FORMAT_ONE | FORMAT_ONE_PARAMETER) == FORMAT_ONE | FORMAT_ONE_PARAMETER =>
            {
                return Ok(None);
            }
            other => other?,
        };
        named(&mut Reader::new(&answer.parameters), public)?;
        Ok(Some(answer.handle))
    }

    /// Signs one SHA-256 digest; returns `r || s`, padded but not normalized.
    pub fn sign(&mut self, key: u32, digest: &[u8; 32]) -> Result<[u8; 64], UnavailableReason> {
        let mut parameters = Vec::with_capacity(48);
        put_sized(&mut parameters, digest)?;
        parameters.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        parameters.extend_from_slice(&ALG_SHA256.to_be_bytes());
        // The ticket of a digest made outside the TPM.
        parameters.extend_from_slice(&HASH_CHECK_TICKET.to_be_bytes());
        parameters.extend_from_slice(&NULL_HANDLE.to_be_bytes());
        put_sized(&mut parameters, &[])?;
        let answer = self.with_password(SIGN, key, &parameters, false)?;
        let mut reader = Reader::new(&answer.parameters);
        if reader.u16()? != ALG_ECDSA || reader.u16()? != ALG_SHA256 {
            return Err(Malformed.into());
        }
        let mut signature = [0_u8; 64];
        let (r, s) = signature.split_at_mut(32);
        r.copy_from_slice(&reader.integer()?);
        s.copy_from_slice(&reader.integer()?);
        reader.end()?;
        Ok(signature)
    }

    /// The first entry of a capability list at or after `property`.
    fn capability(
        &mut self,
        kind: u32,
        property: u32,
        entry_bytes: usize,
    ) -> Result<Option<Vec<u8>>, UnavailableReason> {
        let mut body = Vec::with_capacity(12);
        for word in [kind, property, 1] {
            body.extend_from_slice(&word.to_be_bytes());
        }
        let response = self.plain(GET_CAPABILITY, &body)?;
        let mut reader = Reader::new(&response);
        let _more = reader.u8()?;
        if reader.u32()? != kind {
            return Err(Malformed.into());
        }
        let entry = match reader.u32()? {
            0 => None,
            1 => Some(reader.take(entry_bytes)?.to_vec()),
            _ => return Err(Malformed.into()),
        };
        reader.end()?;
        Ok(entry)
    }

    /// Whether this TPM can hold Supgang's keys, asked before it is told to.
    pub fn require_support(&mut self) -> Result<(), UnavailableReason> {
        let starts_with =
            |entry: Option<Vec<u8>>, wanted: u16| entry.is_some_and(|entry| entry.starts_with(&wanted.to_be_bytes()));
        for algorithm in [
            ALG_ECC, ALG_ECDSA, ALG_ECDH, ALG_SHA256, ALG_HMAC, ALG_XOR, ALG_AES, ALG_CFB,
        ] {
            let entry = self.capability(CAPABILITY_ALGORITHMS, algorithm.into(), 6)?;
            if !starts_with(entry, algorithm) {
                return Err(UnavailableReason::TpmUnsupported);
            }
        }
        let curve = self.capability(CAPABILITY_CURVES, CURVE_P256.into(), 2)?;
        if !starts_with(curve, CURVE_P256) {
            return Err(UnavailableReason::TpmUnsupported);
        }
        let permanent = self
            .capability(CAPABILITY_PROPERTIES, PROPERTY_PERMANENT, 8)?
            .ok_or(Malformed)?;
        let mut reader = Reader::new(&permanent);
        if reader.u32()? != PROPERTY_PERMANENT {
            return Err(Malformed.into());
        }
        if reader.u32()? & OWNER_AUTH_SET != 0 {
            return Err(UnavailableReason::TpmOwnerAuth);
        }
        Ok(())
    }
}

/// A response with an authorization area, split into its parts.
pub struct Answer {
    pub handle: u32,
    pub parameters: Zeroizing<Vec<u8>>,
    pub nonce: Vec<u8>,
    pub attributes: u8,
    pub hmac: Vec<u8>,
}

/// Checks one response header and returns what follows it.
fn parse_response(response: &[u8], expected: u16) -> Result<Zeroizing<Vec<u8>>, UnavailableReason> {
    if response.len() > MAX_MESSAGE_BYTES {
        return Err(Malformed.into());
    }
    let mut reader = Reader::new(response);
    let (tag, size, code) = (reader.u16()?, reader.u32()?, reader.u32()?);
    if usize::try_from(size) != Ok(response.len()) {
        return Err(Malformed.into());
    }
    if code == 0 && tag == expected {
        let body = response.get(HEADER_BYTES..).ok_or(Malformed)?;
        return Ok(Zeroizing::new(body.to_vec()));
    }
    // A refusal is a bare header.
    reader.end()?;
    match tag {
        TAG_TPM12 => Err(UnavailableReason::TpmUnsupported),
        TAG_PLAIN if code != 0 => Err(UnavailableReason::TpmRefused(code)),
        _ => Err(Malformed.into()),
    }
}

/// Whether `code` is this format-one error, whichever handle, session or
/// parameter it is about.
const fn is_format_one(code: u32, error: u32) -> bool {
    code & FORMAT_ONE != 0 && code & 0x3F == error
}

/// The parameters shared by both creation commands: no authorization value and
/// no caller data, the role's template, no outside data and no PCR selection.
fn creation(role: Role) -> Result<Vec<u8>, Malformed> {
    let mut out = Vec::with_capacity(MAX_PUBLIC_BYTES);
    put_sized(&mut out, &[0; 4])?;
    put_sized(&mut out, &role.template()?)?;
    put_sized(&mut out, &[])?;
    out.extend_from_slice(&0_u32.to_be_bytes());
    Ok(out)
}

/// Creation data, its hash and its ticket: checked for shape, then ignored.
fn creation_evidence(reader: &mut Reader<'_>) -> Result<(), Malformed> {
    let _data = reader.sized(256)?;
    let _hash = reader.sized(64)?;
    let (_tag, _hierarchy) = (reader.u16()?, reader.u32()?);
    let _ticket = reader.sized(64)?;
    Ok(())
}

/// The TPM's name for an object must be the one computed from its public area.
fn named(reader: &mut Reader<'_>, public: &PublicArea) -> Result<(), Malformed> {
    if reader.sized(34)? != public.name() {
        return Err(Malformed);
    }
    reader.end()
}

#[cfg(test)]
mod testing {
    //! Raw commands only tests send.
    use super::{TAG_SESSIONS, Tpm, UnavailableReason};

    const CAPABILITY_HANDLES: u32 = 1;

    impl Tpm {
        /// The first loaded handle at or after `first`, if any.
        pub fn first_handle(&mut self, first: u32) -> Result<Option<Vec<u8>>, UnavailableReason> {
            let entry = self.capability(CAPABILITY_HANDLES, first, 4)?;
            Ok(entry.filter(|entry| entry.first().copied() == first.to_be_bytes().first().copied()))
        }

        /// A command with two handles, which no production command has.
        pub fn raw_with_sessions(&mut self, code: u32, body: &[u8]) -> Result<(), UnavailableReason> {
            self.command(code, TAG_SESSIONS, body).map(|_| ())
        }
    }
}
