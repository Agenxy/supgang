//! Protected owner policy for optional fixed local application transport.

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};

use crate::{artifact, caller_preamble::PreambleVersion, record::ServiceName, storage};

mod unix_target;
pub use unix_target::UnixTarget;

pub const FILE_NAME: &str = "tunnels.json";
/// Sixteen exposures with the longest names and socket paths, every path byte
/// escaped, plus four mapped endpoints still fit.
const MAX_BYTES: usize = 8_192;
pub const MAX_PER_PEER: usize = 64;
pub const MAX_TOTAL: usize = 128;
/// Named local exposures one member may offer. The real safety bound is
/// `per_peer`/`total`; this only bounds the owner-only policy document.
pub const MAX_EXPOSURES: usize = 16;
const MAX_MAPPED: usize = 4;

/// The fixed local server one exposure reaches; the caller never chooses it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExposureTarget {
    /// A nonzero TCP port on `127.0.0.1`.
    Loopback(u16),
    /// An owner-chosen Unix stream socket.
    Unix(UnixTarget),
}

/// One owner-approved service name, its target, and whether the target first
/// receives the caller-identity preamble.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "ExposureRecord", into = "ExposureRecord")]
pub struct Exposure {
    pub name: ServiceName,
    pub target: ExposureTarget,
    pub identity_preamble: Option<PreambleVersion>,
}

impl Exposure {
    /// A loopback TCP exposure without a preamble, the form every policy
    /// before the preamble held.
    pub const fn loopback(name: ServiceName, port: u16) -> Self {
        Self {
            name,
            target: ExposureTarget::Loopback(port),
            identity_preamble: None,
        }
    }
}

/// The stored form. A loopback exposure without a preamble serializes exactly
/// as earlier policies did, and a file without the newer fields means a
/// loopback target with the preamble off.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExposureRecord {
    name: ServiceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unix: Option<UnixTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_preamble: Option<PreambleVersion>,
}

impl TryFrom<ExposureRecord> for Exposure {
    type Error = &'static str;

    fn try_from(record: ExposureRecord) -> Result<Self, Self::Error> {
        let target = match (record.port, record.unix) {
            (Some(port), None) if port != 0 => ExposureTarget::Loopback(port),
            (None, Some(path)) => ExposureTarget::Unix(path),
            _ => return Err("an exposure needs exactly one target: a nonzero port or a Unix socket"),
        };
        Ok(Self {
            name: record.name,
            target,
            identity_preamble: record.identity_preamble,
        })
    }
}

impl From<Exposure> for ExposureRecord {
    fn from(exposure: Exposure) -> Self {
        let (port, unix) = match exposure.target {
            ExposureTarget::Loopback(port) => (Some(port), None),
            ExposureTarget::Unix(path) => (None, Some(path)),
        };
        Self {
            name: exposure.name,
            port,
            unix,
            identity_preamble: exposure.identity_preamble,
        }
    }
}

/// Bounded owner-facing view; deliberately excludes mapped peer addresses.
/// Fields absent for a loopback exposure without a preamble keep that reply
/// readable by an older client.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_preamble: Option<PreambleVersion>,
}

impl From<&Exposure> for ExposureSummary {
    fn from(exposure: &Exposure) -> Self {
        let (loopback_port, unix_socket) = match &exposure.target {
            ExposureTarget::Loopback(port) => (Some(*port), None),
            ExposureTarget::Unix(path) => (None, Some(path.as_str().to_owned())),
        };
        Self {
            name: exposure.name.as_str().to_owned(),
            loopback_port,
            unix_socket,
            identity_preamble: exposure.identity_preamble,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelLimitsSummary {
    pub per_peer: usize,
    pub total: usize,
    pub idle_seconds: u64,
    /// The running admission ceiling, absent when the service is stopped.
    pub active_total: Option<usize>,
    /// Active tunnels held across all peers, absent when the service is stopped
    /// or reported by an older service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tunnels: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureSnapshot {
    pub exposures: Vec<ExposureSummary>,
    pub limits: TunnelLimitsSummary,
}

impl ExposureSnapshot {
    pub fn from_policy(policy: &TunnelPolicy, active_total: Option<usize>) -> Self {
        Self::from_policy_with_usage(policy, active_total, None)
    }

    pub fn from_policy_with_usage(
        policy: &TunnelPolicy,
        active_total: Option<usize>,
        active_tunnels: Option<usize>,
    ) -> Self {
        let mut exposures: Vec<_> = policy.exposures.iter().map(ExposureSummary::from).collect();
        exposures.sort_by(|left, right| left.name.cmp(&right.name));
        Self {
            exposures,
            limits: TunnelLimitsSummary {
                per_peer: policy.per_peer,
                total: policy.total,
                idle_seconds: policy.idle_seconds,
                active_total,
                active_tunnels,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelPolicy {
    pub version: u16,
    pub per_peer: usize,
    pub total: usize,
    pub idle_seconds: u64,
    pub exposures: Vec<Exposure>,
    #[serde(default)]
    pub mapped: Vec<std::net::SocketAddr>,
}

impl Default for TunnelPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            per_peer: 4,
            total: 16,
            idle_seconds: 7_200,
            exposures: Vec::new(),
            mapped: Vec::new(),
        }
    }
}

impl TunnelPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || !(1..=MAX_PER_PEER).contains(&self.per_peer)
            || !(1..=MAX_TOTAL).contains(&self.total)
            || !(60..=86_400).contains(&self.idle_seconds)
            || self.exposures.len() > MAX_EXPOSURES
            || self.mapped.len() > MAX_MAPPED
        {
            return Err("tunnel policy exceeds its version or safety bounds");
        }
        let mut names = std::collections::BTreeSet::new();
        for exposure in &self.exposures {
            ServiceName::new(exposure.name.as_str()).map_err(|_| "tunnel service name is invalid")?;
            if exposure.target == ExposureTarget::Loopback(0) || !names.insert(exposure.name.clone()) {
                return Err("tunnel exposures contain a zero port or duplicate name");
            }
        }
        let mut addresses = std::collections::BTreeSet::new();
        for address in &self.mapped {
            crate::candidate::EndpointCandidate::new(
                crate::candidate::CandidateKind::Mapped,
                crate::candidate::CandidateTransport::QuicV1,
                *address,
            )
            .map_err(|_| "mapped endpoint must be a global nonzero UDP socket")?;
            if !address.is_ipv4() || !addresses.insert(*address) {
                return Err("mapped endpoints must be distinct public IPv4 sockets");
            }
        }
        Ok(())
    }

    pub fn exposure(&self, name: &ServiceName) -> Option<&Exposure> {
        self.exposures.iter().find(|entry| &entry.name == name)
    }

    /// Adds or replaces a loopback exposure without a preamble; port zero removes it.
    #[cfg(test)]
    pub fn set(&mut self, name: ServiceName, port: u16) -> Result<(), &'static str> {
        if port == 0 {
            self.remove(&name)
        } else {
            self.upsert(Exposure::loopback(name, port))
        }
    }

    /// Adds or replaces one exposure by name.
    pub fn upsert(&mut self, exposure: Exposure) -> Result<(), &'static str> {
        self.exposures.retain(|entry| entry.name != exposure.name);
        self.exposures.push(exposure);
        self.validate()
    }

    /// Removes the named exposure, if any.
    pub fn remove(&mut self, name: &ServiceName) -> Result<(), &'static str> {
        self.exposures.retain(|entry| &entry.name != name);
        self.validate()
    }
}

/// One owner change to the exposure allowlist.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExposureChange {
    /// Add or replace the exposure of this name.
    Set(Exposure),
    /// Remove the exposure of this name.
    Remove(ServiceName),
}

impl ExposureChange {
    /// The service this change is about.
    pub const fn name(&self) -> &ServiceName {
        match self {
            Self::Set(exposure) => &exposure.name,
            Self::Remove(name) => name,
        }
    }

    /// Whether applying the change ends authority that existing tunnels hold:
    /// a removal, a retarget, or a changed preamble setting.
    pub fn ends_grant(&self, policy: &TunnelPolicy) -> bool {
        match self {
            Self::Set(exposure) => policy
                .exposure(&exposure.name)
                .is_some_and(|current| current != exposure),
            Self::Remove(name) => policy.exposure(name).is_some(),
        }
    }

    /// Applies the change to `policy`.
    pub fn apply(self, policy: &mut TunnelPolicy) -> Result<(), &'static str> {
        match self {
            Self::Set(exposure) => policy.upsert(exposure),
            Self::Remove(name) => policy.remove(&name),
        }
    }

    /// Checks filesystem state the change depends on, as the user that will
    /// later connect to it.
    pub fn check_configurable(&self) -> Result<(), &'static str> {
        match self {
            Self::Set(Exposure {
                target: ExposureTarget::Unix(path),
                ..
            }) => path.check_configurable(),
            Self::Set(_) | Self::Remove(_) => Ok(()),
        }
    }
}

pub fn load(directory: &Path) -> Result<TunnelPolicy, String> {
    let directory = storage::validate_directory(directory).map_err(|_| "tunnel state directory is unsafe")?;
    let path = directory.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(TunnelPolicy::default()),
        Err(_) => return Err("tunnel policy metadata failed".to_owned()),
        Ok(_) => {}
    }
    let bytes = artifact::read(&path, MAX_BYTES).map_err(|_| "tunnel policy is not a bounded owner-only file")?;
    let policy: TunnelPolicy = serde_json::from_slice(&bytes).map_err(|_| "tunnel policy is malformed")?;
    policy.validate()?;
    Ok(policy)
}

pub fn save(directory: &Path, policy: &TunnelPolicy) -> Result<(), String> {
    policy.validate()?;
    let directory = storage::validate_directory(directory).map_err(|_| "tunnel state directory is unsafe")?;
    let _existing = load(&directory)?;
    let bytes = serde_json::to_vec(policy).map_err(|_| "tunnel policy encoding failed")?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| "tunnel replacement allocation failed")?;
    let temporary = directory.join(format!(".tunnels-{}.tmp", hex::encode(random)));
    artifact::write_new(&temporary, &bytes, MAX_BYTES).map_err(|_| "tunnel replacement write failed")?;
    let result = (|| {
        fs::rename(&temporary, directory.join(FILE_NAME)).map_err(|_| "tunnel policy commit failed")?;
        storage::sync_directory(&directory).map_err(|_| "tunnel policy directory sync failed")?;
        Ok(())
    })();
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}

pub fn encoded_name(name: &ServiceName) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    for (target, source) in bytes.iter_mut().zip(name.as_str().bytes()) {
        *target = source;
    }
    bytes
}

pub fn decoded_name(bytes: [u8; 16]) -> Result<ServiceName, &'static str> {
    let length = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    if bytes.iter().skip(length).any(|byte| *byte != 0) {
        return Err("tunnel service name has invalid padding");
    }
    let text = std::str::from_utf8(bytes.get(..length).ok_or("tunnel service name is invalid")?)
        .map_err(|_| "tunnel service name is invalid")?;
    ServiceName::new(text).map_err(|_| "tunnel service name is invalid")
}

#[cfg(test)]
mod tests;
