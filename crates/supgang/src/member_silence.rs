//! How long nothing has been heard from each member (#120).
//!
//! The running service counts, for each member, the time during which it ran
//! on this computer, had a network address, and heard nothing from that
//! member: no authenticated session and no newer, unexpired record that the
//! member signed. The count is a duration, never a time of day, so a computer
//! that was stopped or asleep adds nothing to it, and changing the clock does
//! not change it. A member is *silent* when its count passes the owner's limit
//! for it; that says nothing about whether the member is on or off, only how
//! long this computer has heard nothing.
//!
//! The counts and the owner's limits are this computer's own: they are never
//! signed, sent to another computer or written to a log, and each lives in its
//! own file, so no older release, which opens its state files by name, reads
//! either.

use std::{collections::BTreeMap, fs, io, path::Path, str::FromStr as _};

use serde::{Deserialize, Serialize};

use crate::{
    artifact,
    cli_peer_types::{PeerRow, PeerSilence, PeersOutput},
    ids::NodeId,
    service::DEFAULT_RECORD_LIFETIME_SECONDS,
    state::MAX_HIVE_MEMBERS,
    storage,
};

/// The service's counts, in the state directory.
pub const LEDGER_FILE: &str = "member-silence.json";
/// The owner's limits, in the state directory.
pub const LIMITS_FILE: &str = "silence-limits.json";
const VERSION: u16 = 1;
/// Twice a signed record's default lifetime: a member that is up renews its
/// record well within this, so missing two lifetimes is worth a look.
pub const DEFAULT_AFTER_SECONDS: u64 = 2 * DEFAULT_RECORD_LIFETIME_SECONDS;
/// Shortest limit the owner may set, in hours.
pub const MIN_AFTER_HOURS: u16 = 1;
/// Longest limit the owner may set, in hours: thirty days.
pub const MAX_AFTER_HOURS: u16 = 720;
/// Local tags that mark a member the owner does not expect to hear from.
pub const EXEMPT_TAGS: [&str; 2] = ["away", "occasional"];
/// One ledger entry is under 160 bytes of JSON.
const MAX_LEDGER_BYTES: usize = 192 * MAX_HIVE_MEMBERS + 256;
/// One limit entry is under 100 bytes of JSON.
const MAX_LIMITS_BYTES: usize = 128 * MAX_HIVE_MEMBERS + 256;

/// What the service last counted for one member.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Unheard {
    /// Seconds of the service's running time with nothing heard.
    pub seconds: u64,
    /// The member's newest record this computer had seen, by generation and
    /// sequence, so a newer one is recognised.
    pub generation: u64,
    pub sequence: u64,
}

/// The service's counts, at most one per member of the hive.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Ledger {
    pub members: BTreeMap<NodeId, Unheard>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerDocument {
    version: u16,
    members: Vec<LedgerEntry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LedgerEntry {
    node_id: NodeId,
    unheard_seconds: u64,
    generation: u64,
    sequence: u64,
}

/// The owner's limits: one for the whole fleet, and any for single members.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Limits {
    /// Hours for every member without its own limit; the default when absent.
    pub fleet_hours: Option<u16>,
    /// Hours for single members.
    pub members: BTreeMap<NodeId, u16>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LimitsDocument {
    version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fleet_hours: Option<u16>,
    #[serde(default)]
    members: Vec<LimitEntry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LimitEntry {
    node_id: NodeId,
    hours: u16,
}

impl Limits {
    /// The limit for `node`, in seconds.
    #[must_use]
    pub fn after_seconds(&self, node: &NodeId) -> u64 {
        self.members
            .get(node)
            .or(self.fleet_hours.as_ref())
            .map_or(DEFAULT_AFTER_SECONDS, |hours| u64::from(*hours) * 3600)
    }

    /// Sets the fleet's limit, or a member's, or returns one to the default
    /// with `None`.
    ///
    /// # Errors
    ///
    /// Refuses hours out of bounds, and a member past the hive's size.
    pub fn set(&mut self, member: Option<NodeId>, hours: Option<u16>) -> Result<(), String> {
        if let Some(hours) = hours {
            validate_hours(hours)?;
        }
        match (member, hours) {
            (None, hours) => self.fleet_hours = hours,
            (Some(node), None) => {
                self.members.remove(&node);
            }
            (Some(node), Some(hours)) => {
                if !self.members.contains_key(&node) && self.members.len() >= MAX_HIVE_MEMBERS {
                    return Err(format!("at most {MAX_HIVE_MEMBERS} members can have their own limit"));
                }
                self.members.insert(node, hours);
            }
        }
        Ok(())
    }
}

/// Checks a limit in hours against the bounds.
///
/// # Errors
///
/// Says what the bounds are.
pub fn validate_hours(hours: u16) -> Result<u16, String> {
    if (MIN_AFTER_HOURS..=MAX_AFTER_HOURS).contains(&hours) {
        Ok(hours)
    } else {
        Err(format!(
            "a silence limit is from {MIN_AFTER_HOURS} to {MAX_AFTER_HOURS} hours"
        ))
    }
}

/// Reads the service's counts, if it has saved any.
///
/// # Errors
///
/// Fails for an unsafe directory or an unusable file.
pub fn load_ledger(directory: &Path) -> Result<Option<Ledger>, String> {
    let Some(bytes) = read(directory, LEDGER_FILE, MAX_LEDGER_BYTES)? else {
        return Ok(None);
    };
    let unusable = |reason: &str| format!("{LEDGER_FILE} in the state directory {reason}");
    let document: LedgerDocument = serde_json::from_slice(&bytes).map_err(|_| unusable("is malformed"))?;
    if document.version != VERSION {
        return Err(unusable("has a version this release does not know"));
    }
    if document.members.len() > MAX_HIVE_MEMBERS {
        return Err(unusable("lists more members than a hive has"));
    }
    let mut ledger = Ledger::default();
    for entry in document.members {
        let unheard = Unheard {
            seconds: entry.unheard_seconds,
            generation: entry.generation,
            sequence: entry.sequence,
        };
        if ledger.members.insert(entry.node_id, unheard).is_some() {
            return Err(unusable("lists a member twice"));
        }
    }
    Ok(Some(ledger))
}

/// Saves the service's counts, replacing the earlier ones atomically.
///
/// # Errors
///
/// Reports an unsafe directory, an oversized ledger or a failed write.
pub fn save_ledger(directory: &Path, ledger: &Ledger) -> Result<(), String> {
    if ledger.members.len() > MAX_HIVE_MEMBERS {
        return Err("the silence ledger lists more members than a hive has".to_owned());
    }
    let document = LedgerDocument {
        version: VERSION,
        members: ledger
            .members
            .iter()
            .map(|(node_id, unheard)| LedgerEntry {
                node_id: *node_id,
                unheard_seconds: unheard.seconds,
                generation: unheard.generation,
                sequence: unheard.sequence,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&document).map_err(|_| "the silence ledger could not be encoded".to_owned())?;
    write(directory, LEDGER_FILE, &bytes, MAX_LEDGER_BYTES)
}

/// Reads the owner's limits; none saved means every member has the default.
///
/// # Errors
///
/// Fails for an unsafe directory or an unusable file.
pub fn load_limits(directory: &Path) -> Result<Limits, String> {
    let Some(bytes) = read(directory, LIMITS_FILE, MAX_LIMITS_BYTES)? else {
        return Ok(Limits::default());
    };
    let unusable = |reason: &str| {
        format!("{LIMITS_FILE} in the state directory {reason}; `supgang config silence --default` replaces it")
    };
    let document: LimitsDocument = serde_json::from_slice(&bytes).map_err(|_| unusable("is malformed"))?;
    if document.version != VERSION {
        return Err(unusable("has a version this release does not know"));
    }
    if document.members.len() > MAX_HIVE_MEMBERS {
        return Err(unusable("lists more members than a hive has"));
    }
    let mut limits = Limits {
        fleet_hours: document
            .fleet_hours
            .map(validate_hours)
            .transpose()
            .map_err(|_| unusable("has a fleet limit out of bounds"))?,
        members: BTreeMap::new(),
    };
    for entry in document.members {
        validate_hours(entry.hours).map_err(|_| unusable("has a member's limit out of bounds"))?;
        if limits.members.insert(entry.node_id, entry.hours).is_some() {
            return Err(unusable("lists a member twice"));
        }
    }
    Ok(limits)
}

/// Saves the owner's limits atomically.
///
/// # Errors
///
/// Reports an unsafe directory or a failed write.
pub fn save_limits(directory: &Path, limits: &Limits) -> Result<(), String> {
    let document = LimitsDocument {
        version: VERSION,
        fleet_hours: limits.fleet_hours,
        members: limits
            .members
            .iter()
            .map(|(node_id, hours)| LimitEntry {
                node_id: *node_id,
                hours: *hours,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&document).map_err(|_| "the silence limits could not be encoded".to_owned())?;
    write(directory, LIMITS_FILE, &bytes, MAX_LIMITS_BYTES)
}

/// Fills in each peer's silence from the saved counts and limits. Leaves it
/// absent where nothing was counted: before the service first ran this
/// release, for a member it has not met yet, and for a revoked member. An
/// unusable file counts as absent here; `supgang doctor` reports it.
pub fn apply(directory: &Path, result: &mut PeersOutput) {
    let ledger = load_ledger(directory).ok().flatten().unwrap_or_default();
    let limits = load_limits(directory).unwrap_or_default();
    apply_to_rows(&ledger, &limits, &mut result.peers);
}

/// [`apply`] with the files already read.
pub fn apply_to_rows(ledger: &Ledger, limits: &Limits, rows: &mut [PeerRow]) {
    for row in rows {
        row.silence = None;
        if row.status == "revoked" {
            continue;
        }
        let Ok(node) = NodeId::from_str(&row.node_id) else {
            continue;
        };
        let Some(counted) = ledger.members.get(&node) else {
            continue;
        };
        // The saved count may lag the service by a few minutes; a session
        // open now is hearing the member now.
        let unheard_seconds = if row.connected == Some(true) {
            0
        } else {
            counted.seconds
        };
        let exempt = if row.blocked {
            Some("blocked here".to_owned())
        } else {
            row.tags
                .iter()
                .find(|tag| EXEMPT_TAGS.iter().any(|exempt| tag.eq_ignore_ascii_case(exempt)))
                .map(|tag| format!("tagged {tag}"))
        };
        let silent_after_seconds = limits.after_seconds(&node);
        row.silence = Some(PeerSilence {
            unheard_seconds,
            silent_after_seconds,
            silent: exempt.is_none() && unheard_seconds > silent_after_seconds,
            exempt,
        });
    }
}

/// The peers that are silent, in the order listed.
#[must_use]
pub fn silent(result: &PeersOutput) -> Vec<&PeerRow> {
    result
        .peers
        .iter()
        .filter(|row| row.silence.as_ref().is_some_and(|silence| silence.silent))
        .collect()
}

/// One line for people about a peer's silence, when there is anything to say:
/// an hour or more with nothing heard. Never says online or offline.
#[must_use]
pub fn describe(silence: &PeerSilence) -> Option<String> {
    if silence.unheard_seconds < 3600 {
        return None;
    }
    let heard = format!(
        "nothing heard for {} while this computer's service ran",
        human_duration(silence.unheard_seconds)
    );
    Some(match (&silence.exempt, silence.silent) {
        (Some(reason), _) => format!("{heard} (not flagged: {reason})"),
        (None, true) => format!(
            "{heard}, past the {} limit",
            human_duration(silence.silent_after_seconds)
        ),
        (None, false) => heard,
    })
}

/// Whole hours, or days and hours from two days on; minutes under an hour.
#[must_use]
pub fn human_duration(seconds: u64) -> String {
    let hours = seconds / 3600;
    match hours {
        0 => format!("{} min", seconds / 60),
        1..48 => format!("{hours} h"),
        _ if hours.is_multiple_of(24) => format!("{} d", hours / 24),
        _ => format!("{} d {} h", hours / 24, hours % 24),
    }
}

fn read(directory: &Path, name: &str, maximum: usize) -> Result<Option<Vec<u8>>, String> {
    let directory =
        storage::validate_directory(directory).map_err(|_| format!("the state directory holding {name} is unsafe"))?;
    let path = directory.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("{name} in the state directory cannot be examined")),
        Ok(_) => {}
    }
    artifact::read(&path, maximum)
        .map(Some)
        .map_err(|error| format!("{name} in the state directory is not a readable, bounded, owner-only file ({error})"))
}

fn write(directory: &Path, name: &str, bytes: &[u8], maximum: usize) -> Result<(), String> {
    let failed = |step: &str| format!("{name} could not be saved: {step} failed");
    let directory = storage::validate_directory(directory).map_err(|_| failed("checking the state directory"))?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| failed("naming the replacement"))?;
    let temporary = directory.join(format!(".silence-{}.tmp", hex::encode(random)));
    let result = artifact::write_new(&temporary, bytes, maximum)
        .map_err(|error| failed(&format!("writing the replacement ({error})")))
        .and_then(|()| fs::rename(&temporary, directory.join(name)).map_err(|_| failed("the replacement")))
        .and_then(|()| storage::sync_directory(&directory).map_err(|_| failed("the directory sync")));
    if result.is_err() {
        let _cleanup = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests;
