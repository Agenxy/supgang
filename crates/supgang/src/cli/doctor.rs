//! Plain-language reachability diagnosis for `supgang doctor`.

pub(super) fn peer_endpoint_check(directory: &std::path::Path, selector: &str) -> super::DoctorCheck {
    let result = (|| {
        let target = crate::cli_control::resolve_peer_node(directory, selector)?;
        let value = match crate::control::request(directory, crate::control::ControlRequest::Resolve(target))
            .map_err(|_| "peer endpoint check could not reach the local service".to_owned())?
        {
            Some(crate::control::ControlReply::Resolve { value }) => value,
            Some(crate::control::ControlReply::Error { message, .. }) => return Err(message),
            Some(_) => return Err("local peer endpoint reply is incompatible".to_owned()),
            None => crate::cli_peer::resolve(directory, &target.to_string())?,
        };
        let public = value
            .candidates
            .iter()
            .any(|candidate| candidate.scope == "public" && candidate.provenance == "device-signed");
        Ok((public, value.expires_at))
    })();
    match result {
        Ok((public, expires_at)) => super::DoctorCheck {
            id: "peer-public-endpoint",
            status: if public { "ok" } else { "error" },
            detail: format!(
                "peer signed record has {}public endpoint and expires at Unix time {expires_at}; this is no proof of WAN reachability",
                if public { "a " } else { "no " }
            ),
        },
        Err(detail) => super::DoctorCheck {
            id: "peer-public-endpoint",
            status: "error",
            detail,
        },
    }
}

use super::DoctorCheck;
use crate::device_key::custody::{self, Availability, CustodyCapability, CustodyKind};

#[derive(Debug, serde::Serialize)]
pub(super) struct CustodyOutput {
    // None means no valid identity was loaded, not an assumed file fallback.
    provider: Option<CustodyKind>,
    capabilities: Vec<CustodyCapability>,
}

impl CustodyOutput {
    pub(super) fn current(identity_loaded: bool) -> Self {
        Self {
            provider: identity_loaded.then_some(CustodyKind::File),
            capabilities: custody::capabilities(),
        }
    }
}

pub(super) fn render_custody(custody: &CustodyOutput, out: &mut dyn std::io::Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Custody: {}",
        match custody.provider {
            Some(CustodyKind::File) => "file (live identity; extractable)".to_owned(),
            Some(kind) => format!("{} (owner-enrolled; not attested)", kind_name(kind)),
            None => "unknown (identity could not be loaded)".to_owned(),
        }
    )?;
    for capability in &custody.capabilities {
        let name = kind_name(capability.kind);
        match capability.availability {
            Availability::Ready => writeln!(out, "  {name}: ready")?,
            Availability::NotBuilt => writeln!(out, "  {name}: not built")?,
            Availability::Unavailable(reason) => writeln!(out, "  {name}: unavailable; {reason}")?,
        }
    }
    Ok(())
}

/// What a Linux computer's key hardware gives, and where it is weaker than a
/// Mac's (ADR 0012).
#[cfg(any(target_os = "linux", test))]
fn vault_hardware_check(custody: &CustodyOutput) -> DoctorCheck {
    let availability = custody
        .capabilities
        .iter()
        .find(|capability| capability.kind == CustodyKind::Tpm2)
        .map(|capability| capability.availability);
    let (status, detail) = match availability {
        Some(Availability::Ready) => (
            "ok",
            "the vault can use this computer's TPM 2.0, and secrets it returns are encrypted on the way; weaker than on a Mac: owner presence cannot be confirmed, so operations that need it are refused, and clearing the TPM destroys the keys".to_owned(),
        ),
        Some(Availability::Unavailable(reason)) => ("warning", format!("vault commands are refused: {reason}")),
        Some(Availability::NotBuilt) | None => ("warning", "vault commands are refused on this platform".to_owned()),
    };
    DoctorCheck {
        id: "vault-hardware",
        status,
        detail,
    }
}

const fn kind_name(kind: CustodyKind) -> &'static str {
    match kind {
        CustodyKind::SecureEnclave => "Secure Enclave",
        CustodyKind::Tpm2 => "TPM 2.0",
        CustodyKind::SecurityKey => "Security key",
        CustodyKind::File => "File",
    }
}

pub(super) fn reachability_check(live: Option<&(String, String, usize)>) -> DoctorCheck {
    let Some((mapping, reachability, active_peers)) = live else {
        return DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "start `supgang run` to check router mapping and live peer connectivity".to_owned(),
        };
    };
    let mut check = match reachability.as_str() {
        "owner-mapped-address-unverified" => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "the owner declared a UDP forward, but Supgang has not proved its return path".to_owned(),
        },
        "gateway-reported-address" => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "the gateway reported a public address, but Supgang has not proved that it works".to_owned(),
        },
        "peer-reported-address" => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "another authenticated computer reported this address, but Supgang has not proved a return path"
                .to_owned(),
        },
        "device-claimed-address" => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "this computer claims a public address, but no independent return path has been proved".to_owned(),
        },
        "direct-address-unverified" => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: "a public interface address is configured, but no peer has confirmed it".to_owned(),
        },
        _ => DoctorCheck {
            id: "internet-reachability",
            status: "warning",
            detail: match mapping.as_str() {
                "checking" => "the local gateway is still being checked for a UDP mapping".to_owned(),
                "unavailable" => {
                    "automatic router mapping is unavailable; other connection methods may still work".to_owned()
                }
                "disabled" => "automatic router mapping is not enabled for this service".to_owned(),
                _ => "no usable Internet path is currently advertised".to_owned(),
            },
        },
    };
    if *active_peers > 0 {
        check.detail = format!("{} computer(s) connected now. {}", active_peers, check.detail);
    }
    check
}

use super::{DoctorOutput, EXIT_FAILURE, VERSION, control, render_json, state, storage};
use std::{io::Write, path::PathBuf, process::ExitCode};

mod join;

pub(super) fn run(
    state_directory: &PathBuf,
    peer: Option<&str>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let mut checks = vec![DoctorCheck {
        id: "public-dependencies",
        status: "ok",
        detail: "strict mode has no hosted discovery, account, telemetry, DNS publisher, or vendor relay".to_owned(),
    }];
    if let Some(stage) = join::not_joined(state_directory) {
        return not_joined(stage, checks, json, output, error);
    }
    let identity_result = storage::load_identity(state_directory);
    checks.push(match &identity_result {
        Ok(_) => DoctorCheck {
            id: "identity",
            status: "ok",
            detail: "protected identity is owner-only and its checksum is valid".to_owned(),
        },
        Err(storage_error) => DoctorCheck {
            id: "identity",
            status: "error",
            detail: storage_error.to_string(),
        },
    });
    let status_response = control::request(state_directory, control::ControlRequest::Status);
    let running = matches!(&status_response, Ok(Some(control::ControlReply::Status { .. })));
    let live_reachability = match &status_response {
        Ok(Some(control::ControlReply::Status { value })) => Some((
            value.router_mapping.clone(),
            value.internet_reachability.clone(),
            value.active_peers,
        )),
        _ => None,
    };
    let (live_running_release, update_notice) = match &status_response {
        Ok(Some(control::ControlReply::Status { value })) => {
            let commit = if value.commit.is_empty() {
                crate::release::UNKNOWN_COMMIT.to_owned()
            } else {
                value.commit.clone()
            };
            (Some((value.version.clone(), commit)), value.update_notice.clone())
        }
        _ => (None, None),
    };
    let (state_ok, state_check) = match status_response {
        Ok(Some(control::ControlReply::Status { value })) => (
            true,
            DoctorCheck {
                id: "authoritative-state",
                status: "ok",
                detail: format!(
                    "running owner service holds {} verified event(s) for {} authorized member(s)",
                    value.event_count, value.member_count
                ),
            },
        ),
        Ok(Some(control::ControlReply::Error { message, .. })) => (
            false,
            DoctorCheck {
                id: "authoritative-state",
                status: "error",
                detail: message,
            },
        ),
        Ok(Some(_)) => (
            false,
            DoctorCheck {
                id: "authoritative-state",
                status: "error",
                detail: "local service returned an unexpected response".to_owned(),
            },
        ),
        Ok(None) => match state::open_read_only(state_directory) {
            Ok(state) if state.revocations().contains(&state.identity().device.node_id()) => (
                false,
                DoctorCheck {
                    id: "authoritative-state",
                    status: "error",
                    detail: "local device identity is root-revoked; service startup is denied".to_owned(),
                },
            ),
            Ok(state) => (
                true,
                DoctorCheck {
                    id: "authoritative-state",
                    status: "ok",
                    detail: format!(
                        "root authorization and {} committed event(s) replayed with consecutive counters",
                        state.event_count()
                    ),
                },
            ),
            Err(state_error) => (
                false,
                DoctorCheck {
                    id: "authoritative-state",
                    status: "error",
                    detail: state_error.to_string(),
                },
            ),
        },
        Err(control_error) => (
            false,
            DoctorCheck {
                id: "authoritative-state",
                status: "error",
                detail: control_error.to_string(),
            },
        ),
    };
    checks.push(state_check);
    checks.push(local_service_check(state_directory, running));
    #[cfg(target_os = "linux")]
    checks.push(platform_parity_check());
    checks.push(reachability_check(live_reachability.as_ref()));
    checks.push(release_awareness_check(
        live_running_release.as_ref(),
        update_notice.as_ref(),
    ));
    if let Some(peer) = peer {
        checks.push(peer_endpoint_check(state_directory, peer));
    }
    checks.push(limit_files_check(state_directory));
    checks.push(silence_check(state_directory));
    checks.push(DoctorCheck {
        id: "key-provider",
        status: "warning",
        detail: if identity_result.is_ok() {
            "the live Ed25519 identity uses an owner-only file; optional P-256 providers do not migrate it"
        } else {
            "the live identity could not be loaded; its custody is unknown"
        }
        .to_owned(),
    });
    let custody = CustodyOutput::current(identity_result.is_ok());
    #[cfg(target_os = "linux")]
    checks.push(vault_hardware_check(&custody));
    let failed = identity_result.is_err() || !state_ok || checks.iter().any(|check| check.status == "error");
    let result = DoctorOutput {
        schema: "supgang.doctor/v1",
        status: if failed { "error" } else { "warning" },
        version: VERSION,
        commit: crate::SOURCE_COMMIT,
        strict_mode: true,
        public_dependencies: 0,
        checks,
        custody,
        update_notice,
    };
    let rendered = if json {
        render_json(&result, output, error)
    } else {
        render_doctor_human(&result, output)
    };
    if rendered != ExitCode::SUCCESS {
        rendered
    } else if failed {
        ExitCode::from(EXIT_FAILURE)
    } else {
        ExitCode::SUCCESS
    }
}

/// A computer that has not joined is not damaged: say so, with the next step,
/// and succeed. Nothing else can be checked before there is an identity.
fn not_joined(
    stage: join::NotJoined,
    mut checks: Vec<DoctorCheck>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    checks.push(DoctorCheck {
        id: "identity",
        status: "not-joined",
        detail: join::NO_IDENTITY_YET.to_owned(),
    });
    checks.push(DoctorCheck {
        id: "authoritative-state",
        status: "not-joined",
        detail: stage.next_step().to_owned(),
    });
    let result = DoctorOutput {
        schema: "supgang.doctor/v1",
        status: "not-joined",
        version: VERSION,
        commit: crate::SOURCE_COMMIT,
        strict_mode: true,
        public_dependencies: 0,
        checks,
        custody: CustodyOutput::current(false),
        update_notice: None,
    };
    if json {
        render_json(&result, output, error)
    } else {
        render_doctor_human(&result, output)
    }
}

/// Whether the background service runs, is held, or is stopped and how to
/// start it. A note is advice, never a failure.
fn local_service_check(state_directory: &std::path::Path, running: bool) -> DoctorCheck {
    use crate::platform_service::local_health;
    let service = local_health::check(state_directory, running, local_health::Budget::thorough());
    DoctorCheck {
        id: "local-service",
        status: service.level,
        detail: match &service.start_command {
            Some(command) if service.level != "ok" || service.state == "held" => {
                format!("{}; run: {command}", service.detail)
            }
            _ => service.detail,
        },
    }
}

/// What is weaker here than on macOS and has no command that changes it (ADR
/// 0012). Startup at login and at boot does; `local-service` reports those.
#[cfg(target_os = "linux")]
fn platform_parity_check() -> DoctorCheck {
    DoctorCheck {
        id: "platform-parity",
        status: "note",
        detail: PLATFORM_PARITY.to_owned(),
    }
}

#[cfg(target_os = "linux")]
const PLATFORM_PARITY: &str = "weaker on Linux than on macOS, with nothing to run that changes it: no hardware here can confirm that you are present, so operations that need it are refused, and `vault-hardware` says whether this computer's TPM can hold the vault key; and Linux does not check who published the program when it starts, so compare its SHA-256 yourself before you install it";

/// Warns about a limit file that is not what Supgang last wrote to it, as when
/// an older copy was put back. Never an error: the owner may edit settings.
fn limit_files_check(state_directory: &std::path::Path) -> DoctorCheck {
    let warnings = crate::settings::limit_file_warnings(state_directory);
    DoctorCheck {
        id: "limit-files",
        status: if warnings.is_empty() { "ok" } else { "warning" },
        detail: if warnings.is_empty() {
            "the files of your limits are what Supgang last wrote to them, or no limit is set".to_owned()
        } else {
            warnings.join("; ")
        },
    }
}

/// Members heard from by nobody here for longer than the owner's limit,
/// counted only while this computer's service ran. A warning, never an error:
/// it says how long nothing was heard, not whether a member is up.
fn silence_check(state_directory: &std::path::Path) -> DoctorCheck {
    use crate::member_silence;
    let check = |status, detail: String| DoctorCheck {
        id: "silent-members",
        status,
        detail,
    };
    let counted = member_silence::load_ledger(state_directory);
    let problems = [
        counted.as_ref().err().cloned(),
        member_silence::load_limits(state_directory).err(),
    ];
    let problems = problems.into_iter().flatten().collect::<Vec<_>>();
    if !problems.is_empty() {
        return check("warning", problems.join("; "));
    }
    if !matches!(counted, Ok(Some(_))) {
        return check(
            "ok",
            "nothing counted yet; the service counts how long each member is unheard while it runs".to_owned(),
        );
    }
    let peers = match crate::cli_control::peers_snapshot(state_directory) {
        Ok(peers) => peers,
        Err(failure) => return check("warning", format!("the fleet could not be read: {}", failure.message)),
    };
    let silent = member_silence::silent(&peers)
        .into_iter()
        .map(|row| {
            let unheard = row.silence.as_ref().map_or(0, |silence| silence.unheard_seconds);
            format!(
                "{} ({})",
                row.gang_name.as_deref().unwrap_or(&row.name),
                member_silence::human_duration(unheard)
            )
        })
        .collect::<Vec<_>>();
    if silent.is_empty() {
        check(
            "ok",
            "no member is past its silence limit, counting only while this computer's service ran".to_owned(),
        )
    } else {
        check(
            "warning",
            format!(
                "nothing heard for longer than their limit, while this computer's service ran: {}; tag a member \
                 away or occasional, or change its limit with supgang config silence",
                silent.join(", ")
            ),
        )
    }
}

fn release_awareness_check(
    live_running_release: Option<&(String, String)>,
    update_notice: Option<&crate::release::UpdateNotice>,
) -> DoctorCheck {
    if let Some(notice) = update_notice {
        return DoctorCheck {
            id: "release-awareness",
            status: if notice.kind == "update-available" {
                "warning"
            } else {
                "ok"
            },
            detail: notice.summary.clone(),
        };
    }
    let detail = match live_running_release {
        Some((version, commit)) => format!(
            "running {version} ({}); no connected gang peer reports a newer release",
            crate::release::short_commit(commit)
        ),
        None => format!(
            "binary {}; start `supgang run` to compare releases with connected peers",
            crate::VERSION_DISPLAY
        ),
    };
    DoctorCheck {
        id: "release-awareness",
        status: "ok",
        detail,
    }
}

fn render_doctor_human(result: &DoctorOutput, output: &mut dyn Write) -> ExitCode {
    if writeln!(output, "Supgang doctor: {}", result.status).is_err()
        || writeln!(
            output,
            "Version: {} ({})",
            result.version,
            crate::release::short_commit(result.commit)
        )
        .is_err()
    {
        return ExitCode::from(EXIT_FAILURE);
    }
    for check in &result.checks {
        if writeln!(output, "[{}] {}: {}", check.status, check.id, check.detail).is_err() {
            return ExitCode::from(EXIT_FAILURE);
        }
    }
    if render_custody(&result.custody, output).is_err() {
        return ExitCode::from(EXIT_FAILURE);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_hardware_states_what_is_weaker_and_how_to_get_access() {
        let check = |availability| {
            vault_hardware_check(&CustodyOutput {
                provider: None,
                capabilities: vec![CustodyCapability {
                    kind: CustodyKind::Tpm2,
                    availability,
                }],
            })
        };
        let ready = check(Availability::Ready);
        assert_eq!(ready.status, "ok");
        assert!(ready.detail.contains("owner presence cannot be confirmed"));
        let denied = check(Availability::Unavailable(custody::UnavailableReason::TpmPermission));
        assert_eq!(denied.status, "warning");
        assert!(denied.detail.contains("/dev/tpmrm0") && denied.detail.contains("tss"));
    }

    #[test]
    fn custody_json_is_additive_and_does_not_guess_at_an_unreadable_identity() -> Result<(), Box<dyn std::error::Error>>
    {
        let report = CustodyOutput::current(true);
        let json = serde_json::to_value(&report)?;
        assert_eq!(json.get("provider"), Some(&serde_json::json!("file")));
        assert_eq!(
            json.get("capabilities")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(4)
        );
        let unknown = CustodyOutput {
            provider: None,
            capabilities: report.capabilities,
        };
        assert_eq!(
            serde_json::to_value(&unknown)?.get("provider"),
            Some(&serde_json::Value::Null)
        );
        let mut text = Vec::new();
        render_custody(&unknown, &mut text)?;
        let text = String::from_utf8(text)?;
        assert!(text.contains("unknown (identity could not be loaded)"));
        assert!(text.contains("Security key: not built"));
        Ok(())
    }
}
