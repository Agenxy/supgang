//! Owner exposure commands and byte-only peer service transport.

use std::{
    io::Write,
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

use crate::{
    cli::{render_error, render_json},
    cli_control,
    control::{self, ControlReply, ControlRequest},
    error_class::{CommandError, ErrorClass},
    ids::NodeId,
    record::ServiceName,
    state, transport, tunnel_policy,
};

pub mod forward;
pub mod stdio;

pub use forward::forward;

/// Keeps a timeout's own advice, which tells the owner what to do; other
/// control failures are summarised by the caller.
fn request_failed(error: &control::ControlError, summary: &str) -> String {
    match error {
        control::ControlError::Unresponsive { .. } => error.to_string(),
        _ => summary.to_owned(),
    }
}

pub fn add_mapped(
    directory: &Path,
    input: &Path,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = (|| {
        let bytes =
            crate::artifact::read(input, 128).map_err(|_| "mapped endpoint input must be a bounded owner-only file")?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "mapped endpoint input is invalid")?;
        let address: std::net::SocketAddrV4 = text
            .trim()
            .parse()
            .map_err(|_| "mapped endpoint must be a public IPv4 UDP socket")?;
        match control::request(directory, ControlRequest::AddMapped { address })
            .map_err(|error| request_failed(&error, "local endpoint publication request failed"))?
        {
            Some(ControlReply::EndpointChanged) => Ok(()),
            Some(ControlReply::Error { message, .. }) => Err(message),
            _ => Err("start a compatible local Supgang service before publishing the mapped endpoint".to_owned()),
        }
    })();
    match result {
        Err(message) => render_error(json, &message, output, error),
        Ok(()) if json => render_json(&serde_json::json!({"schema":"supgang.endpoint-publication/v1","status":"ok"}), output, error),
        Ok(()) => if writeln!(output, "Owner-mapped endpoint signed and queued for authenticated gossip. Verify the peer received it before roaming.").is_ok() {
            ExitCode::SUCCESS
        } else { ExitCode::from(3) },
    }
}

/// The most `connect` spends setting up a tunnel, from its start to the first
/// application byte, including any wait for a peer the service is reconnecting.
/// A roam or wake takes 7 to 26 s; QUIC's idle timeout ends a stale path at 45 s.
const RECONNECT_WAIT: Duration = Duration::from_secs(45);
const RECONNECT_RETRY: Duration = Duration::from_secs(1);

/// Retries `attempt` while it fails only because the peer is between
/// connections, so an SSH started just after a wake or network change waits
/// for the reconnect instead of failing. Any other refusal returns at once.
/// `attempt` must itself give up at `deadline`; no retry starts after it.
fn wait_for_peer<T>(
    deadline: Instant,
    retry: Duration,
    mut attempt: impl FnMut() -> Result<T, CommandError>,
    mut announce: impl FnMut(&str),
) -> Result<T, CommandError> {
    let mut announced = false;
    loop {
        match attempt() {
            Err(failure) if awaits_reconnect(&failure) && Instant::now() + retry < deadline => {
                if !announced {
                    announce(&failure.message);
                    announced = true;
                }
                std::thread::sleep(retry);
            }
            result => return result,
        }
    }
}

/// Refusal messages a service older than coded refusals sends, without a
/// class, for a peer it is reconnecting.
const LEGACY_RECONNECTING: [&str; 5] = [
    control::PEER_NOT_CONNECTED,
    control::PEER_NOT_YET_CONNECTED,
    control::PEER_AUTHORIZATION_LAPSED,
    control::PEER_SESSION_FAILED,
    control::LEGACY_SETUP_FAILED,
];

/// Whether a tunnel refusal ends on its own once the service reconnects the
/// peer. The class decides; only an unclassed refusal from an older service
/// is read by its message.
fn awaits_reconnect(failure: &CommandError) -> bool {
    failure.class.map_or_else(
        || LEGACY_RECONNECTING.contains(&failure.message.as_str()),
        |class| {
            matches!(
                class,
                ErrorClass::PeerNotConnected | ErrorClass::AuthorizationLapsed | ErrorClass::SessionFailed
            )
        },
    )
}

/// What `connect` reports when its bridge failed. A tunnel cut short, or one
/// whose stdin was not confirmed, can be retried once the session is back,
/// so it exits as a session failure does.
pub fn bridge_failure(failure: &std::io::Error) -> CommandError {
    if control::tunnel_stream::is_unconfirmed(failure) {
        CommandError::new(ErrorClass::SessionFailed, control::tunnel_stream::UPLOAD_UNCONFIRMED)
    } else if failure.kind() == std::io::ErrorKind::ConnectionAborted {
        CommandError::new(ErrorClass::SessionFailed, control::tunnel_stream::TUNNEL_INTERRUPTED)
    } else {
        CommandError::from("service tunnel ended with an I/O failure")
    }
}

/// `EX_TEMPFAIL` is reserved for conditions a later attempt can resolve.
pub fn connect_failure_code(failure: &CommandError) -> ExitCode {
    if awaits_reconnect(failure)
        || matches!(
            failure.class,
            Some(ErrorClass::ServiceUnresponsive | ErrorClass::ServiceUnavailable)
        )
    {
        ExitCode::from(75)
    } else {
        ExitCode::from(3)
    }
}

/// Opens the service stream within the one caller-owned setup deadline.
pub fn wait_for_tunnel(
    directory: &Path,
    target: NodeId,
    peer: &str,
    name: [u8; 16],
    deadline: Instant,
    error: &mut dyn Write,
) -> Result<control::tunnel_stream::Tunnel, CommandError> {
    wait_for_peer(
        deadline,
        RECONNECT_RETRY,
        || control::connect_tunnel_by(directory, target, name, deadline),
        |message| {
            let _write = writeln!(error, "{}", waiting_announcement(peer, message));
        },
    )
}

/// What `connect` says once while it waits: a peer this service has never
/// connected is not yet connected, not reconnecting.
fn waiting_announcement(peer: &str, message: &str) -> String {
    let state = if message == control::PEER_NOT_YET_CONNECTED {
        "is not yet connected"
    } else {
        "is reconnecting"
    };
    format!("{peer} {state}; waiting up to {} s", RECONNECT_WAIT.as_secs())
}

pub fn connect(directory: &Path, peer: &str, name: &str, json: bool, error: &mut dyn Write) -> ExitCode {
    let result = (|| {
        if json {
            return Err("connect carries only application bytes; remove --json".into());
        }
        let name = ServiceName::new(name).map_err(|_| "service name is invalid")?;
        // A ProxyCommand starts before `ssh -f` detaches its master, so it stays
        // in the caller's process group; a job runner ending that group would
        // kill it and break a master that outlives its creator. Its own session
        // leaves only its stdin and stdout, which the ssh process holds, to end it.
        // Already leading a group, as an interactive shell may arrange, is fine.
        let _session = rustix::process::setsid();
        // Resolving the name waits at most the owner timeout, well inside this.
        let deadline = Instant::now() + RECONNECT_WAIT;
        let target = cli_control::resolve_peer_node(directory, peer)?;
        let name = tunnel_policy::encoded_name(&name);
        let (stream, framed) = wait_for_tunnel(directory, target, peer, name, deadline, error)?.into_parts();
        stream
            .set_nonblocking(true)
            .map_err(|_| "local tunnel nonblocking setup failed")?;
        let runtime = transport::build_runtime().map_err(|_| "service transport runtime setup failed")?;
        runtime.block_on(async {
            let socket = tokio::net::UnixStream::from_std(stream).map_err(|_| "local tunnel socket setup failed")?;
            stdio::bridge(socket, framed)
                .await
                .map_err(|failure| bridge_failure(&failure))
        })
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _write = writeln!(error, "{failure}");
            connect_failure_code(&failure)
        }
    }
}

/// The target, preamble and limit an owner gave `supgang expose`.
#[derive(Clone, Debug, Default)]
pub struct ExposeTarget {
    pub port: Option<u16>,
    pub unix: Option<std::path::PathBuf>,
    pub identity_preamble: Option<String>,
    /// Member selectors from `--only`, resolved when the command runs.
    pub only: Vec<String>,
    /// `--everyone`: lift any limit the exposure had.
    pub everyone: bool,
}

/// Runs `supgang expose` from its parsed arguments.
pub fn expose_command(
    directory: &Path,
    command: crate::cli_args::Command,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let crate::cli_args::Command::Expose {
        name,
        port,
        unix,
        identity_preamble,
        only,
        everyone,
    } = command
    else {
        return render_error(json, "not an expose command", output, error);
    };
    let target = ExposeTarget {
        port,
        unix,
        identity_preamble,
        only,
        everyone,
    };
    expose(directory, &name, target, json, output, error)
}

/// Resolves each `--only` selector to a current member's full node ID from
/// one fleet snapshot. An unknown, ambiguous or revoked member fails the
/// whole command, naming the selector.
fn resolve_members(directory: &Path, selectors: &[String]) -> Result<Option<tunnel_policy::OnlyMembers>, String> {
    if selectors.is_empty() {
        return Ok(None);
    }
    if selectors.len() > tunnel_policy::MAX_ONLY_MEMBERS {
        return Err("an exposure may be limited to at most 16 members".to_owned());
    }
    let (peers, book) = cli_control::fleet_snapshot(directory).map_err(|failure| failure.message)?;
    let members = selectors
        .iter()
        .map(|selector| {
            let node = crate::cli_peer::resolve_peer_selector(&peers.peers, &book, selector)
                .map_err(|failure| format!("--only {selector}: {}", failure.message))?;
            let text = node.to_string();
            match peers.peers.iter().find(|row| row.node_id == text) {
                Some(row) if row.status == "revoked" => Err(format!("--only {selector}: the member is revoked")),
                Some(_) => Ok(node),
                None => Err(format!("--only {selector}: no saved contact names this member")),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    tunnel_policy::OnlyMembers::new(members)
        .map(Some)
        .map_err(str::to_owned)
}

impl ExposeTarget {
    /// The change this asks for: a limit resolved to full node IDs, an
    /// explicit opening to every member, or a plain set that never lifts a
    /// limit.
    fn change(self, directory: &Path, name: ServiceName) -> Result<tunnel_policy::ExposureChange, String> {
        let everyone = self.everyone;
        let only = resolve_members(directory, &self.only)?;
        let mut exposure = self.exposure(name)?;
        exposure.only = only;
        Ok(if everyone {
            tunnel_policy::ExposureChange::Open(exposure)
        } else {
            tunnel_policy::ExposureChange::Set(exposure)
        })
    }

    fn exposure(self, name: ServiceName) -> Result<tunnel_policy::Exposure, String> {
        let target = match (self.port, self.unix) {
            (Some(port), None) if port != 0 => tunnel_policy::ExposureTarget::Loopback(port),
            (None, Some(path)) => {
                let path = path
                    .into_os_string()
                    .into_string()
                    .map_err(|_| "the Unix socket path must be UTF-8")?;
                tunnel_policy::ExposureTarget::Unix(tunnel_policy::UnixTarget::new(path)?)
            }
            _ => return Err("give exactly one target: a nonzero port or --unix PATH".to_owned()),
        };
        let identity_preamble = self
            .identity_preamble
            .as_deref()
            .map(crate::caller_preamble::PreambleVersion::parse)
            .transpose()
            .map_err(|_| "the identity preamble version must be v1")?;
        Ok(tunnel_policy::Exposure {
            name,
            target,
            identity_preamble,
            only: None,
        })
    }
}

pub fn expose(
    directory: &Path,
    name: &str,
    target: ExposeTarget,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = (|| {
        let name = ServiceName::new(name).map_err(|_| "service name is invalid")?;
        let change = target.change(directory, name)?;
        let summary = match &change {
            tunnel_policy::ExposureChange::Set(exposure) | tunnel_policy::ExposureChange::Open(exposure) => {
                tunnel_policy::ExposureSummary::from(exposure)
            }
            tunnel_policy::ExposureChange::Remove(_) => return Err("not an exposure".to_owned()),
        };
        change_exposure(directory, change)?;
        Ok::<_, String>(summary)
    })();
    match result {
        Err(message) => render_error(json, &message, output, error),
        Ok(summary) if json => render_json(
            &serde_json::json!({
                "schema": "supgang.exposure/v1",
                "status": "ok",
                "identity_preamble": preamble_label(&summary),
                "only": summary.only.as_ref().map(tunnel_policy::OnlyMembers::members),
            }),
            output,
            error,
        ),
        Ok(summary) => {
            let kind = if summary.unix_socket.is_some() {
                "Unix socket"
            } else {
                "Loopback"
            };
            let mut message = summary.only.as_ref().map_or_else(
                || format!("{kind} service exposed to authenticated hive members."),
                |only| {
                    let count = only.members().len();
                    let plural = if count == 1 { "" } else { "s" };
                    format!(
                        "{kind} service exposed only to {count} named member{plural}; every other member is refused."
                    )
                },
            );
            if summary.identity_preamble.is_some() {
                message.push_str(" Each connection first receives the caller-identity preamble.");
                if summary.unix_socket.is_none() {
                    message.push_str(
                        " Any local process can reach a loopback port and forge that preamble; \
                         authorize by it only on a Unix socket target.",
                    );
                }
            }
            message.push_str(" Tunnels open under a changed exposure of this name were ended; no other tunnel was.");
            if writeln!(output, "{message}").is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
    }
}

pub fn unexpose(directory: &Path, name: &str, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    let result = ServiceName::new(name)
        .map_err(|_| "service name is invalid".to_owned())
        .and_then(|name| change_exposure(directory, tunnel_policy::ExposureChange::Remove(name)));
    match result {
        Err(message) => render_error(json, &message, output, error),
        Ok(()) if json => render_json(
            &serde_json::json!({"schema":"supgang.exposure/v1","status":"ok"}),
            output,
            error,
        ),
        Ok(()) => {
            if writeln!(
                output,
                "Exposure removed. Tunnels open to it were ended; peer sessions and other tunnels stay up."
            )
            .is_ok()
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
    }
}

/// One listed exposure: its summary, with the preamble setting always named.
fn listed_exposure(summary: &tunnel_policy::ExposureSummary) -> serde_json::Value {
    let mut value = serde_json::to_value(summary).unwrap_or_else(|_| serde_json::json!({"name": summary.name}));
    if let Some(object) = value.as_object_mut() {
        object.insert("identity_preamble".to_owned(), preamble_label(summary).into());
    }
    value
}

const fn preamble_label(summary: &tunnel_policy::ExposureSummary) -> &'static str {
    match summary.identity_preamble {
        Some(version) => version.label(),
        None => "off",
    }
}

/// Applies `change` through the running service, else to the saved policy.
fn change_exposure(directory: &Path, change: tunnel_policy::ExposureChange) -> Result<(), String> {
    // A plain loopback change keeps the original request, which every
    // running service understands. A limit, or lifting one, uses a request
    // that a service from before limits refuses instead of dropping it.
    let request = match &change {
        tunnel_policy::ExposureChange::Remove(name) => ControlRequest::Expose {
            name: tunnel_policy::encoded_name(name),
            port: 0,
        },
        tunnel_policy::ExposureChange::Set(exposure) if exposure.only.is_some() => ControlRequest::ExposeAccess {
            exposure: exposure.clone(),
            open: false,
        },
        tunnel_policy::ExposureChange::Open(exposure) => ControlRequest::ExposeAccess {
            exposure: exposure.clone(),
            open: true,
        },
        tunnel_policy::ExposureChange::Set(tunnel_policy::Exposure {
            name,
            target: tunnel_policy::ExposureTarget::Loopback(port),
            identity_preamble: None,
            only: None,
        }) => ControlRequest::Expose {
            name: tunnel_policy::encoded_name(name),
            port: *port,
        },
        tunnel_policy::ExposureChange::Set(exposure) => ControlRequest::ExposeTarget {
            exposure: exposure.clone(),
        },
    };
    let access = matches!(request, ControlRequest::ExposeAccess { .. });
    let extended = matches!(request, ControlRequest::ExposeTarget { .. });
    match control::request(directory, request)
        .map_err(|error| request_failed(&error, "local service exposure request failed"))?
    {
        Some(ControlReply::ExposureChanged) => Ok(()),
        Some(ControlReply::Error { message, .. }) if access && message == "local control request is invalid" => Err(
            "the running service cannot limit an exposure to named members or lift a limit; refresh its installed \
             artifact"
                .to_owned(),
        ),
        Some(ControlReply::Error { message, .. }) if extended && message == "local control request is invalid" => Err(
            "the running service cannot expose a Unix socket or preamble; refresh its installed artifact".to_owned(),
        ),
        Some(ControlReply::Error { message, .. }) => Err(message),
        Some(_) => Err("local service does not support exposure; refresh its installed artifact".to_owned()),
        None => {
            change.check_configurable()?;
            let _state_lock = state::open(directory).map_err(|_| "protected tunnel state could not be opened")?;
            let mut policy = tunnel_policy::load(directory)?;
            change.apply(&mut policy)?;
            tunnel_policy::save(directory, &policy)
        }
    }
}

/// The exposures and limits in force: the running service's, else the saved policy.
fn snapshot(directory: &Path) -> Result<(&'static str, tunnel_policy::ExposureSnapshot), String> {
    match control::request(directory, ControlRequest::Exposures)
        .map_err(|failure| request_failed(&failure, "local exposure listing request failed"))?
    {
        Some(ControlReply::Exposures { value }) => Ok(("running-service", value)),
        Some(ControlReply::Error { message, .. }) => Err(message),
        Some(_) => Err("local service does not support exposure listing; refresh its installed artifact".to_owned()),
        None => {
            let _state =
                state::open_read_only(directory).map_err(|_| "protected state could not be read".to_owned())?;
            let policy = tunnel_policy::load(directory)?;
            Ok((
                "saved-state",
                tunnel_policy::ExposureSnapshot::from_policy(&policy, None),
            ))
        }
    }
}

pub fn exposures(directory: &Path, json: bool, output: &mut dyn Write, error: &mut dyn Write) -> ExitCode {
    match snapshot(directory) {
        Err(message) => render_error(json, &message, output, error),
        Ok((source, snapshot)) if json => render_json(
            &serde_json::json!({
                "schema": "supgang.exposures/v1",
                "status": "ok",
                "source": source,
                "exposures": snapshot.exposures.iter().map(listed_exposure).collect::<Vec<_>>(),
                "limits": snapshot.limits,
            }),
            output,
            error,
        ),
        Ok((source, snapshot)) => {
            let result = (|| -> std::io::Result<()> {
                writeln!(output, "Exposure policy ({source}):")?;
                if snapshot.exposures.is_empty() {
                    writeln!(output, "  No services exposed.")?;
                } else {
                    for exposure in &snapshot.exposures {
                        let target = match (&exposure.unix_socket, exposure.loopback_port) {
                            (Some(path), _) => format!("unix {path}"),
                            (None, Some(port)) => format!("127.0.0.1:{port}"),
                            (None, None) => "no target".to_owned(),
                        };
                        writeln!(
                            output,
                            "  {}: {target}, identity preamble {}",
                            exposure.name,
                            preamble_label(exposure)
                        )?;
                        if let Some(only) = &exposure.only {
                            writeln!(output, "    only these members may open it:")?;
                            for member in only.members() {
                                writeln!(output, "      {member}")?;
                            }
                        }
                    }
                }
                let limits = snapshot.limits;
                writeln!(
                    output,
                    "Limits: {} per peer, {} total, {} seconds idle.",
                    limits.per_peer, limits.total, limits.idle_seconds
                )?;
                if let (Some(active), Some(active_total)) = (limits.active_tunnels, limits.active_total) {
                    writeln!(output, "Active tunnels: {active}/{active_total}.")?;
                }
                if let Some(active_total) = limits.active_total.filter(|active| *active != limits.total) {
                    writeln!(
                        output,
                        "Active total: {active_total}; restart the service to apply the saved total."
                    )?;
                }
                Ok(())
            })();
            if result.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
    }
}

/// The limits an owner asked to change; each one left out keeps its saved value.
#[derive(Clone, Copy, Debug, Default)]
pub struct LimitChanges {
    pub per_peer: Option<usize>,
    pub total: Option<usize>,
    pub idle_seconds: Option<u64>,
}

pub fn limits(
    directory: &Path,
    changes: LimitChanges,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    // Without a change this only shows the limits. Saving defaults here once
    // silently undid an owner's raised limits.
    if changes.per_peer.is_none() && changes.total.is_none() && changes.idle_seconds.is_none() {
        return exposures(directory, json, output, error);
    }
    let result = (|| {
        let saved = snapshot(directory)?.1.limits;
        let per_peer = changes.per_peer.unwrap_or(saved.per_peer);
        let total = changes.total.unwrap_or(saved.total);
        let idle_seconds = changes.idle_seconds.unwrap_or(saved.idle_seconds);
        // A running service owns the policy and rewrites it on exposure
        // changes, so it saves the limits itself; a boot service cannot be
        // stopped without an administrator, and restarting it needs none.
        let request = ControlRequest::TunnelLimits {
            per_peer: u16::try_from(per_peer).map_err(|_| "per-peer limit is out of range")?,
            total: u16::try_from(total).map_err(|_| "total limit is out of range")?,
            idle_seconds: u32::try_from(idle_seconds).map_err(|_| "idle limit is out of range")?,
        };
        match control::request(directory, request)
            .map_err(|error| request_failed(&error, "local service request failed"))?
        {
            Some(ControlReply::LimitsSaved) => return Ok(true),
            Some(ControlReply::Error { message, .. }) => return Err(message),
            Some(_) => return Err("local service returned an unexpected reply".to_owned()),
            None => {}
        }
        let _lock = state::open(directory).map_err(|_| "protected tunnel state could not be opened")?;
        let mut policy = tunnel_policy::load(directory)?;
        policy.per_peer = per_peer;
        policy.total = total;
        policy.idle_seconds = idle_seconds;
        tunnel_policy::save(directory, &policy).map(|()| false)
    })();
    match result {
        Err(message) => render_error(json, &message, output, error),
        Ok(running) if json => render_json(
            &serde_json::json!({
                "schema": "supgang.tunnel-limits/v2",
                "status": "ok",
                "applies_on": if running { "new-connections-now-total-after-restart" } else { "next-service-start" },
            }),
            output,
            error,
        ),
        Ok(running) => {
            let message = if running {
                "Tunnel limits saved. New tunnels use them now, on every peer; restart the service to apply the total."
            } else {
                "Tunnel limits saved. Start the service to apply them."
            };
            if writeln!(output, "{message}").is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
    }
}

#[cfg(test)]
mod tests;
