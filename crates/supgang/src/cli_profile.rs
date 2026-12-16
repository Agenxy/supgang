//! Computer-name CLI operations and rendering.

use std::{io::Write, path::Path, process::ExitCode};

use serde::Serialize;

use crate::{
    cli::{NameCommand, render_error, render_json},
    cli_peer::ServiceRow,
    control,
    profile::{self, PeerName},
    record::{ServiceAdvert, ServiceName},
    state,
};

const EXIT_FAILURE: u8 = 3;

/// A change to the services this computer advertises.
#[derive(Debug)]
pub enum Advertise {
    /// Add or replace one advertisement.
    Add {
        /// The service's own name.
        name: String,
        /// The port it listens on.
        port: u16,
        /// SHA-256 of its TLS public key, as hex.
        key_pin: String,
    },
    /// Remove one advertisement by name.
    Remove {
        /// The service's own name.
        name: String,
    },
}

#[derive(Debug, Serialize)]
struct ServicesOutput {
    schema: &'static str,
    status: &'static str,
    services: Vec<ServiceRow>,
    change: &'static str,
}

/// Adds or removes a service advertisement in the owner-only profile.
///
/// A running service makes the change itself, as the profile's owner while it
/// runs, and signs it into this computer's record at once, so the profile and
/// what the fleet is told never drift. With no service running the profile
/// is changed here and signed when the service next starts.
pub fn advertise(
    state_directory: &Path,
    change: Advertise,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let (change, word) = match change {
        Advertise::Add { name, port, key_pin } => match ServiceAdvert::new(name, port, &key_pin) {
            Ok(advert) => (Ok(advert), "advertised"),
            Err(record_error) => return render_error(json, &record_error.to_string(), output, error),
        },
        Advertise::Remove { name } => match ServiceName::new(name) {
            Ok(name) => (Err(name), "unadvertised"),
            Err(record_error) => return render_error(json, &record_error.to_string(), output, error),
        },
    };
    let (services, live) = match crate::cli_root::advertise(state_directory, change.clone()) {
        crate::cli_root::Live::Done(Ok(services)) => (services, true),
        crate::cli_root::Live::Done(Err(message)) => return render_error(json, &message, output, error),
        crate::cli_root::Live::Stopped => match change_stopped(state_directory, change) {
            Ok(services) => (services.iter().map(Into::into).collect(), false),
            Err(message) => return render_error(json, &message, output, error),
        },
    };
    let result = ServicesOutput {
        schema: "supgang.services/v1",
        status: "ok",
        services,
        change: word,
    };
    if json {
        return render_json(&result, output, error);
    }
    let written = if result.services.is_empty() {
        writeln!(output, "This computer advertises no services.")
    } else {
        result.services.iter().try_for_each(|service| {
            writeln!(
                output,
                "{:<16} port {:<5} key {}",
                service.name, service.port, service.key_pin
            )
        })
    };
    let next = if live {
        "The running service signed the change into this computer's record."
    } else {
        "Start the service to sign the change into this computer's record."
    };
    let restart = writeln!(
        output,
        "{next} A record that advertises is version 3: members running a Supgang older than this cannot read \
         it, addresses included."
    );
    if written.is_ok() && restart.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

/// Changes the profile under exclusive state ownership; no service runs.
fn change_stopped(
    state_directory: &Path,
    change: Result<ServiceAdvert, ServiceName>,
) -> Result<Vec<ServiceAdvert>, String> {
    let local_state = state::open(state_directory).map_err(|error| error.to_string())?;
    let node_id = local_state.identity().device.node_id();
    let services = match change {
        Ok(advert) => profile::advertise(state_directory, node_id, advert),
        Err(name) => profile::unadvertise(state_directory, node_id, &name),
    };
    drop(local_state);
    services.map_err(|error| error.to_string())
}

#[derive(Debug, Serialize)]
struct NameOutput {
    schema: &'static str,
    status: &'static str,
    name: String,
    change: &'static str,
}

pub fn name(
    state_directory: &Path,
    command: Option<NameCommand>,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let (name, change) = match command {
        None => match control::request(state_directory, control::ControlRequest::Status) {
            Ok(Some(control::ControlReply::Status { value })) => match PeerName::new(value.name) {
                Ok(name) => (name, "unchanged"),
                Err(profile_error) => return render_error(json, &profile_error.to_string(), output, error),
            },
            Ok(Some(control::ControlReply::Error { message, .. })) => {
                return render_error(json, &message, output, error);
            }
            Ok(Some(_)) => return render_error(json, "local service returned an unexpected response", output, error),
            Ok(None) => {
                let local_state = match state::open(state_directory) {
                    Ok(state) => state,
                    Err(state_error) => return render_error(json, &state_error.to_string(), output, error),
                };
                let node_id = local_state.identity().device.node_id();
                match profile::load_or_create(state_directory, node_id) {
                    Ok(name) => (name, "unchanged"),
                    Err(profile_error) => return render_error(json, &profile_error.to_string(), output, error),
                }
            }
            Err(control_error) => return render_error(json, &control_error.to_string(), output, error),
        },
        Some(NameCommand::Set { name }) => {
            let name = match PeerName::new(name) {
                Ok(name) => name,
                Err(profile_error) => return render_error(json, &profile_error.to_string(), output, error),
            };
            match crate::cli_root::name_set(state_directory, name.clone()) {
                crate::cli_root::Live::Done(Ok(name)) => {
                    return render_name(&name, "updated", json, output, error);
                }
                crate::cli_root::Live::Done(Err(message)) => return render_error(json, &message, output, error),
                crate::cli_root::Live::Stopped => {}
            }
            let local_state = match state::open(state_directory) {
                Ok(state) => state,
                Err(state_error) => return render_error(json, &state_error.to_string(), output, error),
            };
            if let Err(profile_error) = profile::set(state_directory, &name) {
                return render_error(json, &profile_error.to_string(), output, error);
            }
            drop(local_state);
            (name, "updated")
        }
    };
    render_name(&name, change, json, output, error)
}

fn render_name(
    name: &PeerName,
    change: &'static str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let result = NameOutput {
        schema: "supgang.name/v1",
        status: "ok",
        name: name.to_string(),
        change,
    };
    if json {
        render_json(&result, output, error)
    } else if writeln!(output, "This computer: {}", result.name).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}
