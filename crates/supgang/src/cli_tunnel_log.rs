//! `supgang tunnel-log`: this computer's own record of tunnel use (ADR 0018).

use std::{io::Write, path::Path, process::ExitCode, str::FromStr};

use serde::Serialize;

use crate::{
    cli::{render_command_error, render_json},
    cli_control, cli_peer,
    error_class::{CommandError, ErrorClass},
    ids::NodeId,
    tunnel_log::{self, Direction, Event, Record, Scope},
};

const EXIT_FAILURE: u8 = 3;

/// Which records to show.
pub struct Filter {
    pub peer: Option<String>,
    pub since: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Serialize)]
struct LogOutput {
    schema: &'static str,
    status: &'static str,
    /// Oldest first.
    records: Vec<Row>,
    /// Older matching records left out by the limit.
    omitted: usize,
    /// Lines of the whole record that were altered, removed or damaged.
    damaged: usize,
}

#[derive(Debug, Serialize)]
struct Row {
    /// The peer's current name here, when this computer has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(flatten)]
    record: Record,
}

/// Shows the record, oldest first, as text or JSON.
pub fn show(
    state_directory: &Path,
    filter: &Filter,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    match collect(state_directory, filter) {
        Ok(result) if json => render_json(&result, output, error),
        Ok(result) => {
            render_human(&result, output).map_or_else(|_| ExitCode::from(EXIT_FAILURE), |()| ExitCode::SUCCESS)
        }
        Err(failure) => render_command_error(json, &failure, output, error),
    }
}

/// Reads an age such as `90m` or an RFC 3339 time as Unix seconds.
fn parse_since(text: &str, now: u64) -> Option<u64> {
    if let Ok(at) = text.parse::<jiff::Timestamp>() {
        return Some(u64::try_from(at.as_second()).unwrap_or(0));
    }
    let digits = text.trim_end_matches(|unit: char| unit.is_ascii_alphabetic());
    let scale = match text.strip_prefix(digits)? {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    let age = digits.parse::<u64>().ok()?.checked_mul(scale)?;
    Some(now.saturating_sub(age))
}

fn collect(directory: &Path, filter: &Filter) -> Result<LogOutput, CommandError> {
    let now = cli_control::unix_time()?;
    let since = filter
        .since
        .as_deref()
        .map(|text| {
            parse_since(text, now).ok_or_else(|| {
                CommandError::from(format!(
                    "{text:?} is not a time; use an age such as 90m, 24h or 7d, or a time such as 2026-01-31T08:00:00Z"
                ))
            })
        })
        .transpose()?;
    let peer = filter
        .peer
        .as_deref()
        .map(|selector| NodeId::from_str(selector).or_else(|_| cli_control::resolve_peer_node(directory, selector)))
        .transpose()?;
    let view = tunnel_log::read(directory).map_err(|error| {
        CommandError::new(
            ErrorClass::LocalStateInvalid,
            format!("the tunnel record could not be read: {error}"),
        )
    })?;
    let mut records = view
        .records
        .into_iter()
        .filter(|record| since.is_none_or(|since| record.entry.at >= since))
        .filter(|record| peer.is_none() || record.entry.peer == peer)
        .collect::<Vec<_>>();
    let omitted = records
        .len()
        .saturating_sub(usize::try_from(filter.limit).unwrap_or(usize::MAX));
    records.drain(..omitted);
    // Names are a courtesy; the record stands without them.
    let fleet = cli_control::peers_snapshot(directory).ok();
    Ok(LogOutput {
        schema: "supgang.tunnel-log/v1",
        status: "ok",
        records: records
            .into_iter()
            .map(|record| Row {
                name: record.entry.peer.and_then(|peer| name_of(fleet.as_ref(), peer)),
                record,
            })
            .collect(),
        omitted,
        damaged: view.damaged,
    })
}

fn name_of(fleet: Option<&cli_peer::PeersOutput>, peer: NodeId) -> Option<String> {
    let peer = peer.to_string();
    fleet?
        .peers
        .iter()
        .find(|row| row.node_id == peer)
        .map(|row| row.name.clone())
}

fn time(at: u64) -> String {
    i64::try_from(at)
        .ok()
        .and_then(|at| jiff::Timestamp::from_second(at).ok())
        .map_or_else(|| "unknown time".to_owned(), |at| at.to_string())
}

fn duration(seconds: u64) -> String {
    match seconds {
        0..120 => format!("{seconds} s"),
        120..7_200 => format!("{} min", seconds / 60),
        _ => format!("{} h {} min", seconds / 3_600, seconds % 3_600 / 60),
    }
}

/// One record as a line for people.
fn line(row: &Row) -> String {
    let entry = &row.record.entry;
    let at = time(entry.at);
    let count = entry.count.unwrap_or(0);
    let (Some(peer), Some(direction), Some(outcome)) = (entry.peer, entry.direction, entry.outcome) else {
        return match entry.event {
            Event::Lost => format!("{at}  {count} events were lost before this could be written"),
            Event::LimitFileChanged => format!(
                "{at}  WARNING: {} was not what Supgang last wrote to it",
                entry
                    .limit_file
                    .map_or("a file of your limits", crate::settings::LimitFile::name)
            ),
            _ => format!("{at}  Supgang started"),
        };
    };
    let direction = match direction {
        Direction::Inbound => "from",
        Direction::Outbound => "to  ",
    };
    let fingerprint = peer.to_string().chars().take(8).collect::<String>();
    let name = row.name.as_deref().unwrap_or("(no record)");
    let what = match (entry.scope, &entry.service) {
        (Some(Scope::Session), _) => "session".to_owned(),
        (_, Some(service)) => service.as_str().to_owned(),
        (_, None) => "(unnamed service)".to_owned(),
    };
    let detail = match (entry.event, entry.duration_seconds) {
        (Event::Repeated, longest) => {
            let longest = longest.map_or_else(String::new, |longest| format!(", longest open {}", duration(longest)));
            format!(
                " {count} more times since {}{longest}",
                time(entry.first_at.unwrap_or(entry.at))
            )
        }
        (_, Some(seconds)) => format!(" after {}", duration(seconds)),
        _ => String::new(),
    };
    format!(
        "{at}  {direction} {name} [{fingerprint}]  {what}  {}{detail}",
        outcome.name()
    )
}

fn render_human(result: &LogOutput, output: &mut dyn Write) -> std::io::Result<()> {
    if result.records.is_empty() {
        writeln!(output, "No matching tunnel activity is recorded on this computer.")?;
    }
    if result.omitted > 0 {
        writeln!(
            output,
            "({} older matching records are not shown; raise --limit)",
            result.omitted
        )?;
    }
    for row in &result.records {
        writeln!(output, "{}", line(row))?;
    }
    if result.damaged > 0 {
        writeln!(
            output,
            "WARNING: the record is damaged or was altered in {} place(s); records may be missing there.",
            result.damaged
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
