//! Lines under a computer in `supgang peers`: what it says it runs, and how
//! long this computer has heard nothing from it.

use std::io::Write;

use crate::{cli_peer::PeerRow, member_silence};

/// One line per advertised service, where the computer says it runs it and
/// never whether it answers; then a line about silence when there is one.
pub(super) fn render_services_and_silence(computer: &PeerRow, output: &mut dyn Write) -> std::io::Result<()> {
    for service in &computer.services {
        writeln!(output, "  {:<6} {} on port {}", "runs", service.name, service.port)?;
    }
    if let Some(line) = computer.silence.as_ref().and_then(member_silence::describe) {
        writeln!(output, "  {line}")?;
    }
    Ok(())
}
