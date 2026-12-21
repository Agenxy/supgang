//! `service replace`: leave one release that the service can run.

use std::{
    env,
    io::{self, IsTerminal as _, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::{
    platform_service::replace::{self, Replaced},
    update::{ReplacedCopy, ReplacementPlan},
};

const WORD: &str = "REPLACE";
const MAX_PATH_ENTRIES: usize = 64;
const MAX_PROGRAM_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Serialize)]
struct Copy {
    path: PathBuf,
    sha256: String,
}

#[derive(Serialize)]
struct ReplaceOutput {
    schema: &'static str,
    status: &'static str,
    version: &'static str,
    supervisor: Copy,
    active: Copy,
    command: Copy,
    removed: Vec<ReplacedCopy>,
    /// Copies in the service's own directories besides the two above. The
    /// command fails rather than report one.
    other_service_copies: usize,
    /// `supgang` programs on this shell's PATH that differ from the new one.
    different_commands: Vec<Copy>,
    started: bool,
}

pub(super) fn run(
    state_directory: &Path,
    accepted: bool,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> Result<ExitCode, String> {
    let prepared = replace::prepare(state_directory).map_err(|problem| problem.to_string())?;
    let removed = prepared.plan().copies.clone();
    show_plan(prepared.plan(), prepared.source(), error).map_err(|_| "could not show what will be removed")?;
    if !accepted {
        if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
            return Err(
                "this removes every earlier release, so it needs the owner at a terminal; without one, check the list \
                 above and add --accept-no-way-back; nothing changed"
                    .to_owned(),
            );
        }
        confirm(&mut io::stdin(), error)?;
    }
    let replaced = prepared.finish().map_err(|problem| problem.to_string())?;
    let result = describe(replaced, removed);
    let written = if json {
        serde_json::to_writer(&mut *output, &result).is_ok() && writeln!(output).is_ok()
    } else {
        render(&result, output).is_ok()
    };
    if written {
        Ok(ExitCode::SUCCESS)
    } else {
        Err("the release was replaced, but the result could not be written".to_owned())
    }
}

fn describe(replaced: Replaced, removed: Vec<ReplacedCopy>) -> ReplaceOutput {
    ReplaceOutput {
        schema: "supgang.service-replace/v1",
        status: "ok",
        version: crate::VERSION,
        different_commands: different_commands(&replaced.command_digest),
        supervisor: Copy {
            path: replaced.supervisor,
            sha256: replaced.supervisor_digest,
        },
        active: Copy {
            path: replaced.active,
            sha256: replaced.active_digest,
        },
        command: Copy {
            path: replaced.command,
            sha256: replaced.command_digest,
        },
        removed,
        other_service_copies: 0,
        started: false,
    }
}

fn show_plan(plan: &ReplacementPlan, source: &Path, error: &mut dyn Write) -> io::Result<()> {
    if plan.unfinished {
        writeln!(error, "An earlier replacement was interrupted. This one finishes it.")?;
    }
    writeln!(
        error,
        "Supgang {} from {} will become the only release the service can run.\nThese copies will be replaced or removed:",
        crate::VERSION,
        source.display()
    )?;
    for copy in &plan.copies {
        writeln!(
            error,
            "  {:<10} {} {}",
            copy.role,
            copy.version.as_deref().unwrap_or("version not recorded"),
            copy.digest
        )?;
    }
    writeln!(
        error,
        "Afterwards `supgang update revert` has nothing to return to. The service's settings are kept, and it is not \
         started."
    )
}

/// Requires the exact word on one line.
fn confirm(input: &mut dyn Read, error: &mut dyn Write) -> Result<(), String> {
    write!(error, "Type {WORD} to continue: ")
        .and_then(|()| error.flush())
        .map_err(|_| "could not show the confirmation prompt")?;
    let mut typed = Vec::with_capacity(WORD.len() + 1);
    let mut byte = [0_u8; 1];
    while typed.len() <= WORD.len() {
        if input.read(&mut byte).map_err(|_| "could not read the confirmation")? == 0 {
            break;
        }
        if matches!(byte, [b'\n' | b'\r']) {
            if typed == WORD.as_bytes() {
                return Ok(());
            }
            break;
        }
        typed.extend_from_slice(&byte);
    }
    Err("the confirmation did not match; nothing changed".to_owned())
}

fn render(result: &ReplaceOutput, output: &mut dyn Write) -> io::Result<()> {
    writeln!(
        output,
        "Supgang {} is now the only release the service can run. It was not started.",
        result.version
    )?;
    for (role, copy) in [
        ("Supervisor", &result.supervisor),
        ("Active", &result.active),
        ("Command", &result.command),
    ] {
        writeln!(output, "{role}: {} {}", copy.sha256, copy.path.display())?;
    }
    writeln!(output, "No other copy is left in the service's directories.")?;
    for copy in &result.different_commands {
        writeln!(
            output,
            "Warning: {} on your PATH is a different program ({}). Replace it too, or a command may run it.",
            copy.path.display(),
            copy.sha256
        )?;
    }
    Ok(())
}

/// The `supgang` programs on PATH that are not the one just installed.
fn different_commands(digest: &str) -> Vec<Copy> {
    let path = env::var_os("PATH").unwrap_or_default();
    let mut found: Vec<Copy> = Vec::new();
    for directory in env::split_paths(&path).take(MAX_PATH_ENTRIES) {
        let Ok(program) = directory.join("supgang").canonicalize() else {
            continue;
        };
        if found.iter().any(|copy| copy.path == program) {
            continue;
        }
        let sha256 = program_digest(&program).unwrap_or_else(|| "not readable".to_owned());
        if sha256 != digest {
            found.push(Copy { path: program, sha256 });
        }
    }
    found
}

fn program_digest(program: &Path) -> Option<String> {
    if !program.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(program)
        .ok()?
        .take(MAX_PROGRAM_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(hex::encode(Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::confirm;

    #[test]
    fn only_the_exact_word_on_a_finished_line_confirms() {
        let answer = |typed: &[u8]| confirm(&mut &*typed, &mut Vec::new());
        assert_eq!(answer(b"REPLACE\n"), Ok(()));
        for refused in ["\n", "replace\n", "REPLACE", "REPLACED\n", "y\n", ""] {
            assert!(answer(refused.as_bytes()).is_err(), "{refused:?}");
        }
    }
}
