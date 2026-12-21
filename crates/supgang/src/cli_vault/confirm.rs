//! The typed confirmation in front of a change that cannot be undone.

use std::io::{self, IsTerminal as _, Read, Write};

/// Whether the owner can read a warning and answer it here.
pub(super) fn owner_present() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Requires the exact words on one line of standard input.
pub(super) fn confirm(error: &mut dyn Write, expected: &str) -> Result<(), String> {
    confirm_from(&mut io::stdin(), error, expected)
}

fn confirm_from(input: &mut dyn Read, error: &mut dyn Write, expected: &str) -> Result<(), String> {
    write!(error, "Type {expected} to continue: ").map_err(|_| "could not show confirmation prompt")?;
    error.flush().map_err(|_| "could not flush confirmation prompt")?;
    let mut line = Vec::with_capacity(expected.len() + 1);
    let mut byte = [0_u8; 1];
    while line.len() <= expected.len() {
        let count = input.read(&mut byte).map_err(|_| "could not read confirmation")?;
        if count == 0 {
            return Err("confirmation ended without a line; nothing changed".to_owned());
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            return if line == expected.as_bytes() {
                Ok(())
            } else {
                Err("confirmation did not match; nothing changed".to_owned())
            };
        }
        line.push(byte[0]);
    }
    Err("confirmation did not match; nothing changed".to_owned())
}

#[cfg(test)]
mod tests {
    use super::confirm_from;

    #[test]
    fn only_the_exact_words_on_a_finished_line_confirm() {
        let answer = |typed: &[u8]| confirm_from(&mut &*typed, &mut Vec::new(), "LIMIT build");
        assert_eq!(answer(b"LIMIT build\n"), Ok(()));
        for refused in ["\n", "limit build\n", "LIMIT build", "LIMIT builds\n", "y\n", ""] {
            assert!(answer(refused.as_bytes()).is_err(), "{refused:?}");
        }
    }
}
