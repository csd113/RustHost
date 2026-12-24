//! Reads a secret from standard input.

use std::io::{self, IsTerminal as _, Read as _, Write as _};

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};

const MAX_BYTES: u64 = 64 * 1024;

/// Read a secret without showing it. From a pipe, one trailing line break is
/// dropped.
pub fn read(name: &str) -> io::Result<String> {
    if io::stdin().is_terminal() {
        let _ = write!(io::stderr(), "Value of {name} (not shown): ");
        let line = read_hidden_line();
        let _ = writeln!(io::stderr());
        return line;
    }
    let mut value = String::new();
    io::stdin().take(MAX_BYTES).read_to_string(&mut value)?;
    let line = value.strip_suffix('\n').unwrap_or(&value);
    Ok(line.strip_suffix('\r').unwrap_or(line).to_owned())
}

/// Restores the terminal however reading ends.
struct RawMode;

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

fn read_hidden_line() -> io::Result<String> {
    terminal::enable_raw_mode()?;
    let _raw = RawMode;
    let mut line = String::new();
    loop {
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        match key.code {
            KeyCode::Enter => return Ok(line),
            KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Err(io::ErrorKind::Interrupted.into());
            }
            KeyCode::Char(c) => line.push(c),
            KeyCode::Backspace => {
                line.pop();
            }
            _ => {}
        }
    }
}
