//! Turns terminal input into console keys.
//!
//! [`forward`] ends when the terminal does, and stops at once when it is
//! dropped, whatever the terminal is doing.

#[cfg(unix)]
pub(super) use unix::forward;
#[cfg(windows)]
pub(super) use windows::forward;

/// Reads the terminal itself: once a terminal has hung up, crossterm's reader
/// takes its end of file for "nothing yet" and never returns.
#[cfg(unix)]
mod unix {
    use std::{
        fs::{File, OpenOptions},
        io::{self, ErrorKind, Read as _},
        os::unix::fs::OpenOptionsExt as _,
        time::Duration,
    };

    use tokio::{
        signal::unix::{SignalKind, signal},
        sync::{Notify, mpsc::Sender},
        time::MissedTickBehavior,
    };

    use crate::console::keys::KeyEvent;

    /// Too short to notice. macOS cannot tell when `/dev/tty` has input.
    const READ_INTERVAL: Duration = Duration::from_millis(25);
    /// Longer than any key. What is longer is not a key.
    const MAX_KEY_BYTES: usize = 64;

    /// Send every key to `keys` until the terminal has no more input to give.
    pub async fn forward(keys: Sender<KeyEvent>, redraw: &Notify) -> io::Result<()> {
        let mut terminal = open_terminal()?;
        let mut window = signal(SignalKind::window_change())?;
        let mut turn = tokio::time::interval(READ_INTERVAL);
        turn.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut typed = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            tokio::select! {
                _ = turn.tick() => {}
                _ = window.recv() => {
                    redraw.notify_one();
                    continue;
                }
            }
            match terminal.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(count) => typed.extend(chunk.iter().take(count)),
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) => return Err(error),
            }
            while let Some((key, length)) = first_key(&typed) {
                typed.drain(..length);
                // Keys typed during the shutdown have no receiver, and must not
                // reach the shell either.
                let _ = keys.send(key).await;
            }
            if typed.len() > MAX_KEY_BYTES {
                typed.clear();
            }
        }
    }

    /// A handle that never waits. It is a new one, because this setting on
    /// standard input would also apply to the shell and to standard output.
    fn open_terminal() -> io::Result<File> {
        let open = |path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
        };
        open("/dev/tty").or_else(|error| {
            // A terminal that does not control this process.
            if cfg!(target_os = "linux") {
                open("/proc/self/fd/0")
            } else {
                Err(error)
            }
        })
    }

    /// The first key in `typed` and how many bytes it takes, or `None` if more
    /// bytes are needed. Escape is a key when nothing follows it.
    pub(super) fn first_key(typed: &[u8]) -> Option<(KeyEvent, usize)> {
        const ESCAPE: u8 = 0x1b;
        Some(match typed {
            [] | [ESCAPE, b'O'] => return None,
            [ESCAPE] => (KeyEvent::Back, 1),
            [ESCAPE, ESCAPE, ..] => (KeyEvent::Back, 2),
            [ESCAPE, b'O', last @ 0x40..=0x7e, ..] => (arrow(*last), 3),
            [ESCAPE, b'O', ..] => (KeyEvent::Other, 2),
            // Function keys of the Linux console.
            [ESCAPE, b'[', b'[', 0x40..=0x7e, ..] => (KeyEvent::Other, 4),
            [ESCAPE, b'[', b'['] => return None,
            [ESCAPE, b'[', sequence @ ..] => {
                let is_last = |byte: &u8| !(0x20..=0x3f).contains(byte);
                let end = sequence.iter().position(is_last)?;
                match sequence.get(end)? {
                    last @ 0x40..=0x7e => (arrow(*last), end.saturating_add(3)),
                    // Broken off by another key, which may be Ctrl-C.
                    _ => (KeyEvent::Other, end.saturating_add(2)),
                }
            }
            // Alt with a key.
            [ESCAPE, rest @ ..] => {
                let (key, length) = first_key(rest)?;
                (key, length.saturating_add(1))
            }
            [0x03, ..] => (KeyEvent::ForceQuit, 1),
            [b'\r', ..] => (KeyEvent::OpenSelected, 1),
            [b'\t', ..] => (KeyEvent::Other, 1),
            [0x7f, ..] => (KeyEvent::Erase, 1),
            // Ctrl with a letter means the letter.
            [byte @ 0x01..=0x1a, ..] => {
                let letter = byte.saturating_add(b'a').saturating_sub(1);
                (KeyEvent::Char(char::from(letter)), 1)
            }
            [0x00..=0x1f, ..] => (KeyEvent::Other, 1),
            _ => return first_character(typed),
        })
    }

    const fn arrow(last: u8) -> KeyEvent {
        match last {
            b'A' => KeyEvent::NavigateUp,
            b'B' => KeyEvent::NavigateDown,
            _ => KeyEvent::Other,
        }
    }

    fn first_character(typed: &[u8]) -> Option<(KeyEvent, usize)> {
        let chunk = typed.utf8_chunks().next()?;
        if let Some(character) = chunk.valid().chars().next() {
            return Some((KeyEvent::Char(character), character.len_utf8()));
        }
        // The rest of the character may still arrive.
        let is_incomplete = std::str::from_utf8(typed)
            .is_err_and(|error| error.valid_up_to() == 0 && error.error_len().is_none());
        (!is_incomplete).then_some((KeyEvent::Other, chunk.invalid().len()))
    }
}

#[cfg(windows)]
mod windows {
    use std::{io, time::Duration};

    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use tokio::sync::{Notify, mpsc::Sender};
    use tokio_util::sync::CancellationToken;

    use crate::console::keys::KeyEvent;

    /// Send every key to `keys` until the console window cannot be read.
    pub async fn forward(keys: Sender<KeyEvent>, redraw: &Notify) -> io::Result<()> {
        let stop = CancellationToken::new();
        let _stop_when_dropped = stop.clone().drop_guard();
        let (events, mut received) = tokio::sync::mpsc::channel(1);
        let reader = tokio::task::spawn_blocking(move || read_events(&events, &stop));
        while let Some(event) = received.recv().await {
            match event {
                // Consoles also report releases and repeats of keys.
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    // Keys typed during the shutdown have no receiver.
                    let _ = keys.send(map_key(key.code, key.modifiers)).await;
                }
                Event::Resize(_, _) => redraw.notify_one(),
                _ => {}
            }
        }
        reader.await.map_err(io::Error::other)?
    }

    /// Runs on a blocking thread, which notices `stop` within 50 ms.
    fn read_events(events: &Sender<Event>, stop: &CancellationToken) -> io::Result<()> {
        while !stop.is_cancelled() {
            if event::poll(Duration::from_millis(50))?
                && events.blocking_send(event::read()?).is_err()
            {
                break;
            }
        }
        Ok(())
    }

    fn map_key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            return KeyEvent::ForceQuit;
        }

        match code {
            // What a letter means depends on the screen; see `KeyEvent::command`.
            KeyCode::Char(c) => KeyEvent::Char(c),
            KeyCode::Up => KeyEvent::NavigateUp,
            KeyCode::Down => KeyEvent::NavigateDown,
            KeyCode::Enter => KeyEvent::OpenSelected,
            KeyCode::Esc => KeyEvent::Back,
            KeyCode::Backspace => KeyEvent::Erase,
            _ => KeyEvent::Other,
        }
    }
}

#[cfg(all(test, unix))]
#[path = "../../tests/unit/console/input.rs"]
mod tests;
