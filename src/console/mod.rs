//! The interactive terminal console.
//!
//! An input task turns key presses into [`keys::KeyEvent`]s for the lifecycle
//! event loop, and a render task draws the current [`state::ConsoleState`].
//! Rendering only formats state already in memory, so it never waits for a
//! disk or a socket.

pub mod dashboard;
mod input;
pub mod keys;
pub mod pages;
pub mod reports;
pub mod state;
mod ui;
mod viewport;

use std::{
    io::{Write as _, stdout},
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crossterm::{cursor, execute, terminal};
use tokio::{
    sync::{Notify, mpsc},
    task::JoinSet,
};

use crate::{
    AppError, Result,
    config::Config,
    logging,
    runtime::{metrics::SharedMetrics, status::RuntimeState},
    server::listeners::ListenerContext,
};
use keys::KeyEvent;
use pages::Page;
use state::{ConsoleState, Screen};

const KEY_BUFFER: usize = 64;

/// Set while the terminal is in raw mode, so [`cleanup`] can restore it even
/// from a panic hook.
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Shared console state and the signal to redraw it.
#[derive(Clone, Default)]
pub struct ConsoleHandle {
    state: Arc<Mutex<ConsoleState>>,
    changed: Arc<Notify>,
}

impl ConsoleHandle {
    /// Change the state and redraw without waiting for the next refresh.
    pub fn update<T>(&self, change: impl FnOnce(&mut ConsoleState) -> T) -> T {
        let result = change(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner));
        self.changed.notify_one();
        result
    }

    /// Show the final screen now: the render task is about to stop.
    pub fn show_shutdown(&self, tor_running: bool) {
        self.update(|state| state.screen = Screen::ShuttingDown);
        if RAW_MODE_ACTIVE.load(Ordering::SeqCst)
            && let Err(error) = draw(&dashboard::render_shutdown(tor_running))
        {
            log::debug!("Render error: {error}");
        }
    }
}

/// Take over the terminal and spawn the render and input tasks into `tasks`.
///
/// # Errors
/// Returns [`AppError::Console`] if the terminal cannot be put into raw mode
/// or the alternate screen cannot be entered.
pub fn start(
    console: &ConsoleHandle,
    context: &ListenerContext,
    tasks: &mut JoinSet<()>,
) -> Result<mpsc::Receiver<KeyEvent>> {
    enter_terminal()?;
    let (key_tx, key_rx) = mpsc::channel(KEY_BUFFER);
    input::spawn(
        tasks,
        key_tx,
        context.shutdown.clone(),
        Arc::clone(&console.changed),
    );
    let mut renderer = Renderer {
        console: console.clone(),
        config: Arc::clone(&context.config),
        runtime: context.state.clone(),
        metrics: Arc::clone(&context.metrics),
        data_dir: context.data_dir.clone(),
        last_frame: String::new(),
        last_size: None,
    };
    let mut shutdown = context.shutdown.clone();
    tasks.spawn(async move {
        let rate = Duration::from_millis(renderer.config.console.refresh_rate_ms);
        let mut refresh = tokio::time::interval(rate);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.wait() => break,
                _ = refresh.tick() => {}
                () = renderer.console.changed.notified() => {}
            }
            if let Err(error) = renderer.render() {
                log::debug!("Render error: {error}");
            }
        }
    });
    Ok(key_rx)
}

fn enter_terminal() -> Result<()> {
    terminal::enable_raw_mode()
        .map_err(|e| AppError::Console(format!("Failed to enable raw mode: {e}")))?;
    // Set before any escape sequence so every later failure is cleaned up.
    RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
    logging::set_terminal_in_use(true);
    execute!(
        stdout(),
        terminal::EnterAlternateScreen,
        cursor::Hide,
        terminal::Clear(terminal::ClearType::All),
        cursor::MoveTo(0, 0)
    )
    .map_err(|error| {
        cleanup();
        AppError::Console(format!("Failed to enter alternate screen: {error}"))
    })
}

struct Renderer {
    console: ConsoleHandle,
    config: Arc<Config>,
    runtime: RuntimeState,
    metrics: SharedMetrics,
    data_dir: PathBuf,
    last_frame: String,
    last_size: Option<(u16, u16)>,
}

impl Renderer {
    fn render(&mut self) -> std::io::Result<()> {
        // Fall back to the classic window when the size is unknown.
        let size = terminal::size().unwrap_or((80, 24));
        let frame = self.frame(size);
        // A cleanup racing this tick must not be overwritten.
        if !RAW_MODE_ACTIVE.load(Ordering::SeqCst) {
            return Ok(());
        }
        // An unchanged frame still needs a redraw after a resize.
        let resized = self.last_size.replace(size) != Some(size);
        if resized || frame != self.last_frame {
            draw(&frame)?;
            self.last_frame = frame;
        }
        Ok(())
    }

    fn frame(&self, size: (u16, u16)) -> String {
        let status = self.runtime.snapshot();
        let (config, data_dir) = (self.config.as_ref(), self.data_dir.as_path());
        let mut state = self
            .console
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match state.screen {
            Screen::Dashboard | Screen::Page(Page::Home) => dashboard::render_dashboard(
                state.visible_message(),
                &status,
                self.metrics.snapshot(),
                config,
                data_dir,
            ),
            Screen::Menu => pages::render_menu(state.selected_page()),
            Screen::Logs | Screen::Page(Page::Logs) => {
                dashboard::render_log_view(config.console.show_timestamps)
            }
            Screen::Help => dashboard::render_help(),
            Screen::ConfirmQuit => dashboard::render_confirm_quit(),
            Screen::ShuttingDown => dashboard::render_shutdown(config.tor.enabled),
            Screen::Page(Page::Doctor) => pages::doctor::render(&state.doctor),
            Screen::Page(Page::Diagnostics) => pages::render_diagnostics(&state.diagnostics),
            Screen::Page(Page::Tor) => pages::tor::render(&state.tor, &status),
            Screen::Page(Page::Network) => pages::network::render(state.network.as_ref()),
            Screen::Page(Page::Site) => pages::site::render(&mut state.site, size),
            Screen::Page(Page::Settings) => {
                pages::settings::render(&mut state.settings, config, &status, data_dir, size)
            }
            Screen::Page(Page::Help) => pages::help::render(&state.help),
        }
    }
}

fn draw(frame: &str) -> std::io::Result<()> {
    let mut out = stdout();
    execute!(
        out,
        cursor::MoveTo(0, 0),
        terminal::Clear(terminal::ClearType::FromCursorDown)
    )?;
    out.write_all(frame.as_bytes())?;
    out.flush()
}

/// Restore the terminal. Safe to call repeatedly and from a panic hook.
pub fn cleanup() {
    if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = execute!(stdout(), cursor::Show, terminal::LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
        let _ = writeln!(stdout());
        logging::set_terminal_in_use(false);
    }
}
