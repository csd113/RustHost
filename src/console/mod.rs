//! The interactive terminal console.
//!
//! A session task turns key presses into [`keys::KeyEvent`]s for the lifecycle
//! event loop and asks for frames. A thread of its own draws the current
//! [`state::ConsoleState`], because a terminal that nobody reads makes every
//! write to it wait. On a thread of the async runtime, that would stop the
//! server. Nothing else waits for the terminal, not even the shutdown.

pub mod dashboard;
mod input;
pub mod keys;
pub mod pages;
pub mod reports;
pub mod state;
mod ui;
mod viewport;

use std::{
    io::{self, ErrorKind, Write as _, stderr, stdout},
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::Duration,
};

use crossterm::{cursor, execute, terminal};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
};

use crate::{
    AppError, Result,
    host::{
        config::Config,
        runtime::{metrics::SharedMetrics, shutdown::Shutdown, status::RuntimeState},
    },
    management::Management,
    platform::logging,
    server::listeners::ListenerContext,
};
use keys::KeyEvent;
use pages::Page;
use state::{ConsoleState, Screen};

const KEY_BUFFER: usize = 64;

/// How long the shutdown waits for the terminal to take the last output.
const CLOSING_TIME: Duration = Duration::from_secs(1);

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

    /// Show the final screen until the console is closed.
    pub fn show_shutdown(&self) {
        self.update(|state| state.screen = Screen::ShuttingDown);
    }
}

/// The open console. It closes by itself when its terminal is gone.
pub struct Console {
    /// Reads keys and asks for frames.
    session: JoinHandle<()>,
    /// Draws, and restores the terminal when the session has ended.
    screen: thread::JoinHandle<()>,
    /// Resolves when `screen` is done.
    closed: oneshot::Receiver<()>,
}

impl Console {
    /// Restore the terminal, unless it takes no output. Then only its input
    /// mode is restored, and the drawing thread ends with the process.
    ///
    /// # Errors
    /// Returns [`AppError::Console`] if a part of the console had failed.
    pub async fn close(self) -> Result<()> {
        self.session.abort();
        let session = self.session.await;
        if tokio::time::timeout(CLOSING_TIME, self.closed)
            .await
            .is_err()
        {
            log::warn!("The terminal takes no output, so its screen could not be restored.");
            let _ = terminal::disable_raw_mode();
            return Ok(());
        }
        let is_sound =
            self.screen.join().is_ok() && session.err().is_none_or(|error| error.is_cancelled());
        if is_sound {
            Ok(())
        } else {
            Err(AppError::Console("The console failed".to_owned()))
        }
    }
}

/// Take over the terminal. The receiver ends when the console closes.
///
/// # Errors
/// Returns [`AppError::Console`] if the terminal cannot be put into raw mode or
/// the drawing thread cannot be started.
pub fn start(
    console: &ConsoleHandle,
    context: &ListenerContext,
    management: Option<Management>,
) -> Result<(Console, mpsc::Receiver<KeyEvent>)> {
    terminal::enable_raw_mode()
        .map_err(|e| AppError::Console(format!("Failed to enable raw mode: {e}")))?;
    RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
    logging::set_terminal_in_use(true);
    let renderer = Renderer {
        console: console.clone(),
        config: Arc::clone(&context.config),
        runtime: context.state.clone(),
        metrics: Arc::clone(&context.metrics),
        data_dir: context.data_dir.clone(),
        last_frame: String::new(),
        last_size: None,
    };
    let shutdown = context.shutdown.clone();
    // One request is enough: a frame shows the state at the time it is drawn.
    let (frames, requests) = sync_channel(1);
    let (closing, closed) = oneshot::channel();
    let screen = thread::Builder::new()
        .name("rusthost-console".to_owned())
        .spawn(move || {
            show(renderer, &requests, &shutdown);
            drop(closing);
        })
        .map_err(|error| {
            cleanup();
            AppError::Console(format!("Failed to start the console: {error}"))
        })?;
    let (keys, received) = mpsc::channel(KEY_BUFFER);
    let rate = Duration::from_millis(context.config.console.refresh_rate_ms);
    let session = tokio::spawn(run_session(console.clone(), keys, rate, frames, management));
    let console = Console {
        session,
        screen,
        closed,
    };
    Ok((console, received))
}

/// Runs until the terminal has no more input or takes no more output.
async fn run_session(
    console: ConsoleHandle,
    keys: mpsc::Sender<KeyEvent>,
    rate: Duration,
    frames: SyncSender<()>,
    management: Option<Management>,
) {
    let follow_tor = async {
        match &management {
            Some(management) => pages::tor::follow(&console, management).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        input = input::forward(keys, &console.changed) => {
            if let Err(error) = input {
                log::warn!("The terminal cannot be read: {error}");
            }
        }
        () = request_frames(&console.changed, rate, &frames) => {}
        () = follow_tor => {}
    }
}

/// Ask for a frame after every change, and regularly for the figures that
/// change by themselves. Returns when nobody draws any more.
async fn request_frames(changed: &Notify, rate: Duration, frames: &SyncSender<()>) {
    let mut refresh = tokio::time::interval(rate);
    loop {
        tokio::select! {
            _ = refresh.tick() => {}
            () = changed.notified() => {}
        }
        if matches!(frames.try_send(()), Err(TrySendError::Disconnected(()))) {
            return;
        }
    }
}

/// The drawing thread: the only one that may have to wait for the terminal.
fn show(mut renderer: Renderer, requests: &Receiver<()>, shutdown: &Shutdown) {
    let shown = renderer.run(requests);
    cleanup();
    if let Err(error) = shown {
        log::warn!("The terminal cannot be written: {error}");
    }
    if !shutdown.is_requested() {
        // Standard error may lead elsewhere than the lost terminal.
        let _ = writeln!(
            stderr(),
            "RustHost: the console has closed. The server keeps running; stop it with Ctrl-C or a termination signal."
        );
    }
}

fn open_screen() -> io::Result<()> {
    execute!(
        stdout(),
        terminal::EnterAlternateScreen,
        cursor::Hide,
        terminal::Clear(terminal::ClearType::All),
        cursor::MoveTo(0, 0)
    )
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
    /// Draw a frame for each request until the session ends.
    fn run(&mut self, requests: &Receiver<()>) -> io::Result<()> {
        open_screen()?;
        while requests.recv().is_ok() {
            match self.render() {
                // Another program made the terminal non-blocking, and only a
                // part was drawn. Draw all of it at the next request.
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.last_size = None,
                drawn => drawn?,
            }
        }
        Ok(())
    }

    fn render(&mut self) -> io::Result<()> {
        // Fall back to the classic window when the size is unknown.
        let size = match terminal::size() {
            Ok((0, _) | (_, 0)) | Err(_) => (80, 24),
            Ok(size) => size,
        };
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
                &dashboard::Views {
                    tor: state.tor.view.as_ref(),
                    app: state.app.view.as_ref(),
                    admin: state.admin.view.as_ref(),
                },
                size,
            ),
            Screen::Menu => pages::render_menu(state.selected_page()),
            Screen::Logs | Screen::Page(Page::Logs) => {
                dashboard::render_log_view(config.console.show_timestamps)
            }
            Screen::Help => dashboard::render_help(),
            Screen::ConfirmQuit => dashboard::render_confirm_quit(),
            Screen::ShuttingDown => dashboard::render_shutdown(),
            Screen::Page(Page::Doctor) => pages::doctor::render(&state.doctor),
            Screen::Page(Page::Network) => pages::network::render(state.network.as_ref()),
            Screen::Page(Page::Site) => pages::site::render(&mut state.site, size),
            Screen::Page(Page::Settings) => {
                pages::settings::render(&mut state.settings, config, &status, data_dir, size)
            }
            Screen::Page(Page::App) => pages::app::render(&mut state.app, size),
            Screen::Page(Page::Tor) => pages::tor::render(&mut state, size),
            Screen::Page(Page::Plugins) => pages::plugins::render(&mut state.plugins, size),
            Screen::Page(Page::Admin) => pages::admin::render(&state.admin),
            Screen::Page(Page::Help) => pages::help::render(&state.help),
        }
    }
}

fn draw(frame: &str) -> io::Result<()> {
    let mut out = stdout();
    execute!(
        out,
        cursor::MoveTo(0, 0),
        terminal::Clear(terminal::ClearType::FromCursorDown)
    )?;
    out.write_all(frame.as_bytes())?;
    out.flush()
}

/// Restore the terminal. Safe to call repeatedly and from a panic hook, but it
/// waits while the terminal takes no output.
pub fn cleanup() {
    if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
        // First, because it never waits.
        let _ = terminal::disable_raw_mode();
        let _ = execute!(stdout(), cursor::Show, terminal::LeaveAlternateScreen);
        let _ = writeln!(stdout());
        logging::set_terminal_in_use(false);
    }
}
