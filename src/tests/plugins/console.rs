//! The console in a real terminal, which stops reading or disappears.
//!
//! The terminal is the system's `script` program. While it is stopped, nobody
//! reads what `RustHost` draws. When it is killed, the terminal hangs up.

use std::{
    fs::File,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use sysinfo::{Pid, Process, ProcessStatus, ProcessesToUpdate, Signal, System};

use crate::{
    UNSIGNED,
    support::{Field as _, Instance, Package, Scratch, TestResult},
};

/// Far longer than an answer of this small site takes.
const PROMPT: Duration = Duration::from_secs(2);
/// Longer than the engine waits for its terminal, and far shorter than the 30
/// seconds that open connections may take.
const STOP_LIMIT: Duration = Duration::from_secs(10);

struct Terminal {
    /// Its process is `script`.
    instance: Instance,
    engine: Pid,
}

impl Terminal {
    fn open(scratch: &Scratch) -> TestResult<Self> {
        let settings = scratch.read("data/settings.toml")?;
        let fast = settings.replace("[console]\n", "[console]\nrefresh_rate_ms = 100\n");
        scratch.write("data/settings.toml", &fast)?;
        let engine = scratch.command(&[]);
        let mut words = vec![engine.get_program().to_string_lossy()];
        words.extend(engine.get_args().map(|word| word.to_string_lossy()));
        let mut script = Command::new("script");
        if cfg!(target_os = "macos") {
            script.args(["-q", "/dev/null"]);
            script.args(words.iter().map(AsRef::<str>::as_ref));
        } else {
            let line = format!("exec '{}'", words.join("' '"));
            script.args(["-qec", &line, "/dev/null"]);
        }
        script
            .current_dir(scratch.path("."))
            .stdin(Stdio::piped())
            .stdout(File::create(scratch.path("screen"))?)
            .stderr(Stdio::null());
        let instance = Instance::start_by(script, scratch)?;
        let terminal = Pid::from_u32(instance.process.id());
        let engine = *children(terminal)?.first().ok_or("no engine was started")?;
        Ok(Self { instance, engine })
    }

    fn type_keys(&mut self, keys: &[u8]) -> TestResult {
        let input = self.instance.process.stdin.as_mut();
        Ok(std::io::Write::write_all(
            input.ok_or("no terminal input")?,
            keys,
        )?)
    }

    /// Nobody reads the terminal from now on.
    fn stop_reading(&self) -> TestResult {
        send(Pid::from_u32(self.instance.process.id()), Signal::Stop)
    }

    fn read_again(&self) -> TestResult {
        send(Pid::from_u32(self.instance.process.id()), Signal::Continue)
    }

    /// Visit the site for four seconds. Every answer must be complete and prompt.
    /// Each one changes the next refresh of the dashboard, which together are
    /// far more than a terminal buffers. The pauses matter: a refresh that wakes
    /// an idle runtime is what can stop all of it.
    fn visit(&self, page: &str) -> TestResult {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) {
            let asked = Instant::now();
            assert_eq!(self.instance.get("/")?, page);
            assert!(asked.elapsed() < PROMPT, "{:?}", asked.elapsed());
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// The ordinary request to stop. Nothing may be left of the engine.
    fn terminate(&self) -> TestResult {
        let mut started = children(self.engine)?;
        started.push(self.engine);
        send(self.engine, Signal::Term)?;
        let start = Instant::now();
        for pid in started {
            while look_up(pid, is_running)? == Some(true) {
                if start.elapsed() > STOP_LIMIT {
                    return Err(format!("{pid} ignores the request to stop").into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // It outlives its terminal.
        let _ = look_up(self.engine, Process::kill);
    }
}

/// A process that ended stays visible until its parent, which may be stopped,
/// asks for its result.
fn is_running(process: &Process) -> bool {
    process.status() != ProcessStatus::Zombie
}

/// `None` if there is no such process.
fn look_up<T>(pid: Pid, ask: impl FnOnce(&Process) -> T) -> TestResult<Option<T>> {
    let mut system = System::new()?;
    system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    Ok(system.process(pid).map(ask))
}

fn children(parent: Pid) -> TestResult<Vec<Pid>> {
    let mut system = System::new()?;
    system.refresh_processes(ProcessesToUpdate::All, true);
    let processes = system.processes().values();
    Ok(processes
        .filter(|process| process.parent() == Some(parent) && process.thread_kind().is_none())
        .map(Process::pid)
        .collect())
}

fn send(pid: Pid, signal: Signal) -> TestResult {
    let sent = look_up(pid, |process| process.kill_with(signal))?;
    sent.flatten()
        .unwrap_or_default()
        .then_some(())
        .ok_or_else(|| format!("{signal:?} did not reach {pid}").into())
}

fn wait_for_screen(scratch: &Scratch, seen: usize, expected: &str) -> TestResult {
    let start = Instant::now();
    loop {
        let screen = std::fs::read(scratch.path("screen"))?;
        let new = String::from_utf8_lossy(screen.get(seen..).unwrap_or_default()).into_owned();
        if new.contains(expected) {
            return Ok(());
        }
        if start.elapsed() > STOP_LIMIT {
            return Err(format!("the screen does not show '{expected}': {new}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Detects a console that makes visitors, plugins, commands or the shutdown
/// wait for a terminal that nobody reads, and one that shows an old state or
/// ignores keys afterwards.
#[test]
fn a_terminal_that_nobody_reads_holds_nothing_up() -> TestResult {
    let scratch = Scratch::new("")?;
    let watcher = scratch.build(&Package::new("watcher", "0.1.0", &["watch"]).persistent())?;
    scratch.ok(&[&["plugin", "install", &watcher][..], &UNSIGNED].concat())?;
    let mut terminal = Terminal::open(&scratch)?;
    wait_for_screen(&scratch, 0, "Files : 1")?;

    terminal.stop_reading()?;
    terminal.visit("a page")?;
    scratch.write("data/site/index.html", "another page")?;
    scratch.write("data/site/second.html", "a second page")?;
    send(terminal.engine, Signal::Hangup)?;
    terminal.visit("another page")?;
    // Through the private ingress and the control socket.
    let show = ["plugin", "show", "watcher"];
    scratch.wait_for(&show, |shown| {
        shown.text("/data/status/data/page") == "another page"
    })?;

    let drawn = || std::fs::read(scratch.path("screen")).map(|screen| screen.len());
    let seen = drawn()?;
    terminal.read_again()?;
    wait_for_screen(&scratch, seen, "Files : 2")?;
    terminal.type_keys(b"m")?;
    wait_for_screen(&scratch, seen, "RustHost Menu")?;
    let seen = drawn()?;
    terminal.type_keys(b"\x1b")?;
    wait_for_screen(&scratch, seen, "Files : 2")?;

    terminal.stop_reading()?;
    terminal.visit("another page")?;
    terminal.terminate()?;
    // Proves that the terminal was blocked.
    let log = scratch.read("data/runtime/logs/rusthost.log")?;
    assert!(log.contains("The terminal takes no output"), "{log}");
    assert!(log.contains("RustHost shutdown complete."), "{log}");
    Ok(())
}

/// Detects a console that keeps a processor busy, fills the log or ignores the
/// request to stop after its terminal has gone, and a server that goes with it.
#[test]
fn the_server_outlives_its_terminal() -> TestResult {
    let scratch = Scratch::new("")?;
    let mut terminal = Terminal::open(&scratch)?;
    wait_for_screen(&scratch, 0, "Files : 1")?;
    terminal.instance.stop()?;

    let used = || -> TestResult<u64> {
        let time = look_up(terminal.engine, Process::accumulated_cpu_time)?;
        time.ok_or_else(|| "RustHost went with its terminal".into())
    };
    std::thread::sleep(Duration::from_millis(500));
    let before = used()?;
    std::thread::sleep(Duration::from_secs(2));
    let busy = used()?.saturating_sub(before);
    assert!(busy < 500, "{busy} ms of processor time in 2 s");
    assert_eq!(terminal.instance.get("/")?, "a page");

    terminal.terminate()?;
    let log = scratch.read("data/runtime/logs/rusthost.log")?;
    let closed = log.matches("The console has closed.").count();
    assert_eq!(closed, 1, "{log}");
    assert!(log.contains("RustHost shutdown complete."), "{log}");
    assert!(log.lines().count() < 30, "{log}");
    Ok(())
}
