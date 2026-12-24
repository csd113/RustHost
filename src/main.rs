//! # rusthost-cli
//! Binary entry point. Parses CLI arguments then delegates all startup logic
//! to [`rusthost::lifecycle::run`].
//!
//! The `--help` text is the reference for every flag.

mod cli;

use std::io::Write as _;

use cli::{
    ParseOutcome, parse_args_from, print_help, relaunch_intent_for_parse_result, safe_cleanup,
};

const BLOCKING_TASK_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

// ─── Entry point ─────────────────────────────────────────────────────────────

fn main() -> std::process::ExitCode {
    let parsed_args = parse_args_from(std::env::args_os().skip(1));

    // ── Terminal auto-launcher ────────────────────────────────────────────────
    // Must happen before startup side effects. Relaunch is only attempted for
    // the narrow detached-interactive case; help/version/headless/invalid
    // invocations stay in the current process.
    if rusthost::terminal::maybe_relaunch(relaunch_intent_for_parse_result(&parsed_args)) {
        return std::process::ExitCode::SUCCESS;
    }

    // Install ring as the process-level rustls CryptoProvider.
    //
    // Must happen before *any* TLS initialisation (including the tokio runtime
    // and any dependency init code that touches rustls). Without this call,
    // rustls panics at the first TLS operation when more than one provider is
    // compiled into the binary — which happens here because rustls-acme's
    // transitive dependencies can pull in aws-lc-rs alongside our explicit
    // ring dependency.
    //
    // `install_default` returns Err if a provider is already installed; that
    // is harmless (another crate beat us to it with the same provider), so we
    // ignore the result rather than unwrapping.
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Parse arguments before starting the async runtime so that --help and
    // --version never pay the runtime-construction cost.
    let args = match parsed_args {
        Ok(ParseOutcome::Args(args)) => args,
        Ok(ParseOutcome::Doctor(args)) => {
            let (data_dir, settings_path) = rusthost::lifecycle::resolve_config_paths(&args);
            let report = rusthost::run_doctor(&data_dir, &settings_path);
            let _ = write!(std::io::stdout(), "{}", report.render_text());
            return if report.has_failures() {
                std::process::ExitCode::from(1)
            } else {
                std::process::ExitCode::SUCCESS
            };
        }
        Ok(ParseOutcome::Help) => {
            print_help();
            return std::process::ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version) => {
            let _ = writeln!(
                std::io::stdout(),
                "{}",
                rusthost::version::cli_version_output()
            );
            return std::process::ExitCode::SUCCESS;
        }
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "{err}");
            return std::process::ExitCode::from(2);
        }
    };

    // Register a panic hook so the terminal is always restored even when a
    // panic fires on an executor thread. `safe_cleanup` uses `Once` and is
    // therefore thread-safe and idempotent.
    std::panic::set_hook(Box::new(|info| {
        safe_cleanup();

        // Use `writeln!` on a raw stderr handle throughout this hook rather
        // than `eprintln!`, which goes through the same formatting machinery
        // but with a higher risk of a secondary panic when stderr is in a
        // broken state (e.g. a closed pipe). Explicit `let _ =` suppresses
        // the unused-result lint without risking a secondary panic on write
        // failure.
        //
        // The version is embedded so that panic reports are unambiguously
        // tied to a specific release without needing additional context.
        let _ = writeln!(
            std::io::stderr(),
            "\nPanic (RustHost {}) at {}",
            rusthost::version::package_version(),
            info.location()
                .map_or_else(|| "unknown location".to_owned(), ToString::to_string)
        );

        let bt = std::backtrace::Backtrace::capture();
        if bt.status() == std::backtrace::BacktraceStatus::Captured {
            let _ = writeln!(std::io::stderr(), "\nstack backtrace:\n{bt}");
        } else {
            // Mirror the hint from the default panic hook so users know how
            // to obtain a backtrace; without this it is silently absent.
            let _ = writeln!(
                std::io::stderr(),
                "\nnote: run with RUST_BACKTRACE=1 environment variable to \
                 display a backtrace"
            );
        }
    }));

    // Build the async runtime. Worker threads are given unique, indexed names
    // so they appear meaningfully in profilers, debuggers, and crash reports
    // rather than as a wall of identical entries.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name_fn(|| {
            static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("rusthost-worker-{id}")
        })
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "Fatal error: failed to create Tokio runtime: {err}"
            );
            return std::process::ExitCode::from(1);
        }
    };

    // Run the application. `block_on` drives the top-level future to
    // completion on this thread while worker threads handle spawned tasks.
    let result = rt.block_on(rusthost::lifecycle::run(args));

    // Every service has already stopped. Bound the wait for a blocking task that
    // cannot be cancelled, such as a site scan on an unresponsive network disk.
    rt.shutdown_timeout(BLOCKING_TASK_GRACE);

    if let Err(err) = result {
        // `safe_cleanup` is idempotent — it is a no-op if the panic hook
        // already ran it.
        safe_cleanup();
        let _ = writeln!(std::io::stderr(), "\nFatal error: {err}");
        return std::process::ExitCode::from(1);
    }

    std::process::ExitCode::SUCCESS
}
