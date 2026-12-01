//! Idempotent console cleanup used by the binary entry point.

use std::io::Write as _;
use std::panic::AssertUnwindSafe;
use std::sync::Once;

// ─── Safe cleanup wrapper ─────────────────────────────────────────────────────

/// Ensure `console::cleanup()` runs at most once, regardless of which thread
/// calls it.
///
/// Guards against double-cleanup (panic hook + error branch), calls from
/// arbitrary Tokio worker threads, and calls before the console was ever
/// initialized. [`std::sync::Once`] is thread-safe and guarantees
/// exactly-one execution.
///
/// Cleanup is performed on a dedicated thread with a 2-second timeout.
/// This prevents an infinite hang if `cleanup()` deadlocks (e.g. on a
/// poisoned `Mutex`): a stalled cleanup must never prevent the process from
/// exiting.
///
/// Any panic inside `cleanup()` is caught and written to stderr so that a
/// failing cleanup never triggers a double-panic abort when called from the
/// panic hook.
///
/// # Note on `AssertUnwindSafe`
///
/// `rusthost::console::cleanup()` is assumed to be unwind-safe: it must not
/// leave shared state inconsistent if it panics. If that assumption ever
/// changes this wrapper must be revisited. Any `Mutex` acquired inside
/// `cleanup()` must not be held across the point where a panic could occur.
pub fn safe_cleanup() {
    static CLEANUP: Once = Once::new();
    CLEANUP.call_once(|| {
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let spawn_result = std::thread::Builder::new()
            .name("rusthost-cleanup".to_owned())
            .spawn(move || {
                if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    rusthost::console::cleanup();
                })) {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("<non-string panic payload>");
                    let _ = writeln!(std::io::stderr(), "\nconsole cleanup panicked: {msg}");
                }
                // Signal completion; ignore send errors (receiver may be gone
                // if the timeout already elapsed).
                let _ = done_tx.send(());
            });

        match spawn_result {
            Ok(_handle) => {
                // Wait up to 2 s for cleanup to finish. If it times out, log
                // and move on — a deadlocked cleanup must not stall exit.
                if done_rx
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_err()
                {
                    let _ = writeln!(
                        std::io::stderr(),
                        "\nwarn: console cleanup timed out after 2 s; \
                         terminal state may not be fully restored"
                    );
                }
            }
            Err(e) => {
                // Thread spawn failed (extremely unlikely: system thread limit).
                // Fall back to running cleanup inline at the risk of hanging.
                let _ = writeln!(
                    std::io::stderr(),
                    "\nwarn: could not spawn cleanup thread ({e}); \
                     running cleanup inline"
                );
                let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    rusthost::console::cleanup();
                }));
            }
        }
    });
}
