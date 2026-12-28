//! The last words of the binary entry point.

use std::{
    io::Write as _,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

const TIME_LIMIT: Duration = Duration::from_secs(2);

/// Restore the terminal, then print `message` on standard error.
///
/// Both wait while nobody reads the terminal, which must keep neither the
/// process nor the thread of a panic. Standard error may lead elsewhere, so the
/// message does not depend on the terminal. Once a message is stuck, later ones
/// are dropped, as is one from a panic in here.
pub fn leave_console(message: String) {
    static IS_BUSY: AtomicBool = AtomicBool::new(false);
    if IS_BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    // Only the first call has something to restore.
    finishes_in_time(rusthost::restore_terminal);
    let is_told = finishes_in_time(move || {
        let _ = write!(std::io::stderr(), "{message}");
    });
    IS_BUSY.store(!is_told, Ordering::SeqCst);
}

/// Run `work` on a thread of its own, which is left behind if it takes too long.
fn finishes_in_time(work: impl FnOnce() + Send + 'static) -> bool {
    let (done, finished) = mpsc::channel::<()>();
    let helper = std::thread::Builder::new()
        .name("rusthost-cleanup".to_owned())
        .spawn(move || {
            work();
            drop(done);
        });
    helper.is_err() || finished.recv_timeout(TIME_LIMIT) != Err(mpsc::RecvTimeoutError::Timeout)
}
