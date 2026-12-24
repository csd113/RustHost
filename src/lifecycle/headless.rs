//! Status lines for a run without the interactive console.

use std::{fmt::Write as _, io::Write as _, path::Path, sync::Arc};

use crate::{
    config::Config,
    runtime::{
        address,
        status::{RuntimeStatus, TorObserver, TorPhase},
    },
    storage::{display::display_path, layout},
};

/// Print what is actually bound once startup has finished.
pub(super) fn announce(config: &Config, status: &RuntimeStatus, data_dir: &Path) {
    let mut out = String::from("RustHost running\n");
    if let Some(bound) = status.http.bound_addr() {
        let _ = writeln!(
            out,
            " {} : {}",
            status.http_role.label(),
            address::http_url(bound)
        );
    }
    if let Some(bound) = status.https.bound_addr() {
        let _ = writeln!(out, " HTTPS: {}", address::https_url(bound));
    }
    let _ = writeln!(
        out,
        " Site : {}",
        display_path(&layout::site_root(data_dir, config))
    );
    let _ = writeln!(out, " Tor  : {}", status.tor);
    print(&out);
}

/// Report Tor changes on standard output, which is the only place an operator
/// sees them when logging is disabled. Phases carry no onion address, peer or
/// dependency error text.
pub(super) fn tor_observer() -> TorObserver {
    Arc::new(|phase| {
        if let Some(line) = tor_notice(phase) {
            print(&line);
        }
    })
}

fn tor_notice(phase: TorPhase) -> Option<String> {
    match phase {
        TorPhase::Failed(failure) => Some(format!("Tor {phase}. {}\n", failure.action())),
        TorPhase::Ready
        | TorPhase::Reconnecting
        | TorPhase::RetryScheduled {
            attempt: _,
            limit: _,
            delay: _,
        } => Some(format!("Tor {phase}\n")),
        TorPhase::Disabled | TorPhase::Starting | TorPhase::Draining | TorPhase::Stopped => None,
    }
}

fn print(text: &str) {
    let mut stdout = std::io::stdout();
    // A closed standard output must not stop the server.
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}
