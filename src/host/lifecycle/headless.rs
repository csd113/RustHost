//! Status lines for a run without the interactive console.

use std::{fmt::Write as _, io::Write as _, path::Path};

use crate::{
    host::{
        config::Config,
        runtime::{address, status::RuntimeStatus},
    },
    platform::storage::{display::display_path, layout},
};

/// Print what is actually bound once startup has finished.
pub(super) fn announce(
    config: &Config,
    status: &RuntimeStatus,
    data_dir: &Path,
    admin: Option<&str>,
) {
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
    if let Some(url) = admin {
        let _ = writeln!(out, " Admin: {url}");
    }
    let _ = writeln!(
        out,
        " Site : {}",
        display_path(&layout::site_root(data_dir, config))
    );
    print(&out);
}

fn print(text: &str) {
    let mut stdout = std::io::stdout();
    // A closed standard output must not stop the server.
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}
