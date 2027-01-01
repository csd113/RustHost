//! First-run setup, path resolution, and generated defaults.

use std::{
    fmt::Write as _,
    io::Write as _,
    path::{Path, PathBuf},
};

use super::CliArgs;
use crate::{
    Result,
    app::record::Records,
    host::config,
    platform::storage::{display::display_path, files, layout::runtime_root},
};

/// Resolve the data directory and settings path using the same precedence as
/// production startup.
pub fn resolve_config_paths(args: &CliArgs) -> (PathBuf, PathBuf) {
    let data_dir = args.data_dir.clone().unwrap_or_else(default_data_dir);
    // Commands from another folder and plugins get paths below it.
    let data_dir = std::path::absolute(&data_dir).unwrap_or(data_dir);
    let settings_path = args
        .config_path
        .clone()
        .unwrap_or_else(|| data_dir.join("settings.toml"));
    (data_dir, settings_path)
}

/// Compute the default data directory (`<exe-dir>/rusthost-data/`).
///
/// If `current_exe()` fails (deleted binary, unusual OS, restricted environment)
/// we fall back to `./rusthost-data` and emit a visible warning so operators
/// know the key material and site files may have landed somewhere unexpected.
fn default_data_dir() -> PathBuf {
    match std::env::current_exe() {
        Ok(exe) => exe.parent().map_or_else(
            || PathBuf::from("rusthost-data"),
            |p| p.join("rusthost-data"),
        ),
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "Warning: cannot determine executable path ({e});\n\
                 using ./rusthost-data as data directory."
            );
            PathBuf::from("rusthost-data")
        }
    }
}

// ─── First Run ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InstallKind {
    Fresh,
    RegeneratedSettings,
}

/// Inspect before the instance lock creates the runtime directory.
pub(super) fn detect_install_kind(data_dir: &Path) -> Result<InstallKind> {
    if data_dir.join("site").try_exists()? || runtime_root(data_dir).try_exists()? {
        Ok(InstallKind::RegeneratedSettings)
    } else {
        Ok(InstallKind::Fresh)
    }
}

/// Create the site folder, placeholder page and default settings. Existing files
/// are never replaced.
pub(super) fn set_up(
    data_dir: &Path,
    settings_path: &Path,
    headless: bool,
    install_kind: InstallKind,
) -> Result<()> {
    files::create_dir_all(&data_dir.join("site"))?;
    files::create_dir_all(&runtime_root(data_dir))?;

    // An application can be approved before the first start. The page would not
    // belong to it.
    if Records::new(data_dir).is_static() {
        let placeholder = data_dir.join("site/index.html");
        files::publish_new(&placeholder, PLACEHOLDER_HTML.as_bytes())?;
    }
    // Publish settings last: interrupted first-run setup is safe to retry.
    config::defaults::write_default_config(settings_path)?;

    let message = if headless {
        first_run_headless_message(data_dir, settings_path, install_kind)
    } else {
        first_run_interactive_message(data_dir, install_kind)
    };
    std::io::stdout().write_all(message.as_bytes())?;
    Ok(())
}

fn first_run_headless_message(
    data_dir: &Path,
    settings_path: &Path,
    install_kind: InstallKind,
) -> String {
    let mut out = String::new();
    match install_kind {
        InstallKind::Fresh => {
            out.push_str("RustHost initialized data directory\n");
            let _ = writeln!(
                out,
                "Created default config: {}",
                display_path(settings_path)
            );
        }
        InstallKind::RegeneratedSettings => {
            out.push_str("RustHost regenerated missing settings.toml\n");
            let _ = writeln!(out, "Regenerated config: {}", display_path(settings_path));
        }
    }
    let _ = writeln!(
        out,
        "Site directory: {}",
        display_path(&data_dir.join("site"))
    );
    let _ = writeln!(
        out,
        "Runtime directory: {}",
        display_path(&runtime_root(data_dir))
    );
    out.push_str(
        "Tor hosting is optional: rusthost-engine tor install adds it, --help says more\n",
    );
    out.push_str("Starting server now...\n");
    out
}

fn first_run_interactive_message(data_dir: &Path, install_kind: InstallKind) -> String {
    let mut out = String::new();
    out.push('\n');
    match install_kind {
        InstallKind::Fresh => {
            out.push_str("  RustHost — fresh install detected\n");
            out.push_str("  ─────────────────────────────────────────\n");
            out.push_str("  Data directories and a default config have been created.\n");
        }
        InstallKind::RegeneratedSettings => {
            out.push_str("  settings.toml missing; regenerated from defaults\n");
            out.push_str("  ─────────────────────────────────────────\n");
            out.push_str(
                "  Existing site/runtime data was kept; review the new config before production use.\n",
            );
        }
    }
    let _ = writeln!(
        out,
        "  You can drop your site files into:  {}/",
        display_path(&data_dir.join("site"))
    );
    let _ = writeln!(
        out,
        "  Runtime-managed files live under:    {}/",
        display_path(&runtime_root(data_dir))
    );
    out.push('\n');
    out.push_str("  Starting server now…\n\n");
    out
}

// ─── Placeholder HTML ────────────────────────────────────────────────────────

/// The page of a new data directory. An application can be installed over it.
pub const PLACEHOLDER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>RustHost</title>
  <link rel="icon" href="data:,">
  <style>
    body { font-family: system-ui, sans-serif; max-width: 600px;
           margin: 4rem auto; padding: 0 1rem; color: #1a1a1a; }
    h1   { font-size: 1.5rem; font-weight: 500; }
    p    { color: #555; line-height: 1.6; }
    code { background: #f1f1f1; padding: 2px 6px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>RustHost is running</h1>
  <p>
    Replace this file with your own content.<br>
    Drop files into <code>./rusthost-data/site/</code> and press
    <kbd>R</kbd> to reload.
  </p>
</body>
</html>
"#;
