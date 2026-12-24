//! Command-line help output.

use std::io::Write as _;

pub fn print_help() {
    // Prefer the actual argv[0] so the usage line stays accurate when the
    // binary is installed under an alias or symlink.
    let bin = std::env::args_os()
        .next()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| "rusthost-cli".to_owned());

    let _ = write!(
        std::io::stdout(),
        "{}",
        format_help(&bin, rusthost::version::package_version())
    );
}

fn format_help(bin: &str, version: &str) -> String {
    format!(
        "rusthost {version}
{desc}

USAGE:
    {bin} [OPTIONS]

OPTIONS:
    --config   <path>   Override the path to settings.toml
                        (default: <exe-dir>/rusthost-data/settings.toml)
    --data-dir <path>   Override the data-directory root
                        (default: <exe-dir>/rusthost-data/)
    --serve    <dir>    Serve a directory directly — no first-run setup needed
                        Example: {bin} --serve ./docs --port 3000 --no-tor
    --port     <n>      Port for --serve mode (default: 8080)
    --no-tor            Disable Tor in --serve mode
    --headless          Disable the interactive console (applies to all modes;
                        useful for CI / scripted use)
    doctor              Run fast Doctor preflight checks and exit
    -V, --version       Print version and exit
    -h, --help          Print this message and exit

Both --flag value and --flag=value forms are accepted.
Use -- to signal the end of options.",
        desc = env!("CARGO_PKG_DESCRIPTION"),
    )
}
