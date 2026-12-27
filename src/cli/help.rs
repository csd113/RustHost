//! Command-line help output.

use std::io::Write as _;

pub fn print_help() {
    // Prefer the actual argv[0] so the usage line stays accurate when the
    // binary is installed under an alias or symlink.
    let bin = std::env::args_os()
        .next()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| "rusthost-engine".to_owned());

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
    {bin} [OPTIONS]              Run the site configured in settings.toml
    {bin} --serve <dir> [...]    Serve one directory without settings
    {bin} doctor [OPTIONS]       Check the configured site and exit
    {bin} <COMMAND> [OPTIONS]    Manage applications and plugins, also while
                                 RustHost runs

CONFIGURED SITE AND DOCTOR:
    --config   <path>   Override the path to settings.toml
                        (default: <exe-dir>/rusthost-data/settings.toml)
    --data-dir <path>   Override the data-directory root
                        (default: <exe-dir>/rusthost-data/)

ONE-SHOT SERVING (settings.toml, --config and --data-dir are not used):
    --serve    <dir>    Serve a directory directly — no first-run setup needed
                        Example: {bin} --serve ./docs --port 3000
    --port     <n>      Port for --serve mode (default: 8080)

APPLICATION (one for each site; without one the site is static):
    app status                       What the site serves, and any problem
    app install <file.rha>           Review and install into an empty site
           [--without <name>]        Use plugin:<id> or capability:<name>
           [--trust-key <key>]       to distinguish optional parts
    app update <file.rha>            Replace the application by a newer version.
           [--with <name>]           What you declined before stays declined,
           [--without <name>]        unless you name it with --with
    app downgrade <file.rha>         Go back to an older version, at your risk
    app remove <id>                  Take its code away and keep its data. Asks
                                     for the administrator password
    app kept-data                    What removed applications left behind
    app delete-data <id>             Delete that for good. Asks for the ID and
                                     the administrator password
    app approve                      Review a waiting package or unpacked app.
           [--without <name>]        An unpacked site stays closed until you
           [--with <name>]           approve or cancel
    app cancel [--publish-files]     Discard a package that waits, or serve the
                                     folder of an unpacked application as files
    app settings                     Show its settings and limits
           [--set <key>=<value>] [--reset <key>] [--reset-all] [--check]
    app secret <name> [--clear]      Set a secret from standard input or clear it

PLUGINS:
    plugin list                      Installed plugins and their state
    plugin show <id>                 Everything about one plugin
    plugin available                 What the downloaded catalogues offer
    plugin check-updates             Download the catalogues of all sources
           [--source <name>]
    plugin install <file|id>...      Files stay offline. IDs start downloads
           [--with <id>] [--without <service>] [--source <name>]
           [--no-enable] [--trust-key <key>] [--trust-unverified] [--reuse-data]
    plugin install <file|id@version> --downgrade
                                     Go back to an older version, at your risk
    plugin update [<id>...]          Install newer versions from the catalogues
    plugin enable|disable|restart <id>
    plugin remove <id>               Remove it and keep its settings and state
    plugin delete-data <id>          Delete those as well
    plugin settings <id>             Show settings and limits
           [--set <key>=<value>] [--reset <key>] [--reset-all] [--check]
    plugin secret <id> <name>        Set a secret from standard input
           [--clear]
    plugin call <operation>          Run an operation
           [--args <json>] [--input <slot>=<file>] [--out <folder>]
    plugin monitor <id> on|off       Watch its CPU and memory use
    plugin usage <id>                Show the use that was measured
    plugin report <id>               The same as an anonymous report
    job list                         Operator jobs from plugin call
    job cancel|retry <number>

TOR HOSTING (needs the optional Arti plugin):
    tor status                       Whether the site is published, and where
    tor install                      Review the latest compatible stable Arti
                                     plugin from the official source and install
    The plugin is then managed with the plugin commands above.

ADMINISTRATION PAGE (http://127.0.0.1:9080 unless [admin] in settings.toml differs):
    admin status                     Its address and the username
    admin set-login <username>       Choose name and password, the latter from
                                     standard input, and sign everybody out
    admin reset-login                Return to admin / admin if you are locked
                                     out. They work at 127.0.0.1 only: with
                                     another [admin] bind, use set-login

SOURCES AND PACKAGES:
    source list
    source add <owner/repo|url> --key <public key> [--name <name>]
    source remove <name>
    source change-key <name> --key <public key>
                                     Show the old and new key, then accept it
    source revoke-key <public key>
    package build <folder>           Pack the application in a folder as an .rha
           [--out <folder>]          file. It has to be compiled already
    package inspect <file|folder>    Check a package file, or the folder of an
                                     application, and describe it
    package validate <file|folder>   The same

    Commands accept --config and --data-dir, --yes to skip questions and
    --json for machine-readable output.

ANY MODE:
    --headless          Disable the interactive console (for CI and services)
    -V, --version       Print version and exit
    -h, --help          Print this message and exit

Both --flag value and --flag=value forms are accepted.
Use -- to signal the end of options.",
        desc = env!("CARGO_PKG_DESCRIPTION"),
    )
}
