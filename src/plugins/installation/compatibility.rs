//! Which packages run on this computer.

use rusthost_package::manifest::PluginManifest;
use rusthost_plugin::protocol::PROTOCOL;

use crate::plugins::failure::{Result, code, refuse};

/// A catalogue match never takes the place of checking the program's own manifest.
pub fn check(manifest: &PluginManifest) -> Result<()> {
    if let Some(problem) = problem(&manifest.target, &manifest.protocol) {
        return Err(refuse(
            code::INCOMPATIBLE,
            format!("{} cannot be used: {problem}", manifest.id),
        ));
    }
    Ok(())
}

/// Rust targets that run here, the best one first.
///
/// On Linux both C libraries are accepted: a static musl program runs
/// everywhere, and a musl build of `RustHost` often runs on a glibc system. If
/// the library is missing, the first start fails and nothing is activated.
pub fn targets() -> Vec<String> {
    let environments: &[&str] = match std::env::consts::OS {
        "macos" => &["apple-darwin"],
        "windows" => &["pc-windows-msvc", "pc-windows-gnu"],
        "linux" if cfg!(target_env = "musl") => &["unknown-linux-musl", "unknown-linux-gnu"],
        "linux" => &["unknown-linux-gnu", "unknown-linux-musl"],
        _ => &[],
    };
    environments
        .iter()
        .map(|environment| format!("{}-{environment}", std::env::consts::ARCH))
        .chain(
            (!environments.is_empty())
                .then(|| rusthost_package::manifest::COMPONENT_TARGET.to_owned()),
        )
        .collect()
}

pub fn main_target() -> String {
    targets()
        .into_iter()
        .next()
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS))
}

/// Why a package cannot run here, if so.
pub fn problem(target: &str, protocols: &[u32]) -> Option<String> {
    let here = targets();
    if !here.iter().any(|known| known == target) {
        return Some(format!(
            "it is for {target}, and this computer needs {}",
            main_target()
        ));
    }
    (!protocols.contains(&PROTOCOL)).then(|| {
        format!("it does not support plugin protocol {PROTOCOL}, which this RustHost uses")
    })
}
