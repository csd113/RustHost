//! Builds and signs `RustHost` packages and catalogues.

use std::{
    collections::BTreeMap,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use rusthost_package::{
    app::AppPackage,
    container::{ContainerLimits, Work},
    pack::{PluginBuild, SigningKey, build_catalogue, build_plugin, sign_package},
    package::Package,
    plugin::PluginPackage,
    units::format_size,
};

const HELP: &str = "\
Builds plugin packages, and signs packages of plugins and applications. The
RustHost server builds application packages itself: rusthost-engine package build.

USAGE:
    rusthost-pack plugin --manifest <plugin.toml> --binary <file> --target <triple|wasm32-wasip2> --out <dir>
    rusthost-pack inspect <package.rhp|package.rha>
    rusthost-pack sign <package.rhp|package.rha> --key <publisher.key>
    rusthost-pack catalogue <dir> --serial <n> --key <publisher.key>

plugin      Build an unsigned package from a compiled program. README.md, LICENSE,
            schemas/, licenses/, share/ and bin/ are taken from the manifest's folder.
inspect     Check a package and show what it contains.
sign        Add the signature of a minisign Ed25519 key.
catalogue   Write a signed catalogue.json for the signed packages in a folder.
            The folder needs a catalogue.toml with the publisher and download address.

The password of an encrypted key is read from RUSTHOST_PACK_PASSWORD, or asked for.";

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let arguments: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect()
    {
        Ok(arguments) => arguments,
        Err(_not_text) => return fail("arguments must be valid UTF-8", 2),
    };
    let Some((command, rest)) = arguments.split_first() else {
        return fail(HELP, 2);
    };
    let result = match command.as_str() {
        "plugin" => plugin(rest),
        "inspect" => inspect(rest),
        "sign" => sign(rest),
        "catalogue" => catalogue(rest),
        "help" | "--help" | "-h" => print(HELP),
        other => return fail(&format!("unknown command '{other}'\n\n{HELP}"), 2),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&format!("error: {error}"), 1),
    }
}

fn fail(message: &str, code: u8) -> ExitCode {
    let _ = writeln!(io::stderr(), "{message}");
    ExitCode::from(code)
}

fn print(text: &str) -> Result<(), Failure> {
    writeln!(io::stdout(), "{text}")?;
    Ok(())
}

/// One optional positional argument and `--name value` pairs.
struct Options<'a> {
    positional: Option<&'a str>,
    named: BTreeMap<&'a str, &'a str>,
}

impl<'a> Options<'a> {
    fn read(arguments: &'a [String], names: &[&str]) -> Result<Self, Failure> {
        let mut options = Self {
            positional: None,
            named: BTreeMap::new(),
        };
        let mut arguments = arguments.iter().map(String::as_str);
        while let Some(argument) = arguments.next() {
            if names.contains(&argument) {
                let value = arguments
                    .next()
                    .ok_or_else(|| format!("{argument} needs a value"))?;
                if options.named.insert(argument, value).is_some() {
                    return Err(format!("{argument} is given twice").into());
                }
            } else if argument.starts_with('-') || options.positional.is_some() {
                return Err(format!("unexpected argument '{argument}'").into());
            } else {
                options.positional = Some(argument);
            }
        }
        Ok(options)
    }

    fn named(&self, name: &str) -> Result<&'a str, Failure> {
        self.named
            .get(name)
            .copied()
            .ok_or_else(|| format!("{name} is required").into())
    }

    fn path(&self) -> Result<PathBuf, Failure> {
        self.positional
            .map(PathBuf::from)
            .ok_or_else(|| "a path is required".into())
    }
}

fn plugin(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::read(arguments, &["--manifest", "--binary", "--target", "--out"])?;
    let (path, digest) = build_plugin(&PluginBuild {
        manifest: Path::new(options.named("--manifest")?),
        binary: Path::new(options.named("--binary")?),
        target: options.named("--target")?,
        out: Path::new(options.named("--out")?),
    })?;
    print(&format!(
        "Built {} (unsigned)\nPackage digest: {digest}",
        path.display()
    ))
}

fn inspect(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::read(arguments, &[])?;
    let package = Package::open(
        &options.path()?,
        &ContainerLimits::APP,
        &ContainerLimits::PLUGIN,
        &mut Work::unwatched(),
    )?;
    let (signed, claimed) = match &package {
        Package::App(package) => (package.is_signed(), package.claimed_key_id()),
        Package::Plugin(package) => (package.is_signed(), package.claimed_key_id()),
    };
    let damaged = signed && claimed.is_none();
    let signature = show_signature(signed, claimed);
    match package {
        Package::App(package) => inspect_app(&package, &signature)?,
        Package::Plugin(package) => inspect_plugin(&package, &signature)?,
    }
    if damaged {
        return Err("the package signature cannot be read".into());
    }
    Ok(())
}

fn show_signature(is_signed: bool, claimed: Option<String>) -> String {
    match claimed {
        Some(id) => format!("claims key ID {id}, not checked here"),
        None if is_signed => "damaged: it cannot be read, so the package is refused".to_owned(),
        None => "none".to_owned(),
    }
}

fn inspect_app(package: &AppPackage, signature: &str) -> Result<(), Failure> {
    let manifest = &package.manifest;
    print(&format!(
        "{} {} ({})\n{}\nUnpacked size: {}\nPackage digest: {}\nSignature: {}",
        manifest.name,
        manifest.version,
        manifest.id,
        manifest.description.as_deref().unwrap_or("An application"),
        format_size(package.size()),
        package.digest(),
        signature,
    ))
}

fn inspect_plugin(package: &PluginPackage, signature: &str) -> Result<(), Failure> {
    let manifest = &package.manifest;
    print(&format!(
        "{} {} ({})\n{}\nTarget: {}\nUnpacked size: {}\nPackage digest: {}\nSignature: {}\nOperations:",
        manifest.name,
        manifest.version,
        manifest.id,
        manifest.description,
        manifest.target,
        format_size(package.size()),
        package.digest(),
        signature,
    ))?;
    if manifest.entry.is_component() {
        print(&format!(
            "  Component interface: {}",
            rusthost_package::manifest::COMPONENT_INTERFACE
        ))?;
        for service in &manifest.host {
            print(&format!(
                "  Host capability: {} ({})",
                service.capability, service.reason
            ))?;
        }
    }
    for operation in &manifest.operations {
        print(&format!(
            "  {} ({}): {}",
            operation.id, operation.kind, operation.summary
        ))?;
    }
    Ok(())
}

fn load_key(options: &Options<'_>) -> Result<SigningKey, Failure> {
    let password = std::env::var("RUSTHOST_PACK_PASSWORD").ok();
    Ok(SigningKey::load(
        Path::new(options.named("--key")?),
        password,
    )?)
}

fn sign(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::read(arguments, &["--key"])?;
    let key = load_key(&options)?;
    let path = options.path()?;
    let digest = sign_package(&path, &key)?;
    print(&format!(
        "Signed {}\nPackage digest: {digest}\nPublic key: {}",
        path.display(),
        key.public()?
    ))
}

fn catalogue(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::read(arguments, &["--serial", "--key"])?;
    let serial = options
        .named("--serial")?
        .parse()
        .map_err(|_not_a_number| "--serial must be a whole number")?;
    let key = load_key(&options)?;
    let generated = time::UtcDateTime::now()
        .truncate_to_second()
        .format(&time::format_description::well_known::Rfc3339)?;
    let path = build_catalogue(&options.path()?, serial, generated, &key)?;
    print(&format!(
        "Wrote {} and its signature\nPublic key: {}",
        path.display(),
        key.public()?
    ))
}
