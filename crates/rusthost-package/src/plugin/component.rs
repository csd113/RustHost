//! Package-time checks never compile or execute untrusted code. Wasmtime checks
//! the complete function signatures against the WIT before activation.

use wasmparser::{Parser, Payload, Validator, component_types::ComponentEntityType};

use super::{Contents, Error, PluginManifest, Problems};
use crate::manifest::HostCapability;

pub(super) const MAX_BYTES: u64 = 16 * 1024 * 1024;
const OPERATIONS: &str = "rusthost:plugin/operations@1.0.0";

pub(super) fn check(
    contents: &Contents,
    manifest: &PluginManifest,
    problems: &mut Problems,
) -> Result<(), Error> {
    let module = manifest.entry.path();
    for (name, size) in contents.files() {
        if name != module
            && (name.starts_with("bin/")
                || std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
                || crate::target::is_program(
                    &contents.head(name, crate::target::HEADER_BYTES)?,
                    *size,
                ))
        {
            problems.push(
                "content-unexpected",
                name.as_str(),
                "portable packages have one component and no helpers",
            );
        }
    }
    let bytes = contents.read(module, MAX_BYTES)?;
    if !Parser::is_component(&bytes) {
        problems.push(
            "target-mismatch",
            module,
            "expected a WebAssembly component",
        );
        return Ok(());
    }
    let invalid = |error: wasmparser::BinaryReaderError| {
        Problems::one(
            "component-invalid",
            module,
            format!("malformed WebAssembly component: {error}"),
        )
    };
    let types = Validator::new().validate_all(&bytes).map_err(invalid)?;
    let instance = types
        .component_item_for_export(OPERATIONS)
        .and_then(|item| match item.ty {
            ComponentEntityType::Instance(id) => types.as_ref().get(id),
            _ => None,
        });
    if !instance.is_some_and(|instance| {
        ["check", "run"].iter().all(|name| {
            matches!(
                instance.exports.get(*name).map(|item| item.ty),
                Some(ComponentEntityType::Func(_))
            )
        })
    }) {
        problems.push(
            "component-interface",
            module,
            format!("missing {OPERATIONS}"),
        );
    }
    let entropy = manifest
        .host
        .iter()
        .any(|service| service.capability == HostCapability::SecureRandom);
    let mut depth = 0_usize;
    for payload in Parser::new(0).parse_all(&bytes) {
        match payload.map_err(invalid)? {
            Payload::ModuleSection {
                parser: _,
                unchecked_range: _,
            }
            | Payload::ComponentSection {
                parser: _,
                unchecked_range: _,
            } => depth += 1,
            Payload::End(_) => depth = depth.saturating_sub(1),
            Payload::ComponentImportSection(section) if depth == 0 => {
                for import in section {
                    let import = import.map_err(invalid)?;
                    let name = import.name.full_name();
                    if !supported(&name, entropy) {
                        problems.push(
                            "component-import",
                            module,
                            format!("unsupported or undeclared import {name}"),
                        );
                        return Ok(());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn supported(name: &str, entropy: bool) -> bool {
    if matches!(
        name,
        "rusthost:plugin/types@1.0.0" | "rusthost:plugin/host@1.0.0"
    ) {
        return true;
    }
    let Some((interface, patch)) = name.split_once("@0.2.") else {
        return false;
    };
    patch.parse::<u8>().is_ok_and(|v| v <= 12)
        && match interface {
            "wasi:random/random" => entropy,
            "wasi:random/insecure-seed"
            | "wasi:cli/environment"
            | "wasi:cli/exit"
            | "wasi:cli/stdin"
            | "wasi:cli/stdout"
            | "wasi:cli/stderr"
            | "wasi:cli/terminal-input"
            | "wasi:cli/terminal-output"
            | "wasi:cli/terminal-stdin"
            | "wasi:cli/terminal-stdout"
            | "wasi:cli/terminal-stderr"
            | "wasi:clocks/monotonic-clock"
            | "wasi:clocks/wall-clock"
            | "wasi:io/error"
            | "wasi:io/poll"
            | "wasi:io/streams"
            | "wasi:filesystem/types"
            | "wasi:filesystem/preopens" => true,
            _ => false,
        }
}
