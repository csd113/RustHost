//! Compares an executable's header with a Rust target triple.

const X86_64: &str = "x86_64";
const ARM64: &str = "aarch64";

/// Bytes needed to recognise every supported format.
pub const HEADER_BYTES: u64 = 4096;

/// The operating system family and architecture a target names.
fn expected(target: &str) -> Option<(&'static str, &'static str)> {
    // Accept cross-build vendors while requiring a single safe filename
    // component. The host separately decides which exact triples can run.
    if target.split('-').any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) {
        return None;
    }
    let (arch, platform) = target.split_once('-')?;
    let architecture = match arch {
        "x86_64" => X86_64,
        "aarch64" => ARM64,
        _ => return None,
    };
    let (prefix, abi) = platform.rsplit_once('-')?;
    let system = match prefix.rsplit('-').next()? {
        "apple" if abi == "darwin" => "macOS",
        "linux" if prefix.contains('-') => "Linux",
        "windows" if prefix.contains('-') => "Windows",
        _ => return None,
    };
    Some((system, architecture))
}

#[cfg(feature = "pack")]
pub fn supported(target: &str) -> bool {
    target == crate::manifest::COMPONENT_TARGET || expected(target).is_some()
}

/// Why `header` cannot be a program for `target`, if so.
pub fn problem(target: &str, header: &[u8]) -> Option<String> {
    let Some((system, architecture)) = expected(target) else {
        return Some(format!(
            "'{target}' is not a supported target; use a 64-bit x86 or ARM target for Linux, macOS or Windows"
        ));
    };
    match detect(header) {
        Some(found) if found == (system, architecture) => None,
        Some((found_system, found_architecture)) => Some(format!(
            "is a program for {found_system} on {found_architecture}, but the target is {target}"
        )),
        None => Some("is not a 64-bit x86 or ARM program".to_owned()),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn detect(header: &[u8]) -> Option<(&'static str, &'static str)> {
    if header.starts_with(b"\x7fELF\x02\x01") {
        return match u16_at(header, 18)? {
            62 => Some(("Linux", X86_64)),
            183 => Some(("Linux", ARM64)),
            _ => None,
        };
    }
    if header.starts_with(b"\xcf\xfa\xed\xfe") {
        return match u32_at(header, 4)? {
            0x0100_0007 => Some(("macOS", X86_64)),
            0x0100_000c => Some(("macOS", ARM64)),
            _ => None,
        };
    }
    if header.starts_with(b"MZ") {
        let start = usize::try_from(u32_at(header, 0x3c)?).ok()?;
        if u32_at(header, start)? != u32::from_le_bytes(*b"PE\0\0") {
            return None;
        }
        return match u16_at(header, start.checked_add(4)?)? {
            0x8664 => Some(("Windows", X86_64)),
            0xaa64 => Some(("Windows", ARM64)),
            _ => None,
        };
    }
    None
}

/// Whether a file of `size` bytes that starts with `header` is a program for
/// some operating system, whatever its processor.
pub fn is_program(header: &[u8], size: u64) -> bool {
    match header.get(..4) {
        Some(
            b"\x7fELF" | b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe"
            | b"\xcf\xfa\xed\xfe" | b"\xca\xfe\xba\xbf",
        ) => return true,
        // Java classes begin like a program for several processors. Their
        // version, at least 45, is where a program has a small number of parts.
        Some(b"\xca\xfe\xba\xbe") => {
            return matches!(header.get(4..8), Some([0, 0, 0, parts]) if *parts < 45);
        }
        _ => {}
    }
    if !header.starts_with(b"MZ") {
        return false;
    }
    let Some(start) = u32_at(header, 0x3c) else {
        return false;
    };
    usize::try_from(start)
        .ok()
        .and_then(|start| header.get(start..)?.get(..4))
        // Text has no such offset inside a file of this size.
        .map_or_else(|| u64::from(start) < size, |found| found == b"PE\0\0")
}
