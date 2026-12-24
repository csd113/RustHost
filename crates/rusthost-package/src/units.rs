//! Sizes and durations written with a unit, such as `"512 MiB"` or `"15 min"`.

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

const SIZES: [(&str, u64); 4] = [("GiB", GIB), ("MiB", MIB), ("KiB", KIB), ("B", 1)];
/// In milliseconds.
const DURATIONS: [(&str, u64); 4] = [("h", 3_600_000), ("min", 60_000), ("s", 1_000), ("ms", 1)];

fn parse(text: &str, units: &[(&str, u64)]) -> Option<u64> {
    let (number, unit) = text.split_once(' ')?;
    if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (_, factor) = units.iter().find(|(name, _)| *name == unit)?;
    number.parse::<u64>().ok()?.checked_mul(*factor)
}

/// The largest unit that divides the value exactly.
fn format(value: u64, units: &[(&str, u64)]) -> String {
    units
        .iter()
        .find(|(_, factor)| value != 0 && value.is_multiple_of(*factor))
        .or_else(|| units.last())
        .map_or_else(
            || value.to_string(),
            |(name, factor)| format!("{} {name}", value.checked_div(*factor).unwrap_or(value)),
        )
}

/// Bytes in text such as `"512 MiB"`.
///
/// # Errors
/// Names the accepted form.
pub fn parse_size(text: &str) -> Result<u64, String> {
    parse(text, &SIZES).ok_or_else(|| {
        format!("'{text}' is not a size; write it like \"512 MiB\" (B, KiB, MiB, GiB)")
    })
}

/// Milliseconds in text such as `"15 min"`.
///
/// # Errors
/// Names the accepted form.
pub fn parse_duration_ms(text: &str) -> Result<u64, String> {
    parse(text, &DURATIONS).ok_or_else(|| {
        format!("'{text}' is not a duration; write it like \"15 min\" (ms, s, min, h)")
    })
}

#[must_use]
pub fn format_size(bytes: u64) -> String {
    format(bytes, &SIZES)
}

#[must_use]
pub fn format_duration_ms(milliseconds: u64) -> String {
    format(milliseconds, &DURATIONS)
}
