//! # Handler Encoding Helpers

use std::cmp::Reverse;

use hyper::{Request, header};

/// Encoding negotiated from `Accept-Encoding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Encoding {
    Brotli,
    Gzip,
    Identity,
}

pub(super) const MIN_COMPRESS_BYTES: u64 = 1_024;

/// Parse the entire list once. A named coding overrides the wildcard, and
/// identity is allowed by default unless explicitly excluded or covered by
/// a zero wildcard. Equal weights retain the server's preference order.
pub(super) fn accepted_encodings<B>(req: &Request<B>) -> impl Iterator<Item = Encoding> {
    let (mut br, mut gzip, mut identity, mut wildcard) = (None, None, None, None);
    for (name, quality) in req
        .headers()
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(parse_accept_encoding_part)
    {
        let slot = if name.eq_ignore_ascii_case("br") {
            &mut br
        } else if name.eq_ignore_ascii_case("gzip") {
            &mut gzip
        } else if name.eq_ignore_ascii_case("identity") {
            &mut identity
        } else if name == "*" {
            &mut wildcard
        } else {
            continue;
        };
        slot.get_or_insert(quality);
    }

    let identity = identity.unwrap_or_else(|| if wildcard == Some(0) { 0 } else { 1_000 });
    let mut choices = [
        (Encoding::Brotli, br.or(wildcard).unwrap_or(0)),
        (Encoding::Gzip, gzip.or(wildcard).unwrap_or(0)),
        (Encoding::Identity, identity),
    ];
    choices.sort_by_key(|(_, quality)| Reverse(*quality));
    choices
        .into_iter()
        .filter_map(|(encoding, quality)| (quality != 0).then_some(encoding))
}

fn parse_accept_encoding_part(part: &str) -> Option<(&str, u16)> {
    let mut segments = part.trim().split(';');
    let encoding = segments.next()?.trim();
    if encoding.is_empty() {
        return None;
    }

    let mut quality = 1_000u16;
    for parameter in segments {
        let (key, value) = parameter.trim().split_once('=')?;
        if key.trim().eq_ignore_ascii_case("q") {
            quality = parse_quality_value(value.trim())?;
        }
    }

    Some((encoding, quality))
}

fn parse_quality_value(raw: &str) -> Option<u16> {
    let (whole, fractional) = raw.split_once('.').unwrap_or((raw, ""));
    if fractional.len() > 3 {
        return None;
    }
    let mut part = 0_u16;
    for (digit, weight) in fractional.chars().zip([100, 10, 1]) {
        let digit = u16::try_from(digit.to_digit(10)?).ok()?;
        part = part.checked_add(digit.checked_mul(weight)?)?;
    }
    match whole {
        "0" => Some(part),
        "1" if part == 0 => Some(1_000),
        _ => None,
    }
}

pub(super) fn is_compressible_content_type(content_type: &str) -> bool {
    content_type.starts_with("text/")
        || matches!(
            content_type,
            "application/json"
                | "application/ld+json"
                | "application/manifest+json"
                | "application/x-ndjson"
                | "application/geo+json"
                | "application/toml"
                | "application/yaml"
                | "application/wasm"
                | "image/svg+xml"
        )
}
