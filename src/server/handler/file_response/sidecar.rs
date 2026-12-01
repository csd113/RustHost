//! Precompressed sidecar discovery and freshness validation.

use std::path::Path;

use super::encoding::{Encoding, is_compressible_content_type};
use super::open_regular_file;

pub(super) struct PrecompressedVariant {
    pub(super) file: tokio::fs::File,
    pub(super) metadata: std::fs::Metadata,
    pub(super) content_encoding: &'static str,
    pub(super) encoding_token: &'static str,
}

pub(super) async fn open_precompressed_variant(
    abs_path: &std::path::Path,
    source_metadata: &std::fs::Metadata,
    preferred: Encoding,
    content_type: &str,
    canonical_root: &Path,
) -> Option<PrecompressedVariant> {
    if preferred == Encoding::Identity || !is_compressible_content_type(content_type) {
        return None;
    }

    let candidates: &[(&str, &str)] = match preferred {
        Encoding::Brotli => &[("br", "br")],
        Encoding::Gzip => &[("gz", "gzip")],
        Encoding::Identity => &[],
    };

    for (suffix, content_encoding) in candidates {
        let variant_path = abs_path.with_extension(format!(
            "{}.{suffix}",
            abs_path
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or("")
        ));
        let canonical_variant = match variant_path.canonicalize() {
            Ok(path) if path.starts_with(canonical_root) => path,
            Ok(path) => {
                log::warn!(
                    "Ignoring precompressed sidecar outside site root: {} -> {}",
                    variant_path.display(),
                    path.display()
                );
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                log::debug!(
                    "Ignoring precompressed sidecar {}: {e}",
                    variant_path.display()
                );
                continue;
            }
        };
        let (file, metadata) = match open_regular_file(&canonical_variant).await {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                log::debug!(
                    "Ignoring unusable precompressed sidecar {}: {e}",
                    canonical_variant.display()
                );
                continue;
            }
        };
        if !sidecar_is_fresh(source_metadata, &metadata) {
            log::debug!(
                "Ignoring stale precompressed sidecar {} (source: {})",
                canonical_variant.display(),
                abs_path.display()
            );
            continue;
        }
        return Some(PrecompressedVariant {
            file,
            metadata,
            content_encoding,
            encoding_token: suffix,
        });
    }

    None
}

/// Treat a sidecar as fresh only when its modification time is strictly newer
/// than the source it represents.
///
/// This is a conservative freshness heuristic, not proof that the sidecar bytes
/// were generated from the current source. Equal, older, or unavailable
/// timestamps are untrusted and cause the sidecar to be skipped.
fn sidecar_is_fresh(source: &std::fs::Metadata, sidecar: &std::fs::Metadata) -> bool {
    match (source.modified(), sidecar.modified()) {
        (Ok(source_modified), Ok(sidecar_modified)) => sidecar_modified > source_modified,
        _ => false,
    }
}
