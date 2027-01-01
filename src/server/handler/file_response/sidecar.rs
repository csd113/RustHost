//! Precompressed sidecar discovery and freshness validation.

use super::encoding::Encoding;
use super::{FileRequest, open_regular_file};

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
    request: &FileRequest<'_>,
) -> Option<PrecompressedVariant> {
    let (suffix, content_encoding) = match preferred {
        Encoding::Brotli => ("br", "br"),
        Encoding::Gzip => ("gz", "gzip"),
        Encoding::Identity => return None,
    };
    let variant_path = abs_path.with_added_extension(suffix);
    let canonical_variant = match tokio::fs::canonicalize(&variant_path).await {
        Ok(path) if crate::server::site::is_public_path(&path, request.canonical_root) => path,
        Ok(_) => {
            log::warn!("Ignoring a private or out-of-site precompressed sidecar");
            return None;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::debug!("Ignoring precompressed sidecar ({:?})", e.kind());
            return None;
        }
    };
    let (file, metadata) = match open_regular_file(&canonical_variant, request.managed).await {
        Ok(pair) => pair,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::debug!("Ignoring unusable precompressed sidecar ({:?})", e.kind());
            return None;
        }
    };
    if !sidecar_is_fresh(source_metadata, &metadata) {
        log::debug!("Ignoring stale precompressed sidecar");
        return None;
    }
    Some(PrecompressedVariant {
        file,
        metadata,
        content_encoding,
        encoding_token: suffix,
    })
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
