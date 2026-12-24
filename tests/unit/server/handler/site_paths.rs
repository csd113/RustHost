use super::{Path, build_directory_listing};

#[test]
fn failed_read_does_not_render_an_empty_directory() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    assert!(build_directory_listing(&file, "/", false).is_err());
}
