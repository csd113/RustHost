use super::{Path, build_directory_listing};

#[test]
fn failed_read_does_not_render_an_empty_directory() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    assert!(build_directory_listing(&file, "/", false, None).is_err());
}

/// Private directories created after startup stay out of listings and cannot
/// be selected directly as the root of a folder server.
#[test]
fn a_standalone_folder_can_contain_a_private_instance() -> crate::Result<()> {
    use super::{Resolved, resolve_path, standalone_directory};
    use crate::{host::config::Config, server::site::SiteSnapshot, test_support::TestSite};

    let site = TestSite::new()?;
    let mut config = Config::default();
    config.site.enable_directory_listing = true;
    let snapshot = SiteSnapshot::prepare(&config, site.data_dir(), None)?;
    let root = site.path("nested");
    for name in ["runtime", "plugins", "app-data", "backups", "site"] {
        std::fs::create_dir_all(root.join(name))?;
    }
    site.write("nested/runtime/instance.lock", "")?;
    for name in ["", "runtime", "plugins", "app-data", "backups"] {
        let private = root.join(name);
        assert!(!standalone_directory(&private, &private));
        assert_eq!(
            resolve_path(&snapshot, &format!("/nested/{name}/"))?,
            Resolved::Forbidden
        );
    }
    let public = root.join("site");
    assert!(standalone_directory(&public, &public));
    assert!(
        matches!(resolve_path(&snapshot, "/")?, Resolved::DirectoryListing(page) if !page.contains("nested"))
    );
    Ok(())
}
