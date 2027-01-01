use super::{AppError, Config, validate};

#[test]
fn index_must_be_a_single_filename() {
    let mut config = Config::default();
    assert!(validate(&config).is_ok());
    for name in [".", "..", "/", "index.html/", "sub/index.html", "bad\0name"] {
        name.clone_into(&mut config.site.index_file);
        assert!(
            matches!(validate(&config), Err(AppError::ConfigValidation(_))),
            "{name:?}"
        );
    }
}

#[test]
fn reports_invalid_sections_in_configuration_order() {
    let mut config = Config::default();
    config.server.shutdown_grace_secs = 0;
    config.server.response_idle_secs = 4;
    config.site.index_file.clear();
    config.tls.redirect_http = true;
    config.tls.enabled = false;
    config.plugins.queued_jobs = 0;
    assert!(
        matches!(validate(&config), Err(AppError::ConfigValidation(errors)) if errors == [
            "[server] shutdown_grace_secs must be at least 1",
            "[server] response_idle_secs must be from 5 to 3600",
            "[site] index_file must not be empty",
            "[tls] redirect_http requires [tls] enabled = true",
            "[plugins] max_queued_jobs must be at least 1",
        ])
    );
}

/// A single component can still expose the data root or a reserved sibling.
#[test]
fn managed_sites_require_a_distinct_public_name() {
    let mut config = Config::default();
    for name in [
        "",
        ".",
        "./",
        "a/b",
        "runtime",
        "Runtime",
        "app-data",
        "Backups",
        "plugins",
        "settings.toml",
        "plugins.",
        "plugin\u{17f}",
    ] {
        name.clone_into(&mut config.site.directory);
        assert!(validate(&config).is_err(), "{name:?}");
    }
    "my pages".clone_into(&mut config.site.directory);
    assert!(validate(&config).is_ok());
}
