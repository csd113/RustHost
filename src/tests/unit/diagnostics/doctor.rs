use std::{net::TcpListener, num::NonZeroU16};

use super::{Live, run_live};
use crate::{
    host::{
        config::Config,
        runtime::status::{ListenerStatus, RuntimeStatus},
    },
    management::diagnostics::report::{CheckStatus, Section},
    test_support::TestSite,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Detects a Doctor that takes any program at the port for the administration
/// page.
#[test]
fn another_program_at_the_port_is_not_the_administration_page() -> TestResult {
    let site = TestSite::new()?;
    let other = TcpListener::bind("127.0.0.1:0")?;
    let address = other.local_addr()?;
    let mut config = Config::default();
    config.admin.port = NonZeroU16::new(address.port()).ok_or("no port")?;
    let result = |listener: Option<&ListenerStatus>| {
        let live = Live {
            status: &RuntimeStatus::default(),
            admin: listener,
        };
        let report = run_live(&config, live, site.data_dir(), None);
        let mut checks = report.sections().iter().flat_map(Section::checks);
        checks
            .find(|check| check.message.starts_with("Administration page"))
            .map(|check| check.status)
    };
    let failed = ListenerStatus::Failed(format!("cannot listen on {address}"));
    assert_eq!(result(Some(&failed)), Some(CheckStatus::Warn));
    assert_eq!(
        result(Some(&ListenerStatus::Starting)),
        Some(CheckStatus::Warn)
    );
    let listening = ListenerStatus::Listening(address);
    assert_eq!(result(Some(&listening)), Some(CheckStatus::Pass));
    assert_eq!(result(None), Some(CheckStatus::NotRun));
    Ok(())
}

/// A linked root, a private writer or a missing child can evade lexical checks.
/// Neither diagnostics nor a rejected generation may create the missing files.
#[cfg(unix)]
#[test]
fn managed_paths_agree_before_startup_and_reload() -> TestResult {
    use crate::{host::config::ManualCertConfig, server::site::SiteSnapshot};
    use std::{fs, os::unix::fs::symlink};

    let site = TestSite::new()?;
    let data = site.data_dir();
    let settings = data.join("settings.toml");
    let mut config = Config::default();
    let check = |config: &Config, valid: bool| -> TestResult {
        let mut text = format!(
            "[server]\nport = {}\n[admin]\nenabled = false\n[site]\ndirectory = {:?}\n[logging]\nfile = {:?}\n[console]\n[identity]\n",
            config.server.port, config.site.directory, config.logging.file
        );
        if let Some(manual) = &config.tls.manual_cert {
            text.push_str("[tls.manual_cert]\n");
            text.push_str(&toml::to_string(manual)?);
        }
        fs::write(&settings, text)?;
        let report = super::run_offline(data, &settings);
        assert_eq!(report.has_failures(), !valid, "{}", report.render_text());
        assert_eq!(
            SiteSnapshot::prepare(config, data, Some(&settings)).is_ok(),
            valid
        );
        Ok(())
    };
    config.server.port = TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port()
        .try_into()?;
    config.admin.enabled = false;
    check(&config, true)?;
    symlink("site", data.join("logs"))?;
    config.logging.file = "logs/missing/server.log".into();
    check(&config, false)?;
    assert!(!site.path("missing").exists());
    // Both spellings can refer to one directory on a normal Mac volume.
    // When both names are absent even the longest real prefix is the same.
    config.site.directory = "DÁTA".into();
    for log in ["dáta/log", "da\u{301}ta/log"] {
        log.clone_into(&mut config.logging.file);
        assert!(crate::platform::storage::managed::site(data, &config, &settings).is_err());
        assert!(!data.join("DÁTA").exists());
    }
    config.logging = Config::default().logging;
    fs::create_dir(data.join("DÁTA"))?;
    check(&config, true)?;
    config.site.directory = "site".into();
    config.tls.manual_cert = Some(ManualCertConfig {
        cert_path: "cert.pem".into(),
        key_path: "site/keys/key.pem".into(),
    });
    check(&config, false)?;
    config.tls.manual_cert = None;
    fs::create_dir(data.join("app-data"))?;
    symlink("app-data", data.join("web"))?;
    config.site.directory = "web".into();
    check(&config, false)?;
    assert!(!data.join("runtime").exists());
    config.site.directory = "site".to_owned();
    for leaf in ["admin/uploads", "app/cache", "app/staging", "plugins/run"] {
        let folder = data.join("runtime").join(leaf);
        fs::create_dir_all(folder.parent().ok_or("missing parent")?)?;
        symlink(site.path(""), &folder)?;
        check(&config, false)?;
        fs::remove_file(folder)?;
    }
    check(&config, true)?;
    Ok(())
}
