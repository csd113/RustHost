use std::{net::TcpListener, num::NonZeroU16};

use super::{Live, run_live};
use crate::{
    config::Config,
    diagnostics::report::{CheckStatus, Section},
    runtime::status::{ListenerStatus, RuntimeStatus},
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
