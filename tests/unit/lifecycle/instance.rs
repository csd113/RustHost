use std::{
    net::{Ipv4Addr, TcpListener},
    sync::Arc,
    time::Duration,
};

use super::{Config, Launch, serve_until};
use crate::test_support::TestSite;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn free_port() -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
}

fn launch(
    site: &TestSite,
    http: u16,
    https: Option<u16>,
) -> Result<Launch, std::num::TryFromIntError> {
    let mut config = Config::default();
    config.server.port = http.try_into()?;
    config.tor.enabled = false;
    config.logging.enabled = false;
    config.console.interactive = false;
    if let Some(https) = https {
        config.tls.enabled = true;
        config.tls.port = https.try_into()?;
    }
    Ok(Launch {
        config: Arc::new(config),
        data_dir: site.data_dir().to_path_buf(),
        settings_path: None,
    })
}

/// Detects a listener that keeps running, and keeps its port, after a later
/// service failed to start.
#[tokio::test]
async fn a_failed_startup_releases_what_already_started() -> TestResult {
    let site = TestSite::new()?;
    let http = free_port()?.local_addr()?.port();
    let https = free_port()?;
    let launch = launch(&site, http, Some(https.local_addr()?.port()))?;
    let run = serve_until(launch, std::future::pending(), futures::stream::pending());
    let result = tokio::time::timeout(Duration::from_secs(20), run).await?;
    assert!(matches!(result, Err(error) if error.to_string().contains("HTTPS")));
    TcpListener::bind((Ipv4Addr::LOCALHOST, http))?;
    Ok(())
}

/// Detects a stop request that is ignored until startup has finished.
#[tokio::test]
async fn a_stop_during_startup_ends_cleanly() -> TestResult {
    let site = TestSite::new()?;
    let http = free_port()?.local_addr()?.port();
    let run = serve_until(
        launch(&site, http, None)?,
        std::future::ready(()),
        futures::stream::pending(),
    );
    tokio::time::timeout(Duration::from_secs(20), run).await??;
    TcpListener::bind((Ipv4Addr::LOCALHOST, http))?;
    Ok(())
}
