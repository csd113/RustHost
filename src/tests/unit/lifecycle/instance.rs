use std::{
    net::{Ipv4Addr, TcpListener},
    sync::Arc,
    time::Duration,
};

use super::{
    Config, ConnectionBudget, ConsoleHandle, DashMap, EventLoop, KeyEvent, Launch, ListenerContext,
    Metrics, Reload, ReportJobs, RuntimeState, Semaphore, Shutdown, SiteReloads, SiteSnapshot,
    mpsc, serve_until, watch,
};
use crate::{
    app::{Mode, web::sessions::VisitorKeys},
    console::state::Screen,
    host::config::PackagesConfig,
    test_support::TestSite,
};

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
    config.logging.enabled = false;
    config.console.interactive = false;
    // These tests run at the same time, and its port is the same for all.
    config.admin.enabled = false;
    if let Some(https) = https {
        config.tls.enabled = true;
        config.tls.port = https.try_into()?;
    }
    Ok(Launch {
        config: Arc::new(config),
        data_dir: site.data_dir().to_path_buf(),
        settings_path: None,
        origins: crate::host::config::loader::Origins::default(),
        offer_tor: false,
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

/// Detects input that waits for a site scan, and a scan that replaces the site
/// after the operator quit.
#[tokio::test]
async fn keys_work_during_a_scan_and_a_late_scan_is_not_published() -> TestResult {
    let dir = TestSite::new()?;
    let Launch {
        config,
        data_dir,
        settings_path: _,
        origins: _,
        offer_tor: _,
    } = launch(&dir, 1, None)?;
    let active = SiteSnapshot::prepare(&config, &data_dir, None)?;
    let replacement = SiteSnapshot::prepare(&config, &data_dir, None)?;
    let (site, published) = watch::channel(Arc::clone(&active));
    let (_trigger, signal) = watch::channel(false);
    let runtime = RuntimeState::default();
    let context = ListenerContext {
        state: runtime.clone(),
        metrics: Arc::new(Metrics::new()),
        data_dir,
        shutdown: Shutdown::from_receiver(signal),
        site_watch: published.clone(),
        gate: Arc::new(watch::Sender::new(Mode::Static)),
        visitors: VisitorKeys::new().map_err(|error| error.message)?,
        budget: ConnectionBudget {
            semaphore: Arc::new(Semaphore::new(1)),
            per_ip_map: Arc::new(DashMap::new()),
        },
        config,
    };
    let (began, mut scanning) = mpsc::unbounded_channel();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(std::sync::Mutex::new(gate));
    let (finished, mut scanned) = mpsc::unbounded_channel();
    let reloads = SiteReloads::new(0, move || {
        let gate = Arc::clone(&gate);
        let replacement = Arc::clone(&replacement);
        let (began, finished) = (began.clone(), finished.clone());
        tokio::task::spawn_blocking(move || {
            let _ = began.send(());
            let _ = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv();
            let _ = finished.send(());
            Reload::Static(Ok(replacement))
        })
    });
    let console = ConsoleHandle::default();
    let (keys, received) = mpsc::channel(8);
    let mode = watch::Sender::new(Mode::Static);
    let mut events = EventLoop {
        packages: PackagesConfig::default(),
        console: &console,
        runtime: &runtime,
        keys: Some(received),
        reloads,
        reports: ReportJobs::new(&context, None, None),
        site,
        management: None,
        mode: mode.subscribe(),
    };

    // While maintenance has stopped hosting, keep listening to the operator
    // without starting a scan against files being exchanged.
    runtime.set_ready(false);
    keys.send(KeyEvent::Reload).await?;
    keys.send(KeyEvent::ForceQuit).await?;
    tokio::time::timeout(
        Duration::from_secs(2),
        events.run(futures::stream::pending()),
    )
    .await?;
    assert!(scanning.try_recv().is_err());
    runtime.set_ready(true);
    let operator = async {
        keys.send(KeyEvent::Reload).await?;
        scanning.recv().await.ok_or("the scan did not start")?;
        keys.send(KeyEvent::Menu).await?;
        while console.update(|state| state.screen) != Screen::Menu {
            tokio::task::yield_now().await;
        }
        assert!(Arc::ptr_eq(&published.borrow(), &active));
        keys.send(KeyEvent::ForceQuit).await?;
        TestResult::Ok(())
    };
    let session = async { tokio::join!(events.run(futures::stream::pending()), operator) };
    let ((), operated) = tokio::time::timeout(Duration::from_secs(20), session).await?;
    // Release the blocked scan before anything can fail the test.
    release.send(())?;
    operated?;
    tokio::time::timeout(Duration::from_secs(20), scanned.recv()).await?;
    assert!(Arc::ptr_eq(&published.borrow(), &active));
    Ok(())
}
