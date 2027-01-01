use std::{
    error::Error,
    sync::atomic::{AtomicUsize, Ordering},
};

use rusthost_plugin::stream::StreamGrant;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::test_support::TestSite;

type TestResult = std::result::Result<(), Box<dyn Error>>;

const KIND: &str = "site-ingress";

/// Too many open files, on every platform.
fn shortage() -> io::Error {
    #[cfg(unix)]
    let code = libc::EMFILE;
    #[cfg(windows)]
    let code = 4;
    io::Error::from_raw_os_error(code)
}

/// Answers every byte with the same byte.
fn echo() -> SiteIngress {
    Arc::new(|| {
        Some(Box::new(|mut stream: LocalStream| {
            Box::pin(async move {
                while let Ok(byte) = stream.read_u8().await {
                    if stream.write_u8(byte).await.is_err() {
                        return;
                    }
                }
            })
        }))
    })
}

async fn echoes(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), byte: u8) -> TestResult {
    stream.write_u8(byte).await?;
    let answer = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await??;
    assert_eq!(answer, byte);
    Ok(())
}

/// Detects one failed accept that ends the endpoint, and with it every visitor
/// who is connected or comes later, or that lets in somebody without the token.
#[tokio::test]
async fn a_failed_accept_costs_no_visitor() -> TestResult {
    let site = TestSite::new()?;
    let endpoint = Endpoint::bind(site.data_dir())?;
    let grant = |kind: &str, token: &str| {
        StreamGrant::new(endpoint.address.clone(), kind.to_owned(), token.to_owned())
    };
    let good = grant(KIND, &endpoint.token);
    let failing = AtomicUsize::new(0);
    let accept = || async {
        let stream = endpoint.accept().await?;
        // The visitor who meets the shortage is lost; nobody else is.
        if failing.load(Ordering::SeqCst) > 0 {
            failing.fetch_sub(1, Ordering::SeqCst);
            return Err(shortage());
        }
        Ok(stream)
    };
    let ended = CancellationToken::new();
    let serving = serve_streams(accept, &endpoint.token, echo(), ended.cancelled());
    let visiting = async {
        let mut before = good.open().await?;
        echoes(&mut before, 1).await?;
        failing.store(1, Ordering::SeqCst);
        assert!(good.open().await.is_err());
        assert_eq!(failing.load(Ordering::SeqCst), 0, "no accept failed");

        echoes(&mut before, 2).await?;
        let mut after = good.open().await?;
        echoes(&mut after, 3).await?;
        echoes(&mut before, 4).await?;
        assert!(grant(KIND, "wrong").open().await.is_err());
        assert!(grant("admin", &endpoint.token).open().await.is_err());
        ended.cancel();
        TestResult::Ok(())
    };
    let (served, visited) = tokio::join!(serving, visiting);
    visited?;
    Ok(served?)
}

/// Detects a lasting shortage that is retried without a pause, and a process
/// that ends or an endpoint that breaks without being noticed at once.
#[tokio::test(start_paused = true)]
async fn waiting_for_an_accept_is_bounded_and_ends_at_once() -> TestResult {
    let attempts = AtomicUsize::new(0);
    let accept = || {
        attempts.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Err(shortage()))
    };
    // The delays add up to 1023 ms before they stay at one second, so this is
    // in the middle of one.
    let end = Duration::from_millis(60_523);
    let start = Instant::now();
    serve_streams(accept, "token", echo(), sleep(end)).await?;
    assert_eq!(start.elapsed(), end);
    assert_eq!(attempts.load(Ordering::SeqCst), 70);

    let broken = || std::future::ready(Err(io::ErrorKind::InvalidInput.into()));
    let served = serve_streams(broken, "token", echo(), std::future::pending()).await;
    assert_eq!(
        served.map_err(|error| error.kind()),
        Err(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

/// Detects a delay that stays long after accepting works again.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_success_shortens_the_next_wait() -> TestResult {
    let tried = Mutex::new(Vec::new());
    let accept = || {
        let mut tried = lock(&tried);
        tried.push(Instant::now());
        std::future::ready(if tried.len() == 10 {
            LocalStream::pair().map(|(stream, _visitor)| stream)
        } else {
            Err(shortage())
        })
    };
    serve_streams(accept, "token", echo(), sleep(Duration::from_secs(1))).await?;
    let tried = lock(&tried).clone();
    let waited = |index: usize| -> Option<Duration> {
        Some(tried.get(index + 1)?.duration_since(*tried.get(index)?))
    };
    assert_eq!(waited(8), Some(Duration::from_millis(256)));
    assert_eq!(waited(10), Some(Duration::from_millis(1)));
    Ok(())
}

/// Detects a plugin that goes on looking healthy with a broken endpoint.
#[cfg(unix)]
#[tokio::test]
async fn a_broken_endpoint_ends_the_process_with_a_reason() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    use rusthost_plugin::{
        framing,
        protocol::{Hello, Identity, PROTOCOL, PluginMessage, Ready, Status},
    };

    use crate::plugins::{
        calls::tree::{CallContext, NestedGuard},
        supervision::process::{HostSide, Outcome, ProgressSink},
    };

    struct NoHost;
    impl HostSide for NoHost {
        fn nested(
            &self,
            _: Option<(Arc<CallContext>, NestedGuard)>,
            _: rusthost_plugin::protocol::PluginCall,
            _: CancellationToken,
            _: ProgressSink,
        ) -> BoxFuture<'static, Outcome> {
            Box::pin(async { Err(refuse(code::INTERNAL, "unused")) })
        }
        fn status(&self, _: Status) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    let site = TestSite::new()?;
    let plugin = Identity {
        id: "thing".to_owned(),
        version: "0.1.0".parse()?,
    };
    let ready = PluginMessage::Ready(Ready {
        protocol: PROTOCOL,
        plugin: plugin.clone(),
    });
    std::fs::write(site.data_dir().join("ready"), framing::encode(&ready)?)?;
    let executable = site.data_dir().join("plugin");
    std::fs::write(
        &executable,
        "#!/bin/sh\n/bin/cat ready\nexec /bin/sleep 60\n",
    )?;
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
    let process = Process::start(
        Launch {
            backup: None,
            executable,
            hello: Hello {
                protocols: vec![PROTOCOL],
                plugin,
                state_dir: site.data_dir().to_string_lossy().into_owned(),
                limits: serde_json::Map::new(),
                settings: serde_json::Map::new(),
                secrets: BTreeMap::new(),
                streams: None,
            },
            log: Arc::new(PluginLog::open(&site.data_dir().join("thing.log"))),
            host: Arc::new(NoHost),
        },
        &CancellationToken::new(),
        || Ok(()),
        || Ok(()),
    )
    .await?;
    assert!(!process.has_ended());

    let broken = || std::future::ready(Err(io::ErrorKind::InvalidInput.into()));
    forward_streams(broken, "token", echo(), &process).await;
    assert!(process.has_ended());
    let failure = process.failure().unwrap_or_default();
    assert!(
        failure.starts_with("its private stream endpoint failed"),
        "{failure}"
    );
    Ok(())
}
