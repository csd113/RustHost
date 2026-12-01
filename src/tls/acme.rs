//! # ACME TLS Support
use crate::{
    Result,
    runtime::{
        service_status::{AcmeStatus, RuntimeState},
        shutdown::{ServiceOutcome, Shutdown},
    },
};
use crate::{config::AcmeConfig, error::AppError};
use futures::StreamExt as _;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_acme::AcmeAcceptor;
use std::{
    collections::HashSet,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{runtime::Handle, task::JoinHandle};

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt as _;

fn is_rooted_path(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
}

/// Lifecycle guard that keeps the per-process ACME state reserved until the
/// HTTPS runtime has fully shut down.
///
/// Dropping the guard releases the reservation so a later in-process restart
/// can initialize ACME again.
pub struct AcmeInitGuard {
    active: bool,
}

impl Drop for AcmeInitGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(lock) = ACME_INITIALIZED.get()
            && let Ok(mut initialized) = lock.lock()
        {
            *initialized = false;
        }
    }
}

// ---------------------------------------------------------------------------
// Singleton guard — prevents multiple ACME loops racing over the same DirCache
// ---------------------------------------------------------------------------
// Two concurrent AcmeState instances sharing the same DirCache can race on
// account-key and certificate files, causing corruption and redundant issuance.
static ACME_INITIALIZED: OnceLock<Mutex<bool>> = OnceLock::new();

type AcmeBuildResult = Result<(
    Arc<AcmeAcceptor>,
    Arc<ServerConfig>,
    JoinHandle<()>,
    AcmeInitGuard,
)>;

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------
/// Configure Let's Encrypt certificate provisioning via rustls-acme and
/// return an [`AcmeAcceptor`], a [`ServerConfig`], and a [`JoinHandle`] for
/// the background ACME event loop.
///
/// # Shutdown
///
/// The returned [`JoinHandle`] **must** be retained for the lifetime of the
/// server process and awaited during graceful shutdown. Dropping it does not
/// cancel the task, but removes the ability to detect panics or co-ordinate
/// teardown.
///
/// The background task handles:
/// - Initial certificate issuance via TLS-ALPN-01 (no port 80 required)
/// - Automatic renewal before expiry
///
/// **Important:** always test with `staging = true` first. Let's Encrypt
/// rate-limits production certificate issuance; a misconfigured setup will
/// exhaust your quota. Set `staging = false` only once the full ACME flow
/// has been verified end-to-end in staging.
///
/// # Errors
///
/// Returns [`AppError::Tls`] if:
/// - `cfg.enabled` is `false`,
/// - `build_acme_acceptor` has already been called in this process,
/// - there is no active Tokio runtime,
/// - [`validate_acme_config`] rejects the provided [`AcmeConfig`], or
/// - the ACME cache directory cannot be created or secured on disk.
///
/// # Panics
///
/// Panics if the process is shutting down while the returned background ACME
/// task is still running and Tokio aborts the task during runtime teardown.
#[must_use = "the AcmeAcceptor and ServerConfig must be used to serve TLS; \
              the JoinHandle must be retained to monitor the ACME event loop"]
pub fn build_acme_acceptor(cfg: &AcmeConfig, data_dir: &Path) -> AcmeBuildResult {
    let runtime = Handle::try_current().map_err(|_missing_runtime| {
        AppError::Tls(
            "build_acme_acceptor must be called from within an active Tokio runtime".into(),
        )
    })?;
    let PreparedAcme {
        acceptor,
        server_config,
        guard,
        events,
    } = prepare(cfg, data_dir)?;
    let task = runtime.spawn(async move {
        if let ServiceOutcome::Failed(message) = events.run(None).await {
            log::error!("{message}");
        }
    });
    Ok((acceptor, server_config, task, guard))
}

pub(crate) struct AcmeEvents {
    state: rustls_acme::AcmeState<std::io::Error, std::io::Error>,
    environment: &'static str,
}

pub(crate) struct PreparedAcme {
    pub(crate) acceptor: Arc<AcmeAcceptor>,
    pub(crate) server_config: Arc<ServerConfig>,
    pub(crate) guard: AcmeInitGuard,
    pub(crate) events: AcmeEvents,
}

pub(crate) fn prepare(cfg: &AcmeConfig, data_dir: &Path) -> Result<PreparedAcme> {
    if !cfg.enabled {
        return Err(AppError::Tls(
            "build_acme_acceptor called with cfg.enabled = false; \
             check the enabled flag before calling this function"
                .into(),
        ));
    }

    let acme_guard = acquire_acme_init_guard()?;

    // All config validation — domains, email, and cache_dir — is now
    // consolidated in validate_acme_config (see Issue 9).
    validate_acme_config(cfg)?;

    let cache_dir: PathBuf = data_dir.join(&cfg.cache_dir);

    // Check the resolved path length, not just the segment. The joined path
    // can silently exceed OS limits (Linux: 4096, Win: 260)
    // even when the cfg.cache_dir segment passes its own length check.
    if cache_dir.as_os_str().len() > 4096 {
        return Err(AppError::Tls(format!(
            "[tls.acme.cache_dir] resolved path exceeds 4096 bytes: {}",
            cache_dir.display()
        )));
    }

    // Create the cache directory with restrictive permissions atomically on
    // Unix using DirBuilder::mode(), eliminating the TOCTOU
    // race between create_dir_all and a subsequent set_permissions call.
    // On non-Unix platforms create_dir_all is sufficient; there is no
    // equivalent of Unix file-mode bits.
    #[cfg(unix)]
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache_dir)
            .map_err(|e| {
                AppError::Tls(format!(
                    "failed to create ACME cache directory {}: {e}",
                    cache_dir.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&cache_dir).map_err(|e| {
            AppError::Tls(format!(
                "failed to create ACME cache directory {}: {e}",
                cache_dir.display()
            ))
        })?;
    }

    if cfg.staging {
        log::warn!(
            "TLS/ACME: staging=true — certificates will NOT be trusted by browsers. \
             Set staging = false in [tls.acme] once you have verified the ACME flow."
        );
    }

    log::info!(
        "TLS/ACME: configuring for domains {:?} (staging={})",
        cfg.domains,
        cfg.staging
    );

    let cache = super::cache::AtomicCache::new(cache_dir)?;

    // Modern builder API (rustls-acme ≥ 0.15+).
    // Note: `directory_lets_encrypt` takes a *production* bool (true = prod).
    let root_store: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let client_builder =
        ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                AppError::Tls(format!(
                    "failed to build ACME TLS client with safe protocol versions: {err}"
                ))
            })?;
    let client_config = Arc::new(
        client_builder
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let mut acme_cfg = rustls_acme::AcmeConfig::new_with_client_config(
        cfg.domains.iter().map(String::as_str),
        client_config,
    )
    .cache(cache)
    .directory_lets_encrypt(!cfg.staging);

    // Contact email — Let's Encrypt uses this for expiry notices.
    if let Some(email) = &cfg.email {
        acme_cfg = acme_cfg.contact_push(format!("mailto:{email}"));
    } else {
        log::warn!(
            "TLS/ACME: no contact email configured; \
             Let's Encrypt recommends providing one for expiry notifications"
        );
    }

    let state = acme_cfg.state();

    // Build a ServerConfig backed by the ACME cert resolver so that
    // dynamically-renewed certificates are visible to rustls without restart.
    let server_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(state.resolver()),
    );

    // Compatibility note: rustls-acme deprecated `acceptor()` in favor of
    // `axum_acceptor`, `AcmeState::incoming`, or manual CertResolver
    // integration. Keep this isolated so the migration is one call site.
    #[expect(
        deprecated,
        reason = "rustls-acme still requires the deprecated acceptor() entrypoint here."
    )]
    let acme_acceptor = Arc::new(state.acceptor());

    let environment = if cfg.staging { "staging" } else { "production" };
    Ok(PreparedAcme {
        acceptor: acme_acceptor,
        server_config: server_cfg,
        guard: acme_guard,
        events: AcmeEvents { state, environment },
    })
}

fn acquire_acme_init_guard() -> Result<AcmeInitGuard> {
    let lock = ACME_INITIALIZED.get_or_init(|| Mutex::new(false));
    let mut initialized = lock
        .lock()
        .map_err(|_poisoned| AppError::Tls("ACME initialization mutex is poisoned".into()))?;
    if *initialized {
        return Err(AppError::Tls(
            "build_acme_acceptor has already been called; \
             ACME may only be initialized once at a time per process to prevent \
             concurrent state machines from racing over the shared DirCache"
                .into(),
        ));
    }
    *initialized = true;
    drop(initialized);
    Ok(AcmeInitGuard { active: true })
}

// ---------------------------------------------------------------------------
// ACME event loop
// ---------------------------------------------------------------------------
impl AcmeEvents {
    pub(crate) async fn run(mut self, runtime: Option<(RuntimeState, Shutdown)>) -> ServiceOutcome {
        let env = self.environment;
        log::info!("TLS/ACME: event loop started ({env})");
        let (status_state, mut shutdown) =
            runtime.map_or((None, None), |(state, signal)| (Some(state), Some(signal)));
        let mut consecutive_errors = 0u32;
        let outcome = loop {
            let event = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => break ServiceOutcome::Drained,
                event = self.state.next() => event,
            };
            match event {
                Some(Ok(event)) => {
                    consecutive_errors = 0;
                    log::info!("TLS/ACME [{env}]: {event:?}");
                    if matches!(
                        event,
                        rustls_acme::EventOk::DeployedCachedCert
                            | rustls_acme::EventOk::DeployedNewCert
                    ) {
                        publish(status_state.as_ref(), AcmeStatus::Available).await;
                    }
                }
                Some(Err(
                    err @ (rustls_acme::EventError::AccountCacheLoad(_)
                    | rustls_acme::EventError::AccountCacheStore(_)
                    | rustls_acme::EventError::CertCacheLoad(_)),
                )) => {
                    break ServiceOutcome::Failed(format!(
                        "TLS/ACME: persistent identity unavailable: {err}"
                    ));
                }
                Some(Err(err)) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    let backoff = Duration::from_secs(u64::from(consecutive_errors).min(60));
                    log::warn!(
                        "TLS/ACME [{env}] error ({consecutive_errors} consecutive): {err} — backing off for {backoff:?}"
                    );
                    publish(status_state.as_ref(), AcmeStatus::Retrying(err.to_string())).await;
                    tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut shutdown) => break ServiceOutcome::Drained,
                        () = tokio::time::sleep(backoff) => {}
                    }
                }
                None => break ServiceOutcome::Failed("TLS/ACME event stream ended".to_owned()),
            }
        };
        let status = match &outcome {
            ServiceOutcome::Failed(message) => AcmeStatus::Failed(message.clone()),
            ServiceOutcome::Aborted | ServiceOutcome::Drained => AcmeStatus::Stopped,
        };
        publish(status_state.as_ref(), status).await;
        outcome
    }
}

async fn publish(state: Option<&RuntimeState>, status: AcmeStatus) {
    if let Some(state) = state {
        state.set_acme(status).await;
    }
}

async fn wait_for_shutdown(shutdown: &mut Option<Shutdown>) {
    if let Some(shutdown) = shutdown {
        shutdown.wait().await;
    } else {
        std::future::pending::<()>().await;
    }
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------
/// Reject obviously broken configs early, before any filesystem or network
/// activity.
///
/// Validates, in order:
/// - `domains`: non-empty; each entry is an ASCII, lowercase, dot-containing
///   FQDN with no leading/trailing dots, no duplicate entries, no wildcards,
///   and is not an IP address.
/// - `cache_dir`: relative path with no `..` components and a reasonable
///   length for the segment (resolved-path length is checked in
///   `build_acme_acceptor` after joining with `data_dir`).
/// - `email`: if provided, non-empty and structurally plausible
///   (`local@domain`).
///
/// All `AcmeConfig` field validation is consolidated here so callers get a
/// complete picture from a single call site.
fn validate_acme_config(cfg: &AcmeConfig) -> Result<()> {
    // --- domains -------------------------------------------------------

    if cfg.domains.is_empty() {
        return Err(AppError::Tls(
            "[tls.acme] requires at least one domain in domains".into(),
        ));
    }

    // Sending the same domain twice triggers redundant challenge attempts and
    // can exhaust
    // Let's Encrypt's per-domain rate limits.
    let mut seen: HashSet<&str> = HashSet::new();

    for domain in &cfg.domains {
        let trimmed = domain.trim();

        if trimmed.is_empty() {
            return Err(AppError::Tls(
                "[tls.acme] domains contains an empty/whitespace-only string".into(),
            ));
        }
        if *domain != trimmed {
            return Err(AppError::Tls(format!(
                "[tls.acme] domain {domain:?} contains leading/trailing whitespace"
            )));
        }
        // Non-ASCII (IDN) domains must be punycode-encoded before
        // submission. rustls-acme does not perform IDN normalisation, so
        // passing "münchen.de" would produce an obscure runtime failure.
        if !trimmed.is_ascii() {
            return Err(AppError::Tls(format!(
                "[tls.acme] domain {domain:?} contains non-ASCII characters; \
                 encode internationalized domains in punycode (e.g. xn--...)"
            )));
        }
        // RFC 8555 §7.1.4 requires canonical lowercase identifiers.
        // Mixed-case domains may also fail SNI matching at the TLS layer.
        if trimmed.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(AppError::Tls(format!(
                "[tls.acme] domain {domain:?} must be all-lowercase \
                 (RFC 8555 §7.1.4 canonical form)"
            )));
        }
        // Reject malformed dot placement.
        if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
            return Err(AppError::Tls(format!(
                "[tls.acme] domain {domain:?} has invalid dot placement \
                 (leading dot, trailing dot, or consecutive dots)"
            )));
        }
        // Wildcards are incompatible with TLS-ALPN-01, which is
        // what rustls-acme uses. DNS-01 is required for wildcard issuance.
        if trimmed.starts_with("*.") {
            return Err(AppError::Tls(format!(
                "[tls.acme] wildcard domain {domain:?} is not supported by \
                 TLS-ALPN-01; use DNS-01 for wildcard certificate issuance"
            )));
        }
        // Must contain at least one dot and must not be a raw IP address.
        if !trimmed.contains('.') || trimmed.parse::<IpAddr>().is_ok() {
            return Err(AppError::Tls(format!(
                "[tls.acme] invalid domain {domain:?}: must be a fully-qualified \
                 domain name, not a bare hostname or IP address"
            )));
        }
        // Duplicate check after normalization.
        if !seen.insert(trimmed) {
            return Err(AppError::Tls(format!(
                "[tls.acme] duplicate domain {domain:?} in domains list"
            )));
        }
    }

    // --- cache_dir -----------------------------------------------------
    // Keep cache-dir validation here so this function is the single
    // authoritative validation entry point for AcmeConfig.

    if is_rooted_path(Path::new(&cfg.cache_dir)) {
        return Err(AppError::Tls(
            "[tls.acme.cache_dir] must be a relative path".into(),
        ));
    }
    // Use Path::components() instead of str::contains("..") to perform a
    // correct component-aware check. The string ".." can appear in
    // non-traversal contexts (e.g. "a/..b") while a ParentDir component is
    // unambiguously a directory traversal.
    if Path::new(&cfg.cache_dir)
        .components()
        .any(|c| c == Component::ParentDir)
    {
        return Err(AppError::Tls(
            "[tls.acme.cache_dir] must not contain '..' path traversal segments".into(),
        ));
    }
    if cfg.cache_dir.len() > 512 {
        return Err(AppError::Tls(
            "[tls.acme.cache_dir] path segment too long (max 512 chars); \
             the resolved path is checked separately in build_acme_acceptor"
                .into(),
        ));
    }

    // --- email ---------------------------------------------------------

    if let Some(email) = &cfg.email {
        let trimmed = email.trim();
        if trimmed.is_empty() {
            return Err(AppError::Tls(
                "[tls.acme] email is set but empty/whitespace-only; \
                 provide a valid address or remove the key"
                    .into(),
            ));
        }
        // Basic structural check: non-empty local part + '@' +
        // non-empty domain part. Full RFC 5321 validation is out of scope,
        // but this catches the most common typos before Let's Encrypt rejects
        // the account registration with a cryptic error.
        match trimmed.split_once('@') {
            None | Some(("", _) | (_, "")) => {
                return Err(AppError::Tls(format!(
                    "[tls.acme] email {trimmed:?} is not a plausible address; \
                     expected format: local@domain"
                )));
            }
            _ => {}
        }
    }

    Ok(())
}
