//! Arti bootstrap, onion identity, and session supervision.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use arti_client::{TorClient, config::TorClientConfigBuilder};
use tor_hsservice::{StreamRequest, config::OnionServiceConfigBuilder, handle_rend_requests};
use tor_rtcompat::PreferredRuntime;

use super::relay::{Relay, RelayEnd};
use crate::{
    runtime::{
        shutdown::{ServiceOutcome, Shutdown, deadline},
        status::{RuntimeState, TorFailure, TorPhase},
    },
    storage::{
        layout,
        private_dir::{ensure_private_dir, is_symlink_refusal},
    },
};

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
const RETRY_BASE_SECS: u64 = 30;
const RETRY_MAX_SECS: u64 = 300;
const MAX_RETRIES: u32 = 5;
const RECONNECT_DRAIN: Duration = Duration::from_secs(10);

type SharedTorClient = Arc<TorClient<PreferredRuntime>>;

/// Run the onion service until shutdown or a final failure.
///
/// Returned and published failures are [`TorFailure`] values: Arti error text can
/// name relays, addresses or private paths, so it is never shown or logged.
pub async fn serve(
    data_dir: PathBuf,
    local_addr: SocketAddr,
    max_connections: usize,
    state: RuntimeState,
    mut shutdown: Shutdown,
    grace: Duration,
) -> ServiceOutcome {
    if max_connections == 0 {
        return failed(&state, TorFailure::Internal);
    }

    let mut attempts = 0u32;
    let mut last_disruption: Option<tokio::time::Instant> = None;
    loop {
        match run_session(
            &data_dir,
            local_addr,
            max_connections,
            &state,
            shutdown.clone(),
            grace,
        )
        .await
        {
            SessionEnd::Stopped(outcome) => return outcome,
            // A service that already worked keeps its bounded retries while the
            // network is away. A failure at startup is reported at once.
            SessionEnd::Failed(TorFailure::BootstrapFailed | TorFailure::BootstrapTimedOut)
                if attempts > 0 => {}
            SessionEnd::Failed(failure) => return failed(&state, failure),
            SessionEnd::Reconnect => {}
        }

        let now = tokio::time::Instant::now();
        if last_disruption.is_some_and(|last| now.duration_since(last) > Duration::from_secs(3600))
        {
            attempts = 0;
        }
        last_disruption = Some(now);
        attempts = attempts.saturating_add(1);
        if attempts > MAX_RETRIES {
            return failed(&state, TorFailure::RetriesExhausted);
        }

        let delay = backoff_delay(attempts, RETRY_BASE_SECS, RETRY_MAX_SECS);
        state.set_tor(
            TorPhase::RetryScheduled {
                attempt: attempts,
                limit: MAX_RETRIES,
                delay,
            },
            None,
        );
        log::warn!(
            "Tor: connection lost; reconnecting in {delay:?} (attempt {attempts}/{MAX_RETRIES})"
        );
        tokio::select! {
            biased;
            _ = shutdown.wait() => {
                state.set_tor(TorPhase::Stopped, None);
                return ServiceOutcome::Drained;
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

fn failed(state: &RuntimeState, failure: TorFailure) -> ServiceOutcome {
    state.set_tor(TorPhase::Failed(failure), None);
    ServiceOutcome::Failed(failure.to_string())
}

struct TorSession {
    /// The relay needs the client and running service guard for its entire session.
    tor_client: SharedTorClient,
    onion_service_guard: Arc<tor_hsservice::RunningOnionService>,
    stream_requests: futures::stream::BoxStream<'static, StreamRequest>,
    onion_name: String,
}

enum SessionEnd {
    Stopped(ServiceOutcome),
    Reconnect,
    Failed(TorFailure),
}

async fn bootstrap_and_launch(
    data_dir: &std::path::Path,
    mut shutdown: Shutdown,
) -> Result<Option<TorSession>, TorFailure> {
    if shutdown.is_requested() {
        return Ok(None);
    }
    let state_dir = private_storage(layout::tor_state(data_dir)).await?;
    let cache_dir = private_storage(layout::tor_cache(data_dir)).await?;
    let config = TorClientConfigBuilder::from_directories(state_dir, cache_dir)
        .build()
        .map_err(|_private| TorFailure::ServiceSetup)?;

    log::info!("Tor: bootstrapping — first run downloads ~2 MB of directory data (~30 s)");

    let bootstrap = TorClient::create_bootstrapped(config);
    let Some(tor_client) = await_bootstrap(bootstrap, &mut shutdown).await? else {
        return Ok(None);
    };
    if shutdown.is_requested() {
        return Ok(None);
    }
    log::info!("Tor: connected to the Tor network");

    // The nickname selects the stored identity, so it must never change.
    let nickname = "rusthost"
        .parse()
        .map_err(|_private| TorFailure::ServiceSetup)?;
    let svc_config = OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()
        .map_err(|_private| TorFailure::ServiceSetup)?;
    let (onion_service_guard, rend_requests) = tor_client
        .launch_onion_service(svc_config)
        .map_err(|_private| TorFailure::ServiceSetup)?
        .ok_or(TorFailure::ServiceSetup)?;
    let onion_name = onion_service_guard
        .onion_address()
        .map(|id| onion_address_from_pubkey(id.as_ref()))
        .ok_or(TorFailure::ServiceSetup)?;
    let stream_requests = Box::pin(handle_rend_requests(rend_requests));

    Ok(Some(TorSession {
        tor_client,
        onion_service_guard,
        stream_requests,
        onion_name,
    }))
}

async fn private_storage(path: PathBuf) -> Result<PathBuf, TorFailure> {
    ensure_private_dir(path).await.map_err(|error| {
        if is_symlink_refusal(&error) {
            TorFailure::StorageIsSymlink
        } else {
            TorFailure::StorageUnavailable
        }
    })
}

async fn await_bootstrap<T, E>(
    bootstrap: impl Future<Output = Result<T, E>>,
    shutdown: &mut Shutdown,
) -> Result<Option<T>, TorFailure> {
    tokio::select! {
        biased;
        _ = shutdown.wait() => {
            log::info!("Tor: shutdown received during bootstrap — exiting.");
            Ok(None)
        }
        result = tokio::time::timeout(BOOTSTRAP_TIMEOUT, bootstrap) => match result {
            Ok(Ok(client)) => Ok(Some(client)),
            Ok(Err(_private)) => Err(TorFailure::BootstrapFailed),
            Err(_elapsed) => Err(TorFailure::BootstrapTimedOut),
        }
    }
}

async fn run_session(
    data_dir: &std::path::Path,
    local_addr: SocketAddr,
    max_connections: usize,
    state: &RuntimeState,
    mut shutdown: Shutdown,
    grace: Duration,
) -> SessionEnd {
    state.set_tor(TorPhase::Starting, None);
    // Declare the relay before the guards to preserve their teardown order.
    let mut relay;
    let TorSession {
        tor_client: _client,
        onion_service_guard: _service,
        stream_requests,
        onion_name,
    } = match bootstrap_and_launch(data_dir, shutdown.clone()).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            state.set_tor(TorPhase::Stopped, None);
            return SessionEnd::Stopped(ServiceOutcome::Drained);
        }
        Err(error) => return SessionEnd::Failed(error),
    };
    log::info!("Tor onion service ready");
    state.set_tor(TorPhase::Ready, Some(onion_name));

    relay = Relay::new(max_connections);
    forward_session(
        &mut relay,
        stream_requests,
        local_addr,
        state,
        &mut shutdown,
        grace,
    )
    .await
}

async fn forward_session(
    relay: &mut Relay,
    mut requests: impl futures::Stream<Item = StreamRequest> + Unpin,
    local_addr: SocketAddr,
    state: &RuntimeState,
    shutdown: &mut Shutdown,
    grace: Duration,
) -> SessionEnd {
    let end = relay.forward(&mut requests, local_addr, shutdown).await;
    // Arti's incoming stream owns rendezvous request sources used by active
    // transfers. Keep it alive without polling it until those transfers drain.
    let outcome = finish_forwarding(relay, end, state, shutdown, grace).await;
    drop(requests);
    outcome
}

async fn finish_forwarding(
    relay: &mut Relay,
    end: RelayEnd,
    state: &RuntimeState,
    shutdown: &mut Shutdown,
    grace: Duration,
) -> SessionEnd {
    let started = match end {
        RelayEnd::Shutdown(started) => started,
        RelayEnd::StreamEnded => {
            state.set_tor(TorPhase::Reconnecting, None);
            let reconnect_deadline = deadline(tokio::time::Instant::now(), RECONNECT_DRAIN);
            tokio::select! {
                biased;
                started = shutdown.wait() => {
                    return stop_forwarding(relay, state, deadline(started, grace).min(reconnect_deadline)).await;
                },
                _ = relay.drain(reconnect_deadline, "Tor reconnect") => return SessionEnd::Reconnect,
            }
        }
    };
    stop_forwarding(relay, state, deadline(started, grace)).await
}

async fn stop_forwarding(
    relay: &mut Relay,
    state: &RuntimeState,
    deadline: tokio::time::Instant,
) -> SessionEnd {
    state.set_tor(TorPhase::Draining, None);
    let outcome = relay.drain(deadline, "Tor service").await;
    state.set_tor(TorPhase::Stopped, None);
    SessionEnd::Stopped(outcome)
}

// ─── Onion address encoding ───────────────────────────────────────────────────

fn onion_address_from_pubkey(pubkey: &[u8; 32]) -> String {
    use sha3::{Digest as _, Sha3_256};

    let version: u8 = 3;

    let mut hasher = Sha3_256::new();
    hasher.update(b".onion checksum");
    hasher.update(pubkey);
    hasher.update([version]);
    let hash = hasher.finalize();

    let checksum: Vec<u8> = hash.iter().copied().take(2).collect();
    let address_bytes = [pubkey.as_slice(), &checksum, &[version]].concat();

    let encoded = data_encoding::BASE32_NOPAD
        .encode(&address_bytes)
        .to_ascii_lowercase();

    format!("{encoded}.onion")
}

// ─── Backoff helper ───────────────────────────────────────────────────────────

fn backoff_delay(attempt: u32, base_secs: u64, max_secs: u64) -> Duration {
    let Some(exp) = attempt.checked_sub(1) else {
        return Duration::ZERO;
    };

    let multiplier = 1u64 << exp.min(63); // exp ≤ 63, shift is always valid
    let secs = base_secs.saturating_mul(multiplier);
    Duration::from_secs(secs.min(max_secs))
}
