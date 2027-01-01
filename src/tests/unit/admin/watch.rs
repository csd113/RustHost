use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use super::{MAX_ORDER_WAIT, PLUGINS_INTERVAL, STORAGE_INTERVAL, Topic, Watch, storage};
use crate::test_support::TestSite;

/// The retained Tor cache is a subtotal. Identity, rollback copies, other
/// plugins and linked directories must never inflate it.
#[test]
fn arti_cache_excludes_other_state() -> Result<(), Box<dyn std::error::Error>> {
    let site = TestSite::new()?;
    let plugins = site.data_dir().join("plugins");
    let cache = plugins.join("rusthost-arti/state/cache");
    fs::create_dir_all(cache.join("nested"))?;
    fs::write(cache.join("index"), b"123")?;
    fs::write(cache.join("nested/data"), b"45")?;
    for other in [
        "rusthost-arti/state/arti",
        "rusthost-arti/state.before/cache",
        "another/state/cache",
    ] {
        fs::create_dir_all(plugins.join(other))?;
        fs::write(plugins.join(other).join("private"), b"abcd")?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&plugins, cache.join("loop"))?;
    let reading = storage(site.data_dir(), None);
    assert_eq!(
        reading.get("arti_cache"),
        Some(&json!({"bytes": 5, "all": true}))
    );
    assert_eq!(
        reading.get("plugins"),
        Some(&json!({"bytes": 17, "all": true}))
    );
    Ok(())
}

/// Count how often `topic` is read while somebody is signed in.
fn follow(watch: &Arc<Watch>, topic: Topic, interval: Duration) -> Arc<AtomicUsize> {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let read = move || {
        counted.fetch_add(1, Ordering::Relaxed);
        async { Ok(Value::Null) }
    };
    tokio::spawn(Arc::clone(watch).follow(topic, interval, || true, read));
    reads
}

/// Detects a scan of the folders or of the packages for every action or
/// sign-in, and a change that shows only after the interval.
#[tokio::test(start_paused = true)]
async fn only_a_change_that_concerns_it_makes_a_reading_early() {
    let watch = Arc::new(Watch::new());
    let plugins = follow(&watch, Topic::Plugins, PLUGINS_INTERVAL);
    let storage = follow(&watch, Topic::Storage, STORAGE_INTERVAL);
    let reads = || {
        (
            plugins.load(Ordering::Relaxed),
            storage.load(Ordering::Relaxed),
        )
    };
    sleep(Duration::from_secs(1)).await;
    assert_eq!(reads(), (1, 1));
    // An open panel asks for usage, and others sign in.
    for _ in 0..40 {
        watch.refresh(&[]);
        watch.wake();
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(reads(), (1, 1));
    for _ in 0..5 {
        watch.refresh(&[Topic::Plugins, Topic::App]);
    }
    sleep(Duration::from_secs(1)).await;
    assert_eq!(reads(), (2, 1), "several changes at once count as one");
    sleep(PLUGINS_INTERVAL).await;
    assert_eq!(reads(), (3, 1));
    sleep(STORAGE_INTERVAL).await;
    assert_eq!(storage.load(Ordering::Relaxed), 2);
}

/// Detects a first measurement that leaves out the application because nobody
/// has asked yet which one runs, and one that waits for that for ever.
#[tokio::test(start_paused = true)]
async fn the_folders_wait_for_the_application_but_not_for_ever() {
    let watch = Arc::new(Watch::new());
    let started = Instant::now();
    watch.first(Topic::App).await;
    assert_eq!(started.elapsed(), MAX_ORDER_WAIT);

    let late = Arc::clone(&watch);
    tokio::spawn(async move {
        sleep(Duration::from_secs(3)).await;
        late.keep(Topic::App, Ok(json!({ "app": { "id": "notes" } })));
    });
    let started = Instant::now();
    watch.first(Topic::App).await;
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(watch.value(Topic::App).is_some());
}
