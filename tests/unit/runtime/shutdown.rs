use super::{Duration, Shutdown, watch};

#[tokio::test]
async fn losing_the_sender_stops_all_receivers_on_one_clock()
-> Result<(), tokio::time::error::Elapsed> {
    let (tx, rx) = watch::channel(false);
    let mut first = Shutdown::from_receiver(rx);
    let mut other = first.clone();
    assert!(!first.is_requested());
    drop(tx);
    assert!(first.is_requested());
    let started = tokio::time::timeout(Duration::from_secs(1), first.wait()).await?;
    assert_eq!(
        started,
        tokio::time::timeout(Duration::from_secs(1), other.wait()).await?
    );
    Ok(())
}
