use std::error::Error;

use super::*;

const ONE: Capacity = Capacity {
    jobs: 1,
    requests: 1,
};

/// One job at a time, and `queued` that wait.
fn limits(queued: u32) -> PluginsConfig {
    PluginsConfig {
        active_jobs: 1,
        queued_jobs: queued,
        ..PluginsConfig::default()
    }
}

fn try_now(waiting: &mut Waiting) -> Option<Permit> {
    waiting.0.try_recv().ok()
}

/// Detects a nested call that waits for an instance slot held by its own
/// caller, which would deadlock, or that queues behind first jobs.
#[test]
fn nested_calls_need_only_the_called_plugins_slot() -> Result<(), Box<dyn Error>> {
    let (outer, inner) = ("outer".parse()?, "inner".parse()?);
    let scheduler = Scheduler::new(&limits(50));
    scheduler.open(&outer, ONE);
    scheduler.open(&inner, ONE);
    let running = try_now(&mut scheduler.root_job(&outer)?).ok_or("the first job must start")?;
    let mut queued = scheduler.root_job(&inner)?;
    assert!(try_now(&mut queued).is_none(), "max_active_jobs is 1");

    let first = try_now(&mut scheduler.nested(&inner, Slot::Job)).ok_or("must not wait")?;
    let mut second = scheduler.nested(&inner, Slot::Job);
    assert!(try_now(&mut second).is_none(), "the plugin's slot is taken");
    drop(running);
    assert!(try_now(&mut queued).is_none());
    drop(first);
    let second = try_now(&mut second).ok_or("nested calls go first")?;
    assert!(try_now(&mut queued).is_none());
    drop(second);
    assert!(try_now(&mut queued).is_some());
    Ok(())
}

/// Detects one plugin's long queue keeping every other plugin waiting, and a
/// slot lost to a caller that stopped waiting.
#[test]
fn plugins_take_turns_and_abandoned_places_are_skipped() -> Result<(), Box<dyn Error>> {
    let (video, image) = ("video".parse()?, "image".parse()?);
    let scheduler = Scheduler::new(&limits(50));
    scheduler.open(&video, ONE);
    scheduler.open(&image, ONE);
    let running = try_now(&mut scheduler.root_job(&video)?).ok_or("must start")?;
    drop(scheduler.root_job(&video)?);
    let mut next_video = scheduler.root_job(&video)?;
    let mut next_image = scheduler.root_job(&image)?;
    drop(running);
    let image = try_now(&mut next_image).ok_or("the other plugin is next")?;
    assert!(try_now(&mut next_video).is_none());
    drop(image);
    assert!(try_now(&mut next_video).is_some());
    Ok(())
}

/// Detects a queue that ignores the operator's limit or counts something else
/// than waiting first jobs, and a place that is not free again.
#[test]
fn the_queue_holds_as_many_waiting_jobs_as_configured() -> Result<(), Box<dyn Error>> {
    let (one, two) = ("one".parse()?, "two".parse()?);
    let scheduler = Scheduler::new(&PluginsConfig {
        active_jobs: 2,
        ..limits(2)
    });
    let refused = |plugin| {
        let answer = scheduler.root_job(plugin).err();
        answer.is_some_and(|error| {
            error.code == code::QUEUE_FULL
                && error.retryable
                && error.message.contains("[plugins] max_queued_jobs = 2 ")
        })
    };
    scheduler.open(&one, ONE);
    scheduler.open(&two, ONE);
    let first = try_now(&mut scheduler.root_job(&one)?).ok_or("must start")?;
    let mut second = scheduler.root_job(&one)?;
    let third = scheduler.root_job(&one)?;
    assert!(refused(&one), "all plugins share two places");

    // A job that need not wait takes no place, and neither do nested calls.
    let other = try_now(&mut scheduler.root_job(&two)?).ok_or("a slot is free")?;
    assert!(refused(&two));
    let mut nested = scheduler.nested(&two, Slot::Job);
    assert!(try_now(&mut nested).is_none());
    drop(other);
    let nested = try_now(&mut nested).ok_or("nested calls go first")?;
    assert!(refused(&two));

    // A caller that leaves frees its place, and so does a job that starts.
    drop(third);
    let mut fourth = scheduler.root_job(&two)?;
    assert!(refused(&two));
    drop(first);
    let second = try_now(&mut second).ok_or("the next job must start")?;
    let fifth = scheduler.root_job(&one)?;
    assert!(refused(&one));

    // Stopping a plugin does too. Refused jobs left nothing behind.
    scheduler.close(&one);
    // A new waiter between close and reopen must see the closure, even
    // though the old permit still needs a lane for its accounting.
    for mut waiting in [
        fifth,
        scheduler.root_job(&one)?,
        scheduler.nested(&one, Slot::Job),
    ] {
        assert!(matches!(
            waiting.0.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
    }
    scheduler.open(&one, ONE);
    assert!(scheduler.immediate(&one, Slot::Job).is_err());
    drop((second, nested));
    assert!(try_now(&mut fourth).is_some());
    assert!(scheduler.immediate(&one, Slot::Job).is_ok());
    assert_eq!(scheduler.lock().queued_jobs(), (0, 0));
    assert_eq!(scheduler.lock().active_jobs, 0);
    Ok(())
}
