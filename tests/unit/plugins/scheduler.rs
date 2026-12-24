use std::error::Error;

use super::*;

const ONE: Capacity = Capacity {
    jobs: 1,
    requests: 1,
};

fn try_now(waiting: &mut Waiting) -> Option<Permit> {
    waiting.0.try_recv().ok()
}

/// Detects a nested call that waits for an instance slot held by its own
/// caller, which would deadlock, or that queues behind first jobs.
#[test]
fn nested_calls_need_only_the_called_plugins_slot() -> Result<(), Box<dyn Error>> {
    let (outer, inner) = ("outer".parse()?, "inner".parse()?);
    let scheduler = Scheduler::new(1);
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
    let scheduler = Scheduler::new(1);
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
