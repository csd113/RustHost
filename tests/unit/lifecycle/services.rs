use super::{ListenerRole, ListenerStatus, RuntimeState, Service, ServiceOutcome, Services};

fn add_listener(services: &mut Services, role: ListenerRole, outcome: ServiceOutcome) {
    let task = services.tasks.spawn(async move { outcome });
    services
        .task_roles
        .insert(task.id(), Service::Listener(role));
}

#[tokio::test]
async fn drain_preserves_failure_and_reaps_the_other_listeners() {
    let state = RuntimeState::new(None);
    let mut services = Services::default();
    add_listener(
        &mut services,
        ListenerRole::Http,
        ServiceOutcome::Failed("child task failed".into()),
    );
    add_listener(&mut services, ListenerRole::Https, ServiceOutcome::Drained);
    assert!(
        matches!(services.drain(&state).await, Err(error) if error.to_string().contains("child task failed"))
    );
    assert!(services.tasks.is_empty() && services.task_roles.is_empty());
    assert!(matches!(state.read().http, ListenerStatus::Failed(_)));
}

#[tokio::test]
async fn deadline_abort_is_expected_only_during_shutdown() {
    let state = RuntimeState::new(None);
    let mut services = Services::default();
    add_listener(&mut services, ListenerRole::Http, ServiceOutcome::Aborted);
    assert!(services.drain(&state).await.is_ok());
    assert_eq!(state.read().http, ListenerStatus::Stopped);
    add_listener(&mut services, ListenerRole::Http, ServiceOutcome::Aborted);
    assert!(matches!(
        services.observe_exit(&state, false).await,
        Some(Err(_))
    ));
}
