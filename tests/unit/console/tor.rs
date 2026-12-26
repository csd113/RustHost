use super::{OFFER, render};
use crate::{
    console::{
        keys::{Action, KeyEvent},
        pages::Page,
        state::{ConsoleState, Screen},
    },
    management::{Request, Wanted},
};

fn first_start() -> ConsoleState {
    let mut state = ConsoleState::default();
    state.offer_tor();
    state
}

const SIZE: (u16, u16) = (80, 24);

/// Detects an offer with other words, one that does not fit a small terminal,
/// and any way to start a download without an explicit yes.
#[test]
fn the_first_start_offers_tor_and_downloads_only_after_a_yes() {
    let mut state = first_start();
    let page = render(&mut state, SIZE);
    assert_eq!(
        OFFER,
        "Install Arti plugin to enable Tor hosting (recommended)"
    );
    assert!(page.contains(OFFER), "{page}");
    assert!(page.contains("official source"), "{page}");
    assert!(page.contains("[N] Skip"), "{page}");
    assert!(page.contains("Without a network"), "{page}");

    for skip in [KeyEvent::Char('n'), KeyEvent::Back] {
        let mut state = first_start();
        assert!(matches!(state.handle_key(skip), Action::None));
        assert_eq!(state.screen, Screen::Dashboard);
    }
    for key in [
        KeyEvent::OpenSelected,
        KeyEvent::Other,
        KeyEvent::Char('r'),
        KeyEvent::Char('u'),
        KeyEvent::Char('i'),
        KeyEvent::Char(' '),
    ] {
        let action = first_start().handle_key(key);
        assert!(matches!(action, Action::None), "{key:?}");
    }

    let action = state.handle_key(KeyEvent::Char('y'));
    let request = match action {
        Action::Manage(Request::Prepare(request)) => Some(request),
        _ => None,
    };
    assert!(request.is_some_and(|request| request.refresh
        && matches!(
            request.wanted.as_slice(),
            [Wanted::Plugin {id, version: None, source: Some(source)}]
            if id.as_str() == "rusthost-arti" && source == "official"
        )));
    assert_eq!(state.screen, Screen::Page(Page::Tor));
    // Nothing is installed or confirmed by the same key.
    assert!(matches!(
        state.handle_key(KeyEvent::Char('y')),
        Action::None
    ));
    assert!(render(&mut state, SIZE).contains("[N] Cancel"));
}
