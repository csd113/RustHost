use std::error::Error;

use minisign::{KeyAlgorithm, KeyPair};
use rusthost_package::signature::PublisherKey;

use super::render;
use crate::{
    console::{
        keys::{Action, KeyEvent},
        pages::Page,
        state::{ConsoleState, Screen},
    },
    management::Request,
    plugins::sources::SourceView,
};

const SIZE: (u16, u16) = (100, 40);

/// Detects a notice about a publisher's new key that names a letter with another
/// meaning in the console, and a key that is accepted before both were shown.
#[test]
fn the_letter_in_the_notice_shows_both_keys_and_asks() -> Result<(), Box<dyn Error>> {
    let key = || -> Result<PublisherKey, Box<dyn Error>> {
        let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519)?;
        Ok(pair.pk.to_base64().parse()?)
    };
    let (first, second) = (key()?, key()?);
    let mut state = ConsoleState {
        screen: Screen::Page(Page::Plugins),
        ..ConsoleState::default()
    };
    state.plugins.new_keys = vec![SourceView {
        name: "official".to_owned(),
        url: String::new(),
        key: Some(first.clone()),
        replacement: Some(second.clone()),
        serial: None,
        checked: None,
        plugins: 0,
        problem: None,
    }];

    let page = render(&mut state.plugins, SIZE);
    let (_, notice) = page.split_once("Press ").ok_or("no notice")?;
    let letter = notice.chars().next().ok_or("no letter")?;
    assert!(matches!(
        state.handle_key(KeyEvent::Char(letter)),
        Action::None
    ));
    let question = render(&mut state.plugins, SIZE);
    assert!(question.contains(&first.to_string()), "{question}");
    assert!(question.contains(&second.to_string()), "{question}");
    let answer = state.handle_key(KeyEvent::Char('y'));
    let Action::Manage(Request::ChangeSourceKey { old, key, name: _ }) = answer else {
        return Err("the answer changed nothing".into());
    };
    assert_eq!((old, key), (first, second));
    Ok(())
}
