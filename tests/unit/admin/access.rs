use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
};

use super::{Access, FACTORY, FILE, LOCAL_ONLY, TOO_MANY_ATTEMPTS, WRONG_LOGIN};
use crate::{plugins::failure::code, storage::layout, test_support::TestSite};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
const PASSWORD: &str = "a chosen password";

fn open(site: &TestSite) -> Result<Access, String> {
    Access::open(site.data_dir()).map_err(|error| error.message)
}

/// The code of a refused sign-in, or the cookie of a new session.
async fn sign_in(
    access: &Access,
    peer: IpAddr,
    name: &str,
    password: &str,
) -> Result<String, String> {
    let signed_in = access.sign_in(peer, name, password.to_owned()).await;
    signed_in.map(|new| new.cookie).map_err(|error| error.code)
}

/// Detects a factory password that works from other computers, sessions that
/// outlive a changed sign-in, and a password in a file.
#[tokio::test]
async fn a_chosen_sign_in_replaces_the_factory_one_everywhere() -> TestResult {
    let site = TestSite::new()?;
    let access = open(&site)?;
    let refused = sign_in(&access, ELSEWHERE, FACTORY, FACTORY).await;
    assert_eq!(refused, Err(LOCAL_ONLY.to_owned()));
    let other_browser = sign_in(&access, HERE, FACTORY, FACTORY).await?;
    assert!(access.session(&other_browser).is_some());

    let changed = access
        .change(
            HERE,
            FACTORY.to_owned(),
            "owner".to_owned(),
            Some(PASSWORD.to_owned()),
        )
        .await
        .map_err(|error| error.message)?;
    assert!(access.session(&other_browser).is_none());
    assert!(access.session(&changed.cookie).is_some());
    let old = sign_in(&access, HERE, FACTORY, FACTORY).await;
    assert_eq!(old, Err(WRONG_LOGIN.to_owned()));
    assert!(sign_in(&access, ELSEWHERE, "owner", PASSWORD).await.is_ok());

    // From elsewhere nobody can return to the password that everybody knows.
    let back = access
        .change(
            ELSEWHERE,
            PASSWORD.to_owned(),
            "owner".to_owned(),
            Some(FACTORY.to_owned()),
        )
        .await;
    assert_eq!(
        back.map(|_| ()).map_err(|error| error.code),
        Err(LOCAL_ONLY.to_owned())
    );

    let file = layout::admin(site.data_dir()).join(FILE);
    let text = fs::read_to_string(&file)?;
    assert!(text.contains("$argon2id$") && !text.contains(PASSWORD));
    // After a restart the sign-in stays and the sessions are gone.
    let restarted = open(&site)?;
    assert!(restarted.session(&changed.cookie).is_none());
    assert!(sign_in(&restarted, HERE, "owner", PASSWORD).await.is_ok());

    // A damaged file must not bring the factory password back.
    fs::write(&file, "username = 1")?;
    let damaged = open(&site)?;
    let refused = sign_in(&damaged, HERE, FACTORY, FACTORY).await;
    assert_eq!(refused, Err(code::UNAVAILABLE.to_owned()));
    damaged.reset().await.map_err(|error| error.message)?;
    assert!(sign_in(&damaged, HERE, FACTORY, FACTORY).await.is_ok());
    Ok(())
}

/// Detects unlimited guessing, also of the current password by somebody who
/// found an open browser.
#[tokio::test]
async fn guessing_ends_for_one_address_and_not_for_others() -> TestResult {
    let site = TestSite::new()?;
    let access = open(&site)?;
    access
        .set("owner".to_owned(), PASSWORD.to_owned())
        .await
        .map_err(|error| error.message)?;
    for _ in 0..9 {
        let wrong = sign_in(&access, ELSEWHERE, "owner", "guess").await;
        assert_eq!(wrong, Err(WRONG_LOGIN.to_owned()));
    }
    let wrong = access
        .change(ELSEWHERE, "guess".to_owned(), "owner".to_owned(), None)
        .await;
    assert_eq!(
        wrong.map(|_| ()).map_err(|error| error.code),
        Err(WRONG_LOGIN.to_owned())
    );
    let right = sign_in(&access, ELSEWHERE, "owner", PASSWORD).await;
    assert_eq!(right, Err(TOO_MANY_ATTEMPTS.to_owned()));
    // The operator at the computer is not locked out, and does not end the
    // limit of the other address.
    assert!(sign_in(&access, HERE, "owner", PASSWORD).await.is_ok());
    let right = sign_in(&access, ELSEWHERE, "owner", PASSWORD).await;
    assert_eq!(right, Err(TOO_MANY_ATTEMPTS.to_owned()));
    Ok(())
}
