use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
};

use super::{Access, Check, FACTORY, FILE, LOCAL_ONLY, TOO_MANY_ATTEMPTS, WRONG_LOGIN, now};
use crate::{
    platform::storage::layout,
    plugins::{failure::code, plugin::lock},
    test_support::TestSite,
};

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
    assert_ne!(access.check(&other_browser, None), Check::SignedOut);

    let changed = access
        .change(
            HERE,
            FACTORY.to_owned(),
            "owner".to_owned(),
            Some(PASSWORD.to_owned()),
        )
        .await
        .map_err(|error| error.message)?;
    assert_eq!(access.check(&other_browser, None), Check::SignedOut);
    assert_ne!(access.check(&changed.cookie, None), Check::SignedOut);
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
    assert_eq!(restarted.check(&changed.cookie, None), Check::SignedOut);
    assert!(sign_in(&restarted, HERE, "owner", PASSWORD).await.is_ok());

    // A damaged file must not bring the factory password back.
    fs::write(&file, "username = 1")?;
    let damaged = open(&site)?;
    assert!(damaged.remote_bind().await.is_err());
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

/// Detects a program that keeps a session alive with the cookie alone, which
/// browsers send to every server of this computer.
#[tokio::test]
async fn only_cookie_and_token_together_prolong_a_session() -> TestResult {
    let site = TestSite::new()?;
    let access = open(&site)?;
    let login = access.sign_in(HERE, FACTORY, FACTORY.to_owned()).await;
    let new = login.map_err(|error| error.message)?;
    let before = now().saturating_sub(super::MAX_IDLE_SECS / 2);
    let used = |set: Option<u64>| {
        lock(&access.state)
            .sessions
            .values_mut()
            .map(|session| {
                session.used = set.unwrap_or(session.used);
                session.used
            })
            .next()
    };
    for session in lock(&access.state).sessions.values_mut() {
        session.created = before;
    }
    used(Some(before));
    for token in [None, Some(""), Some("guess"), Some(new.cookie.as_str())] {
        assert_eq!(access.check(&new.cookie, token), Check::WrongToken);
        assert_eq!(used(None), Some(before));
    }
    let token = Some(new.form_token.as_str());
    assert_eq!(access.check(&new.cookie, token), Check::Valid);
    assert!(used(None) > Some(before));
    used(Some(now().saturating_sub(super::MAX_IDLE_SECS)));
    assert_eq!(access.check(&new.cookie, token), Check::SignedOut);
    Ok(())
}

/// The ordinary account writer always derives the flag. Restore a mismatched
/// copy and test a nonlocal peer without opening a nonlocal listener.
#[tokio::test]
async fn a_restored_flag_cannot_open_remote_access() -> TestResult {
    let site = TestSite::new()?;
    let access = open(&site)?;
    let file = layout::admin(site.data_dir()).join(FILE);
    access
        .set("owner".to_owned(), FACTORY.to_owned())
        .await
        .map_err(|error| error.message)?;
    let original = fs::read_to_string(&file)?;
    let altered = original.replace("factory_password = true", "factory_password = false");
    assert_ne!(altered, original);
    fs::write(&file, &altered)?;
    let restored = open(&site)?;
    let refused = sign_in(&restored, ELSEWHERE, "owner", FACTORY).await;
    assert!(matches!(refused, Err(code) if code == LOCAL_ONLY));
    assert_eq!(restored.view().sessions, 0);
    assert!(restored.remote_bind().await.is_err());
    let session = sign_in(&restored, HERE, "owner", FACTORY).await?;
    let action = super::Protected::RemoveApp("probe".parse()?);
    let approval = restored
        .authorize(Some((ELSEWHERE, &session)), FACTORY.to_owned(), action)
        .await;
    assert!(approval.is_err_and(|error| error.code == LOCAL_ONLY));
    let change = restored
        .change(ELSEWHERE, FACTORY.to_owned(), "owner".to_owned(), None)
        .await;
    assert!(change.is_err_and(|error| error.code == LOCAL_ONLY));
    let mut bad: super::Account = toml::from_str(&altered)?;
    bad.password_hash = bad
        .password_hash
        .rsplit_once('$')
        .ok_or("missing verifier")?
        .0
        .to_owned();
    fs::write(&file, toml::to_string(&bad)?)?;
    assert!(open(&site)?.remote_bind().await.is_err());
    restored.reset().await.map_err(|error| error.message)?;
    assert!(restored.remote_bind().await.is_err());
    let cookie = sign_in(&restored, HERE, FACTORY, FACTORY).await?;
    restored
        .set("owner".to_owned(), PASSWORD.to_owned())
        .await
        .map_err(|error| error.message)?;
    assert_eq!(restored.check(&cookie, None), Check::SignedOut);
    let corrected = open(&site)?;
    assert!(corrected.remote_bind().await.is_ok());
    // Binding may be retried after a restore, without a new Access object.
    let chosen = fs::read(&file)?;
    fs::write(&file, &altered)?;
    assert!(corrected.remote_bind().await.is_err());
    fs::write(&file, &chosen)?;
    assert!(corrected.remote_bind().await.is_ok());
    assert!(
        matches!(sign_in(&corrected, ELSEWHERE, "owner", FACTORY).await, Err(code) if code == LOCAL_ONLY)
    );
    assert!(
        sign_in(&corrected, ELSEWHERE, "owner", PASSWORD)
            .await
            .is_ok()
    );
    Ok(())
}
