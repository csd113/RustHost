//! Cookies, attempts and passwords. The end-to-end tests cover sessions in the
//! database and forged requests.

use std::time::Duration;

use hyper::{HeaderMap, header::COOKIE as COOKIE_HEADER};

use super::{Passwords, RateLimits, Subject, Token, Visitor, VisitorKeys};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn visitor(cookie: &str, is_https: bool) -> Result<Visitor, Box<dyn std::error::Error>> {
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE_HEADER, cookie.parse()?);
    Ok(Visitor::new(&headers, is_https, "key".to_owned()))
}

/// Detects a session that is sent without encryption, or one that somebody set
/// over HTTP and that HTTPS accepts.
#[test]
fn secure_sessions_have_a_name_of_their_own() -> TestResult {
    let token = Token::new().map_err(|error| error.message)?;
    let mut signed_in = visitor("a=b", true)?;
    signed_in.sign_in(token.clone(), "ann".to_owned());
    let cookie = signed_in.cookie().ok_or("no cookie")?;
    assert!(cookie.starts_with("__Host-rusthost_session="));
    assert!(cookie.contains("; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age="));

    let plain = format!("rusthost_session={}", token.0);
    let secure = format!("__Host-{plain}");
    for (cookie, is_https, is_known) in [
        (&plain, false, true),
        (&plain, true, false),
        (&secure, true, true),
        (&secure, false, false),
    ] {
        let visitor = visitor(&format!("x=y; {cookie}"), is_https)?;
        assert_eq!(visitor.session_key().is_some(), is_known, "{cookie}");
        assert_eq!(
            matches!(visitor.known_subject(), Subject::Nobody),
            !is_known
        );
    }
    assert!(
        visitor("rusthost_session=short", false)?
            .session_key()
            .is_none()
    );
    Ok(())
}

/// Detects attempts that are counted together for all visitors, never end, or
/// can be avoided with another address of the same network.
#[test]
fn attempts_are_counted_for_each_network() -> TestResult {
    let keys = VisitorKeys::new().map_err(|error| error.message)?;
    let key = |address: &str| address.parse().map(|address| keys.key(Some(address)));
    assert_eq!(key("2001:db8:0:1::5")?, key("2001:db8:0:1:ffff::9")?);
    assert_ne!(key("2001:db8:0:1::5")?, key("2001:db8:0:2::5")?);
    assert_eq!(key("::ffff:192.0.2.1")?, key("192.0.2.1")?);
    assert_ne!(key("192.0.2.2")?, key("192.0.2.1")?);
    // Three digits alone can be part of a random key.
    assert!(!key("192.0.2.1")?.contains("192.0.2.1"));

    let limits = RateLimits::default();
    let window = Duration::from_millis(50);
    let allow = |key: &str| limits.allow("sign-in", key.to_owned(), 2, window);
    assert_eq!([allow("a"), allow("a"), allow("a")], [true, true, false]);
    assert!(allow("b"));
    std::thread::sleep(window);
    assert!(allow("a"));
    Ok(())
}

/// At capacity an existing key must keep its window, including the one
/// that would otherwise be evicted to admit a newcomer.
#[test]
fn counting_an_existing_attempt_never_evicts_a_window() {
    let limits = RateLimits::default();
    let count = |key: &str| limits.allow("sign-in", key.to_owned(), 1, Duration::from_mins(1));
    assert!(count("first"));
    for key in 1..super::MAX_COUNTERS {
        assert!(limits.allow("sign-in", key.to_string(), 1, Duration::from_mins(2)));
    }
    assert!(!count("1"));
    assert!(!count("first"));
}

/// Detects a hash whose parameters an application chose to take all memory,
/// and a password that is accepted for the wrong hash.
#[tokio::test]
async fn passwords_are_checked_with_bounded_work() -> TestResult {
    let passwords = Passwords::default();
    let hash = passwords.hash("correct horse".to_owned()).await;
    let hash = hash.map_err(|error| error.message)?;
    assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    let check = |password: &str, hash: &str| passwords.verify(password.to_owned(), hash.to_owned());
    assert!(matches!(check("correct horse", &hash).await, Ok(true)));
    assert!(matches!(check("battery staple", &hash).await, Ok(false)));
    let huge = hash.replace("m=19456", "m=4000000");
    for hash in [huge.as_str(), "", "plain"] {
        assert!(check("correct horse", hash).await.is_err(), "{hash}");
    }
    Ok(())
}
