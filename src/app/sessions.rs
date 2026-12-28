//! Visitor sessions, protection against forged requests, passwords and rate
//! limits.
//!
//! The cookie holds a random token. The database holds only its hash, so a
//! copy of the database signs nobody in.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argon2::{
    Argon2, PasswordHash, PasswordVerifier as _,
    password_hash::{PasswordHasher as _, SaltString},
};
use hyper::{HeaderMap, Method, header};
use ring::hmac;
use rusqlite::OptionalExtension as _;
use rusthost_package::container::sums::sha256;
use tokio::{sync::Semaphore, task::spawn_blocking};

use super::database::Link;
use crate::plugins::{
    endpoint::random_name,
    failure::{Result, code, failed, refuse},
    plugin::lock,
};

const COOKIE: &str = "rusthost_session";
/// Browsers accept this name only over HTTPS and only for the whole host.
const SECURE_COOKIE: &str = "__Host-rusthost_session";
/// Cookies of `RustHost`, with those of its administration page.
const RESERVED_COOKIES: [&str; 3] = ["rusthost_", "__host-rusthost_", "__secure-rusthost_"];
const TOKEN_BYTES: usize = 32;
pub const TOKEN_FIELD: &str = "_token";
const TOKEN_HEADER: &str = "x-csrf-token";

// Provisional lifetimes, in seconds.
const MAX_AGE: i64 = 30 * 24 * 60 * 60;
const MAX_IDLE: i64 = 7 * 24 * 60 * 60;
/// The last use is saved only this precisely, to spare the writer.
const USE_PRECISION: i64 = 60 * 60;
const MAX_SUBJECT_BYTES: usize = 256;

const MAX_PASSWORD_BYTES: usize = 1024;
/// More than any parameters this version writes. An application could pass a
/// hash that would take all memory to check.
const MAX_HASH_MEMORY_KIB: u32 = 64 * 1024;
const MAX_HASH_PASSES: u32 = 10;
const MAX_HASH_LANES: u32 = 4;

const MAX_COUNTERS: usize = 100_000;

/// A value for the cookie. It has no `Debug` form.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    fn new() -> Result<Self> {
        random_name(TOKEN_BYTES)
            .map(Self)
            .map_err(failed("A session could not be created"))
    }

    fn parse(value: &str) -> Option<Self> {
        let is_valid = value.len() == TOKEN_BYTES.saturating_mul(2)
            && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        is_valid.then(|| Self(value.to_owned()))
    }

    /// What the database knows it by.
    fn key(&self) -> String {
        sha256(format!("session:{}", self.0).as_bytes())
    }

    /// Only somebody who can read a page of this session knows it.
    fn form_token(&self) -> String {
        sha256(format!("form:{}", self.0).as_bytes())
    }
}

/// What the response does with the cookie.
#[derive(Clone)]
enum Change {
    None,
    /// `true` lasts longer than the browser window.
    Set(Token, bool),
    Clear,
}

/// Whose session it is.
#[derive(Clone)]
pub enum Subject {
    /// Nobody has asked the database yet.
    Unknown,
    Nobody,
    SignedIn(String),
}

/// The visitor behind one request.
pub struct Visitor {
    pub is_https: bool,
    /// Stands for the address, and differs after each start.
    key: String,
    token: Option<Token>,
    subject: Subject,
    change: Change,
    /// The request came with a session, or the handler used one.
    pub is_private: bool,
}

impl Visitor {
    pub fn new(headers: &HeaderMap, is_https: bool, key: String) -> Self {
        let wanted = if is_https { SECURE_COOKIE } else { COOKIE };
        let token = cookies(headers)
            .find(|(name, _)| *name == wanted)
            .and_then(|(_, value)| Token::parse(value));
        Self {
            is_https,
            key,
            is_private: token.is_some(),
            token,
            subject: Subject::Unknown,
            change: Change::None,
        }
    }

    /// The `Set-Cookie` header of the response, if it needs one.
    pub fn cookie(&self) -> Option<String> {
        let (name, secure) = if self.is_https {
            (SECURE_COOKIE, "; Secure")
        } else {
            (COOKIE, "")
        };
        let (value, age) = match &self.change {
            Change::None => return None,
            Change::Set(token, true) => (token.0.as_str(), format!("; Max-Age={MAX_AGE}")),
            Change::Set(token, false) => (token.0.as_str(), String::new()),
            Change::Clear => ("", "; Max-Age=0".to_owned()),
        };
        Some(format!(
            "{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}{age}"
        ))
    }

    pub fn known_subject(&self) -> Subject {
        if self.token.is_none() {
            return Subject::Nobody;
        }
        self.subject.clone()
    }

    pub fn remember(&mut self, subject: Option<String>) {
        self.is_private = true;
        self.subject = subject.map_or(Subject::Nobody, Subject::SignedIn);
    }

    /// What the database needs to find the session.
    pub fn session_key(&self) -> Option<String> {
        self.token.as_ref().map(Token::key)
    }

    /// Replace the session after signing in. A token that somebody else may
    /// have chosen never becomes a signed-in one.
    pub fn sign_in(&mut self, token: Token, subject: String) {
        self.change = Change::Set(token.clone(), true);
        self.token = Some(token);
        self.remember(Some(subject));
    }

    pub fn sign_out(&mut self) {
        self.change = Change::Clear;
        self.token = None;
        self.remember(None);
    }

    pub fn form_token(&mut self) -> Result<String> {
        self.is_private = true;
        if let Some(token) = &self.token {
            return Ok(token.form_token());
        }
        let token = Token::new()?;
        let form = token.form_token();
        self.change = Change::Set(token.clone(), false);
        self.token = Some(token);
        self.subject = Subject::Nobody;
        Ok(form)
    }

    pub fn is_form_token(&self, given: &str) -> bool {
        self.token.as_ref().is_some_and(|token| {
            // Compare hashes, so that the time says nothing about the token.
            sha256(token.form_token().as_bytes()) == sha256(given.as_bytes())
        })
    }

    /// Whose attempts are counted: the account, or else the address.
    pub fn rate_key(&self) -> String {
        match &self.subject {
            Subject::SignedIn(subject) => format!("subject:{subject}"),
            Subject::Unknown | Subject::Nobody => format!("visitor:{}", self.key),
        }
    }
}

/// Whether a request may change something on behalf of the visitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// It comes from the site itself, or nothing can be forged.
    Trusted,
    /// Only a token in the form can show that.
    NeedsToken,
    Foreign,
}

pub fn check_origin(method: &Method, headers: &HeaderMap, visitor: &Visitor) -> Origin {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return Origin::Trusted;
    }
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let site = text("sec-fetch-site");
    let scheme = if visitor.is_https { "https" } else { "http" };
    let own = text(header::HOST.as_str()).map(|host| format!("{scheme}://{}", host.trim()));
    let origin = text(header::ORIGIN.as_str());
    let is_own = |origin: &str| {
        own.as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(origin))
    };
    if visitor.token.is_none() {
        let is_foreign = matches!(site, Some("cross-site" | "same-site"))
            || origin.is_some_and(|origin| origin != "null" && !is_own(origin));
        return if is_foreign {
            Origin::Foreign
        } else {
            Origin::Trusted
        };
    }
    let has_token = text(TOKEN_HEADER).is_some_and(|token| visitor.is_form_token(token));
    if has_token || site == Some("same-origin") || origin.is_some_and(is_own) {
        Origin::Trusted
    } else {
        Origin::NeedsToken
    }
}

fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
}

pub fn is_reserved_cookie(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    RESERVED_COOKIES
        .iter()
        .any(|reserved| name.starts_with(reserved))
}

/// The cookies of the application itself, as one header.
pub fn own_cookies(headers: &HeaderMap) -> Option<String> {
    let own: Vec<String> = cookies(headers)
        .filter(|(name, _)| !is_reserved_cookie(name))
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    (!own.is_empty()).then(|| own.join("; "))
}

/// Who is signed in with this session.
pub fn find(link: &Link, key: &str) -> Result<Option<(String, bool)>> {
    link.connection
        .query_row(
            "SELECT subject, used < unixepoch() - ?2 FROM _rusthost_sessions \
             WHERE token = ?1 AND created > unixepoch() - ?3 AND used > unixepoch() - ?4",
            (key, USE_PRECISION, MAX_AGE, MAX_IDLE),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| link.explain(&error))
}

pub fn touch(link: &Link, key: &str) -> Result<()> {
    link.connection
        .execute(
            "UPDATE _rusthost_sessions SET used = unixepoch() WHERE token = ?1",
            [key],
        )
        .map(drop)
        .map_err(|error| link.explain(&error))
}

/// Store a new session, and end the one it replaces.
pub fn create(link: &mut Link, subject: &str, old: Option<&str>) -> Result<Token> {
    if subject.is_empty() || subject.len() > MAX_SUBJECT_BYTES {
        return Err(refuse(
            code::INVALID_ARGUMENTS,
            format!("a subject has 1 to {MAX_SUBJECT_BYTES} bytes"),
        ));
    }
    let token = Token::new()?;
    link.in_transaction(|link| {
        let run = || -> rusqlite::Result<()> {
            link.connection.execute(
                "DELETE FROM _rusthost_sessions WHERE token = ?1 \
                 OR created <= unixepoch() - ?2 OR used <= unixepoch() - ?3",
                (old, MAX_AGE, MAX_IDLE),
            )?;
            link.connection
                .execute(
                    "INSERT INTO _rusthost_sessions (token, subject, created, used) \
                     VALUES (?1, ?2, unixepoch(), unixepoch())",
                    (token.key(), subject),
                )
                .map(drop)
        };
        run().map_err(|error| link.explain(&error))
    })?;
    Ok(token)
}

pub fn revoke(link: &Link, key: &str) -> Result<()> {
    link.connection
        .execute("DELETE FROM _rusthost_sessions WHERE token = ?1", [key])
        .map(drop)
        .map_err(|error| link.explain(&error))
}

pub fn revoke_all(link: &Link, subject: &str) -> Result<()> {
    link.connection
        .execute(
            "DELETE FROM _rusthost_sessions WHERE subject = ?1",
            [subject],
        )
        .map(drop)
        .map_err(|error| link.explain(&error))
}

/// Hashes passwords, a few at a time: each takes 19 MiB and a whole core.
pub struct Passwords(Arc<Semaphore>);

impl Default for Passwords {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let at_once = cores.checked_div(2).unwrap_or(1).clamp(1, 4);
        Self(Arc::new(Semaphore::new(at_once)))
    }
}

impl Passwords {
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = Arc::clone(&self.0)
            .acquire_owned()
            .await
            .map_err(failed("Passwords cannot be checked"))?;
        spawn_blocking(move || {
            let result = work();
            // Given back when the work ends, even if nobody waits any more.
            drop(permit);
            result
        })
        .await
        .map_err(failed("Checking a password failed"))?
    }

    pub async fn hash(&self, password: String) -> Result<String> {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                format!("a password has 1 to {MAX_PASSWORD_BYTES} bytes"),
            ));
        }
        self.run(move || {
            let mut bytes = [0_u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
                .map_err(failed("The system has no random numbers"))?;
            let salt = SaltString::encode_b64(&bytes)
                .map_err(failed("The password could not be hashed"))?;
            Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .map(|hash| hash.to_string())
                .map_err(failed("The password could not be hashed"))
        })
        .await
    }

    pub async fn verify(&self, password: String, hash: String) -> Result<bool> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(false);
        }
        self.run(move || {
            let invalid = || refuse(code::INVALID_ARGUMENTS, "this is not a password hash");
            let hash = PasswordHash::new(&hash).map_err(|_error| invalid())?;
            let params = argon2::Params::try_from(&hash).map_err(|_error| invalid())?;
            let is_ours = hash.algorithm == argon2::ARGON2ID_IDENT
                && hash.salt.is_some()
                && hash.hash.is_some()
                && params.m_cost() <= MAX_HASH_MEMORY_KIB
                && params.t_cost() <= MAX_HASH_PASSES
                && params.p_cost() <= MAX_HASH_LANES;
            if !is_ours {
                return Err(invalid());
            }
            // A mismatch proves the hash was usable. A malformed hash must
            // not be treated as evidence that a factory password was changed.
            match Argon2::default().verify_password(password.as_bytes(), &hash) {
                Ok(()) => Ok(true),
                Err(argon2::password_hash::Error::Password) => Ok(false),
                Err(_) => Err(invalid()),
            }
        })
        .await
    }
}

struct Counter {
    ends: Instant,
    count: u32,
}

/// Counts attempts, in memory only.
pub struct RateLimits(Mutex<HashMap<(String, String), Counter>>);

impl Default for RateLimits {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl RateLimits {
    /// Count one attempt. Returns whether it is still allowed.
    pub fn allow(&self, action: &str, key: String, max: u32, window: Duration) -> bool {
        let now = Instant::now();
        let mut counters = lock(&self.0);
        let key = (action.to_owned(), key);
        if counters.len() >= MAX_COUNTERS && !counters.contains_key(&key) {
            counters.retain(|_, counter| counter.ends > now);
            // Only a new key needs a slot. If all windows are still active,
            // keep accepting newcomers by forgetting the oldest one.
            if counters.len() >= MAX_COUNTERS
                && let Some(oldest) = counters
                    .iter()
                    .min_by_key(|(_, counter)| counter.ends)
                    .map(|(key, _)| key.clone())
            {
                counters.remove(&oldest);
            }
        }
        let ends = now.checked_add(window).unwrap_or(now);
        let counter = counters.entry(key).or_insert(Counter { ends, count: 0 });
        if counter.ends <= now {
            *counter = Counter { ends, count: 0 };
        }
        counter.count = counter.count.saturating_add(1);
        let is_allowed = counter.count <= max;
        drop(counters);
        is_allowed
    }

    /// Start counting anew, for one key or for all.
    pub fn forget(&self, action: &str, key: Option<&str>) {
        lock(&self.0).retain(|(counted, of), _| {
            counted != action || key.is_some_and(|key| key != of.as_str())
        });
    }
}

/// Turns addresses into keys that mean nothing outside this run.
#[derive(Clone)]
pub struct VisitorKeys(Arc<hmac::Key>);

impl VisitorKeys {
    pub fn new() -> Result<Self> {
        hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map(|key| Self(Arc::new(key)))
            .map_err(failed("The system has no random numbers"))
    }

    /// Visitors through a plugin have no address and share one key.
    pub fn key(&self, address: Option<IpAddr>) -> String {
        let network = match address {
            None => return "private".to_owned(),
            Some(IpAddr::V4(address)) => address.octets().to_vec(),
            Some(IpAddr::V6(address)) => address.to_ipv4_mapped().map_or_else(
                // One household can use a whole /64.
                || address.octets().into_iter().take(8).collect(),
                |address| address.octets().to_vec(),
            ),
        };
        let tag = hmac::sign(&self.0, &network);
        rusthost_package::container::sums::hex(tag.as_ref())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/app/sessions.rs"]
mod tests;
