//! Who may use the administration page.
//!
//! There is one account. Until the operator chooses a sign-in there is no file,
//! and `admin` / `admin` works from this computer only. Sessions are kept in
//! memory: a restart, a new sign-in name or password, and a reset end them.

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusthost_package::{container::sums::sha256, id::PackageId};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::policy::is_local;
use crate::{
    app::sessions::{Passwords, RateLimits, VisitorKeys},
    plugins::{
        endpoint::random_name,
        failure::{Result, SETTINGS_INVALID, code, failed, refuse},
        install::blocking,
        plugin::lock,
    },
    runtime::{address, status::ListenerStatus},
    storage::{files, layout, private_dir::restrict_to_owner},
};

/// Name and password of the account before anybody chose others.
const FACTORY: &str = "admin";
const FILE: &str = "account.toml";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_NAME_CHARS: usize = 64;

pub const WRONG_LOGIN: &str = "wrong-login";
pub const TOO_MANY_ATTEMPTS: &str = "too-many-attempts";
pub const SIGNED_OUT: &str = "signed-out";
const LOCAL_ONLY: &str = "local-only";
const ATTEMPT: &str = "sign-in";
// Provisional, as are the lifetimes of a session.
const MAX_ATTEMPTS: u32 = 10;
const ATTEMPT_WINDOW: Duration = Duration::from_mins(5);
const MAX_AGE_SECS: u64 = 12 * 60 * 60;
const MAX_IDLE_SECS: u64 = 60 * 60;
const SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SESSIONS: usize = 16;
/// How long a confirmed password allows the one action it was given for.
const APPROVAL_AGE: Duration = Duration::from_mins(2);
const MAX_APPROVALS: usize = 16;

/// An action that needs the password again, also from somebody who is signed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "app", rename_all = "kebab-case")]
pub enum Protected {
    RemoveApp(PackageId),
    DeleteAppData(PackageId),
}

#[derive(PartialEq, Eq, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Permission {
    Application(Protected),
    Restore { restore: String },
}

/// The password was given for one action, once.
struct Approval {
    /// Hash of the token.
    key: String,
    action: Permission,
    /// The session that asked. `None` on this computer itself.
    session: Option<String>,
    created: Instant,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    username: String,
    password_hash: String,
    /// The operator kept or chose the password that everybody knows.
    factory_password: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum Login {
    Factory,
    Chosen(Account),
    /// The file is there and cannot be used. It never means [`Self::Factory`].
    Unreadable,
}

impl Login {
    const fn has_factory_password(&self) -> bool {
        match self {
            Self::Factory => true,
            Self::Chosen(account) => account.factory_password,
            Self::Unreadable => false,
        }
    }

    fn username(&self) -> Option<&str> {
        match self {
            Self::Factory => Some(FACTORY),
            Self::Chosen(account) => Some(&account.username),
            Self::Unreadable => None,
        }
    }
}

struct Session {
    /// The page sends it with every request that changes something.
    form_token: String,
    review: Option<super::backup::Review>,
    created: u64,
    used: u64,
}

struct State {
    login: Login,
    /// Counts changes of `login`, so a slow check of an old password ends
    /// without a session.
    generation: u64,
    /// By hash of the cookie.
    sessions: HashMap<String, Session>,
    approvals: Vec<Approval>,
}

/// A new session. It has no `Debug` form.
pub struct SignedIn {
    pub cookie: String,
    pub form_token: String,
}

/// What a cookie and a token are worth together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Valid,
    /// There is such a session, but the request does not know its token.
    WrongToken,
    SignedOut,
}

/// How the page can be reached, for every interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminView {
    pub state: AdminState,
    /// Where it answers on this computer or in the private network.
    pub url: Option<String>,
    /// Why it is not available.
    pub problem: Option<String>,
    /// `None` if the account file cannot be read.
    pub username: Option<String>,
    pub factory_password: bool,
    pub sessions: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdminState {
    /// Off in the settings, or `RustHost` does not run.
    Off,
    Starting,
    Listening,
    Failed,
}

/// The account, its sessions and the state of the listener. It depends on no
/// plugin, application or other service.
pub struct Access {
    folder: PathBuf,
    passwords: Passwords,
    attempts: RateLimits,
    /// Addresses are counted, and never stored or logged.
    addresses: VisitorKeys,
    state: Mutex<State>,
    /// Held while the account changes.
    changes: tokio::sync::Mutex<()>,
    listener: watch::Sender<(ListenerStatus, bool)>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(super) fn session_key(cookie: &str) -> String {
    sha256(format!("admin:{cookie}").as_bytes())
}

fn approval_key(token: &str) -> String {
    sha256(format!("approval:{token}").as_bytes())
}

/// Compare hashes, so that the time says nothing about the text.
fn is_same(left: &str, right: &str) -> bool {
    sha256(left.as_bytes()) == sha256(right.as_bytes())
}

fn check_name(name: &str) -> Result<()> {
    let is_usable = !name.trim().is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.contains(char::is_control);
    if is_usable {
        return Ok(());
    }
    Err(refuse(
        SETTINGS_INVALID,
        format!("use 1 to {MAX_NAME_CHARS} printable characters for the username"),
    ))
}

fn read(folder: &Path) -> Login {
    let path = folder.join(FILE);
    let read = files::check_dirs(folder, 2)
        .and_then(|()| files::check_private_file(&path))
        .and_then(|()| files::read_bounded(&path, MAX_FILE_BYTES))
        .and_then(|bytes| {
            let text = String::from_utf8(bytes).map_err(io::Error::other)?;
            toml::from_str::<Account>(&text).map_err(io::Error::other)
        });
    match read {
        Ok(account) if check_name(&account.username).is_ok() => Login::Chosen(account),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Login::Factory,
        Ok(_) | Err(_) => {
            // The reason could quote the file.
            log::error!(
                "The administrator account cannot be read. Nobody can sign in until it is \
                 replaced: rusthost-engine admin set-login <username>"
            );
            Login::Unreadable
        }
    }
}

fn write(folder: &Path, account: &Account) -> io::Result<()> {
    let text = toml::to_string(account).map_err(io::Error::other)?;
    files::check_dirs(folder, 2)?;
    files::create_dir_all(folder)?;
    restrict_to_owner(folder)?;
    files::Directory::open(folder)?.write(FILE, text.as_bytes())
}

impl Access {
    /// Read the account. Blocking.
    ///
    /// # Errors
    /// Fails only if the system has no random numbers.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let folder = layout::admin(data_dir);
        Ok(Self {
            state: Mutex::new(State {
                login: read(&folder),
                generation: 0,
                sessions: HashMap::new(),
                approvals: Vec::new(),
            }),
            folder,
            passwords: Passwords::default(),
            attempts: RateLimits::default(),
            addresses: VisitorKeys::new()?,
            changes: tokio::sync::Mutex::new(()),
            listener: watch::Sender::new((ListenerStatus::Inactive, false)),
        })
    }

    pub fn set_listener(&self, status: ListenerStatus, is_https: bool) {
        self.listener.send_replace((status, is_https));
    }

    pub fn listener(&self) -> ListenerStatus {
        self.listener.borrow().0.clone()
    }

    /// Wait until the listener has started or failed, but not for long.
    pub async fn settle(&self) {
        let mut listener = self.listener.subscribe();
        let settled = listener.wait_for(|(status, _)| *status != ListenerStatus::Starting);
        drop(tokio::time::timeout(SETTLE_TIMEOUT, settled).await);
    }

    /// Only a usable account with a changed password permits a remote bind.
    /// A restored flag is not proof. Keep changes out until the bind completes.
    pub async fn remote_bind(
        &self,
    ) -> std::result::Result<tokio::sync::MutexGuard<'_, ()>, String> {
        let changes = self.changes.lock().await;
        let login = lock(&self.state).login.clone();
        let unusable = || {
            "the administrator account is unreadable or inconsistent. Run rusthost-engine admin set-login <username> on this computer".to_owned()
        };
        if matches!(login, Login::Unreadable) {
            return Err(unusable());
        }
        if login.has_factory_password() {
            return Err(
                "other computers may connect only after the password admin was replaced: run \
                 rusthost-engine admin set-login <username>, or set bind = \"127.0.0.1\" in [admin] \
                 and restart".to_owned()
            );
        }
        if self
            .is_password(&login, None, FACTORY.to_owned())
            .await
            .map_err(|_invalid| unusable())?
        {
            return Err(unusable());
        }
        // The listener retries independently of account loading. Do not
        // reopen it with stale credentials after a restore between attempts.
        let folder = self.folder.clone();
        let stored = blocking(move || Ok(read(&folder)))
            .await
            .map_err(|_invalid| unusable())?;
        if stored != login {
            return Err(unusable());
        }
        Ok(changes)
    }

    /// Somebody is signed in, so the page may be open.
    pub fn is_in_use(&self) -> bool {
        let now = now();
        let state = lock(&self.state);
        state.sessions.values().any(|session| session.is_valid(now))
    }

    pub fn view(&self) -> AdminView {
        let (listener, is_https) = self.listener.borrow().clone();
        let url = listener.bound_addr().map(|bound| {
            if is_https {
                address::https_url(bound)
            } else {
                address::http_url(bound)
            }
        });
        let (state, problem) = match listener {
            ListenerStatus::Inactive | ListenerStatus::Stopped | ListenerStatus::Draining => {
                (AdminState::Off, None)
            }
            ListenerStatus::Starting => (AdminState::Starting, None),
            ListenerStatus::Listening(_) => (AdminState::Listening, None),
            ListenerStatus::Failed(reason) => (AdminState::Failed, Some(reason)),
        };
        let now = now();
        let account = lock(&self.state);
        AdminView {
            state,
            url,
            problem,
            username: account.login.username().map(str::to_owned),
            factory_password: account.login.has_factory_password(),
            sessions: account
                .sessions
                .values()
                .filter(|session| session.is_valid(now))
                .count(),
        }
    }

    /// Count an attempt, successful or not.
    fn count_attempt(&self, peer: Option<IpAddr>) -> Result<()> {
        let key = self.addresses.key(peer);
        if self
            .attempts
            .allow(ATTEMPT, key, MAX_ATTEMPTS, ATTEMPT_WINDOW)
        {
            return Ok(());
        }
        Err(refuse(
            TOO_MANY_ATTEMPTS,
            format!(
                "too many attempts. Try again in {} minutes",
                ATTEMPT_WINDOW.as_secs() / 60
            ),
        ))
    }

    async fn is_password(
        &self,
        login: &Login,
        peer: Option<IpAddr>,
        password: String,
    ) -> Result<bool> {
        if peer.is_some_and(|peer| !is_local(peer))
            && (login.has_factory_password() || is_same(&password, FACTORY))
        {
            return Err(refuse(
                LOCAL_ONLY,
                "the default password (admin) only works locally. On the server, run \
                 rusthost-engine admin set-login <username> to change it",
            ));
        }
        match login {
            Login::Factory => Ok(is_same(&password, FACTORY)),
            Login::Chosen(account) => {
                let hash = account.password_hash.clone();
                self.passwords.verify(password, hash).await
            }
            Login::Unreadable => Err(refuse(
                code::UNAVAILABLE,
                "RustHost can’t read the administrator account. On the server, run \
                 rusthost-engine admin set-login <username>",
            )),
        }
    }

    /// Start a session for somebody who knows the account.
    ///
    /// # Errors
    /// Refuses a wrong name or password without saying which, too many attempts,
    /// and the factory password from another computer.
    pub async fn sign_in(
        &self,
        peer: IpAddr,
        username: &str,
        password: String,
    ) -> Result<SignedIn> {
        self.count_attempt(Some(peer))?;
        let (login, generation) = {
            let state = lock(&self.state);
            (state.login.clone(), state.generation)
        };
        // Always check the password, so that the time does not tell which was wrong.
        let is_right = self.is_password(&login, Some(peer), password).await?
            && login.username().is_some_and(|name| is_same(name, username));
        if !is_right {
            log::warn!("A sign-in to the administration page was refused");
            return Err(refuse(WRONG_LOGIN, "incorrect username or password"));
        }
        let mut state = lock(&self.state);
        if state.generation != generation {
            return Err(refuse(
                WRONG_LOGIN,
                "the administrator account changed. Sign in again",
            ));
        }
        let session = state.add_session()?;
        drop(state);
        self.attempts
            .forget(ATTEMPT, Some(&self.addresses.key(Some(peer))));
        Ok(session)
    }

    /// Whether `cookie` and `token` belong to one session that still counts.
    /// Only then does it count as used from now: other servers of this computer
    /// can see the cookie, and must not be able to prolong the session.
    pub fn check(&self, cookie: &str, token: Option<&str>) -> Check {
        let (key, now) = (session_key(cookie), now());
        let mut state = lock(&self.state);
        state.sessions.retain(|_, session| session.is_valid(now));
        let Some(session) = state.sessions.get_mut(&key) else {
            return Check::SignedOut;
        };
        if !token.is_some_and(|token| is_same(token, &session.form_token)) {
            return Check::WrongToken;
        }
        session.used = now;
        drop(state);
        Check::Valid
    }

    pub fn sign_out(&self, cookie: &str) {
        let key = session_key(cookie);
        let mut state = lock(&self.state);
        state.sessions.remove(&key);
        state
            .approvals
            .retain(|approval| approval.session.as_ref() != Some(&key));
    }

    /// Check the password again and allow `action` once, for a short time.
    /// `session` is the address and the cookie of whoever uses the page, or
    /// `None` for somebody at this computer. Returns the token that
    /// [`Self::redeem`] wants.
    ///
    /// # Errors
    /// Refuses a wrong password and too many attempts.
    pub async fn authorize(
        &self,
        session: Option<(IpAddr, &str)>,
        password: String,
        action: Protected,
    ) -> Result<String> {
        self.approve(session, password, Permission::Application(action))
            .await
    }

    pub(super) async fn approve(
        &self,
        session: Option<(IpAddr, &str)>,
        password: String,
        action: Permission,
    ) -> Result<String> {
        let peer = session.map(|(peer, _)| peer);
        self.count_attempt(peer)?;
        let (login, generation) = {
            let state = lock(&self.state);
            (state.login.clone(), state.generation)
        };
        if !self.is_password(&login, peer, password).await? {
            log::warn!("An action was refused because the administrator password was wrong");
            return Err(refuse(WRONG_LOGIN, "incorrect administrator password"));
        }
        let token = random_name(32).map_err(failed("The approval could not be created"))?;
        let session = session.map(|(_, cookie)| session_key(cookie));
        let mut state = lock(&self.state);
        let is_signed_in = session
            .as_ref()
            .is_none_or(|session| state.sessions.contains_key(session));
        if state.generation != generation || !is_signed_in {
            return Err(refuse(
                SIGNED_OUT,
                "the administrator account changed. Sign in again",
            ));
        }
        state.forget_old_approvals();
        if state.approvals.len() >= MAX_APPROVALS {
            state.approvals.remove(0);
        }
        state.approvals.push(Approval {
            key: approval_key(&token),
            action,
            session,
            created: Instant::now(),
        });
        drop(state);
        self.attempts
            .forget(ATTEMPT, Some(&self.addresses.key(peer)));
        Ok(token)
    }

    /// Whether an approval was given to the session with this cookie.
    pub fn is_approved_for(&self, cookie: &str, token: &str) -> bool {
        let (key, session) = (approval_key(token), session_key(cookie));
        lock(&self.state)
            .approvals
            .iter()
            .any(|approval| approval.key == key && approval.session.as_ref() == Some(&session))
    }

    /// Use an approval up.
    ///
    /// # Errors
    /// Refuses one that is old, was used, or is for something else.
    pub fn redeem(&self, token: &str, action: &Protected) -> Result<()> {
        self.consume(token, &Permission::Application(action.clone()))
    }

    /// A stopped operation can replace the deployment another tab reviewed.
    pub(crate) fn invalidate_reviews(&self) {
        let mut state = lock(&self.state);
        for session in state.sessions.values_mut() {
            session.review = None;
        }
        state
            .approvals
            .retain(|approval| !matches!(approval.action, Permission::Restore { restore: _ }));
    }

    pub(super) fn review(
        &self,
        session: &str,
        next: Option<super::backup::Review>,
    ) -> Result<Option<super::backup::Review>> {
        let mut state = lock(&self.state);
        let browser = state
            .sessions
            .get_mut(session)
            .ok_or_else(|| refuse(SIGNED_OUT, "Sign in again"))?;
        let previous = std::mem::replace(&mut browser.review, next);
        drop(state);
        Ok(previous)
    }

    pub(super) fn consume(&self, token: &str, action: &Permission) -> Result<()> {
        let key = approval_key(token);
        let mut state = lock(&self.state);
        state.forget_old_approvals();
        let place = state
            .approvals
            .iter()
            .position(|approval| approval.key == key);
        // Also a wrong use uses it up.
        let approval = place.map(|place| state.approvals.remove(place));
        drop(state);
        match approval {
            Some(approval) if approval.action == *action => Ok(()),
            _ => Err(refuse(
                code::NOT_APPROVED,
                "enter the administrator password again to confirm this action",
            )),
        }
    }

    /// Change name and password for somebody who is signed in, and end every
    /// other session.
    ///
    /// # Errors
    /// Fails without the current password.
    pub async fn change(
        &self,
        peer: IpAddr,
        current: String,
        username: String,
        password: Option<String>,
    ) -> Result<SignedIn> {
        self.count_attempt(Some(peer))?;
        let _changes = self.changes.lock().await;
        let login = lock(&self.state).login.clone();
        if !self.is_password(&login, Some(peer), current).await? {
            return Err(refuse(WRONG_LOGIN, "incorrect current password"));
        }
        let account = match (password, login) {
            (Some(password), _) => self.account(username, password).await?,
            (None, Login::Chosen(account)) => {
                check_name(&username)?;
                Account {
                    username,
                    ..account
                }
            }
            (None, _) => self.account(username, FACTORY.to_owned()).await?,
        };
        if account.factory_password && !is_local(peer) {
            return Err(refuse(
                LOCAL_ONLY,
                "the default password (admin) only works locally. Choose a different password",
            ));
        }
        self.save(account).await?;
        self.attempts
            .forget(ATTEMPT, Some(&self.addresses.key(Some(peer))));
        lock(&self.state).add_session()
    }

    /// Set name and password on behalf of whoever controls this computer's
    /// account, and end every session.
    ///
    /// # Errors
    /// Fails if they cannot be used or saved.
    pub async fn set(&self, username: String, password: String) -> Result<()> {
        let _changes = self.changes.lock().await;
        let account = self.account(username, password).await?;
        self.save(account).await?;
        self.attempts.forget(ATTEMPT, None);
        Ok(())
    }

    /// Return to the factory account and end every session.
    ///
    /// # Errors
    /// Fails if the account file cannot be deleted.
    pub async fn reset(&self) -> Result<()> {
        let _changes = self.changes.lock().await;
        let folder = self.folder.clone();
        blocking(move || {
            files::check_dirs(&folder, 2)
                .and_then(|()| files::remove(&folder.join(FILE)))
                .map_err(failed("The administrator account could not be reset"))
        })
        .await?;
        lock(&self.state).replace(Login::Factory);
        self.attempts.forget(ATTEMPT, None);
        log::info!("The sign-in of the administration page was reset");
        Ok(())
    }

    async fn account(&self, username: String, password: String) -> Result<Account> {
        check_name(&username)?;
        // A password field of a browser cannot hold a line break, so nobody could
        // sign in. A file with two lines on standard input would do that.
        if password.contains(['\n', '\r']) {
            return Err(refuse(
                SETTINGS_INVALID,
                "a password cannot contain a line break",
            ));
        }
        let factory_password = password == FACTORY;
        Ok(Account {
            username,
            password_hash: self.passwords.hash(password).await?,
            factory_password,
        })
    }

    async fn save(&self, account: Account) -> Result<()> {
        let (folder, saved) = (self.folder.clone(), account.clone());
        blocking(move || {
            write(&folder, &saved).map_err(failed("The administrator account could not be saved"))
        })
        .await?;
        lock(&self.state).replace(Login::Chosen(account));
        log::info!("The sign-in of the administration page was changed");
        Ok(())
    }
}

impl Session {
    const fn is_valid(&self, now: u64) -> bool {
        // A clock that was set back must not prolong a session.
        self.used <= now
            && now.saturating_sub(self.created) < MAX_AGE_SECS
            && now.saturating_sub(self.used) < MAX_IDLE_SECS
    }
}

impl State {
    fn replace(&mut self, login: Login) {
        self.login = login;
        self.generation = self.generation.wrapping_add(1);
        self.sessions.clear();
        self.approvals.clear();
    }

    fn forget_old_approvals(&mut self) {
        self.approvals
            .retain(|approval| approval.created.elapsed() < APPROVAL_AGE);
    }

    fn add_session(&mut self) -> Result<SignedIn> {
        let random = || random_name(32).map_err(failed("A session could not be created"));
        let (cookie, form_token, now) = (random()?, random()?, now());
        self.sessions.retain(|_, session| session.is_valid(now));
        if self.sessions.len() >= MAX_SESSIONS
            && let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, session)| session.used)
                .map(|(key, _)| key.clone())
        {
            self.sessions.remove(&oldest);
        }
        self.sessions.insert(
            session_key(&cookie),
            Session {
                form_token: form_token.clone(),
                review: None,
                created: now,
                used: now,
            },
        );
        Ok(SignedIn { cookie, form_token })
    }
}

#[cfg(test)]
#[path = "../tests/unit/admin/access.rs"]
mod tests;
