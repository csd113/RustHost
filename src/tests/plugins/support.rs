//! Packages, folders and processes for the plugin tests.

use std::{
    collections::BTreeSet,
    error::Error,
    fmt::Write as _,
    fs,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use rusthost::management::{
    CommitRequest, InstallResult, Plan, PrepareRequest, Request, Response, Wanted, client::Client,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PROGRAM: &str = env!("CARGO_BIN_EXE_rusthost-engine");
/// Generous, because hosted runners can be slow.
pub const PATIENCE: Duration = Duration::from_secs(60);
pub const RETRY: Duration = Duration::from_millis(50);

const AMOUNT: &str = include_str!("../../../tests/fixtures/thing/schemas/amount.json");
const ANSWER: &str = include_str!("../../../tests/fixtures/thing/schemas/answer.json");
const STATUS: &str = r#"{"type":"object","additionalProperties":false,
"properties":{"page":{"type":"string"},"threads":{"type":"integer"}}}"#;
/// `LIMIT` is replaced.
const SETTINGS: &str = r#"{"type":"object","additionalProperties":false,
"properties":{"greeting":{"type":"string","minLength":1,"maxLength":LIMIT,"default":"hello","title":"Greeting"},
"pace":{"type":"integer","default":1,"title":"Pace","x-apply":"restart"}}}"#;

/// Reads fields of a JSON answer. A missing field reads as empty.
pub trait Field {
    fn text(&self, pointer: &str) -> String;
    fn list(&self, pointer: &str) -> Vec<Value>;

    /// The entry of a list whose field has a value.
    fn item(&self, pointer: &str, field: &str, value: &str) -> Value {
        let mut list = self.list(pointer).into_iter();
        list.find(|item| item.text(&format!("/{field}")) == value)
            .unwrap_or_default()
    }
}

impl Field for Value {
    fn text(&self, pointer: &str) -> String {
        match self.pointer(pointer) {
            None | Some(Self::Null) => String::new(),
            Some(Self::String(text)) => text.clone(),
            Some(other) => other.to_string(),
        }
    }

    fn list(&self, pointer: &str) -> Vec<Value> {
        let list = self.pointer(pointer).and_then(Self::as_array);
        list.cloned().unwrap_or_default()
    }
}

/// The manifest of a test plugin. Operations get their kind from their name.
pub struct Package {
    id: String,
    manifest: String,
    process: String,
    protocol: u32,
    longest_greeting: usize,
}

impl Package {
    pub fn new(id: &str, version: &str, operations: &[&str]) -> Self {
        let mut manifest = String::new();
        for name in operations {
            let (kind, result) = match *name {
                "create" | "preview" | "restore" | "recover" if id == "rusthost-backup" => (
                    "job",
                    "params = \"schemas/amount.json\"\nresult = \"schemas/recovery.json\"",
                ),
                "watch" | "linger" | "quit" => ("service", "status = \"schemas/status.json\""),
                "work" => (
                    "job",
                    "params = \"schemas/amount.json\"\nresult = \"schemas/amount.json\"",
                ),
                "copy" | "convert" | "revise" | "break" => (
                    "job",
                    "params = \"schemas/amount.json\"\nresult = \"schemas/amount.json\"\n\
                     inputs = [{ slot = \"source\", media = [\"text/plain\"] }]\n\
                     outputs = [{ slot = \"copy\", media = [\"text/plain\"] }]",
                ),
                _ => (
                    "request",
                    "params = \"schemas/amount.json\"\nresult = \"schemas/answer.json\"",
                ),
            };
            let callers = if kind == "service" {
                "[\"operator\"]"
            } else {
                "[\"operator\", \"plugin\", \"app\"]"
            };
            let _ = write!(
                manifest,
                "[[operations]]\nid = \"{id}.{name}\"\nsummary = \"Test {name}\"\n\
                 permission = \"Test {name}\"\nsince = \"0.1.0\"\nkind = \"{kind}\"\n\
                 callers = {callers}\n{result}\n"
            );
        }
        Self {
            id: id.to_owned(),
            process: "executable = \"bin/test-plugin\"\n".to_owned(),
            protocol: 1,
            longest_greeting: 100,
            manifest: format!("version = \"{version}\"\n\u{0}{manifest}"),
        }
    }

    pub fn needs(mut self, id: &str, operations: &[&str]) -> Self {
        let operations: Vec<String> = operations
            .iter()
            .map(|name| format!("\"{id}.{name}\""))
            .collect();
        let _ = write!(
            self.manifest,
            "[[plugins]]\nid = \"{id}\"\nversion = \"^0.1\"\noperations = [{}]\n\
             required = true\nreason = \"Tests calls between plugins\"\n",
            operations.join(", ")
        );
        self
    }

    pub fn optional(mut self) -> Self {
        self.manifest = self.manifest.replace("required = true", "required = false");
        self
    }

    /// Runs all the time and reads the public site.
    pub fn persistent(mut self) -> Self {
        self.process.push_str("lifecycle = \"persistent\"\n");
        self.manifest.push_str(
            "[[host]]\ncapability = \"site-ingress\"\nrequired = true\nreason = \"Read the site\"\n",
        );
        self
    }

    /// Accepts fewer values of its setting.
    pub const fn longest_greeting(mut self, length: usize) -> Self {
        self.longest_greeting = length;
        self
    }

    /// Speaks another version of the plugin protocol only.
    pub const fn protocol(mut self, protocol: u32) -> Self {
        self.protocol = protocol;
        self
    }

    fn manifest(&self) -> String {
        let (version, rest) = self.manifest.split_once('\u{0}').unwrap_or_default();
        format!(
            "format = 1\nid = \"{0}\"\nname = \"{0}\"\n{version}description = \"A test plugin\"\n\
             license = \"MIT\"\nsettings = \"schemas/settings.json\"\n\
             [compatibility]\nprotocol = [{2}]\n[process]\n{1}{rest}",
            self.id, self.process, self.protocol
        )
    }
}

/// The Rust target of this test, which is also that of its programs.
pub fn target() -> String {
    let system = match std::env::consts::OS {
        "macos" => "apple-darwin",
        "windows" if cfg!(target_env = "gnu") => "pc-windows-gnu",
        "windows" => "pc-windows-msvc",
        _ if cfg!(target_env = "musl") => "unknown-linux-musl",
        _ => "unknown-linux-gnu",
    };
    format!("{}-{system}", std::env::consts::ARCH)
}

/// Another program that Cargo builds before it runs the tests.
fn built(name: &str) -> TestResult<String> {
    let folder = Path::new(PROGRAM).parent().ok_or("no target folder")?;
    let program = folder.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    if program.is_file() {
        return Ok(program.display().to_string());
    }
    Err(
        "run the tests of the whole workspace with --all-features, which builds \
         rusthost-pack and the fixture"
            .into(),
    )
}

/// A WebAssembly component that was built as `CONTRIBUTING.md` says.
pub fn test_app(name: &str) -> TestResult<PathBuf> {
    let target = Path::new(PROGRAM).parent().and_then(Path::parent);
    let module = target
        .ok_or("no target folder")?
        .join("apps/wasm32-wasip2/release")
        .join(format!("{name}.wasm"));
    if module.is_file() {
        return Ok(module);
    }
    Err(format!("build it first: {}", module.display()).into())
}

pub fn copy_folder(from: &Path, to: &Path) -> TestResult {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let from = entry?.path();
        let to = to.join(from.file_name().ok_or("no name")?);
        if from.is_dir() {
            copy_folder(&from, &to)?;
        } else {
            fs::copy(from, to)?;
        }
    }
    Ok(())
}

/// Run the tool for plugin authors, and return what it prints.
fn pack(arguments: &[&str]) -> TestResult<String> {
    let output = Command::new(built("rusthost-pack")?)
        .args(arguments)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(String::from_utf8(output.stdout)?);
    }
    Err(describe(arguments, &output).into())
}

/// A throwaway publisher key.
pub struct Key {
    path: String,
    pub public: String,
}

/// Sign a package as `key`.
pub fn sign(package: &str, key: &Key) -> TestResult {
    pack(&["sign", package, "--key", &key.path]).map(drop)
}

/// A folder for one test, with a data directory in `data`.
pub struct Scratch {
    folder: PathBuf,
    port: u16,
    admin_port: u16,
    /// Extra certificate authority for downloads.
    authority: Option<PathBuf>,
}

impl Scratch {
    /// `settings` is added to a `settings.toml` with free ports.
    pub fn new(settings: &str) -> TestResult<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("rusthost-plugins-{}-{number}", std::process::id());
        let port = free_port()?;
        let admin_port = free_port()?;
        let folder = std::env::temp_dir().join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new().mode(0o700).create(&folder)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&folder)?;
        let scratch = Self {
            folder,
            port,
            admin_port,
            authority: None,
        };
        let settings = format!(
            "[server]\nport = {}\n[admin]\nport = {}\n[site]\n[logging]\n[console]\n[identity]\n\
             {settings}",
            scratch.port, scratch.admin_port
        );
        scratch.write("data/settings.toml", &settings)?;
        scratch.write("data/site/index.html", "a page")?;
        Ok(scratch)
    }

    pub fn trusting(mut self, host: &CatalogueHost) -> Self {
        self.authority = Some(host.certificate.clone());
        self
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    pub const fn admin_port(&self) -> u16 {
        self.admin_port
    }

    pub fn path(&self, name: &str) -> String {
        self.folder.join(name).display().to_string()
    }

    pub fn write(&self, name: &str, content: &str) -> TestResult<String> {
        let path = self.folder.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content)?;
        Ok(path.display().to_string())
    }

    pub fn read(&self, name: &str) -> TestResult<String> {
        Ok(fs::read_to_string(self.folder.join(name))?)
    }

    pub fn build(&self, package: &Package) -> TestResult<String> {
        self.build_for(package, &target())
    }

    pub fn build_for(&self, package: &Package, target: &str) -> TestResult<String> {
        let manifest = self.write("source/plugin.toml", &package.manifest())?;
        if package.id == "rusthost-backup" {
            self.write(
                "source/schemas/recovery.json",
                r#"{"type":"object","additionalProperties":false,"properties":{
                "outcome":{"type":"string"},"kind":{"type":"string"},
                "replaces":{"type":"array","items":{"type":"string"},"maxItems":1},
                "app":{"type":"object","additionalProperties":false,"properties":{
                  "id":{"type":"string"},"version":{"type":"string"},
                  "plugins":{"type":"array","items":{"type":"string"},"maxItems":1}
                }}
            }}"#,
            )?;
        }
        let settings = SETTINGS.replace("LIMIT", &package.longest_greeting.to_string());
        for (name, content) in [
            ("amount.json", AMOUNT),
            ("answer.json", ANSWER),
            ("status.json", STATUS),
            ("settings.json", &settings),
        ] {
            self.write(&format!("source/schemas/{name}"), content)?;
        }
        self.write("source/README.md", "A test plugin")?;
        self.write("source/LICENSE", "MIT")?;
        self.build_manifest(&manifest, target)
    }

    /// The Notes walkthrough and its integration test use the same fixture.
    pub fn build_manifest(&self, manifest: &str, target: &str) -> TestResult<String> {
        let binary = built("examples/test-plugin")?;
        let out = self.path("packages");
        let built = pack(&[
            "plugin",
            "--manifest",
            manifest,
            "--binary",
            &binary,
            "--target",
            target,
            "--out",
            &out,
        ])?;
        let path = built
            .strip_prefix("Built ")
            .and_then(|text| text.split_once(" (unsigned)"));
        Ok(path.ok_or("no package was named")?.0.to_owned())
    }

    /// A throwaway signing key.
    pub fn key(&self, name: &str) -> TestResult<Key> {
        let pair =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)?;
        let path = self.write(name, &pair.sk.to_box(None)?.into_string())?;
        Ok(Key {
            path,
            public: pair.pk.to_base64(),
        })
    }

    pub fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(PROGRAM);
        // Management commands take the option after their own words. The path is
        // relative because plugins, which run in another folder, must work then
        // too.
        command
            .current_dir(&self.folder)
            .args(arguments)
            .args(["--data-dir", "data"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(authority) = &self.authority {
            command.env("SSL_CERT_FILE", authority);
        }
        command
    }

    pub fn spawn(&self, arguments: &[&str]) -> TestResult<Child> {
        Ok(self.command(arguments).spawn()?)
    }

    fn run(&self, arguments: &[&str]) -> TestResult<Output> {
        Ok(self.command(arguments).output()?)
    }

    /// Run a command that must succeed.
    pub fn ok(&self, arguments: &[&str]) -> TestResult<String> {
        let output = self.run(arguments)?;
        if output.status.success() {
            return Ok(String::from_utf8(output.stdout)?);
        }
        Err(describe(arguments, &output).into())
    }

    /// Run a command that must be refused for `reason`, and return what it
    /// printed. Commands repeat some of their arguments, so a reason that is in
    /// an argument would prove nothing. Status 1 is a refusal: 2 is a command
    /// that was not understood, and a crash has yet another one.
    pub fn refused(&self, arguments: &[&str], reason: &str) -> TestResult<String> {
        if arguments.iter().any(|argument| argument.contains(reason)) {
            return Err(format!("'{reason}' is part of the command {arguments:?}").into());
        }
        let output = self.run(arguments)?;
        let printed = printed(&output);
        if output.status.code() == Some(1) && printed.contains(reason) {
            return Ok(printed);
        }
        Err(format!("expected '{reason}': {}", describe(arguments, &output)).into())
    }

    pub fn json(&self, arguments: &[&str]) -> TestResult<Value> {
        let text = self.ok(&[arguments, &["--json"]].concat())?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Repeat a query until its answer is the expected one.
    pub fn wait_for(
        &self,
        arguments: &[&str],
        expected: impl Fn(&Value) -> bool,
    ) -> TestResult<Value> {
        let start = Instant::now();
        loop {
            let answer = self.json(arguments)?;
            if expected(&answer) {
                return Ok(answer);
            }
            if start.elapsed() > PATIENCE {
                return Err(format!("{arguments:?} still answers {answer:#}").into());
            }
            std::thread::sleep(RETRY);
        }
    }

    /// Repeat a command until its text has the expected content.
    pub fn wait_for_text(&self, arguments: &[&str], expected: &str) -> TestResult<String> {
        let start = Instant::now();
        loop {
            let text = self.ok(arguments)?;
            if text.contains(expected) {
                return Ok(text);
            }
            if start.elapsed() > PATIENCE {
                return Err(format!("{arguments:?} still prints {text}").into());
            }
            std::thread::sleep(RETRY);
        }
    }

    pub fn is_answering(&self, instance: &Instance) -> bool {
        instance.port == self.port && instance.get("/ready").is_ok()
    }
}

/// Killing an instance can leave read-only launch directories. Only make
/// directories in this test's exclusive scratch writable, never link targets.
#[cfg(unix)]
fn unlock_images(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut paths = vec![folder.to_owned()];
    while let Some(path) = paths.pop() {
        let dir = fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)?;
        if dir.metadata()?.permissions().readonly() {
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                paths.push(entry.path());
            }
        }
    }
    Ok(())
}

impl Drop for Scratch {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Err(error) = unlock_images(&self.folder) {
            eprintln!("Could not unlock test directories: {error}");
        }
        if let Err(error) = fs::remove_dir_all(&self.folder) {
            eprintln!("Could not clean up test directories: {error}");
        }
    }
}

/// Answers management requests like the console does, in this process.
pub struct Operator<'a> {
    runtime: tokio::runtime::Runtime,
    client: Option<Client>,
    scratch: &'a Scratch,
}

impl<'a> Operator<'a> {
    pub fn new(scratch: &'a Scratch) -> TestResult<Self> {
        let runtime = tokio::runtime::Runtime::new()?;
        let data = scratch.folder.join("data");
        let settings = data.join("settings.toml");
        let client = Client::connect(&data, &settings);
        let client = Some(runtime.block_on(client).map_err(|error| error.message)?);
        Ok(Self {
            runtime,
            client,
            scratch,
        })
    }

    /// Whether requests go to a live instance rather than an offline manager.
    pub fn is_remote(&self) -> bool {
        self.client.as_ref().is_some_and(Client::is_remote)
    }

    pub fn ask(&self, request: Request) -> TestResult<Response> {
        let client = self.client.as_ref().ok_or("the client was closed")?;
        let answer = client.request(request, Arc::new(|_, _| {}), CancellationToken::new());
        Ok(self
            .runtime
            .block_on(answer)
            .map_err(|error| error.message)?)
    }

    /// The plan for a file, which waits for its confirmation.
    pub fn prepare(&self, file: &str, key: &Key) -> TestResult<Plan> {
        let wanted = vec![Wanted::File(self.scratch.folder.join(file))];
        let request = PrepareRequest {
            wanted,
            with: BTreeSet::new(),
            refresh: false,
            trust_key: Some(key.public.parse()?),
        };
        match self.ask(Request::Prepare(request))? {
            Response::Plan(plan) => Ok(plan),
            _ => Err("no plan was made".into()),
        }
    }

    /// The name of the plan for an application package.
    pub fn prepare_app(&self, file: &str, kind: &str) -> TestResult<String> {
        let request = serde_json::json!({ "file": file, "kind": kind });
        match self.ask(Request::PrepareApp(serde_json::from_value(request)?))? {
            Response::AppPlan(plan) => Ok(plan.plan),
            _ => Err("no plan was made".into()),
        }
    }

    /// Accept everything that a plan asks for.
    pub fn commit(&self, plan: &Plan) -> TestResult<Vec<InstallResult>> {
        let request = CommitRequest {
            plan: plan.id.clone(),
            enable: true,
            without: BTreeSet::new(),
            accept: plan.consents(),
        };
        match self.ask(Request::Commit(request))? {
            Response::Installed(results) => Ok(results),
            _ => Err("nothing was installed".into()),
        }
    }

    /// Answer no to a plan.
    pub fn cancel(&self, plan: &Plan) -> TestResult {
        let plan = plan.id.clone();
        self.ask(Request::Discard { plan })?;
        Ok(())
    }

    /// Remove a plugin and keep its data.
    pub fn remove(&self, id: &str) -> TestResult {
        let id = id.parse()?;
        self.ask(Request::Remove {
            id,
            confirmed: true,
        })?;
        Ok(())
    }
}

impl Drop for Operator<'_> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            self.runtime.block_on(client.close());
        }
    }
}

pub fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// For the message of a failed test only: it repeats the command.
fn describe(arguments: &[&str], output: &Output) -> String {
    let printed = printed(output);
    format!("{arguments:?} ended with {}\n{printed}", output.status)
}

/// What is in a folder, sorted. A missing folder is empty.
pub fn names(folder: &str) -> TestResult<Vec<String>> {
    let mut names = Vec::new();
    if Path::new(folder).exists() {
        for entry in fs::read_dir(folder)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn free_port() -> TestResult<u16> {
    // The OS can offer a previous test's port while that test has stopped
    // its instance for a restart. Keep allocations unique for this suite.
    static USED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    for _ in 0..128 {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        if USED
            .lock()
            .map_err(|error| format!("test port allocation: {error}"))?
            .insert(port)
        {
            return Ok(port);
        }
    }
    Err("could not allocate an unused test port".into())
}

/// A running `RustHost`, stopped at the end.
pub struct Instance {
    pub process: Child,
    port: u16,
}

impl Instance {
    pub fn start(scratch: &Scratch) -> TestResult<Self> {
        let mut command = scratch.command(&["--headless"]);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        Self::start_by(command, scratch)
    }

    /// Start it with a command that serves the site of `scratch`.
    pub fn start_by(mut command: Command, scratch: &Scratch) -> TestResult<Self> {
        let mut instance = Self {
            process: command.spawn()?,
            port: scratch.port,
        };
        let start = Instant::now();
        loop {
            if let Some(status) = instance.process.try_wait()? {
                return Err(format!("RustHost ended with {status}").into());
            }
            if instance.get("/ready").is_ok() {
                if let Some(status) = instance.process.try_wait()? {
                    return Err(format!("RustHost ended with {status}").into());
                }
                return Ok(instance);
            }
            if start.elapsed() > PATIENCE {
                return Err("RustHost did not become ready".into());
            }
            std::thread::sleep(RETRY);
        }
    }

    /// The body of a successful answer.
    pub fn get(&self, path: &str) -> TestResult<String> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        let (head, body) = answer.split_once("\r\n\r\n").ok_or("no answer")?;
        if head.starts_with("HTTP/1.1 200 ") {
            return Ok(body.to_owned());
        }
        Err(head.to_owned().into())
    }

    /// The body of an answer whose visitor reads a little, does nothing for
    /// `pause`, and then reads the rest.
    pub fn get_slowly(&self, path: &str, pause: Duration) -> TestResult<Vec<u8>> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )?;
        let mut answer = vec![0; 64 * 1024];
        stream.read_exact(&mut answer)?;
        std::thread::sleep(pause);
        stream.read_to_end(&mut answer)?;
        let head = answer.windows(4).position(|bytes| bytes == b"\r\n\r\n");
        let start = head.ok_or("no answer")?.saturating_add(4);
        Ok(answer.split_off(start))
    }

    /// End the process without a chance to clean up.
    pub fn stop(&mut self) -> TestResult {
        self.process.kill()?;
        self.process.wait()?;
        Ok(())
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // It may have been stopped before.
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A catalogue on another `RustHost`, over HTTPS with its own certificate.
pub struct CatalogueHost {
    // Stopped before its folder is removed.
    _instance: Instance,
    scratch: Scratch,
    port: u16,
    certificate: PathBuf,
}

pub fn catalogue_host() -> TestResult<CatalogueHost> {
    let port = free_port()?;
    let scratch = Scratch::new(&format!(
        "[tls]
enabled = true
port = {port}
"
    ))?;
    let instance = Instance::start(&scratch)?;
    let folder = scratch.folder.join("data/runtime/tls");
    let certificate = find_certificate(&folder)?.ok_or("no certificate was made")?;
    scratch.write(
        "data/site/catalogue.toml",
        &format!(
            "url = \"https://localhost:{port}/<file>\"\n[publisher]\nname = \"Test publisher\"\n"
        ),
    )?;
    Ok(CatalogueHost {
        _instance: instance,
        scratch,
        port,
        certificate,
    })
}

fn find_certificate(folder: &Path) -> TestResult<Option<PathBuf>> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            if let Some(found) = find_certificate(&path)? {
                return Ok(Some(found));
            }
        } else if fs::read_to_string(&path)?.contains("BEGIN CERTIFICATE") {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

impl CatalogueHost {
    pub const fn server(&self) -> &Scratch {
        &self.scratch
    }

    /// Sign the fixture catalogue with deliberately different release claims.
    pub fn advertise(&self, version: &str, protocol: &[u32], key: &Key) -> TestResult {
        let path = self.scratch.path("data/site/catalogue.json");
        let mut catalogue: rusthost_package::catalogue::Catalogue =
            serde_json::from_slice(&fs::read(&path)?)?;
        let release = catalogue
            .plugins
            .iter_mut()
            .flat_map(|p| &mut p.releases)
            .find(|release| release.version.to_string() == version)
            .ok_or("no fixture release")?;
        release.protocol = protocol.to_vec();
        for artifact in &mut release.artifacts {
            artifact.target = target();
        }
        let bytes = serde_json::to_vec(&catalogue)?;
        let secret = minisign::SecretKeyBox::from_string(&fs::read_to_string(&key.path)?)?
            .into_unencrypted_secret_key()?;
        let signature = minisign::sign(None, &secret, bytes.as_slice(), None, None)?;
        fs::write(&path, bytes)?;
        fs::write(format!("{path}.minisig"), signature.into_string())?;
        Ok(())
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}/catalogue.json", self.port)
    }

    /// Sign a package, add it to the site and publish a new catalogue. Returns
    /// the path of the published file.
    pub fn publish(&self, package: &str, serial: u64, key: &Key) -> TestResult<String> {
        let name = Path::new(package).file_name().ok_or("no file name")?;
        let published = self.scratch.folder.join("data/site").join(name);
        fs::copy(package, &published)?;
        let published = published.display().to_string();
        sign(&published, key)?;
        self.publish_again(serial, key)?;
        Ok(published)
    }

    pub fn publish_again(&self, serial: u64, key: &Key) -> TestResult {
        let site = self.scratch.folder.join("data/site");
        let (site, serial) = (site.display().to_string(), serial.to_string());
        pack(&["catalogue", &site, "--serial", &serial, "--key", &key.path]).map(drop)
    }
}
