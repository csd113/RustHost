//! Which applications are accepted, packed or not, and which route answers a
//! request.

use std::{
    error::Error,
    fmt::Write as _,
    fs,
    io::{Cursor, Write as _},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

use rusthost_package::{
    app::{AppFolder, AppPackage, Edits, build_app, build_app_checked, edits},
    container::{
        ContainerLimits, Work,
        sums::{Sums, sha256},
    },
    manifest::{
        app::AppManifest,
        routes::{RouteMatch, find_route, path_segments},
    },
    pack::{SigningKey, sign_package},
    problem::Problems,
};
use zip::{ZipWriter, write::SimpleFileOptions};

type TestResult = Result<(), Box<dyn Error>>;

const HEAD: &str = "format = 1\nid = \"notes\"\nname = \"Notes\"\nversion = \"1.0.0\"\n";
const RUNTIME: &str = "[runtime]\ntype = \"wasm\"\napi = \"1.0\"\nmodule = \"handlers/app.wasm\"\n";

fn codes(problems: &Problems) -> Vec<&str> {
    problems
        .iter()
        .map(|problem| problem.code.as_ref())
        .collect()
}

fn problems_of(rest: &str) -> Vec<String> {
    AppManifest::parse(&format!("{HEAD}{rest}"))
        .err()
        .map_or_default(|problems| codes(&problems).into_iter().map(str::to_owned).collect())
}

/// Detects a manifest rule that silently stops applying: the author would then
/// learn of the mistake from visitors.
#[test]
fn manifests_are_judged_key_by_key() -> TestResult {
    let app = AppManifest::parse(&format!(
        "{HEAD}{RUNTIME}[[routes]]\nname = \"a\"\npath = \"/a\"\nmethods = [\"GET\"]\n\
         [database]\nprovider = \"sqlite\"\nschema = 0\n[[tasks]]\nname = \"t\"\nevery = \"1 h\"\n"
    ))?;
    assert_eq!(app.capabilities.len(), 2, "both are implied");
    assert_eq!(app.task("t").and_then(|task| task.every), Some(3_600_000));

    let route =
        |path: &str| format!("[[routes]]\nname = \"b\"\npath = \"{path}\"\nmethods = [\"GET\"]\n");
    for (rest, code) in [
        ("colour = 1\n".to_owned(), "manifest-unknown-key"),
        (route("/a"), "runtime-missing"),
        (format!("{RUNTIME}{}", route("/health")), "manifest-value"),
        (format!("{RUNTIME}{}", route("/a/../b")), "manifest-value"),
        (format!("{RUNTIME}{}", route("/{a...}/b")), "manifest-value"),
        (
            format!(
                "{RUNTIME}{}[[routes]]\nname = \"c\"\npath = \"/x/{{two}}\"\nmethods = [\"GET\", \"POST\"]\n",
                route("/x/{one}")
            ),
            "route-ambiguous",
        ),
        (RUNTIME.replace("1.0", "1.1"), "api-unsupported"),
        (
            "[runtime]\ntype = \"javascript\"\n".to_owned(),
            "runtime-unavailable",
        ),
        (
            "[[capabilities]]\nname = \"outbound-http\"\nrequired = true\nreason = \"x\"\n"
                .to_owned(),
            "capability-unavailable",
        ),
    ] {
        let found = problems_of(&rest);
        assert!(found.iter().any(|found| found == code), "{rest}: {found:?}");
    }
    Ok(())
}

/// Detects a request that reaches a less specific handler than the manifest
/// promises, or a parameter that is split by an encoded slash.
#[test]
fn the_most_specific_route_answers() -> TestResult {
    let mut text = format!("{HEAD}{RUNTIME}");
    for (name, path, methods) in [
        ("rest", "/api/{path...}", "\"GET\""),
        ("job", "/api/jobs/{id}", "\"GET\", \"DELETE\""),
        ("latest", "/api/jobs/latest", "\"GET\""),
    ] {
        write!(
            text,
            "[[routes]]\nname = \"{name}\"\npath = \"{path}\"\nmethods = [{methods}]\n"
        )?;
    }
    let app = AppManifest::parse(&text)?;
    let answer = |method: &str, path: &str| match path_segments(path)
        .map(|segments| find_route(&app.routes, method, &segments))
    {
        Some(RouteMatch::Found { route, params }) => {
            let values: Vec<String> = params.into_iter().map(|(_, value)| value).collect();
            format!("{} {}", route.name, values.join("|"))
        }
        Some(RouteMatch::OtherMethods(methods)) => format!("only {}", methods.join(",")),
        Some(RouteMatch::None) => "none".to_owned(),
        None => "refused".to_owned(),
    };
    assert_eq!(answer("GET", "/api/jobs/latest"), "latest ");
    assert_eq!(answer("HEAD", "/api/jobs/7"), "job 7");
    assert_eq!(answer("DELETE", "/api/jobs/latest"), "job latest");
    assert_eq!(answer("GET", "/api/jobs/a%2Fb"), "job a/b");
    assert_eq!(answer("GET", "/api/jobs/7/log"), "rest jobs/7/log");
    assert_eq!(answer("POST", "/api/jobs/7"), "only DELETE,GET");
    assert_eq!(answer("GET", "/api"), "none");
    assert_eq!(answer("GET", "/api/%2e%2e"), "refused");
    assert_eq!(answer("GET", "/api/%ff"), "refused");
    Ok(())
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "application-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) -> std::io::Result<()> {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)
    }

    fn problems(&self) -> Vec<String> {
        match AppFolder::open(&self.0, &ContainerLimits::APP) {
            Err(rusthost_package::Error::Invalid(found)) => {
                codes(&found).into_iter().map(str::to_owned).collect()
            }
            Err(error) => vec![error.to_string()],
            Ok(_) => Vec::new(),
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

/// Detects a folder that is activated although a part of it is missing, out of
/// order or in a place that nobody declared private or public.
#[test]
fn an_unpacked_folder_is_checked_as_a_whole() -> TestResult {
    let folder = Folder::new()?;
    folder.write(
        "app.toml",
        format!("{HEAD}{RUNTIME}[database]\nprovider = \"sqlite\"\nschema = 2\n"),
    )?;
    folder.write("public/index.html", "hello")?;
    folder.write("handlers/app.wasm", "module")?;
    folder.write("migrations/0001_init.sql", "CREATE TABLE a (b);")?;
    folder.write("migrations/0002_more.sql", "CREATE TABLE c (d);")?;
    folder.write("assets/private.txt", "secret")?;
    folder.write(".DS_Store", "clutter")?;
    assert_eq!(folder.problems(), Vec::<String>::new());
    let app = AppFolder::open(&folder.0, &ContainerLimits::APP)?;
    assert_eq!(app.read_asset("private.txt", 64)?, Some(b"secret".to_vec()));
    assert_eq!(app.read_asset("../app.toml", 64)?, None);
    #[cfg(unix)]
    {
        let assets = folder.0.join("assets");
        let saved = folder.0.join("original");
        fs::rename(&assets, &saved)?;
        std::os::unix::fs::symlink(&saved, &assets)?;
        assert!(app.read_asset("private.txt", 64).is_err());
        fs::remove_file(&assets)?;
        fs::rename(saved, assets)?;
    }

    folder.write("notes.txt", "x")?;
    assert_eq!(folder.problems(), ["content-unexpected"]);
    fs::remove_file(folder.0.join("notes.txt"))?;

    fs::rename(
        folder.0.join("migrations/0002_more.sql"),
        folder.0.join("migrations/0003_more.sql"),
    )?;
    assert_eq!(folder.problems(), ["migration-order"]);
    fs::remove_file(folder.0.join("migrations/0003_more.sql"))?;
    assert_eq!(folder.problems(), ["migration-schema"]);
    folder.write("migrations/0002_more.sql", "SELECT 1;")?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", folder.0.join("public/hosts"))?;
        assert_eq!(folder.problems(), ["archive-entry"]);
        fs::remove_file(folder.0.join("public/hosts"))?;
    }
    fs::remove_file(folder.0.join("handlers/app.wasm"))?;
    assert_eq!(folder.problems(), ["file-missing"]);
    Ok(())
}

fn open(path: &Path) -> Result<AppPackage, rusthost_package::Error> {
    AppPackage::open(path, &ContainerLimits::APP, &mut Work::unwatched())
}

/// A small application in `app/`.
fn small_app() -> Result<Folder, Box<dyn Error>> {
    let folder = Folder::new()?;
    folder.write(
        "app/app.toml",
        format!("{HEAD}{RUNTIME}[database]\nprovider = \"sqlite\"\nschema = 1\n"),
    )?;
    folder.write("app/public/index.html", "hello ".repeat(500))?;
    folder.write("app/public/.well-known/security.txt", "Contact: nobody")?;
    folder.write("app/handlers/app.wasm", "module")?;
    folder.write("app/migrations/0001_init.sql", "CREATE TABLE a (b);\n")?;
    folder.write("app/assets/empty", "")?;
    Ok(folder)
}

/// Detects a package that depends on when, where or from which leftovers it was
/// built, one that is not what its folder was, and work that cannot be ended.
#[test]
fn a_package_is_built_from_the_application_alone() -> TestResult {
    let folder = small_app()?;
    let source = folder.0.join("app");
    let build = |out: &str, work: &mut Work<'_>| {
        build_app(&source, &folder.0.join(out), &ContainerLimits::APP, work)
    };
    assert!(build("app/dist/out", &mut Work::unwatched()).is_err());
    assert!(!source.join("dist").try_exists()?);
    let mut last = (0, 0);
    let first = build(
        "one",
        &mut Work::new(|done, total| {
            assert!(done >= last.0 && done <= total, "{done} of {total}");
            last = (done, total);
            true
        }),
    )?;
    assert_eq!(last.0, last.1, "the progress ends at its end");
    assert!(first.path.ends_with("notes-1.0.0.rha"));
    // The same on every platform and with every later version of the builder.
    assert_eq!(
        first.package.digest(),
        "602762f47099dc3328e9566c282bd09ea0d4230180171a0e444f944a8f6bf902"
    );
    folder.write("app/.DS_Store", "clutter")?;
    folder.write("app/package.sums", "of an earlier package")?;
    folder.write("app/package.sums.minisig", "of an earlier package")?;
    let neighbour = folder
        .0
        .join("two")
        .join(format!(".notes-1.0.0.{}.tmp", std::process::id()));
    fs::create_dir_all(folder.0.join("two"))?;
    fs::write(&neighbour, b"existing neighbour")?;
    let second = build("two", &mut Work::unwatched())?;
    assert_eq!(fs::read(&neighbour)?, b"existing neighbour");
    assert_eq!(fs::read(&first.path)?, fs::read(&second.path)?);

    let unpacked = folder.0.join("unpacked");
    first.package.unpack(&unpacked, &mut Work::unwatched())?;
    let app = AppFolder::open(&unpacked, &ContainerLimits::APP)?;
    assert_eq!(app.module.as_deref(), Some(b"module".as_slice()));
    let digest = first.package.digest();
    assert_eq!(edits(&unpacked, &digest)?, Edits::default());
    folder.write("unpacked/public/index.html", "edited")?;
    folder.write("unpacked/assets/new", "added")?;
    fs::remove_file(unpacked.join("handlers/app.wasm"))?;
    let found = edits(&unpacked, &digest)?;
    assert_eq!(found.changed.len(), 2);
    assert_eq!(found.private().count(), 2, "{found:?}");
    folder.write("unpacked/package.sums", "")?;
    assert!(edits(&unpacked, &digest)?.is_unknown);

    assert!(build("three", &mut Work::new(|_, _| false)).is_err());
    assert_eq!(fs::read_dir(folder.0.join("three"))?.count(), 0);
    // It would be part of the next package.
    assert!(build("app/public", &mut Work::unwatched()).is_err());
    for (name, content) in [
        ("app/secrets.toml", b"key = 1".as_slice()),
        ("app/database.sqlite", b"SQLite format 3"),
        ("app/assets/tool", b"\x7fELF\x01\x01\x01"),
    ] {
        folder.write(name, content)?;
        assert!(build("four", &mut Work::unwatched()).is_err(), "{name}");
        fs::remove_file(folder.0.join(name))?;
    }
    Ok(())
}

/// Detects a signature that changes what a package is, or that is accepted from
/// somebody else.
#[test]
fn a_signature_names_one_publisher() -> TestResult {
    let folder = small_app()?;
    let built = build_app(
        &folder.0.join("app"),
        &folder.0,
        &ContainerLimits::APP,
        &mut Work::unwatched(),
    )?;
    let key = |name: &str| -> Result<SigningKey, Box<dyn Error>> {
        let pair =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)?;
        folder.write(name, pair.sk.to_box(None)?.into_string())?;
        Ok(SigningKey::load(&folder.0.join(name), None)?)
    };
    let (own, stranger) = (key("a.key")?, key("b.key")?);
    assert!(!built.package.is_signed());
    let digest = sign_package(&built.path, &own)?;
    assert_eq!(digest, built.package.digest());
    let signed = open(&built.path)?;
    signed.verify_signature(&own.public()?)?;
    assert_eq!(signed.claimed_key_id(), own.public()?.short_id());
    assert!(signed.verify_signature(&stranger.public()?).is_err());
    Ok(())
}

type Files = Vec<(String, Vec<u8>)>;

fn archive(files: &Files, link: Option<&str>) -> Result<Vec<u8>, Box<dyn Error>> {
    let options = SimpleFileOptions::default();
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        archive.start_file(name.as_str(), options)?;
        archive.write_all(content)?;
    }
    if let Some(name) = link {
        archive.add_symlink(name, "/etc/passwd", options)?;
    }
    Ok(archive.finish()?.into_inner())
}

/// A package of an application that has only pages, with more files.
fn package_with(more: &[(&str, &[u8])]) -> Files {
    let manifest = HEAD.as_bytes();
    let mut files: Files = [("app.toml", manifest), ("public/index.html", b"hello")]
        .iter()
        .chain(more)
        .map(|(name, content)| ((*name).to_owned(), content.to_vec()))
        .collect();
    let mut sums = Sums::default();
    for (name, content) in &files {
        sums.insert(name.clone(), sha256(content));
    }
    files.push(("package.sums".to_owned(), sums.render().into_bytes()));
    files
}

/// Detects a valid package that counts as changed after it was unpacked, because
/// it lists files that systems also leave in folders, and a change of those that
/// nobody notices.
#[test]
fn listed_clutter_is_part_of_the_package() -> TestResult {
    let folder = Folder::new()?;
    let listed = ["public/Thumbs.db", "assets/desktop.ini"];
    let files = package_with(&listed.map(|name| (name, b"shipped".as_slice())));
    folder.write("third-party.rha", archive(&files, None)?)?;
    let package = open(&folder.0.join("third-party.rha"))?;
    let unpacked = folder.0.join("unpacked");
    package.unpack(&unpacked, &mut Work::unwatched())?;
    folder.write("unpacked/assets/Thumbs.db", "left by a system")?;
    let digest = package.digest();
    assert_eq!(edits(&unpacked, &digest)?, Edits::default());
    let reviewed = || AppFolder::open_reviewed(&unpacked, &ContainerLimits::APP, &digest, None);
    let app = reviewed()?;
    assert_eq!(
        app.read_asset("desktop.ini", 64)?,
        Some(b"shipped".to_vec())
    );
    assert_eq!(app.read_asset("Thumbs.db", 64)?, None);
    folder.write("unpacked/public/Thumbs.db", "changed")?;
    fs::remove_file(unpacked.join("assets/desktop.ini"))?;
    let found = edits(&unpacked, &digest)?;
    assert_eq!(found.changed, [PathBuf::from("public/Thumbs.db")]);
    assert_eq!(found.missing, ["assets/desktop.ini"]);
    assert!(reviewed().is_err());
    Ok(())
}

/// Detects a package with a damaged signature that is described like one that
/// nobody signed.
#[test]
fn a_damaged_signature_is_not_shown_as_none() -> TestResult {
    let folder = Folder::new()?;
    let mut files = package_with(&[]);
    for (name, shown) in [("a.rha", "none"), ("b.rha", "cannot be read")] {
        folder.write(name, archive(&files, None)?)?;
        let path = folder.0.join(name);
        let output = Command::new(env!("CARGO_BIN_EXE_rusthost-pack"))
            .arg("inspect")
            .arg(&path)
            .output()?;
        let text = String::from_utf8(output.stdout)?;
        let line = text.lines().find(|line| line.starts_with("Signature: "));
        assert!(line.is_some_and(|line| line.contains(shown)), "{text}");
        assert_eq!(open(&path)?.is_signed(), name == "b.rha");
        files.push(("package.sums.minisig".to_owned(), b"damaged".to_vec()));
    }
    Ok(())
}

/// Detects a hostile or damaged file that gets past the check, whatever it
/// would do on the disk.
#[test]
fn hostile_packages_are_refused() -> TestResult {
    let folder = Folder::new()?;
    let codes_of =
        |bytes: &[u8], limits: &ContainerLimits| -> Result<Vec<String>, Box<dyn Error>> {
            folder.write("case.rha", bytes)?;
            let path = folder.0.join("case.rha");
            match AppPackage::open(&path, limits, &mut Work::unwatched()) {
                Err(rusthost_package::Error::Invalid(found)) => {
                    Ok(codes(&found).into_iter().map(str::to_owned).collect())
                }
                Err(error) => Err(error.into()),
                Ok(_) => Ok(Vec::new()),
            }
        };
    let limits = ContainerLimits::APP;
    let valid = archive(&package_with(&[("assets/a", b"one")]), None)?;
    assert_eq!(codes_of(&valid, &limits)?, Vec::<String>::new());

    let mut windows = vec![0; 256];
    for (at, bytes) in [(0, b"MZ".as_slice()), (0x3c, &[0x80]), (0x80, b"PE\0\0")] {
        let end = at + bytes.len();
        windows
            .get_mut(at..end)
            .ok_or("too short")?
            .copy_from_slice(bytes);
    }
    let zeros = vec![0; 4 * 1024 * 1024];
    for (name, content, code) in [
        ("assets/../../evil", b"x".as_slice(), "path-unsafe"),
        ("/etc/evil", b"x", "path-unsafe"),
        ("assets\\evil", b"x", "path-unsafe"),
        ("C:/evil", b"x", "path-unsafe"),
        ("assets/.hidden", b"x", "path-unsafe"),
        ("public/INDEX.html", b"x", "path-duplicate"),
        ("Public/other.html", b"x", "path-duplicate"),
        ("owner.toml", b"x", "content-unexpected"),
        ("public/tool.exe", &windows, "content-program"),
        (
            "public/tool",
            b"\xcf\xfa\xed\xfe\x0c\0\0\x01",
            "content-program",
        ),
        ("assets/zeros", &zeros, "limit-ratio"),
    ] {
        let found = codes_of(&archive(&package_with(&[(name, content)]), None)?, &limits)?;
        assert!(found.iter().any(|found| found == code), "{name}: {found:?}");
    }
    let link = archive(&package_with(&[]), Some("public/link"))?;
    assert_eq!(codes_of(&link, &limits)?, ["archive-entry"]);

    // ZIP allows two entries with one name. Which one counts depends on the tool.
    let twice = archive(
        &package_with(&[("assets/a", b"one"), ("assets/b", b"two")]),
        None,
    )?;
    let twice: Vec<u8> = replace(&twice, b"assets/b", b"assets/a");
    assert_eq!(codes_of(&twice, &limits)?, ["path-duplicate"]);
    let mut changed = package_with(&[]);
    changed
        .iter_mut()
        .take(1)
        .for_each(|(_, content)| content.push(b'\n'));
    assert_eq!(
        codes_of(&archive(&changed, None)?, &limits)?,
        ["sums-mismatch"]
    );
    let mut unlisted = package_with(&[]);
    unlisted.push(("assets/more".to_owned(), Vec::new()));
    assert_eq!(
        codes_of(&archive(&unlisted, None)?, &limits)?,
        ["sums-unlisted"]
    );

    for (limits, code) in [
        (ContainerLimits { files: 2, ..limits }, "limit-files"),
        (
            ContainerLimits {
                expanded: 50,
                ..limits
            },
            "limit-expanded",
        ),
        (
            ContainerLimits {
                compressed: 99,
                ..limits
            },
            "limit-compressed",
        ),
    ] {
        assert_eq!(codes_of(&valid, &limits)?, [code]);
    }
    Ok(())
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    let mut rest = bytes;
    while let Some((first, after)) = rest.split_first() {
        if let Some(after) = rest.strip_prefix(from) {
            result.extend_from_slice(to);
            rest = after;
        } else {
            result.push(*first);
            rest = after;
        }
    }
    result
}

/// Both writer passes can agree on a substituted handler. Only the host
/// has seen the earlier bytes it accepted as a usable component.
#[test]
fn only_the_checked_component_can_be_published() -> TestResult {
    let folder = small_app()?;
    let source = folder.0.join("app");
    let out = folder.0.join("out");
    let original = build_app(&source, &out, &ContainerLimits::APP, &mut Work::unwatched())?;
    let result = build_app_checked(
        &source,
        &out,
        &ContainerLimits::APP,
        &mut Work::unwatched(),
        |checked| {
            assert_eq!(checked.module.as_deref(), Some(b"module".as_slice()));
            fs::write(source.join("handlers/app.wasm"), b"second")?;
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read_dir(&out)?.count(), 1);
    assert_eq!(open(&original.path)?.digest(), original.package.digest());
    Ok(())
}

/// A second, byte-for-byte identical tree would pass digest checks. Switch
/// the parent after the first writer pass and require the open itself to fail.
#[cfg(unix)]
#[test]
fn a_tree_cannot_be_linked_between_writer_passes() -> TestResult {
    use std::os::unix::fs::symlink;
    let folder = small_app()?;
    let source = folder.0.join("app");
    let out = folder.0.join("out");
    let public = source.join("public");
    let outside = folder.0.join("moved");
    let mut swapped = None;
    let result = build_app(
        &source,
        &out,
        &ContainerLimits::APP,
        &mut Work::new(|done, total| {
            if swapped.is_none() && done >= total / 3 {
                swapped =
                    Some(fs::rename(&public, &outside).and_then(|()| symlink(&outside, &public)));
            }
            true
        }),
    );
    swapped.ok_or("first pass did not finish")??;
    assert!(result.is_err());
    assert_eq!(fs::read_dir(out)?.count(), 0);
    assert_eq!(
        fs::read_to_string(outside.join("index.html"))?,
        "hello ".repeat(500)
    );
    Ok(())
}

/// Cancellation after a staging name was replaced may remove neither the
/// replacement nor a new unrelated neighbour, even inside the workspace.
#[cfg(unix)]
#[test]
fn cancelling_a_build_leaves_replacements_alone() -> TestResult {
    let folder = small_app()?;
    let out = folder.0.join("out");
    let original = folder.0.join("original");
    let replace = || -> std::io::Result<PathBuf> {
        let stage = fs::read_dir(&out)?
            .next()
            .ok_or_else(|| std::io::Error::other("missing stage"))??
            .path();
        fs::rename(stage.join("archive"), &original)?;
        fs::write(stage.join("archive"), b"unrelated")?;
        fs::write(stage.join("keep"), b"keep")?;
        Ok(stage)
    };
    let mut swapped = None;
    let result = build_app(
        &folder.0.join("app"),
        &out,
        &ContainerLimits::APP,
        &mut Work::new(|_, _| {
            swapped = Some(replace());
            false
        }),
    );
    let stage = swapped.ok_or("no progress")??;
    assert!(result.is_err());
    assert_eq!(fs::read(stage.join("archive"))?, b"unrelated");
    assert_eq!(fs::read(stage.join("keep"))?, b"keep");
    assert_eq!(fs::read_dir(&out)?.count(), 1);
    Ok(())
}
