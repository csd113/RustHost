//! Which applications are accepted, and which route answers a request.

use std::{
    error::Error,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use rusthost_package::{
    app::AppFolder,
    container::ContainerLimits,
    manifest::{
        app::AppManifest,
        routes::{RouteMatch, find_route, path_segments},
    },
    problem::Problems,
};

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

    fn write(&self, name: &str, content: &str) -> std::io::Result<()> {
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
        &format!("{HEAD}{RUNTIME}[database]\nprovider = \"sqlite\"\nschema = 2\n"),
    )?;
    folder.write("public/index.html", "hello")?;
    folder.write("handlers/app.wasm", "module")?;
    folder.write("migrations/0001_init.sql", "CREATE TABLE a (b);")?;
    folder.write("migrations/0002_more.sql", "CREATE TABLE c (d);")?;
    folder.write("assets/private.txt", "secret")?;
    folder.write(".DS_Store", "clutter")?;
    assert_eq!(folder.problems(), Vec::<String>::new());
    let app = AppFolder::open(&folder.0, &ContainerLimits::APP)?;
    assert!(app.asset("private.txt").is_some());
    assert!(app.asset("../app.toml").is_none());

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
