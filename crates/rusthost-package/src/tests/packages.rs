//! What a package may contain, and who may have made it.
//!
//! Every package here is generated, with throwaway keys and a program header
//! instead of a program.

mod support;

use std::{
    error::Error,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use rusthost_package::{
    catalogue::Catalogue,
    container::{
        ContainerLimits,
        sums::{Hashing, sha256},
    },
    pack::{PluginBuild, build_catalogue, build_plugin, sign_package},
    plugin::PluginPackage,
    schema::Schema,
};
use serde_json::json;
use support::{Files, Scratch, add_sums, archive};

type TestResult = Result<(), Box<dyn Error>>;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const MANIFEST: &str = r#"
format = 1
id = "thing"
name = "Thing"
version = "0.1.0"
description = "A test plugin"
license = "MIT"

[compatibility]
protocol = [1]
target = "x86_64-unknown-linux-gnu"

[process]
executable = "bin/thing"

[[operations]]
id = "thing.bops"
summary = "Count"
permission = "Count something"
since = "0.1.0"
kind = "request"
callers = ["operator"]
params = "schemas/any.json"
result = "schemas/any.json"
"#;
const SCHEMA: &str = r#"{"type":"object","additionalProperties":false}"#;

/// The start of an x86-64 ELF file.
fn program() -> Vec<u8> {
    let mut header = b"\x7fELF\x02\x01\x01".to_vec();
    header.resize(18, 0);
    header.extend([62, 0]);
    header.resize(64, 0);
    header
}

impl Scratch {
    fn build(&self) -> Result<(PathBuf, String), Box<dyn Error>> {
        let manifest = self.write("source/plugin.toml", MANIFEST)?;
        self.write("source/schemas/any.json", SCHEMA)?;
        self.write("source/README.md", "Thing")?;
        self.write("source/LICENSE", "MIT")?;
        self.write("source/src/main.rs", "not part of the package")?;
        let binary = self.write("thing", program())?;
        Ok(self.rebuild(&manifest, &binary)?)
    }

    fn rebuild(
        &self,
        manifest: &Path,
        binary: &Path,
    ) -> Result<(PathBuf, String), rusthost_package::Error> {
        build_plugin(&PluginBuild {
            manifest,
            binary,
            target: TARGET,
            out: &self.0.join("dist"),
        })
    }
}

fn open(path: &Path) -> Result<PluginPackage, rusthost_package::Error> {
    PluginPackage::open(path, &ContainerLimits::PLUGIN)
}

/// Detects a build that is not reproducible, a signature that changes the
/// identity of a package, and a signature that is accepted from another key.
#[test]
fn a_signed_package_keeps_its_digest_and_names_its_publisher() -> TestResult {
    let scratch = Scratch::new()?;
    let (path, digest) = scratch.build()?;
    let first = fs::read(&path)?;
    assert_eq!(scratch.build()?.1, digest);
    assert_eq!(fs::read(&path)?, first);

    let (key, stranger) = (scratch.key("a.key")?, scratch.key("b.key")?);
    assert_eq!(sign_package(&path, &key)?, digest);
    let package = open(&path)?;
    package.verify_signature(&key.public()?)?;
    assert!(package.verify_signature(&stranger.public()?).is_err());
    let id = key.public()?.short_id();
    assert!(id.is_some(), "the key has no ID");
    assert_eq!(package.claimed_key_id(), id);

    // An unpacked folder is judged like the archive it came from.
    let folder = scratch.0.join("unpacked");
    package.unpack(&folder)?;
    fs::write(folder.join(".DS_Store"), "Finder metadata")?;
    assert_eq!(open(&folder)?.digest(), digest);
    fs::write(folder.join("README.md"), "changed")?;
    assert!(open(&folder).is_err());
    Ok(())
}

/// Detects digests that other tools would not agree with, or that depend on how
/// the content arrives. The value is the example in FIPS 180-2.
#[test]
fn digests_are_standard_sha256() -> TestResult {
    let expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    let content = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(sha256(content), expected);
    let mut hashing = Hashing::new(Vec::new());
    for part in content.chunks(5) {
        hashing.write_all(part)?;
    }
    assert_eq!(
        hashing.finish(),
        (content.to_vec(), expected.to_owned(), 56)
    );
    Ok(())
}

fn valid_files() -> Files {
    [
        ("LICENSE", b"MIT".to_vec()),
        ("README.md", b"Thing".to_vec()),
        ("bin/thing", program()),
        ("plugin.toml", MANIFEST.as_bytes().to_vec()),
        ("schemas/any.json", SCHEMA.as_bytes().to_vec()),
    ]
    .map(|(name, content)| (name.to_owned(), content))
    .to_vec()
}

/// Detects unsafe or misleading archives that would reach the disk, or that
/// different tools would read differently.
#[test]
fn unsafe_and_inconsistent_archives_are_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let refused = |bytes: &[u8], code: &str| -> TestResult {
        let path = scratch.write("case.rhp", bytes)?;
        match open(&path) {
            Err(rusthost_package::Error::Invalid(problems)) => {
                let found = problems.iter().any(|problem| problem.code == code);
                assert!(found, "expected {code}, found:\n{problems}");
                Ok(())
            }
            Err(error) => Err(format!("expected {code}, found {error}").into()),
            Ok(_) => Err(format!("a package was accepted that breaks {code}").into()),
        }
    };
    let with = |name: &str, content: Vec<u8>| -> Files {
        let mut files = valid_files();
        files.retain(|(existing, _)| existing != name);
        files.push((name.to_owned(), content));
        add_sums(&mut files);
        files
    };
    let manifest =
        |from: &str, to: &str| with("plugin.toml", MANIFEST.replace(from, to).into_bytes());
    let valid = with("share/extra.txt", b"fine".to_vec());
    let bytes = archive(&valid, None)?;
    open(&scratch.write("valid.rhp", &bytes)?)?;

    let mut comment = bytes.clone();
    *comment.last_mut().ok_or("no end record")? = 1;
    refused(&comment, "archive-structure")?;
    let mut mismatch = bytes.clone();
    *mismatch.get_mut(4).ok_or("no local version")? ^= 1;
    refused(&mismatch, "archive-entry")?;
    let duplicate = format!(
        "{MANIFEST}\n[[plugins]]\nid = 'other'\nversion = '^1'\noperations = ['other.call','other.call']\nrequired = true\nreason = 'use other'\n"
    );
    let cases = [
        (
            with("plugin.toml", duplicate.into_bytes()),
            "manifest-duplicate",
        ),
        (with("share/../../evil", vec![]), "path-unsafe"),
        (with("share/nul.txt", vec![]), "path-unsafe"),
        (with("bin/Thing", vec![]), "path-duplicate"),
        (with("setup.sh", vec![]), "content-unexpected"),
        (with("share/zeros", vec![0; 8 * 1024 * 1024]), "limit-ratio"),
        (manifest("thing.bops", "other.bops"), "operation-namespace"),
        (
            manifest("x86_64-unknown", "aarch64-unknown"),
            "target-mismatch",
        ),
        // A portable package must never select an executable, even if the
        // host could run it. Presence of both tables is itself ambiguous.
        (manifest(TARGET, "wasm32-wasip2"), "target-mismatch"),
        (
            manifest(
                "[process]",
                "[component]\nmodule = 'bin/thing.wasm'\ninterface = 'rusthost:plugin@1.0.0'\n[process]",
            ),
            "manifest-unknown-key",
        ),
        (manifest("license =", "licence ="), "manifest-unknown-key"),
        (manifest("format = 1", "format = 2"), "format-unknown"),
    ];
    for (files, code) in &cases {
        refused(&archive(files, None)?, code)?;
    }
    refused(&archive(&valid, Some("share/link"))?, "archive-entry")?;

    let mut unlisted = valid.clone();
    unlisted.push(("share/more.txt".to_owned(), vec![]));
    refused(&archive(&unlisted, None)?, "sums-unlisted")?;
    let mut changed = valid;
    if let Some((_, content)) = changed.first_mut() {
        content.push(b'!');
    }
    refused(&archive(&changed, None)?, "sums-mismatch")?;

    refused(&[bytes.as_slice(), b"tail"].concat(), "archive-structure")?;
    refused(&[b"head", bytes.as_slice()].concat(), "archive-structure")?;
    Ok(())
}

/// Detects a catalogue that is trusted without the right signature, and one
/// newer entry that hides every entry this version understands.
#[test]
fn a_catalogue_needs_its_publishers_signature() -> TestResult {
    let scratch = Scratch::new()?;
    let (path, _) = scratch.build()?;
    let key = scratch.key("a.key")?;
    sign_package(&path, &key)?;
    scratch.write(
        "dist/catalogue.toml",
        "url = \"https://example.org/<id>-v<version>/<file>\"\n[publisher]\nname = \"Test\"\n[notes]\n\"thing 0.1.0\" = \"First\"\n",
    )?;
    let written = build_catalogue(
        &scratch.0.join("dist"),
        7,
        "2026-12-24T00:00:00Z".into(),
        &key,
    )?;
    #[cfg(unix)]
    for published in [&path, &written, &written.with_extension("json.minisig")] {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(published)?.permissions().mode() & 0o777, 0o644);
    }
    let bytes = fs::read(&written)?;
    let signature = fs::read_to_string(written.with_extension("json.minisig"))?;
    let (catalogue, skipped) = Catalogue::verify(&bytes, &signature, &key.public()?)?;
    assert!(skipped.is_empty());
    let entry = catalogue.entry(&"thing".parse()?).ok_or("no entry")?;
    let release = entry.releases.first().ok_or("no release")?;
    assert_eq!((catalogue.serial, release.notes.as_str()), (7, "First"));
    let url = "https://example.org/thing-v0.1.0/thing-0.1.0-x86_64-unknown-linux-gnu.rhp";
    assert_eq!(
        release.artifacts.first().map(|file| file.url.as_str()),
        Some(url)
    );

    // A blocked or aliased signature must not corrupt either the previous
    // catalogue or the neighbour it points to.
    let sidecar = written.with_extension("json.minisig");
    let previous = scratch.0.join("previous");
    fs::rename(&sidecar, &previous)?;
    let publish = || {
        build_catalogue(
            &scratch.0.join("dist"),
            8,
            "2026-12-25T00:00:00Z".into(),
            &key,
        )
    };
    fs::hard_link(&previous, &sidecar)?;
    let result = publish();
    assert_eq!(fs::read_to_string(&previous)?, signature);
    assert!(result.is_err());
    assert_eq!(fs::read(&written)?, bytes);
    fs::remove_file(&sidecar)?;
    fs::create_dir(&sidecar)?;
    assert!(publish().is_err());
    assert_eq!(fs::read(&written)?, bytes);
    fs::remove_dir(&sidecar)?;
    fs::rename(&previous, &sidecar)?;

    let extra = scratch.0.join("dist/spare.rhp");
    fs::copy(&path, &extra)?;
    assert!(publish().is_err());
    fs::remove_file(extra)?;
    // A release shares one protocol set across all of its artifacts.
    let manifest = scratch.write("source/plugin.toml", MANIFEST.replace("[1]", "[1, 2]"))?;
    let (second, _) = build_plugin(&PluginBuild {
        manifest: &manifest,
        binary: &scratch.0.join("thing"),
        target: "x86_64-unknown-linux-musl",
        out: &scratch.0.join("dist"),
    })?;
    sign_package(&second, &key)?;
    assert!(publish().is_err());
    assert_eq!(fs::read(&written)?, bytes);
    assert_eq!(
        fs::read_to_string(written.with_extension("json.minisig"))?,
        signature
    );

    fs::remove_file(second)?;
    assert_eq!(publish()?, written);
    let updated = fs::read(&written)?;
    let (next, skipped) =
        Catalogue::verify(&updated, &fs::read_to_string(sidecar)?, &key.public()?)?;
    assert_eq!(next.serial, 8);
    assert!(skipped.is_empty());

    let stranger = scratch.key("b.key")?.public()?;
    assert!(Catalogue::verify(&bytes, &signature, &stranger).is_err());
    let text = String::from_utf8(bytes)?;
    let altered = text.replace("\"serial\": 7", "\"serial\": 8");
    assert!(Catalogue::verify(altered.as_bytes(), &signature, &key.public()?).is_err());

    let newer = text.replace("\"plugins\": [\n    {", "\"plugins\": [{\"id\": 5}, {");
    let (catalogue, skipped) = Catalogue::parse(newer.as_bytes())?;
    assert_eq!((catalogue.plugins.len(), skipped.iter().count()), (1, 1));
    Ok(())
}

/// Detects a schema keyword that is silently ignored, and a value that reaches
/// a plugin although its schema forbids it.
#[test]
fn schemas_accept_only_the_subset_and_only_valid_values() -> TestResult {
    let parse = |schema: serde_json::Value| Schema::parse("s.json", schema.to_string().as_bytes());
    let schema = parse(json!({
        "type": "object", "additionalProperties": false, "required": ["count"],
        "properties": {
            "count": {"type": "integer", "minimum": 1, "maximum": 9},
            "tags": {"type": "array", "maxItems": 2, "items": {"type": "string", "enum": ["a", "b"]}}
        }
    }))?;
    assert_eq!(
        schema.check(&json!({"count": 9, "tags": ["a", "b"]})),
        Ok(())
    );
    for wrong in [
        json!({}),
        json!({"count": 0}),
        json!({"count": 10}),
        json!({"count": 1.5}),
        json!({"count": 1, "tags": ["c"]}),
        json!({"count": 1, "tags": ["a", "a", "a"]}),
        json!({"count": 1, "other": true}),
    ] {
        assert!(schema.check(&wrong).is_err(), "accepted {wrong}");
    }
    let numeric = parse(json!({"type": "object", "additionalProperties": false,
        "properties": {
            "rate": {"type":"number", "enum":[1,2]},
            "count": {"type":"number", "maximum":9_007_199_254_740_992.0},
            "zero": {"type":"number", "minimum":0}
        }
    }))?;
    assert!(numeric.check(&json!({"rate":1.0, "zero":-0.0})).is_ok());
    assert!(
        numeric
            .check(&json!({"count":9_007_199_254_740_993_u64}))
            .is_err()
    );
    let batch = json!({"count": 1, "tags": vec!["invalid"; 1000]});
    let Err(problems) = schema.check(&batch) else {
        return Err("unexpectedly accepted a bad batch".into());
    };
    assert!(problems.join(" ").len() < 1024);
    for unsupported in [
        json!({"type": "object"}),
        json!({"type": "string"}),
        json!({"type": "object", "additionalProperties": false, "$ref": "#"}),
        json!({"type": "object", "additionalProperties": false,
               "properties": {"a": {"type": "string", "pattern": "x"}}}),
    ] {
        assert!(
            parse(unsupported.clone()).is_err(),
            "accepted {unsupported}"
        );
    }
    Ok(())
}

/// A valid archive does not prove staging was private. Check both old
/// collision names, concurrent builds, and failure before and at publication.
#[test]
fn building_and_signing_only_clean_their_own_staging() -> TestResult {
    let scratch = Scratch::new()?;
    let (path, digest) = scratch.build()?;
    let original = fs::read(&path)?;
    let file = path.with_extension("package.tmp");
    let folder = path.with_extension("unpacked.tmp");
    fs::write(&file, "neighbour")?;
    fs::create_dir(&folder)?;
    fs::write(folder.join("keep"), "also here")?;
    let key = scratch.key("synthetic.key")?;
    assert_eq!(sign_package(&path, &key)?, digest);
    assert_eq!(fs::read_to_string(&file).ok().as_deref(), Some("neighbour"));
    assert_eq!(fs::read_to_string(folder.join("keep"))?, "also here");
    open(&path)?.verify_signature(&key.public()?)?;
    let manifest = scratch.0.join("source/plugin.toml");
    let binary = scratch.0.join("thing");
    for (target, folder) in [
        (TARGET, "source/share/dist"),
        ("x86_64-unknown-linux-gnu/extra", "bad-target"),
    ] {
        let out = scratch.0.join(folder);
        assert!(
            build_plugin(&PluginBuild {
                manifest: &manifest,
                binary: &binary,
                target,
                out: &out
            })
            .is_err()
        );
        assert!(!out.try_exists()?);
    }
    let build = || scratch.rebuild(&manifest, &binary);
    let results = std::thread::scope(|scope| {
        let a = scope.spawn(build);
        let b = scope.spawn(build);
        [a.join(), b.join()]
    });
    for result in results {
        let (destination, actual) = result.map_err(|_panic| "builder thread failed")??;
        assert_eq!((&destination, &actual), (&path, &digest));
    }
    assert_eq!(fs::read(&path)?, original);
    fs::write(&binary, b"invalid program")?;
    assert!(build().is_err());
    assert_eq!(fs::read(&path)?, original);
    fs::write(&binary, program())?;
    let invalid = scratch.write("bad.rhp", b"this is not a package")?;
    assert!(sign_package(&invalid, &key).is_err());
    assert_eq!(fs::read(invalid)?, b"this is not a package");
    fs::rename(&path, scratch.0.join("original"))?;
    fs::create_dir(&path)?;
    fs::write(path.join("keep"), "a directory")?;
    assert!(build().is_err());
    assert_eq!(fs::read(path.join("keep"))?, b"a directory");
    assert_eq!(fs::read(&file)?, b"neighbour");
    assert_eq!(fs::read(folder.join("keep"))?, b"also here");
    assert_eq!(fs::read_dir(scratch.0.join("dist"))?.count(), 3);
    Ok(())
}

/// The builder used to follow source links even though unpacking rejects
/// archive links. Reject them at origin, before writing any new package.
#[cfg(unix)]
#[test]
fn a_walked_source_cannot_include_outside_files() -> TestResult {
    use std::os::unix::{fs::symlink, net::UnixListener};
    let scratch = Scratch::new()?;
    let (path, digest) = scratch.build()?;
    let original = fs::read(&path)?;
    let manifest = scratch.0.join("source/plugin.toml");
    let binary = scratch.0.join("thing");
    let external = scratch.write("outside/marker", "outside the source")?;
    let entry = scratch.0.join("source/share/x");
    fs::create_dir(scratch.0.join("source/share"))?;
    let refuse = || -> TestResult {
        assert!(scratch.rebuild(&manifest, &binary).is_err());
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(fs::read_dir(scratch.0.join("dist"))?.count(), 1);
        Ok(())
    };
    for target in [&external, &scratch.0.join("outside")] {
        symlink(target, &entry)?;
        refuse()?;
        fs::remove_file(&entry)?;
    }
    fs::hard_link(&external, &entry)?;
    refuse()?;
    fs::remove_file(&entry)?;
    // Bind under a short name even on hosts with a short sockaddr_un.
    let short = scratch.0.join("s");
    let socket = UnixListener::bind(&short)?;
    fs::rename(short, &entry)?;
    refuse()?;
    drop(socket);
    fs::remove_file(&entry)?;
    fs::rename(&manifest, scratch.0.join("input.toml"))?;
    symlink(scratch.0.join("input.toml"), &manifest)?;
    refuse()?;
    fs::remove_file(&manifest)?;
    fs::rename(scratch.0.join("input.toml"), &manifest)?;
    assert_eq!(scratch.rebuild(&manifest, &binary)?.1, digest);
    assert_eq!(fs::read(path)?, original);
    assert_eq!(fs::read(external)?, b"outside the source");
    Ok(())
}
