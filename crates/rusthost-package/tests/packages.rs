//! What a package may contain, and who may have made it.
//!
//! Every package here is generated, with throwaway keys and a program header
//! instead of a program.

use std::{
    error::Error,
    fs,
    io::{Cursor, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use rusthost_package::{
    catalogue::Catalogue,
    container::{
        ContainerLimits,
        sums::{Hashing, Sums, sha256},
    },
    pack::{PluginBuild, SigningKey, build_catalogue, build_plugin, sign_package},
    plugin::PluginPackage,
    schema::Schema,
};
use serde_json::json;
use zip::{ZipWriter, write::SimpleFileOptions};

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

/// A folder that is removed again.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "rusthost-package-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) -> std::io::Result<PathBuf> {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content)?;
        Ok(path)
    }

    fn key(&self, name: &str) -> Result<SigningKey, Box<dyn Error>> {
        let pair =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)?;
        let path = self.write(name, pair.sk.to_box(None)?.into_string())?;
        Ok(SigningKey::load(&path, None)?)
    }

    fn build(&self) -> Result<(PathBuf, String), Box<dyn Error>> {
        let manifest = self.write("source/plugin.toml", MANIFEST)?;
        self.write("source/schemas/any.json", SCHEMA)?;
        self.write("source/README.md", "Thing")?;
        self.write("source/LICENSE", "MIT")?;
        self.write("source/src/main.rs", "not part of the package")?;
        let binary = self.write("thing", program())?;
        Ok(build_plugin(&PluginBuild {
            manifest: &manifest,
            binary: &binary,
            target: TARGET,
            out: &self.0.join("dist"),
        })?)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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

type Files = Vec<(String, Vec<u8>)>;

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

fn add_sums(files: &mut Files) {
    let mut sums = Sums::default();
    for (name, content) in files.iter() {
        sums.insert(name.clone(), sha256(content));
    }
    files.push(("package.sums".to_owned(), sums.render().into_bytes()));
}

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

    let cases = [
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
