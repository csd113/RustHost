use std::{error::Error, fmt::Write as _, fs, io::Read as _, sync::Arc};

use minisign::{KeyAlgorithm, KeyPair};
use rusthost_package::container::sums::{SIGNATURE, SUMS, Sums};

use super::*;
use crate::{
    app::lifecycle::activate::{Host, gate},
    host::config::Config,
    plugins::{
        calls::grant::PluginGrant,
        engine::{Engine, Environment},
        installation::{
            compatibility::main_target,
            store::{Approvals, Record},
        },
        manage::Manager,
        plugin::{PluginState, lock},
    },
    test_support::TestSite,
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// Custom sources and local packages still use independent signing keys.
struct Signer {
    pair: KeyPair,
    public: PublisherKey,
}

impl Signer {
    fn new() -> TestResult<Self> {
        let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519)?;
        let public: PublisherKey = pair.pk.to_base64().parse()?;
        // The ID as minisign itself writes it. People compare it.
        let id = public.short_id().ok_or("the key has no ID")?;
        assert!(pair.pk.to_box()?.into_string().contains(&id));
        Ok(Self { pair, public })
    }

    fn sign(&self, content: &[u8]) -> TestResult<String> {
        let (public, secret) = (&self.pair.pk, &self.pair.sk);
        Ok(minisign::sign(Some(public), secret, content, None, None)?.into_string())
    }

    fn catalogue(&self, serial: u64) -> TestResult<(Vec<u8>, Vec<u8>)> {
        let content = format!(
            r#"{{"format":1,"serial":{serial},"generated":"2026-12-24T00:00:00Z",
                "publisher":{{"name":"Test"}},"plugins":[]}}"#
        );
        let signature = self.sign(content.as_bytes())?;
        Ok((content.into_bytes(), signature.into_bytes()))
    }
}

/// An unpacked package that passes every check. Its program is never started.
fn dependency_package(
    site: &TestSite,
    id: &str,
    version: &str,
    signer: &Signer,
    needs: &[(&str, bool)],
) -> TestResult<PathBuf> {
    let folder = site.data_dir().join(format!("{id}-{version}"));
    let mut program = [0; 4096];
    fs::File::open(std::env::current_exe()?)?.read_exact(&mut program)?;
    let mut manifest = format!(
        "format = 1\nid = \"{id}\"\nname = \"Thing\"\nversion = \"{version}\"\n\
         description = \"A test plugin\"\nlicense = \"MIT\"\n\
         [compatibility]\nprotocol = [1]\ntarget = \"{}\"\n\
         [process]\nexecutable = \"bin/thing.exe\"\n\
         [[operations]]\nid = \"{id}.look\"\nsummary = \"Test\"\npermission = \"Test\"\n\
         since = \"0.1.0\"\nkind = \"request\"\ncallers = [\"operator\", \"plugin\"]\n\
         params = \"schemas/none.json\"\nresult = \"schemas/none.json\"\n",
        main_target()
    );
    for (dependency, required) in needs {
        writeln!(
            manifest,
            "[[plugins]]\nid = \"{dependency}\"\nversion = \"^0.1\"\n\
            operations = [\"{dependency}.look\"]\nrequired = {required}\nreason = \"Test calls\""
        )?;
    }
    let mut sums = Sums::default();
    for (name, content) in [
        ("plugin.toml", manifest.as_bytes()),
        ("README.md", b"A test plugin"),
        ("LICENSE", b"MIT"),
        ("bin/thing.exe", &program),
        (
            "schemas/none.json",
            br#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        ),
    ] {
        let path = folder.join(name);
        fs::create_dir_all(path.parent().ok_or("no folder")?)?;
        fs::write(path, content)?;
        sums.insert(name.to_owned(), sha256(content));
    }
    let sums = sums.render();
    fs::write(folder.join(SIGNATURE), signer.sign(sums.as_bytes())?)?;
    fs::write(folder.join(SUMS), sums)?;
    Ok(folder)
}

fn start(site: &TestSite) -> TestResult<Arc<Manager>> {
    let engine = Engine::open(Environment {
        data_dir: site.data_dir().to_owned(),
        settings_path: site.data_dir().join("settings.toml"),
        config: Arc::new(Config::default()),
        ingress: None,
        run_services: false,
    })?;
    let app = Host::new(Arc::clone(&engine), gate(site.data_dir()));
    Ok(Manager::new(engine, Arc::new(app))?)
}

fn refusal<T>(result: Result<T>) -> TestResult<String> {
    match result {
        Ok(_) => Err("this was not refused".into()),
        Err(error) => Ok(error.message),
    }
}

/// Fresh-download validation alone does not cover restored cache pairs,
/// interruption between writes or reuse of a name at a different source.
#[test]
fn only_the_accepted_catalogue_generation_can_be_used_offline() -> TestResult {
    let site = TestSite::new()?;
    let root = site.data_dir().join("catalogues");
    let mut sources = Sources::load(root.clone())?;
    let first = Signer::new()?;
    let next = Signer::new()?;
    let name = "local";
    let add = |sources: &mut Sources, url: &str, key: &Signer| {
        sources.add(Some(name.to_owned()), url.to_owned(), key.public.clone())
    };
    let url = "https://localhost:1234/one.json";
    add(&mut sources, url, &first)?;
    let (old, old_sig) = first.catalogue(1)?;
    let (new, new_sig) = first.catalogue(2)?;
    sources.accept(name, &old, &old_sig)?;
    sources.accept(name, &new, &new_sig)?;
    let json = fs::read_dir(&root)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|path| {
            path.extension().is_some_and(|ext| ext == "json")
                && fs::read(path).is_ok_and(|b| b == new)
        })
        .ok_or("no current catalogue")?;
    let sig = json.with_extension("json.minisig");
    let fresh = || Sources::load(root.clone());
    assert_eq!(fresh()?.offer(name)?.catalogue.serial, 2);
    // Restored pairs and each half of a torn publication.
    fs::write(&json, &old)?;
    assert!(fresh()?.offers().is_empty());
    fs::write(&sig, &old_sig)?;
    assert!(fresh()?.offers().is_empty());
    fs::write(&json, &new)?;
    assert!(fresh()?.offers().is_empty());
    fs::remove_file(&sig)?;
    assert!(fresh()?.offers().is_empty());
    fs::write(&sig, &new_sig)?;
    assert!(sources.accept(name, &old, &old_sig).is_err());
    assert!(sources.accept(name, &new, &old_sig).is_err());
    assert_eq!(fresh()?.offer(name)?.catalogue.serial, 2);
    // A write failure must not associate a new pair with the old receipt.
    let (later, later_sig) = first.catalogue(3)?;
    let third = Checked {
        serial: 3,
        digest: sha256(&later),
        signature: Some(sha256(&later_sig)),
        ..sources.file.checked.get(name).ok_or("no receipt")?.clone()
    };
    let pending = root.join(cache_name(&third));
    let blocked = pending.with_extension("json.minisig");
    fs::create_dir(&blocked)?;
    assert!(sources.accept(name, &later, &later_sig).is_err());
    assert_eq!(fs::read(&pending)?, later);
    assert_eq!(fresh()?.offer(name)?.catalogue.serial, 2);
    fs::remove_dir(&blocked)?;
    let guard = files::Directory::open(&root)?;
    assert!(sources.accept(name, &later, &later_sig).is_err());
    drop(guard);
    assert_eq!(fresh()?.offer(name)?.catalogue.serial, 2);
    sources.remove(name)?;
    add(&mut sources, "https://localhost:1234/two.json", &first)?;
    fs::write(&json, &new)?;
    fs::write(&sig, &new_sig)?;
    assert!(fresh()?.offers().is_empty());
    sources.accept(name, &new, &new_sig)?;
    sources.change_key(name, &first.public, next.public.clone())?;
    assert!(fresh()?.offers().is_empty());
    let (first_again, sig_again) = next.catalogue(1)?;
    assert!(sources.accept(name, &first_again, &sig_again).is_err());
    let (third, third_sig) = next.catalogue(3)?;
    sources.accept(name, &third, &third_sig)?;
    assert_eq!(fresh()?.offer(name)?.key.as_ref(), Some(&next.public));
    sources.revoke(next.public)?;
    assert!(fresh()?.offers().is_empty());
    sources.remove(name)?;
    add(&mut sources, url, &first)?;
    assert!(fresh()?.offers().is_empty());
    Ok(())
}

/// A confirmation is directional and scoped to a single registration. A
/// second source or a chain of updates does not authorize a different edge.
#[test]
fn a_key_change_covers_only_the_approved_pair_and_source() -> TestResult {
    let site = TestSite::new()?;
    let root = site.data_dir().join("catalogues");
    let mut sources = Sources::load(root.clone())?;
    let first = Signer::new()?.public;
    let second = Signer::new()?.public;
    let third = Signer::new()?.public;
    let add = |sources: &mut Sources, name: &str| {
        sources.add(
            Some(name.to_owned()),
            format!("https://localhost/{name}.json"),
            first.clone(),
        )
    };
    add(&mut sources, "left")?;
    add(&mut sources, "right")?;
    let left = sources.identity("left")?;
    let right = sources.identity("right")?;
    sources.change_key("left", &first, second.clone())?;
    sources.change_key("left", &second, third.clone())?;
    let mut reopened = Sources::load(root)?;
    let same = Some(&left);
    let other = Some(&right);
    // A saved grant for a catalogue cannot lose its publisher or become
    // a file grant when one field is missing from the restored record.
    let need = toml::from_str(
        r#"id = "thing"
            version = "^0.1"
            operations = ["thing.bops"]
            required = false
            reason = "call this publisher""#,
    )?;
    // Neither a local unsigned file nor a custom source can inherit an official grant.
    let project = SourceId::official();
    let official = PluginGrant::new(&need, None, Some(project.clone()));
    assert!(official.permits(None, Some(&project), &reopened));
    assert!(!official.permits(None, None, &reopened));
    assert!(!official.permits(Some(&first), same, &reopened));
    let local = PluginGrant::new(&need, None, None);
    assert!(!local.permits(None, Some(&project), &reopened));
    assert!(official.covers(&need, None, Some(&project)));
    assert!(!local.covers(&need, None, Some(&project)));
    let grant = PluginGrant::new(&need, Some(first.clone()), Some(left.clone()));
    assert!(grant.permits(Some(&second), same, &reopened));
    assert!(!grant.permits(Some(&third), same, &reopened));
    assert!(!grant.permits(Some(&first), other, &reopened));
    assert!(!grant.permits(Some(&second), None, &reopened));
    let saved = toml::to_string(&grant)?;
    assert_eq!(toml::from_str::<PluginGrant>(&saved)?, grant);
    let missing = saved
        .lines()
        .filter(|line| !line.starts_with("publisher = "))
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(missing.trim(), saved.trim());
    assert!(toml::from_str::<PluginGrant>(&missing).is_err());
    let mut table = toml::from_str::<toml::Table>(&saved)?;
    let recipient = table
        .get_mut("recipient")
        .and_then(toml::Value::as_table_mut)
        .ok_or("no grant recipient")?;
    assert!(recipient.remove("source").is_some());
    assert!(toml::from_str::<PluginGrant>(&toml::to_string(&table)?).is_err());
    assert!(reopened.is_successor(same, same, &first, &second));
    assert!(reopened.is_successor(None, same, &first, &second));
    assert!(reopened.is_successor(same, None, &first, &second));
    for (from, to) in [(other, other), (same, other), (other, same), (None, other)] {
        assert!(!reopened.is_successor(from, to, &first, &second));
    }
    assert!(!reopened.is_successor(same, same, &second, &first));
    assert!(!reopened.is_successor(same, same, &first, &third));
    assert!(!reopened.is_successor(None, None, &first, &third));
    reopened.remove("left")?;
    add(&mut reopened, "left")?;
    assert!(!reopened.is_successor(same, same, &first, &second));
    assert!(!reopened.is_successor(None, None, &first, &second));
    Ok(())
}

/// A new signature can leave the content digest unchanged. Interruption
/// before publication must preserve the signer, state and rollback version.
#[tokio::test]
async fn an_uncommitted_key_change_restores_both_versions() -> TestResult {
    let site = TestSite::new()?;
    let original = Signer::new()?;
    let successor = Signer::new()?;
    let manager = start(&site)?;
    let store = &manager.engine.store;
    let id = "thing".parse()?;
    store.prepare_folder(&id)?;
    let state = store.state_dir(&id);
    let previous = state.with_file_name("package.previous");
    let build =
        |version: &str, signer: &Signer| dependency_package(&site, "thing", version, signer, &[]);
    fs::rename(build("0.1.0", &original)?, &previous)?;
    fs::rename(build("0.2.0", &original)?, store.package_dir(&id))?;
    fs::write(state.join("identity"), "original")?;
    let record = Record {
        digest: store.open_package(&id)?.digest(),
        id,
        version: "0.2.0".parse()?,
        publisher: Some(original.public),
        source: None,
        installed: true,
        enabled: true,
        monitor: false,
        approved: Approvals::default(),
    };
    store.save_record(&record)?;
    let next = Record {
        publisher: Some(successor.public.clone()),
        ..record.clone()
    };
    for between_renames in [true, false] {
        let staged = build("0.2.0", &successor)?;
        store.swap_in(&next, Some(&record), &staged, true)?;
        fs::write(state.join("identity"), "uncommitted")?;
        if between_renames {
            fs::rename(&state, state.with_file_name("state.copy"))?;
        }
        let reopened = start(&site)?;
        let active = reopened.engine.installed(&record.id)?;
        assert_eq!(active.record, record);
        assert_eq!(active.plugin?.package.digest(), next.digest);
        assert_eq!(fs::read_to_string(state.join("identity"))?, "original");
        assert!(fs::read_to_string(previous.join("plugin.toml"))?.contains("0.1.0"));
    }
    Ok(())
}

/// Each package is valid on its own. Restore all the records together to
/// reach graphs that a normal installation plan would reject.
#[tokio::test]
async fn restored_cycles_block_only_reachable_required_services() -> TestResult {
    let site = TestSite::new()?;
    let signer = Signer::new()?;
    let manager = start(&site)?;
    let store = &manager.engine.store;
    let graph: &[(&str, &[(&str, bool)])] = &[
        ("alpha", &[("beta", true)]),
        ("beta", &[("alpha", true)]),
        ("upstream", &[("left", true)]),
        ("left", &[("right", true)]),
        ("right", &[("left", true)]),
        ("healthy", &[("left", false)]),
    ];
    for (name, needs) in graph {
        let id = name.parse()?;
        let folder = dependency_package(&site, name, "0.1.0", &signer, needs)?;
        store.prepare_folder(&id)?;
        fs::rename(folder, store.package_dir(&id))?;
        let package = store.open_package(&id)?;
        let publisher = Some(signer.public.clone());
        let calls = package
            .manifest
            .plugins
            .iter()
            .map(|need| {
                (
                    need.id.clone(),
                    PluginGrant::new(need, publisher.clone(), None),
                )
            })
            .collect();
        store.save_record(&Record {
            id,
            version: package.manifest.version.clone(),
            digest: package.digest(),
            publisher,
            source: None,
            installed: true,
            enabled: true,
            monitor: false,
            approved: Approvals {
                operations: BTreeSet::from([format!("{name}.look").parse()?]),
                host: BTreeSet::new(),
                calls,
            },
        })?;
    }
    drop(manager);
    let manager = start(&site)?;
    let engine = &manager.engine;
    let plugins = manager.overview()?.plugins;
    assert_eq!(plugins.len(), graph.len());
    for view in plugins {
        if view.id.as_str() == "healthy" {
            assert_eq!(view.state, PluginState::Idle);
            engine.usable(&view.id)?;
        } else {
            assert_eq!(view.state, PluginState::Unusable);
            let message = refusal(engine.usable(&view.id))?;
            assert_eq!(view.message.as_ref(), Some(&message));
            assert!(message.contains("depend on each other"), "{message}");
            if view.id.as_str() == "upstream" {
                assert!(message.contains("left → right → left"), "{message}");
            }
            let plugin = engine.installed(&view.id)?.plugin?;
            engine.start_service(&plugin);
            assert!(lock(&plugin.service).is_none());
        }
    }
    Ok(())
}
