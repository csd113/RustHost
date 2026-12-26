use std::{error::Error, fmt::Write as _, fs, io::Read as _, sync::Arc};

use minisign::{KeyAlgorithm, KeyPair};
use rusthost_package::container::sums::{SIGNATURE, SUMS, Sums};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{
    app::activate::{Host, gate},
    config::Config,
    plugins::{
        engine::{Engine, Environment},
        grant::PluginGrant,
        install::{PrepareRequest, Wanted},
        manage::Manager,
        platform::main_target,
        plugin::{PluginState, lock},
        store::{Approvals, Record},
        views::Plan,
    },
    test_support::TestSite,
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

const NOT_ACCEPTED: &str = "signs with another key now, and you have not accepted it";

/// A throwaway key in place of one of the project.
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
fn package(site: &TestSite, version: &str, signer: &Signer) -> TestResult<PathBuf> {
    dependency_package(site, "thing", version, signer, &[])
}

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

/// A new start of a `RustHost` version that knows these keys.
fn start(site: &TestSite, official: &[(&Signer, bool)]) -> TestResult<Arc<Manager>> {
    let engine = Engine::open(Environment {
        data_dir: site.data_dir().to_owned(),
        config: Arc::new(Config::default()),
        ingress: None,
        run_services: false,
    })?;
    let app = Host::new(Arc::clone(&engine), gate(site.data_dir()));
    let manager = Manager::new(engine, Arc::new(app))?;
    manager.sources().official = official
        .iter()
        .map(|(signer, revoked)| (signer.public.clone(), *revoked))
        .collect();
    Ok(manager)
}

async fn prepare(manager: &Arc<Manager>, package: &Path) -> Result<Plan> {
    let request = PrepareRequest {
        wanted: vec![Wanted::File(package.to_owned())],
        with: BTreeSet::new(),
        refresh: false,
        trust_key: None,
    };
    let phase = Arc::new(|_: String, _: Option<f64>| {});
    manager
        .prepare(request, phase, &CancellationToken::new())
        .await
}

fn refusal<T>(result: Result<T>) -> TestResult<String> {
    match result {
        Ok(_) => Err("this was not refused".into()),
        Err(error) => Ok(error.message),
    }
}

/// Detects a new key of the project that counts because `RustHost` knows it: by
/// itself, after a revocation, after a refused or outdated confirmation, or
/// after a restart, and a key whose ID is not shown. Also detects a confirmation that
/// brings back the old key, and a request to go back to an earlier one.
#[tokio::test]
async fn only_the_operator_accepts_a_new_official_key() -> TestResult {
    let site = TestSite::new()?;
    let (first, second, third) = (Signer::new()?, Signer::new()?, Signer::new()?);
    let old = package(&site, "0.1.0", &first)?;
    let new = package(&site, "0.2.0", &second)?;

    // The key of this version is trusted for a first installation.
    let manager = start(&site, &[(&first, false)])?;
    let plan = prepare(&manager, &old).await?;
    let [item] = plan.items.as_slice() else {
        return Err("one plugin was expected".into());
    };
    assert_eq!(item.trust, "the RustHost project (verified)");
    let (catalogue, signature) = first.catalogue(1)?;
    manager.sources().accept(OFFICIAL, &catalogue, &signature)?;
    let store = &manager.engine.store;
    let id: PackageId = "thing".parse()?;
    store.prepare_folder(&id)?;
    fs::rename(&old, store.package_dir(&id))?;
    let record = Record {
        id: id.clone(),
        version: item.version.clone(),
        digest: store.open_package(&id)?.digest(),
        publisher: Some(first.public.clone()),
        source: Some(SourceId::official()),
        installed: true,
        enabled: false,
        monitor: false,
        approved: crate::plugins::store::Approvals::default(),
    };
    store.save_record(&record)?;

    // Later versions know another key, and then revoke the first one.
    let (catalogue, signature) = second.catalogue(2)?;
    for revoked in [false, true] {
        let manager = start(&site, &[(&second, false), (&first, revoked)])?;
        let accepted = manager.sources().accept(OFFICIAL, &catalogue, &signature);
        for message in [refusal(accepted)?, refusal(prepare(&manager, &new).await)?] {
            assert!(message.contains(NOT_ACCEPTED), "{message}");
            assert!(message.contains(&show_key(&first.public)), "{message}");
            assert!(message.contains(&show_key(&second.public)), "{message}");
        }
        // A key that this version does not know, and an answer to another question.
        let mut sources = manager.sources().clone();
        for (from, to) in [(&first, &third), (&third, &second)] {
            refusal(sources.change_key(OFFICIAL, &from.public, to.public.clone()))?;
        }
        let view = sources.views().into_iter().next().ok_or("no source")?;
        assert_eq!(view.key.as_ref(), Some(&first.public));
        assert_eq!(view.replacement.as_ref(), Some(&second.public));
        let shown = manager.details(&id)?.plugin;
        assert_eq!(shown.trust.contains("revoked"), revoked, "{}", shown.trust);
        assert_eq!(
            manager.engine.entry(&id).map(|entry| entry.record),
            Some(record.clone())
        );
        assert!(
            manager
                .engine
                .usable(&id)
                .is_err_and(|error| error.message.contains("disabled"))
        );
    }

    let keys = [(&second, false), (&first, true)];
    start(&site, &keys)?
        .sources()
        .change_key(OFFICIAL, &first.public, second.public.clone())?;
    // The answer counts from then on, and only for these two keys.
    let manager = start(&site, &keys)?;
    manager.sources().accept(OFFICIAL, &catalogue, &signature)?;
    let plan = prepare(&manager, &new).await?;
    assert!(matches!(plan.items.as_slice(), [item] if item.id == id && !item.foreign_data));
    let again = package(&site, "0.3.0", &first)?;
    let message = refusal(prepare(&manager, &again).await)?;
    assert!(
        message.contains("thing is signed by a revoked key"),
        "{message}"
    );

    let manager = start(&site, &[(&third, false), (&second, false), (&first, true)])?;
    let next = package(&site, "0.4.0", &third)?;
    let message = refusal(prepare(&manager, &next).await)?;
    assert!(message.contains(NOT_ACCEPTED), "{message}");
    // The accepted key still works until it is revoked.
    prepare(&manager, &new).await?;
    manager.sources().revoke(third.public.clone())?;
    let answer = manager
        .sources()
        .change_key(OFFICIAL, &second.public, third.public.clone());
    assert_eq!(refusal(answer)?, "this key is revoked");

    // An installation that began with a later key.
    let site = TestSite::new()?;
    let manager = start(&site, &[(&second, false), (&first, false)])?;
    manager.sources().settle_official(&second.public)?;
    let early = package(&site, "0.1.0", &first)?;
    let message = refusal(prepare(&manager, &early).await)?;
    assert!(message.contains("an earlier key"), "{message}");
    assert!(!message.contains("change-key"), "{message}");
    Ok(())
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
        signature: sha256(&later_sig),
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
    assert_eq!(fresh()?.offer(name)?.key, next.public);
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

/// Each package is valid on its own. Restore all the records together to
/// reach graphs that a normal installation plan would reject.
#[tokio::test]
async fn restored_cycles_block_only_reachable_required_services() -> TestResult {
    let site = TestSite::new()?;
    let signer = Signer::new()?;
    let manager = start(&site, &[])?;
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
    let manager = start(&site, &[])?;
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

/// Exercise official selection with disposable keys only. The release build
/// has no trust root yet, so end-to-end tests can only exercise custom HTTPS.
#[tokio::test]
async fn the_recommendation_selects_only_an_official_stable_release() -> TestResult {
    use crate::plugins::{
        install::{candidates, newest},
        tor::install_request,
    };
    use serde_json::json;

    let site = TestSite::new()?;
    let official = Signer::new()?;
    let custom = Signer::new()?;
    let manager = start(&site, &[(&official, false)])?;
    let request = install_request()?;
    let [
        Wanted::Plugin {
            id,
            version,
            source,
        },
    ] = request.wanted.as_slice()
    else {
        return Err("expected one catalogue item".into());
    };
    let release = |version: &str, protocol: u32| {
        json!({
            "version": version, "protocol": [protocol],
            "artifacts": [{"target": main_target(), "url": "https://localhost/fixture.rhp",
                "size": 4096, "sha256": sha256(b"fixture")}]
        })
    };
    let catalogue = |stable: &str| {
        serde_json::to_vec(&json!({
            "format":1, "serial":1, "generated":"2026-12-24T00:00:00Z",
            "publisher":{"name":"Test"},
            "plugins": [{"id": id, "name":"Test", "summary":"Test", "releases":[
                release("0.1.0",1),release(stable,1),release("1.0.0-beta.1",1),release("1.1.0",2)
            ]}]
        }))
    };
    let select = |sources: &Sources| -> TestResult<_> {
        let offers = candidates(&sources.offers());
        Ok(newest(
            id,
            source.as_deref(),
            version.as_ref(),
            None,
            &offers,
            sources,
        )?
        .cloned())
    };
    {
        let mut sources = manager.sources();
        sources.add(
            Some("custom".to_owned()),
            "https://localhost/other.json".to_owned(),
            custom.public.clone(),
        )?;
        let other = catalogue("0.9.0")?;
        let sig = custom.sign(&other)?;
        sources.accept("custom", &other, sig.as_bytes())?;
        assert!(sources.accept(OFFICIAL, &other, sig.as_bytes()).is_err());
        assert!(select(&sources)?.is_none());
        let bytes = catalogue("0.2.0")?;
        sources.accept(OFFICIAL, &bytes, official.sign(&bytes)?.as_bytes())?;
        let selected = select(&sources)?.ok_or("official release was missed")?;
        drop(sources);
        assert_eq!(selected.source(), Some(&SourceId::official()));
        assert_eq!(selected.publisher.as_ref(), Some(&official.public));
        assert_eq!(selected.version.to_string(), "0.2.0");
    }
    let package = dependency_package(&site, id.as_str(), "0.2.0", &official, &[])?;
    let plan = prepare(&manager, &package).await?;
    let [item] = plan.items.as_slice() else {
        return Err("missing fixture package".into());
    };
    assert_eq!(item.trust, "the RustHost project (verified)");
    assert_eq!(&item.id, id);
    assert!(manager.engine.installed(id).is_err());
    Ok(())
}
