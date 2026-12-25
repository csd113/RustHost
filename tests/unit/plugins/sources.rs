use std::{error::Error, fs, sync::Arc};

use minisign::{KeyAlgorithm, KeyPair};
use rusthost_package::container::sums::{SIGNATURE, SUMS, Sums};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{
    app::activate::{Host, gate},
    config::Config,
    plugins::{
        engine::{Engine, Environment},
        install::{PrepareRequest, Wanted},
        manage::Manager,
        platform::main_target,
        store::Record,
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
    let folder = site.data_dir().join(format!("thing-{version}"));
    let program = fs::read(std::env::current_exe()?)?;
    let program = program.get(..4096).ok_or("the test program is too small")?;
    let manifest = format!(
        "format = 1\nid = \"thing\"\nname = \"Thing\"\nversion = \"{version}\"\n\
         description = \"A test plugin\"\nlicense = \"MIT\"\n\
         [compatibility]\nprotocol = [1]\ntarget = \"{}\"\n\
         [process]\nexecutable = \"bin/thing.exe\"\n\
         [[operations]]\nid = \"thing.look\"\nsummary = \"Test\"\npermission = \"Test\"\n\
         since = \"0.1.0\"\nkind = \"request\"\ncallers = [\"operator\"]\n\
         params = \"schemas/none.json\"\nresult = \"schemas/none.json\"\n",
        main_target()
    );
    let mut sums = Sums::default();
    for (name, content) in [
        ("plugin.toml", manifest.as_bytes()),
        ("README.md", b"A test plugin"),
        ("LICENSE", b"MIT"),
        ("bin/thing.exe", program),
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
    let manager = Manager::new(engine, Arc::new(app));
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
        source: Some(OFFICIAL.to_owned()),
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
    assert!(plan.items.iter().all(|item| !item.foreign_data));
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
