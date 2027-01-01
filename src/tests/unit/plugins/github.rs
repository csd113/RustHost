use std::error::Error;

use serde_json::json;

use super::{CATALOGUE, REPOSITORY, Release, sha256, url, verify};
use crate::{
    plugins::{
        installation::{
            compatibility::main_target,
            install::{Wanted, candidates, newest},
            sources::{OFFICIAL, SourceId, Sources},
        },
        integrations::tor::install_request,
    },
    test_support::TestSite,
};

/// A matching checksum by itself must never grant official provenance.
/// Exercise the same release metadata, cache and selection used by Tor setup.
#[test]
fn only_an_immutable_official_release_can_supply_the_recommendation() -> Result<(), Box<dyn Error>>
{
    let site = TestSite::new()?;
    let folder = site.data_dir().join("catalogues");
    let mut sources = Sources::load(folder.clone())?;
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
    assert!(request.refresh);
    assert_eq!(source.as_deref(), Some(OFFICIAL));
    let target = main_target();
    let tag = "rusthost-arti-v0.1.0";
    let file = format!("rusthost-arti-0.1.0-{target}.rhp");
    let package = b"example";
    let actor = json!({"id":41_898_282, "login":"github-actions[bot]"});
    let asset = |name: &str, bytes: &[u8]| {
        json!({
            "name":name, "state":"uploaded", "size":bytes.len(), "uploader":actor,
            "browser_download_url": url(tag, name), "digest":format!("sha256:{}",sha256(bytes))
        })
    };
    let bytes = serde_json::to_vec(&json!({
        "format":1, "serial":1, "generated":"2026-12-27T00:00:00Z",
        "publisher":{"name":"RustHost","homepage":format!("https://github.com/{REPOSITORY}")},
        "plugins":[{"id":id, "name":"Test", "summary":"Fixture", "releases":[{
            "version":"0.1.0","protocol":[1],"artifacts":[{"target":target,
            "url":url(tag,&file),"size":package.len(),"sha256":sha256(package)}]
        },{
            "version":"0.2.0","protocol":[2],"artifacts":[{"target":target,
            "url":url("rusthost-arti-v0.2.0",&file.replace("0.1.0","0.2.0")),
            "size":package.len(),"sha256":sha256(package)}]
        }]},{"id":"rusthost-tools","name":"Portable","summary":"Fixture","releases":[{
            "version":"0.1.0","protocol":[1],"artifacts":[{"target":"wasm32-wasip2",
            "url":url("rusthost-tools-v0.1.0","rusthost-tools-0.1.0-wasm32-wasip2.rhp"),
            "size":package.len(),"sha256":sha256(package)}]
        }]}]
    }))?;
    let release: Release = serde_json::from_value(json!({
        "tag_name":tag,"author":actor,"draft":false,"prerelease":false,
        "published_at":"2026-12-27T00:00:00Z", "immutable":true,
        "html_url":format!("https://github.com/{REPOSITORY}/releases/tag/{tag}"),
        "assets":[asset(CATALOGUE,&bytes), asset(&file,package)]
    }))?;
    assert!(sources.accept(OFFICIAL, &bytes, b"").is_err());
    sources.accept_official(&verify(&release, bytes.clone())?)?;
    let reopened = Sources::load(folder)?;
    let offers = candidates(&reopened.offers());
    let portable = newest(
        &"rusthost-tools".parse()?,
        Some(OFFICIAL),
        None,
        None,
        &offers,
        &reopened,
    )?
    .ok_or("portable release missed by native catalogue selection")?;
    assert_eq!(portable.source(), Some(&SourceId::official()));
    let chosen = newest(
        id,
        source.as_deref(),
        version.as_ref(),
        None,
        &offers,
        &reopened,
    )?
    .ok_or("missing official release")?;
    assert_eq!(chosen.source(), Some(&SourceId::official()));
    assert!(chosen.publisher.is_none());
    assert_eq!(chosen.version.to_string(), "0.1.0");

    let mut changed = bytes.clone();
    changed.reverse();
    assert!(verify(&release, changed).is_err());
    let mut wrong = release;
    wrong.prerelease = true;
    assert!(verify(&wrong, bytes.clone()).is_err());
    wrong.prerelease = false;
    wrong.immutable = false;
    assert!(verify(&wrong, bytes.clone()).is_err());
    wrong.immutable = true;
    wrong.author.id = 1;
    assert!(verify(&wrong, bytes.clone()).is_err());
    wrong.author.id = 41_898_282;
    let archive = wrong.assets.last_mut().ok_or("no archive")?;
    archive.digest = format!("sha256:{}", sha256(b"changed"));
    assert!(verify(&wrong, bytes.clone()).is_err());
    wrong.assets.last_mut().ok_or("no archive")?.digest.clear();
    assert!(verify(&wrong, bytes).is_err());
    Ok(())
}
