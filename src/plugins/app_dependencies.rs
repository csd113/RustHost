//! Read-only application dependency suggestions. Only the operator can
//! request a download, through the normal plugin manager and resolver.

use rusthost_package::manifest::{CallerKind, PluginDependency, PluginManifest};

use super::{
    engine::Engine,
    failure::Result,
    install::{candidates, continues, installed, newest},
    resolve::Candidate,
    sources::Sources,
};
use crate::app::{
    record::Approved,
    views::{PlannedPlugin, PluginOffer},
};

/// A plugin update can remove an operation even if the version still
/// matches. Tell the operator before switching, using the same check
/// that guards application calls.
pub(super) fn impact(
    application: &Result<Option<Approved>>,
    manifest: &PluginManifest,
    candidate: &Candidate,
    sources: &Sources,
) -> Option<String> {
    let Ok(application) = application else {
        return Some(
            "Could not verify which application features use this plugin. Check application status"
                .to_owned(),
        );
    };
    let application = application.as_ref()?;
    let grant = application.plugins.get(&manifest.id)?;
    let problem = grant
        .check_target(
            manifest,
            (candidate.publisher.as_ref(), candidate.source()),
            sources,
            CallerKind::App,
            |_| true,
        )
        .err()?;
    let need = application.declaration.plugins.get(&manifest.id)?;
    let effect = if need.required {
        "will be unavailable (503)"
    } else {
        "will lose a feature"
    };
    Some(format!(
        "Application {} {effect}: {}",
        application.id, problem.message
    ))
}

impl Engine {
    /// Show a choice per trusted source. Never guess between publishers.
    /// No network, staging, plugin launches or changes of trust happen here.
    pub(crate) fn suggest_plugins(
        &self,
        needs: &[PluginDependency],
        planned: &mut [PlannedPlugin],
    ) {
        if !planned.iter().any(|item| item.problem.is_some()) {
            return;
        }
        let Ok(sources) = self.sources().map(|sources| sources.clone()) else {
            return;
        };
        let entries = self.entries();
        let present = installed(&entries);
        let catalogues = sources.offers();
        let mut offers = candidates(&catalogues);
        // Apply the application's constraints before choosing the newest
        // release. The catalogue does not attest operation access.
        offers.retain(|candidate| {
            let Some(need) = needs.iter().find(|need| need.id == candidate.id) else {
                return false;
            };
            need.version.matches(&candidate.version)
                && need.publisher.as_ref().is_none_or(|wanted| {
                    candidate.publisher.as_ref().is_some_and(|key| {
                        sources.is_successor(None, candidate.source(), wanted, key)
                    })
                })
                && entries.get(&need.id).is_none_or(|entry| {
                    entry.record.installed
                        || (!candidate
                            .version
                            .cmp_precedence(&entry.record.version)
                            .is_lt()
                            && continues(&entry.record, candidate, &sources))
                })
        });
        for item in planned.iter_mut().filter(|item| item.problem.is_some()) {
            let current = present.get(&item.id);
            for catalogue in &catalogues {
                let name = &catalogue.source.name;
                if let Ok(Some(candidate)) =
                    newest(&item.id, Some(name), None, current, &offers, &sources)
                {
                    item.offers.push(PluginOffer {
                        version: candidate.version.clone(),
                        source: name.clone(),
                        publisher: catalogue.key.clone(),
                        size: candidate.size,
                    });
                }
            }
        }
    }
}
