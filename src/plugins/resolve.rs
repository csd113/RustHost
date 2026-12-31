//! Which packages an installation needs. Pure: it reads and changes nothing.

use std::collections::{BTreeMap, BTreeSet};

use rusthost_package::{
    Version, VersionReq,
    id::PackageId,
    manifest::{HostRequest, PluginDependency},
    signature::PublisherKey,
};

use super::sources::SourceId;

/// Bounds a search in which two requirements keep replacing each other.
const MAX_ROUNDS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A checked local package.
    File,
    Catalogue(Listing),
}

/// Where a catalogue says a package is, and what it says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub source: SourceId,
    pub url: String,
    pub sha256: String,
    pub target: String,
    pub protocols: BTreeSet<u32>,
    pub host: Vec<HostRequest>,
    pub notes: String,
}

/// A package that could be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: PackageId,
    pub version: Version,
    pub publisher: Option<PublisherKey>,
    pub needs: Vec<PluginDependency>,
    pub origin: Origin,
    pub size: u64,
}

impl Candidate {
    /// The catalogue source it comes from, or `None` for a local file.
    pub const fn source(&self) -> Option<&SourceId> {
        match &self.origin {
            Origin::File => None,
            Origin::Catalogue(listing) => Some(&listing.source),
        }
    }

    /// At the same version precedence, preserve the installed source (and
    /// callers' grants to it) before using build metadata to break a tie.
    pub(super) fn compare_update(
        &self,
        other: &Self,
        installed: Option<&Present>,
    ) -> std::cmp::Ordering {
        let original = installed.and_then(|present| present.source.as_ref());
        self.version
            .cmp_precedence(&other.version)
            .then_with(|| (self.source() == original).cmp(&(other.source() == original)))
            .then_with(|| self.version.cmp(&other.version))
    }
}

/// A plugin that is installed.
#[derive(Debug, Clone)]
pub struct Present {
    pub version: Version,
    pub publisher: Option<PublisherKey>,
    /// The catalogue source it came from, or `None` for a local file.
    pub source: Option<SourceId>,
    pub needs: Vec<PluginDependency>,
}

type ConfirmedChange<'a> =
    dyn Fn(Option<&SourceId>, Option<&SourceId>, &PublisherKey, &PublisherKey) -> bool + 'a;

pub struct Situation<'a> {
    pub installed: BTreeMap<PackageId, Present>,
    /// Compatible packages from trusted catalogues.
    pub offers: Vec<Candidate>,
    /// Whether the second key was accepted as the successor of the first, for
    /// what came from a source.
    pub is_successor: &'a ConfirmedChange<'a>,
    /// Names the platform in messages.
    pub target: &'a str,
}

/// One plugin's requirement on another.
struct Need<'a> {
    by: &'a PackageId,
    version: &'a VersionReq,
    /// Without a key, an official caller requires the official source.
    /// For unsigned local callers the operator must choose the package.
    publisher: Option<PublisherKey>,
    /// The source of the plugin that needs it.
    source: Option<&'a SourceId>,
}

impl Situation<'_> {
    fn same_publisher(
        &self,
        source: Option<&SourceId>,
        candidate: Option<&SourceId>,
        wanted: &PublisherKey,
        actual: &PublisherKey,
    ) -> bool {
        wanted == actual || (self.is_successor)(source, candidate, wanted, actual)
    }

    fn satisfied(
        &self,
        needs: &[Need<'_>],
        version: &Version,
        publisher: Option<&PublisherKey>,
        candidate: Option<&SourceId>,
    ) -> bool {
        needs.iter().all(|need| {
            need.version.matches(version)
                && (need.publisher.is_some()
                    || !need.source.is_some_and(SourceId::is_official)
                    || need.source == candidate)
                && need.publisher.as_ref().is_none_or(|wanted| {
                    publisher.is_some_and(|actual| {
                        self.same_publisher(need.source, candidate, wanted, actual)
                    })
                })
        })
    }

    /// Newest offer that meets every need. Never a downgrade, and never another
    /// publisher than the installed one.
    fn best(&self, id: &PackageId, needs: &[Need<'_>]) -> Option<&Candidate> {
        let installed = self.installed.get(id);
        self.offers
            .iter()
            .filter(|offer| offer.id == *id && offer.version.pre.is_empty())
            .filter(|offer| {
                needs.iter().all(|need| {
                    need.publisher.is_some() || need.source.is_some_and(SourceId::is_official)
                }) || (offer.publisher.is_none() && offer.source().is_none())
            })
            .filter(|offer| {
                self.satisfied(
                    needs,
                    &offer.version,
                    offer.publisher.as_ref(),
                    offer.source(),
                )
            })
            .filter(|offer| {
                installed.is_none_or(|present| {
                    offer.version.cmp_precedence(&present.version).is_gt()
                        && match (&present.publisher, &offer.publisher) {
                            (Some(old), Some(new)) => {
                                let source = present.source.as_ref();
                                self.same_publisher(source, offer.source(), old, new)
                            }
                            (None, None) => present.source.as_ref() == offer.source(),
                            _ => false,
                        }
                })
            })
            .max_by(|a, b| a.compare_update(b, installed))
    }
}

/// Everything to install for `goals`, dependencies first.
///
/// `with` names the optional dependencies the operator chose.
///
/// # Errors
/// Lists what is missing, what conflicts, or the cycle.
pub fn resolve(
    goals: Vec<Candidate>,
    with: &BTreeSet<PackageId>,
    situation: &Situation<'_>,
) -> Result<Vec<Candidate>, Vec<String>> {
    let goal_ids: BTreeSet<PackageId> = goals.iter().map(|goal| goal.id.clone()).collect();
    let mut chosen: BTreeMap<PackageId, Candidate> = goals
        .into_iter()
        .map(|goal| (goal.id.clone(), goal))
        .collect();
    for _ in 0..MAX_ROUNDS {
        let mut found = Vec::new();
        let mut problems = Vec::new();
        let requirements = requirements(&chosen, with, situation);
        // Left over from a version that was replaced meanwhile.
        let unneeded: Vec<PackageId> = chosen
            .keys()
            .filter(|id| !goal_ids.contains(*id) && !requirements.contains_key(*id))
            .cloned()
            .collect();
        for (id, needs) in requirements {
            let current = chosen
                .get(&id)
                .map(|candidate| {
                    (
                        &candidate.version,
                        candidate.publisher.as_ref(),
                        candidate.source(),
                    )
                })
                .or_else(|| {
                    let present = situation.installed.get(&id)?;
                    Some((
                        &present.version,
                        present.publisher.as_ref(),
                        present.source.as_ref(),
                    ))
                });
            if current.is_some_and(|(version, key, source)| {
                situation.satisfied(&needs, version, key, source)
            }) {
                continue;
            }
            match situation.best(&id, &needs) {
                Some(offer) if !goal_ids.contains(&id) => found.push(offer.clone()),
                _ => problems.push(explain(
                    &id,
                    &needs,
                    current.map(|(version, _, _)| version),
                    situation,
                )),
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        if found.is_empty() && unneeded.is_empty() {
            let graph = graph(&chosen, situation);
            // Complete dependencies first, including paths through installed
            // plugins. Every published prefix must be safe if a later step fails.
            let mut ordered = Vec::with_capacity(chosen.len());
            visit_graph(
                graph.keys(),
                |id| Ok(graph.get(id).into_iter().flatten().collect()),
                |id| {
                    if let Some(candidate) = chosen.remove(id) {
                        ordered.push(candidate);
                    }
                },
            )
            .map_err(|error| vec![error.message])?;
            return Ok(ordered);
        }
        chosen.retain(|id, _| !unneeded.contains(id));
        chosen.extend(found.into_iter().map(|offer| (offer.id.clone(), offer)));
    }
    Err(vec![
        "the requirements contradict each other; install the dependencies one by one".to_owned(),
    ])
}

fn requirements<'a>(
    chosen: &'a BTreeMap<PackageId, Candidate>,
    with: &BTreeSet<PackageId>,
    situation: &'a Situation<'_>,
) -> BTreeMap<PackageId, Vec<Need<'a>>> {
    let mut requirements: BTreeMap<PackageId, Vec<Need<'a>>> = BTreeMap::new();
    let mut add = |by: &'a PackageId,
                   key: Option<&PublisherKey>,
                   source: Option<&'a SourceId>,
                   needs: &'a PluginDependency| {
        let named = needs.publisher.as_ref();
        requirements
            .entry(needs.id.clone())
            .or_default()
            .push(Need {
                by,
                version: &needs.version,
                publisher: named.or(key).cloned(),
                source,
            });
    };
    for (id, candidate) in chosen {
        for need in &candidate.needs {
            if need.required || with.contains(&need.id) {
                add(id, candidate.publisher.as_ref(), candidate.source(), need);
            }
        }
    }
    // Replacing a plugin must not break the ones that already depend on it.
    for (id, present) in &situation.installed {
        if !chosen.contains_key(id) {
            for need in &present.needs {
                if need.required && chosen.contains_key(&need.id) {
                    let source = present.source.as_ref();
                    add(id, present.publisher.as_ref(), source, need);
                }
            }
        }
    }
    requirements
}

fn explain(
    id: &PackageId,
    needs: &[Need<'_>],
    current: Option<&Version>,
    situation: &Situation<'_>,
) -> String {
    let mut wanted: Vec<String> = needs
        .iter()
        .map(|need| {
            let publisher = need
                .publisher
                .as_ref()
                .map_or_else(String::new, |key| format!(" from publisher {key}"));
            format!("{} needs {id} {}{publisher}", need.by, need.version)
        })
        .collect();
    wanted.push(current.map_or_else(
        || {
            format!(
                "it is not installed or available for this review; add the file \
                 {id}-<version>-{}.rhp",
                situation.target
            )
        },
        |version| {
            format!(
                "neither {id} {version} nor any available newer version meets these requirements"
            )
        },
    ));
    wanted.join("; ")
}

/// Who depends on whom, optional dependencies included.
fn graph(
    chosen: &BTreeMap<PackageId, Candidate>,
    situation: &Situation<'_>,
) -> BTreeMap<PackageId, Vec<PackageId>> {
    let ids = |needs: &[PluginDependency]| needs.iter().map(|need| need.id.clone()).collect();
    let mut graph: BTreeMap<PackageId, Vec<PackageId>> = situation
        .installed
        .iter()
        .map(|(id, present)| (id.clone(), ids(&present.needs)))
        .collect();
    graph.extend(
        chosen
            .iter()
            .map(|(id, candidate)| (id.clone(), ids(&candidate.needs))),
    );
    graph
}

/// Visit each reachable plugin once, checking every outgoing edge. Keep the
/// current path separately from completed subtrees. The explicit stack also
/// bounds call-stack use when a restored graph has an unusually long chain.
pub(super) fn check_graph<'a>(
    roots: impl IntoIterator<Item = &'a PackageId>,
    children: impl FnMut(&'a PackageId) -> super::failure::Result<Vec<&'a PackageId>>,
) -> super::failure::Result<()> {
    visit_graph(roots, children, |_| {})
}

fn visit_graph<'a>(
    roots: impl IntoIterator<Item = &'a PackageId>,
    mut children: impl FnMut(&'a PackageId) -> super::failure::Result<Vec<&'a PackageId>>,
    mut complete: impl FnMut(&'a PackageId),
) -> super::failure::Result<()> {
    enum Visit<'a> {
        Enter(&'a PackageId),
        Leave(&'a PackageId),
    }

    let mut active = BTreeMap::new();
    let mut path = Vec::new();
    let mut done = BTreeSet::new();
    for root in roots {
        let mut stack = vec![Visit::Enter(root)];
        while let Some(step) = stack.pop() {
            match step {
                Visit::Leave(id) => {
                    active.remove(id);
                    path.pop();
                    done.insert(id);
                    complete(id);
                }
                Visit::Enter(id) if done.contains(id) => {}
                Visit::Enter(id) => {
                    if let Some(start) = active.insert(id, path.len()) {
                        let mut cycle: Vec<&str> = path.iter().skip(start).copied().collect();
                        cycle.push(id.as_str());
                        return Err(super::failure::refuse(
                            super::failure::DEPENDENCY,
                            format!(
                                "plugins may not depend on each other: {}",
                                cycle.join(" → ")
                            ),
                        ));
                    }
                    path.push(id.as_str());
                    stack.push(Visit::Leave(id));
                    stack.extend(children(id)?.into_iter().rev().map(Visit::Enter));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/resolve.rs"]
mod tests;
