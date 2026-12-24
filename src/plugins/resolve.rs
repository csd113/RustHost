//! Which packages an installation needs. Pure: it reads and changes nothing.

use std::collections::{BTreeMap, BTreeSet};

use rusthost_package::{
    Version, VersionReq,
    id::PackageId,
    manifest::{HostRequest, PluginDependency},
    signature::PublisherKey,
};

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
    pub source: String,
    pub url: String,
    pub sha256: String,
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
    pub fn source(&self) -> Option<&str> {
        match &self.origin {
            Origin::File => None,
            Origin::Catalogue(listing) => Some(&listing.source),
        }
    }
}

/// A plugin that is installed.
#[derive(Debug, Clone)]
pub struct Present {
    pub version: Version,
    pub publisher: Option<PublisherKey>,
    /// The catalogue source it came from, or `None` for a local file.
    pub source: Option<String>,
    pub needs: Vec<PluginDependency>,
}

pub struct Situation<'a> {
    pub installed: BTreeMap<PackageId, Present>,
    /// Compatible packages from trusted catalogues.
    pub offers: Vec<Candidate>,
    /// Whether the second key was accepted as the successor of the first, for
    /// what came from a source.
    pub is_successor: &'a dyn Fn(Option<&str>, &PublisherKey, &PublisherKey) -> bool,
    /// Names the platform in messages.
    pub target: &'a str,
}

/// One plugin's requirement on another.
struct Need<'a> {
    by: &'a PackageId,
    version: &'a VersionReq,
    /// `None` when neither the dependency nor its declarer has a publisher.
    /// Then only what the operator chose by hand can satisfy it.
    publisher: Option<PublisherKey>,
    /// The source of the plugin that needs it.
    source: Option<&'a str>,
}

impl Situation<'_> {
    fn same_publisher(
        &self,
        source: Option<&str>,
        wanted: &PublisherKey,
        actual: &PublisherKey,
    ) -> bool {
        wanted == actual
            || (self.is_successor)(source, wanted, actual)
            || (self.is_successor)(source, actual, wanted)
    }

    fn satisfied(
        &self,
        needs: &[Need<'_>],
        version: &Version,
        publisher: Option<&PublisherKey>,
    ) -> bool {
        needs.iter().all(|need| {
            need.version.matches(version)
                && need.publisher.as_ref().is_none_or(|wanted| {
                    publisher.is_some_and(|actual| self.same_publisher(need.source, wanted, actual))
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
                needs.iter().all(|need| need.publisher.is_some()) || offer.publisher.is_none()
            })
            .filter(|offer| self.satisfied(needs, &offer.version, offer.publisher.as_ref()))
            .filter(|offer| {
                installed.is_none_or(|present| {
                    offer.version > present.version
                        && match (&present.publisher, &offer.publisher) {
                            (Some(old), Some(new)) => {
                                let source = present.source.as_deref();
                                old == new || (self.is_successor)(source, old, new)
                            }
                            (None, None) => true,
                            _ => false,
                        }
                })
            })
            .max_by(|left, right| left.version.cmp(&right.version))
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
                .map(|candidate| (&candidate.version, candidate.publisher.as_ref()))
                .or_else(|| {
                    let present = situation.installed.get(&id)?;
                    Some((&present.version, present.publisher.as_ref()))
                });
            if current.is_some_and(|(version, key)| situation.satisfied(&needs, version, key)) {
                continue;
            }
            match situation.best(&id, &needs) {
                Some(offer) if !goal_ids.contains(&id) => found.push(offer.clone()),
                _ => problems.push(explain(&id, &needs, current, situation)),
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        if found.is_empty() && unneeded.is_empty() {
            let graph = graph(&chosen, situation);
            if let Some(cycle) = find_cycle(&graph) {
                return Err(vec![describe_cycle(&cycle)]);
            }
            return Ok(in_order(chosen, &graph));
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
                   source: Option<&'a str>,
                   needs: &'a PluginDependency| {
        let named = needs.publisher.as_ref().and_then(|key| key.parse().ok());
        requirements
            .entry(needs.id.clone())
            .or_default()
            .push(Need {
                by,
                version: &needs.version,
                publisher: named.or_else(|| key.cloned()),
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
                    let source = present.source.as_deref();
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
    current: Option<(&Version, Option<&PublisherKey>)>,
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
                "it is not installed and no trusted source offers it; add the file \
                 {id}-<version>-{}.rhp",
                situation.target
            )
        },
        |(version, _)| format!("{id} {version} does not fit, and no newer version does"),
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

/// The first dependency cycle, with its first plugin repeated at the end.
pub fn find_cycle(graph: &BTreeMap<PackageId, Vec<PackageId>>) -> Option<Vec<PackageId>> {
    fn visit(
        id: &PackageId,
        graph: &BTreeMap<PackageId, Vec<PackageId>>,
        path: &mut Vec<PackageId>,
        done: &mut BTreeSet<PackageId>,
    ) -> Option<Vec<PackageId>> {
        if let Some(start) = path.iter().position(|seen| seen == id) {
            let mut cycle: Vec<PackageId> = path.iter().skip(start).cloned().collect();
            cycle.push(id.clone());
            return Some(cycle);
        }
        if done.contains(id) {
            return None;
        }
        path.push(id.clone());
        let found = graph
            .get(id)
            .into_iter()
            .flatten()
            .find_map(|next| visit(next, graph, path, done));
        path.pop();
        done.insert(id.clone());
        found
    }
    let mut done = BTreeSet::new();
    graph
        .keys()
        .find_map(|id| visit(id, graph, &mut Vec::new(), &mut done))
}

pub fn describe_cycle(cycle: &[PackageId]) -> String {
    let names: Vec<&str> = cycle.iter().map(PackageId::as_str).collect();
    format!(
        "plugins may not depend on each other: {}",
        names.join(" → ")
    )
}

/// Dependencies before the plugins that use them. The graph has no cycles.
fn in_order(
    mut chosen: BTreeMap<PackageId, Candidate>,
    graph: &BTreeMap<PackageId, Vec<PackageId>>,
) -> Vec<Candidate> {
    let mut ordered = Vec::new();
    while !chosen.is_empty() {
        let ready: Vec<PackageId> = chosen
            .keys()
            .filter(|id| {
                graph
                    .get(*id)
                    .is_none_or(|needs| !needs.iter().any(|need| chosen.contains_key(need)))
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            break;
        }
        ordered.extend(ready.iter().filter_map(|id| chosen.remove(id)));
    }
    ordered
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/resolve.rs"]
mod tests;
