use std::error::Error;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

fn needs(id: &str, version: &str, required: bool) -> Result<PluginDependency, Box<dyn Error>> {
    Ok(PluginDependency {
        id: id.parse()?,
        version: version.parse()?,
        operations: Vec::new(),
        required,
        reason: String::new(),
        publisher: None,
    })
}

fn candidate(
    id: &str,
    version: &str,
    needs: Vec<PluginDependency>,
) -> Result<Candidate, Box<dyn Error>> {
    Ok(Candidate {
        id: id.parse()?,
        version: version.parse()?,
        publisher: None,
        needs,
        origin: Origin::File,
        size: 0,
    })
}

fn situation(offers: Vec<Candidate>) -> Situation<'static> {
    Situation {
        installed: BTreeMap::new(),
        offers,
        is_successor: &|_, _, _, _| false,
        target: "test",
    }
}

/// Detects a wrong version choice, a wrong activation order, and an optional
/// dependency that is installed without being chosen.
#[test]
fn picks_the_newest_version_that_every_plugin_accepts() -> TestResult {
    let offers = vec![
        candidate("base", "1.0.0", vec![])?,
        candidate("base", "1.4.0", vec![])?,
        candidate("base", "1.9.0", vec![])?,
        candidate("base", "2.0.0", vec![])?,
        candidate("base", "1.8.0-beta", vec![])?,
        candidate("middle", "1.0.0", vec![needs("base", "<1.9", true)?])?,
        candidate("extra", "1.0.0", vec![])?,
    ];
    let goal = candidate(
        "app-plugin",
        "1.0.0",
        vec![
            needs("base", "^1", true)?,
            needs("middle", "^1", true)?,
            needs("extra", "^1", false)?,
        ],
    )?;
    let names = |plan: Vec<Candidate>| -> Vec<String> {
        plan.iter()
            .map(|item| format!("{} {}", item.id, item.version))
            .collect()
    };
    let situation = situation(offers);
    let plan = resolve(vec![goal.clone()], &BTreeSet::new(), &situation)
        .map_err(|problems| problems.join("\n"))?;
    // The first pick, 1.9.0, had to be replaced.
    let problem = resolve(
        vec![candidate(
            "other",
            "1.0.0",
            vec![needs("base", "^3", true)?],
        )?],
        &BTreeSet::new(),
        &situation,
    );
    assert_eq!(
        names(plan),
        ["base 1.4.0", "middle 1.0.0", "app-plugin 1.0.0"]
    );
    assert!(problem.is_err_and(|problems| problems.join("").contains("other needs base ^3")));

    let with = BTreeSet::from(["extra".parse()?]);
    let plan = resolve(vec![goal], &with, &situation).map_err(|problems| problems.join("\n"))?;
    assert!(names(plan).contains(&"extra 1.0.0".to_owned()));
    Ok(())
}

/// Detects an update that breaks an installed plugin, and a cycle that goes
/// through an optional dependency.
#[test]
fn refuses_updates_that_break_others_and_cycles() -> TestResult {
    let mut situation = situation(vec![]);
    for (id, version, needs) in [
        ("base", "1.0.0", vec![needs("alpha", "^1", false)?]),
        ("user", "1.0.0", vec![needs("base", "^1", true)?]),
    ] {
        let present = Present {
            version: version.parse()?,
            publisher: None,
            source: None,
            needs,
        };
        situation.installed.insert(id.parse()?, present);
    }
    let breaking = resolve(
        vec![candidate("base", "2.0.0", vec![])?],
        &BTreeSet::new(),
        &situation,
    );
    assert!(breaking.is_err_and(|problems| problems.join("").contains("user needs base ^1")));
    let cycle = resolve(
        vec![candidate(
            "base",
            "1.1.0",
            vec![needs("user", "^1", false)?],
        )?],
        &BTreeSet::new(),
        &situation,
    );
    assert!(cycle.is_err_and(|problems| problems.join("").contains("base → user → base")));
    // Adding alpha -> user before replacing base would close a cycle
    // through the installed user if base then failed to start.
    let batch = resolve(
        vec![
            candidate("alpha", "1.0.0", vec![needs("user", "^1", true)?])?,
            candidate("base", "1.1.0", vec![])?,
        ],
        &BTreeSet::new(),
        &situation,
    )
    .map_err(|problems| problems.join("\n"))?;
    assert_eq!(
        batch
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["base", "alpha"]
    );
    Ok(())
}

/// Each successive pair shares both children. Counting expansions catches
/// exponential work without relying on timings or leaving a stuck worker.
#[test]
fn a_shared_subtree_is_checked_once() -> TestResult {
    let nodes = (0..64)
        .map(|index| format!("node-{index}").parse())
        .collect::<Result<Vec<PackageId>, _>>()?;
    let mut seen = BTreeSet::new();
    check_graph(nodes.iter().take(2), |id| {
        assert!(seen.insert(id));
        let position = nodes
            .iter()
            .position(|item| item == id)
            .ok_or_else(|| crate::plugins::failure::refuse("unknown", "unexpected dependency"))?;
        Ok(nodes.iter().skip(position / 2 * 2 + 2).take(2).collect())
    })?;
    assert_eq!(seen.len(), nodes.len());
    Ok(())
}
