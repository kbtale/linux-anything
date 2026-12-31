use super::IngestReport;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::Path,
};

#[derive(Deserialize)]
struct Snapshot {
    schema_version: u8,
    artifacts: Vec<Artifact>,
    root_causes: Vec<Root>,
    workflows: Vec<Flow>,
}

#[derive(Deserialize)]
struct Artifact {
    path: String,
    sha256: String,
}
#[derive(Deserialize)]
struct Root {
    key: String,
    artifacts: BTreeSet<String>,
}
#[derive(Deserialize)]
struct Flow {
    entry: String,
    reachable: BTreeSet<String>,
}

pub fn compare(path: &Path, report: &IngestReport) -> Result<Value> {
    let previous: Snapshot = serde_json::from_reader(File::open(path)?)
        .context("expected a v0.20.0 ingest report with workflows and root causes")?;
    ensure!(
        previous.schema_version == report.schema_version,
        "incompatible ingest schema"
    );
    let old: BTreeMap<_, _> = previous
        .artifacts
        .iter()
        .map(|a| (a.path.as_str(), &a.sha256))
        .collect();
    ensure!(
        old.len() == previous.artifacts.len(),
        "duplicate artifact in baseline"
    );
    let now: BTreeMap<_, _> = report
        .artifacts
        .iter()
        .map(|a| (a.path.as_str(), &a.sha256))
        .collect();
    let changed: BTreeSet<_> = old
        .keys()
        .chain(now.keys())
        .filter(|p| old.get(**p) != now.get(**p))
        .copied()
        .collect();
    let mut prior = BTreeMap::new();
    for cause in previous.root_causes {
        ensure!(
            prior.insert(cause.key, cause.artifacts).is_none(),
            "duplicate baseline root cause"
        );
    }
    let mut added = Vec::new();
    let mut expanded = BTreeMap::new();
    for cause in &report.root_causes {
        if let Some(paths) = prior.remove(&cause.key) {
            let growth: Vec<_> = cause.artifacts.difference(&paths).cloned().collect();
            if !growth.is_empty() {
                expanded.insert(&cause.key, growth);
            }
        } else {
            added.push(&cause.key);
        }
    }
    let mut removed: Vec<_> = Vec::new();
    let mut absent: Vec<_> = Vec::new();
    for (key, paths) in prior {
        if paths
            .iter()
            .all(|p| now.contains_key(p.split('!').next().unwrap_or_default()))
        {
            absent.push(key);
        } else {
            removed.push(key);
        }
    }
    let mut rerun = BTreeSet::new();
    let mut previous_flows: BTreeMap<_, _> = previous
        .workflows
        .into_iter()
        .map(|f| (f.entry, f.reachable))
        .collect();
    for flow in &report.workflows {
        let differs = previous_flows.remove(&flow.entry).as_ref() != Some(&flow.reachable);
        if differs
            || flow.reachable.iter().any(|dependency| {
                changed.iter().any(|p| {
                    dependency == *p
                        || dependency
                            .strip_prefix(*p)
                            .is_some_and(|s| s.starts_with('!'))
                })
            })
        {
            rerun.insert(&flow.entry);
        }
    }
    let next = report
        .root_causes
        .iter()
        .find(|c| added.contains(&&c.key) || expanded.contains_key(&c.key))
        .or_else(|| report.root_causes.first())
        .map(|cause| json!({"key":cause.key,"action":cause.recommendation}));
    Ok(json!({
        "evidence":"static-inventory",
        "changed_artifacts":changed,
        "new_causes":added,
        "expanded_causes":expanded,
        "no_longer_detected":absent,
        "removed_scope":removed,
        "removed_workflows":previous_flows.into_keys().collect::<Vec<_>>(),
        "recheck_workflows":rerun,
        "next":next
    }))
}
