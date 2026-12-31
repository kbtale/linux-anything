use super::closure::{DotnetClosureReport, ManagedSnapshot, TIER1};
use anyhow::{Result, bail, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize)]
pub struct Workflow {
    pub entry: String,
    pub reachable: BTreeSet<String>,
    pub blockers: BTreeMap<String, Vec<String>>,
    pub unresolved: BTreeMap<String, Vec<String>>,
    pub native_imports: BTreeMap<String, BTreeSet<String>>,
    pub dynamic_loading: BTreeSet<String>,
    pub evidence: &'static str,
}

pub fn analyze(
    closure: Option<&DotnetClosureReport>,
    snapshots: &[ManagedSnapshot],
    requested: &[String],
) -> Result<Vec<Workflow>> {
    let Some(closure) = closure else {
        ensure!(
            requested.is_empty(),
            "no managed entry points in this inventory"
        );
        return Ok(vec![]);
    };
    let index: BTreeMap<_, _> = closure
        .assemblies
        .iter()
        .map(|a| (a.path.as_str(), a))
        .collect();
    let discovered: BTreeSet<_> = snapshots
        .iter()
        .filter(|s| s.info.entry_point.is_some())
        .map(|s| s.path.clone())
        .collect();
    let roots = if requested.is_empty() {
        discovered
    } else {
        requested.iter().cloned().collect()
    };
    let mut out = vec![];
    for entry in roots {
        if !index.contains_key(entry.as_str()) {
            bail!("unknown managed entry path {entry}, use the inventory's assembly path");
        }
        let mut workflow = Workflow {
            entry: entry.clone(),
            reachable: BTreeSet::new(),
            blockers: BTreeMap::new(),
            unresolved: BTreeMap::new(),
            native_imports: BTreeMap::new(),
            dynamic_loading: BTreeSet::new(),
            evidence: "static-assembly-references",
        };
        let mut queue = vec![entry.as_str()];
        while let Some(path) = queue.pop() {
            if !workflow.reachable.insert(path.into()) {
                continue;
            }
            let item = index[path];
            if item.tier != TIER1 {
                workflow.blockers.insert(path.into(), item.reasons.clone());
            }
            let issues: Vec<_> = item
                .resolution_issues
                .iter()
                .chain(&item.missing_dependencies)
                .cloned()
                .collect();
            if !issues.is_empty() {
                workflow.unresolved.insert(path.into(), issues);
            }
            if !item.plugin_host_apis.is_empty() {
                workflow.dynamic_loading.insert(path.into());
            }
            for name in &item.pinvoke_libraries {
                workflow
                    .native_imports
                    .entry(name.clone())
                    .or_default()
                    .insert(path.into());
            }
            for dep in &item.dependency_paths {
                queue.push(dep);
            }
        }
        out.push(workflow);
    }
    out.sort_by_key(|w| w.blockers.len() + w.unresolved.len());
    Ok(out)
}
