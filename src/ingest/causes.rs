use super::{IncompatibleDep, IngestFinding, workflow::Workflow};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Cause {
    pub key: String,
    pub artifacts: BTreeSet<String>,
    pub workflows: BTreeSet<String>,
    pub finding_indices: Vec<usize>,
    pub dependency_indices: Vec<usize>,
    pub recommendation: String,
}

pub fn rank(
    findings: &[IngestFinding],
    deps: &[IncompatibleDep],
    workflows: &[Workflow],
) -> Vec<Cause> {
    let mut roots = BTreeMap::<String, Cause>::new();
    let mut imports = BTreeMap::new();
    for (id, dep) in deps.iter().enumerate() {
        let key = if dep.kind == "pinvoke" {
            let (lib, export) = dep.name.split_once('!').unwrap_or((&dep.name, ""));
            let key = format!("native:{}", lib.to_ascii_lowercase());
            imports
                .entry((dep.artifact.as_str(), export))
                .or_insert_with(BTreeSet::new)
                .insert(key.clone());
            key
        } else {
            dep.rule
                .clone()
                .unwrap_or_else(|| format!("{}:{}", dep.kind, dep.name))
        };
        let group = roots.entry(key).or_default();
        group.artifacts.insert(dep.artifact.clone());
        group.dependency_indices.push(id);
        if group.recommendation.is_empty() {
            group.recommendation = dep.reason.clone();
        }
    }
    for (id, finding) in findings.iter().enumerate() {
        let key = match imports.get(&(finding.artifact.as_str(), finding.api.as_str())) {
            Some(keys) if keys.len() == 1 => keys.first().unwrap(),
            _ => &finding.rule,
        };
        let group = roots.entry(key.clone()).or_default();
        group.artifacts.insert(finding.artifact.clone());
        group.finding_indices.push(id);
        group.recommendation.clone_from(&finding.recommendation);
    }
    for flow in workflows {
        for (path, issues) in &flow.unresolved {
            for issue in issues {
                let group = roots.entry(format!("unresolved:{issue}")).or_default();
                group.artifacts.insert(path.clone());
                group.recommendation =
                    "Resolve the dependency in this entry point's installation context".into();
            }
        }
    }
    let mut output: Vec<_> = roots
        .into_iter()
        .map(|(key, mut group)| {
            group.key = key;
            for flow in workflows {
                if !group.artifacts.is_disjoint(&flow.reachable) {
                    group.workflows.insert(flow.entry.clone());
                }
            }
            group
        })
        .collect();
    output.sort_by_key(|c| {
        std::cmp::Reverse((
            c.workflows.len(),
            c.artifacts.len(),
            c.finding_indices.len() + c.dependency_indices.len(),
        ))
    });
    output
}
