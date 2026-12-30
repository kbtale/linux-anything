use super::{
    model::*,
    storage,
    surface::{self, Feature},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

const CONTRACT: &str = "parity.json";
const PORT: &str = "parity-map.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Requirement {
    source: Feature,
    sha256: String,
    cases: Vec<String>,
}

type Contract = BTreeMap<String, Requirement>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    path: Option<String>,
    blocked: Option<String>,
    strategy: Option<Strategy>,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Strategy {
    Adapted,
    Reimplemented,
    NativeReplacement,
}

type Port = BTreeMap<String, Mapping>;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stamp {
    contract: String,
    mapping: Option<String>,
}

pub(super) fn init(source: &Path) -> Result<Value> {
    let inventory = surface::scan(source)?;
    ensure!(
        inventory.warnings.is_empty(),
        "resolve scan warnings before pinning: {:?}",
        inventory.warnings
    );
    ensure!(
        !inventory.features.is_empty(),
        "no surface declarations found"
    );
    let mut rows = Contract::new();
    for source in inventory.features {
        let key = hash(&source)?[..16].to_owned();
        let sha256 = inventory.files[&source.file].clone();
        ensure!(
            rows.insert(
                key,
                Requirement {
                    source,
                    sha256,
                    cases: vec![]
                }
            )
            .is_none(),
            "duplicate feature ID"
        );
    }
    storage::write(
        Path::new(CONTRACT),
        &serde_json::to_vec_pretty(&rows)?,
        false,
    )?;
    Ok(json!({"path":CONTRACT,"requirements":rows.len(),"status":"review_required"}))
}

struct Inputs {
    rows: Contract,
    mappings: Port,
    contents: Map,
    stamp: Stamp,
}

fn inputs(candidate: bool) -> Result<Option<Inputs>> {
    let contract = Path::new(CONTRACT);
    let port = Path::new(PORT);
    if !contract.try_exists()? {
        ensure!(!port.try_exists()?, "orphaned parity-map.json");
        return Ok(None);
    }
    let bytes = read(contract, MAX)?;
    let rows: Contract = serde_json::from_slice(&bytes)?;
    ensure!(!rows.is_empty(), "empty parity contract");
    for (key, row) in &rows {
        id(key)?;
        safe_path(&row.source.file)?;
        ensure!(
            row.sha256.len() == 64 && row.sha256.bytes().all(|v| v.is_ascii_hexdigit()),
            "invalid source digest for {key}"
        );
        for case in &row.cases {
            id(case)?
        }
    }
    let mut mappings = Port::new();
    let mut contents = Map::new();
    let mut mapping = None;
    if candidate && port.try_exists()? {
        let body = read(port, MAX)?;
        mappings = serde_json::from_slice(&body)?;
        let root = Path::new(".").canonicalize()?;
        for (key, m) in &mappings {
            ensure!(rows.contains_key(key), "unknown parity feature {key}");
            ensure!(
                m.blocked.as_deref().is_none_or(|v| !v.trim().is_empty()),
                "empty blocker for {key}"
            );
            if let Some(path) = &m.path {
                safe_path(path)?;
                let file = Path::new(path);
                if !contents.contains_key(path) && file.try_exists()? {
                    let path_on_disk = file.canonicalize()?;
                    ensure!(
                        path_on_disk.starts_with(&root) && path_on_disk.is_file(),
                        "mapping outside project or not a file"
                    );
                    contents.insert(path.clone(), file_hash(&path_on_disk)?);
                }
            }
        }
        mapping = Some(hash(&(digest(&body), &contents))?);
    }
    Ok(Some(Inputs {
        rows,
        mappings,
        contents,
        stamp: Stamp {
            contract: digest(&bytes),
            mapping,
        },
    }))
}

pub(super) fn stamp(candidate: bool) -> Result<Option<Stamp>> {
    Ok(inputs(candidate)?.map(|i| i.stamp))
}

pub(super) fn approved(base: &Evidence) -> Result<()> {
    ensure!(
        base.parity == stamp(false)?,
        "parity contract differs from the original recording"
    );
    Ok(())
}

pub(super) fn linked(e: &Evidence, base: &Evidence) -> Result<()> {
    ensure!(
        e.parity.as_ref().map(|x| &x.contract) == base.parity.as_ref().map(|x| &x.contract),
        "parity contract changed"
    );
    Ok(())
}

pub(crate) fn check(e: &Evidence) -> Result<()> {
    ensure!(
        stamp(e.baseline.is_some())? == e.parity,
        "parity contract, mappings or implementation files changed"
    );
    Ok(())
}
