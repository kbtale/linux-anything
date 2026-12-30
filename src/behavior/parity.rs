mod interaction;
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
    interaction: Option<interaction::Interaction>,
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
                    cases: vec![],
                    interaction: None,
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
    interaction::validate(&rows)?;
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

fn appropriate(feature: &Feature, case: &Case) -> bool {
    use super::desktop::Action;
    if !case.required {
        return false;
    }
    let actions = || case.steps.iter().flat_map(|s| &s.actions);
    match feature.kind.as_str() {
        "setting" => case.observes("preferences"),
        "format" => case.observes("filesystem") || case.observes("multimedia"),
        "background" => case.observes("service") || case.observes("ipc"),
        "workflow" => true,
        "shortcut" | "drop" | "command" => case.observes("desktop"),
        _ => actions()
            .filter_map(Action::region)
            .any(|r| r.max_changed_pixels == 0 && r.channel_tolerance == 0),
    }
}

fn strategy(row: &Requirement, map: &Mapping, contents: &Map) -> Option<&'static str> {
    let path = map.path.as_ref()?;
    let actual = contents.get(path)?;
    if actual == &row.sha256 {
        return Some("unchanged");
    }
    let rewritten = Path::new(&row.source.file).extension() != Path::new(path).extension();
    match map.strategy {
        Some(Strategy::NativeReplacement) => Some("native_replacement"),
        Some(Strategy::Reimplemented) => Some("reimplemented"),
        Some(Strategy::Adapted) if !rewritten => Some("adapted"),
        _ if rewritten => Some("unreviewed_substitution"),
        _ => Some("modified"),
    }
}

pub(crate) fn summary(evidence: Option<&Evidence>) -> Result<Option<Value>> {
    let Some(input) = inputs(true)? else {
        ensure!(
            evidence.is_none_or(|e| e.parity.is_none()),
            "missing parity contract"
        );
        return Ok(None);
    };
    let mut failed = std::collections::BTreeSet::new();
    let mut eligible = false;
    let mut demonstrated = std::collections::BTreeSet::new();
    let mut tracked = std::collections::BTreeSet::new();
    if let Some(e) = evidence {
        ensure!(
            e.parity.as_ref() == Some(&input.stamp),
            "stale parity inputs"
        );
        let base = storage::load(e.baseline.as_deref().context("expected replay")?)?;
        super::current(e, &base)?;
        let profile = Profile::load(&e.profile)?;
        for file in profile
            .script
            .iter()
            .chain(&profile.library)
            .chain(&profile.track)
            .chain(std::iter::once(&profile.executable()?))
        {
            tracked.insert(file.canonicalize()?);
        }
        let (_, diff) = super::verdict(e, &base)?;
        for change in diff["differences"]
            .as_array()
            .context("missing differences")?
        {
            failed.insert(
                change["case"]
                    .as_str()
                    .context("missing case ID")?
                    .to_owned(),
            );
        }
        for (key, row) in &input.rows {
            if interaction::demonstrated(row, &base) && interaction::demonstrated(row, e) {
                demonstrated.insert(key);
            }
        }
        eligible = diff["fallback_count"] == 0 && super::desktop::fidelity::enforce(e).is_ok();
    }
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut rows = Vec::new();
    for (key, row) in &input.rows {
        let m = input.mappings.get(key);
        let strategy = m.and_then(|v| strategy(row, v, &input.contents));
        let blocker = m.and_then(|v| v.blocked.as_ref());
        let observed: Vec<_> = evidence
            .into_iter()
            .flat_map(|e| &e.cases)
            .filter(|c| row.cases.contains(&c.id))
            .collect();
        let tracked_file = m
            .and_then(|v| v.path.as_ref())
            .and_then(|p| Path::new(p).canonicalize().ok())
            .is_some_and(|p| tracked.contains(&p));
        let state = if observed.iter().any(|c| failed.contains(&c.id)) {
            "divergent"
        } else if blocker.is_some() {
            "blocked"
        } else if m.is_none() && input.stamp.mapping.is_none() {
            "discovered"
        } else if strategy.is_none() {
            "missing"
        } else if observed.is_empty() {
            "implemented"
        } else if eligible
            && tracked_file
            && demonstrated.contains(key)
            && !matches!(strategy, Some("unreviewed_substitution" | "modified"))
            && row.cases.iter().all(|id| {
                observed
                    .iter()
                    .any(|c| &c.id == id && appropriate(&row.source, c))
            })
        {
            "verified"
        } else {
            "exercised"
        };
        *counts.entry(state).or_default() += 1;
        rows.push(json!({
            "id": key,
            "feature": row.source,
            "state": state,
            "strategy": strategy,
            "interaction": row.interaction,
            "interaction_proven": row.interaction.as_ref().map(|_|demonstrated.contains(key)),
            "tracked": tracked_file,
            "path": m.and_then(|v|v.path.as_ref()),
            "cases": row.cases,
            "blocked": blocker
        }));
    }
    Ok(Some(
        json!({"counts":counts,"features":rows,"total":rows.len(),"complete":counts.get("verified")==Some(&rows.len()),"contract_sha256":input.stamp.contract}),
    ))
}

pub(crate) fn enforce(e: &Evidence) -> Result<()> {
    if let Some(report) = summary(Some(e))? {
        ensure!(
            report["complete"] == true,
            "incomplete parity {}. Inspect coverage --run {}",
            report["counts"],
            e.id
        )
    }
    Ok(())
}

pub(super) fn coverage(run: Option<&str>) -> Result<Value> {
    let e = run.map(storage::load).transpose()?;
    summary(e.as_ref())?
        .context("no parity contract. Use parity --init with an original source directory")
}
