use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema_version: u32,
    revision: String,
    runner: String,
    files: Map,
    tasks: Map,
    cases: BTreeMap<String, (String, String)>,
    proofs: Map,
    baseline: Option<String>,
}

fn path(name: &str) -> Result<PathBuf> {
    id(name)?;
    Ok(Path::new(".linux-anything/revisions").join(format!("{name}.json")))
}

pub(super) fn original(name: &str) -> Result<Evidence> {
    let e = storage::load(name)?;
    ensure!(
        e.baseline.is_none() && e.scope.is_none(),
        "use a full source recording"
    );
    Ok(e)
}

pub(super) fn stamp(e: &Evidence) -> Result<String> {
    Ok(format!("{}:{}", e.id, hash(e)?))
}

pub(super) fn pinned(label: &str) -> Result<Evidence> {
    let (id, _) = label
        .split_once(':')
        .context("invalid pinned upstream recording")?;
    let e = original(id)?;
    ensure!(stamp(&e)? == label, "upstream recording changed");
    Ok(e)
}

pub fn check_upstream(e: &Evidence, pins: &Map) -> Result<()> {
    if pins.is_empty() {
        return Ok(());
    }
    let base = storage::load(e.baseline.as_deref().context("missing baseline")?)?;
    let mut loaded = BTreeMap::new();
    for c in &e.cases {
        if let Some(pin) = pins.get(&c.id) {
            if !loaded.contains_key(pin) {
                loaded.insert(pin, pinned(pin)?);
            }
            let wanted = &loaded[pin];
            ensure!(
                wanted.os == base.os
                    && wanted.arch == base.arch
                    && wanted.cases.contains(c)
                    && compare::diff(c, &wanted.observations[&c.id], &base.observations[&c.id])?
                        .is_empty(),
                "{} needs the updated upstream behavior from {}",
                c.id,
                wanted.id
            );
        }
    }
    Ok(())
}

fn snapshot(name: &str, state: &StateFile, record: Option<&Evidence>) -> Result<Snapshot> {
    let plan = graph::build(state)?;
    let inventory = inventory()?;
    if let Some(e) = record {
        ensure!(
            e.cases == inventory,
            "baseline contracts differ from current inventory"
        )
    }
    let mut files = Map::new();
    let mut tasks = Map::new();
    for task in plan.tasks {
        for f in task.files {
            if Path::new(&f).is_file() {
                files.insert(f.clone(), file_hash(Path::new(&f))?);
            }
        }
        tasks.insert(task.id, task.fingerprint);
    }
    let mut cases = BTreeMap::new();
    for c in inventory {
        cases.insert(c.id.clone(), (c.capability.clone(), hash(&c)?));
    }
    Ok(Snapshot {
        schema_version: 1,
        revision: name.into(),
        runner: VERSION.into(),
        tasks,
        files,
        cases,
        proofs: state.proofs.clone(),
        baseline: record.map(stamp).transpose()?,
    })
}

pub(super) fn changes<T: PartialEq>(
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
) -> BTreeSet<String> {
    old.keys()
        .chain(new.keys())
        .filter(|k| old.get(*k) != new.get(*k))
        .cloned()
        .collect()
}

pub fn run(from: Option<&str>, save: Option<&str>, baseline: Option<&str>) -> Result<(u8, Value)> {
    ensure!(
        from.is_some() || save.is_some(),
        "provide --save REV or --from REV"
    );
    let mut state = StateFile::load()?;
    let record = baseline.map(original).transpose()?;
    let mut now = snapshot(save.unwrap_or("working"), &state, record.as_ref())?;
    let mut details = vec![];
    let mut affected = BTreeSet::new();
    let mut changed_files = BTreeSet::new();
    let mut changed_contracts = BTreeSet::new();
    let mut invalidated = Map::new();
    let mut preserved = Map::new();
    let mut tests = BTreeSet::new();
    let mut update = false;
    if let Some(name) = from {
        let old: Snapshot = serde_json::from_slice(&read(&path(name)?, MAX)?)?;
        ensure!(
            old.schema_version == 1 && old.revision == name && old.runner == VERSION,
            "incompatible upstream snapshot"
        );
        changed_files = changes(&old.files, &now.files);
        changed_contracts = changes(&old.cases, &now.cases);
        affected = changes(&old.tasks, &now.tasks);
        if let Some(label) = &old.baseline {
            let previous = pinned(label)?;
            let next = record
                .as_ref()
                .context("this snapshot requires --baseline with a new original recording")?;
            ensure!(
                previous.os == next.os && previous.arch == next.arch,
                "cannot combine different source hosts"
            );
            for c in &next.cases {
                let diff = if previous.cases.contains(c) {
                    compare::diff(c, &previous.observations[&c.id], &next.observations[&c.id])?
                } else {
                    vec![]
                };
                if !diff.is_empty() || changed_contracts.contains(&c.id) {
                    details.extend(diff);
                    affected.insert(c.capability.clone());
                    if save.is_some() {
                        state.upstream.insert(c.id.clone(), stamp(next)?);
                        update = true;
                    }
                }
            }
        } else if record.is_some() {
            bail!("prior snapshot has no behavior baseline")
        }
        if update {
            now = snapshot(save.unwrap(), &state, record.as_ref())?;
        }
        let plan = graph::build(&state)?;
        loop {
            let n = affected.len();
            for task in &plan.tasks {
                if !affected.is_disjoint(&task.depends) {
                    affected.insert(task.id.clone());
                }
            }
            if affected.len() == n {
                break;
            }
        }
        for (id, (task, _)) in old.cases.iter().chain(&now.cases) {
            if affected.contains(task) {
                tests.insert(id.clone());
            }
        }
        for (task, run) in &old.proofs {
            if affected.contains(task) {
                invalidated.insert(task.clone(), run.clone());
            } else if plan
                .tasks
                .iter()
                .any(|t| t.id == *task && t.evidence.as_ref() == Some(run))
            {
                preserved.insert(task.clone(), run.clone());
            }
        }
    }
    if let Some(name) = save {
        let bytes = serde_json::to_vec_pretty(&now)?;
        ensure!(bytes.len() as u64 <= MAX, "revision exceeds limit");
        fs::create_dir_all(".linux-anything/revisions")?;
        storage::write(&path(name)?, &bytes, false)?;
        if update {
            state.save()?;
        }
    }
    let status = if from.is_none() {
        "saved"
    } else if affected.is_empty() {
        "unchanged"
    } else {
        "changed"
    };
    let rerun: Vec<_> = affected
        .iter()
        .filter(|task| now.cases.values().any(|(t, _)| t == *task))
        .map(|task| {
            format!(
                "linux-anything replay --case {task} --baseline {}",
                baseline.unwrap_or("original")
            )
        })
        .collect();
    Ok((
        u8::from(!affected.is_empty()),
        json!({"status":status,"from":from,"revision":now.revision,"baseline":baseline,"changed_files":changed_files,"changed_contracts":changed_contracts,"behavior":details,"affected_tasks":affected,"affected_cases":tests,"invalidated":invalidated,"preserved":preserved,"replay":rerun}),
    ))
}
