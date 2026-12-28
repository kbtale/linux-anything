use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle<T> {
    sha256: String,
    report: T,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    case: String,
    step: usize,
    stable: BTreeSet<String>,
    variable: BTreeSet<String>,
    proposed: Vec<String>,
    trials: Vec<Trace>,
    outcomes: Vec<String>,
    correlated: Vec<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    runner: String,
    os: String,
    arch: String,
    id: String,
    profile: String,
    identity: String,
    contracts: String,
    controls: Option<Options>,
    rows: Vec<Row>,
}

fn effects(trace: &Trace) -> BTreeSet<String> {
    trace
        .events
        .iter()
        .filter(|e| e.error.is_none() && e.effect != "redacted")
        .map(|e| e.effect.clone())
        .collect()
}

fn outcome(step: &Step, o: &Observation) -> Result<String> {
    hash(&(
        o.exit,
        digest(step.compare.normalize(&decode(&o.stdout)?)),
        digest(&decode(&o.stderr)?),
        &o.filesystem,
        o.preference.as_ref().map(|p| &p.value),
        &o.responses,
        &o.desktop,
        &o.audio,
        &o.video,
        &o.midi,
        &o.fallbacks,
    ))
}

fn row(case: &Case, i: usize, samples: &mut [Vec<Observation>]) -> Result<Row> {
    let step = &case.steps[i];
    let mut outcomes = vec![];
    let mut trials = vec![];
    let mut correlated = vec![];
    for data in samples {
        let o = &data[i];
        correlated.push(json!({"exit":o.exit,"preference_backend":o.preference.as_ref().map(|p|&p.backend),"preference_present":o.preference.as_ref().map(|p|p.value.is_some()),"exchanges":o.responses.iter().map(|r|json!({"protocol":r.protocol,"outcome":r.outcome})).collect::<Vec<_>>(),"desktop":o.desktop.iter().map(|f|json!({"action":f.action,"role":f.role,"enabled":f.enabled})).collect::<Vec<_>>(),"audio":o.audio.is_some(),"midi":o.midi.is_some(),"video_streams":o.video.len(),"filesystem_entries":o.filesystem.as_ref().map(Map::len)}));
        outcomes.push(outcome(step, &data[i])?);
        let trace = data[i].trace.take().context("missing trace")?;
        trace.check()?;
        trials.push(trace);
    }
    let mut stable = effects(&trials[0]);
    let mut variable = BTreeSet::new();
    for t in &trials {
        let observed = effects(t);
        stable.retain(|k| observed.contains(k));
        variable.extend(observed);
    }
    variable.retain(|k| !stable.contains(k));
    let proposed = stable
        .iter()
        .filter(|v| {
            !step.effects.contains(v)
                && !v.contains(".attempt:")
                && !matches!(
                    v.as_str(),
                    "process:start" | "process:create" | "thread:create"
                )
        })
        .cloned()
        .collect();
    Ok(Row {
        case: case.id.clone(),
        step: i + 1,
        stable,
        variable,
        proposed,
        trials,
        outcomes,
        correlated,
    })
}

pub fn discover(
    name: &str,
    profile: &str,
    scope: Option<&str>,
    against: Option<&Path>,
    trials: u8,
) -> Result<(u8, Value)> {
    id(name)?;
    id(profile)?;
    ensure!((2..=8).contains(&trials), "use 2 to 8 trials");
    let path = Path::new(".linux-anything/discovery").join(format!("{name}.json"));
    ensure!(!path.try_exists()?, "discovery ID already exists");
    let p = Profile::load(profile)?;
    let cases = cases(scope)?;
    let identity = p.identity(&cases)?;
    let contracts = hash(&cases)?;
    let reference = against
        .map(|file| -> Result<Report> {
            let Bundle {
                sha256: digest,
                report: r,
            }: Bundle<Report> = serde_json::from_slice(&read(file, MAX)?)?;
            ensure!(
                r.schema_version == 1
                    && r.runner == VERSION
                    && r.contracts == contracts
                    && hash(&r)? == digest,
                "discovery digest, runner or contract mismatch"
            );
            Ok(r)
        })
        .transpose()?;
    let mut rows = vec![];
    let mut changes = vec![];
    let mut unstable = false;
    let mut budget = MAX;
    for c in &cases {
        let mut samples: Vec<Vec<Observation>> = vec![];
        for _ in 0..trials {
            let obs = runner::observed(&p, c, &mut budget, false, true)?;
            if reference.is_none() {
                compare::assertions(c, &obs)?;
            }
            if let Some(first) = samples.first() {
                let changes_in_trial = compare::diff(c, first, &obs)?;
                unstable |= !changes_in_trial.is_empty();
            }
            samples.push(obs);
        }
        for i in 0..c.steps.len() {
            let r = row(c, i, &mut samples)?;
            if !r.variable.is_empty() {
                unstable = true;
            }
            if let Some(base) = &reference {
                let prior = base
                    .rows
                    .get(rows.len())
                    .context("missing reference step")?;
                ensure!(
                    prior.case == c.id
                        && prior.step == i + 1
                        && prior.trials.len() >= 2
                        && prior.outcomes.len() == prior.trials.len(),
                    "incomplete reference"
                );
                for t in &prior.trials {
                    t.check()?
                }
                ensure!(
                    prior.variable.is_empty(),
                    "reference contains unstable effects"
                );
                for key in prior.stable.symmetric_difference(&r.stable) {
                    let missing = prior.stable.contains(key);
                    let side = if missing { prior } else { &r };
                    let site = side.trials[0].events.iter().find(|e| e.effect == *key);
                    changes.push(json!({"case":c.id,"step":i+1,"effect":key,"status":if missing{"missing"}else{"added"},"event":site}));
                }
                if prior
                    .outcomes
                    .iter()
                    .chain(&r.outcomes)
                    .any(|v| v != &prior.outcomes[0])
                {
                    changes.push(json!({"case":c.id,"step":i+1,"status":"output-changed"}))
                }
            }
            rows.push(r);
        }
    }
    if let Some(base) = reference {
        ensure!(base.rows.len() == rows.len(), "extra reference steps");
    }
    ensure!(
        identity == p.identity(&cases)? && contracts == hash(&super::cases(scope)?)?,
        "inputs changed during discovery"
    );
    let proposals:Vec<_>=rows.iter().filter(|r|!r.proposed.is_empty()).map(|r|json!({"case":r.case,"step":r.step,"toml":format!("effects = {}",json!(r.proposed))})).collect();
    let report = Report {
        schema_version: 1,
        runner: VERSION.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        id: name.into(),
        profile: profile.into(),
        identity,
        contracts,
        controls: p.observation,
        rows,
    };
    let bytes = serde_json::to_vec_pretty(&Bundle {
        sha256: hash(&report)?,
        report: &report,
    })?;
    ensure!(bytes.len() as u64 <= MAX, "report too large");
    fs::create_dir_all(path.parent().unwrap())?;
    storage::write(&path, &bytes, false)?;
    let failed = unstable || !changes.is_empty();
    let status = if unstable {
        "unstable"
    } else if failed {
        "changed"
    } else if against.is_some() {
        "matched"
    } else {
        "review"
    };
    Ok((
        u8::from(failed),
        json!({"schema_version":1,"id":name,"status":status,"report":path,"trials":trials,"rows":report.rows,"changes":changes,"review_required":true,"proposals":proposals}),
    ))
}
