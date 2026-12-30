use super::*;

struct Search<'a> {
    source: &'a Profile,
    candidate: &'a Profile,
    field: String,
    witness: Option<String>,
    exits: (i32, i32),
    attempts: usize,
    budget: usize,
}

fn execute(p: &Profile, c: &Case) -> Result<Vec<Observation>> {
    let mut limit = MAX;
    runner::execute(p, c, &mut limit)
}

fn witness(
    c: &Case,
    d: &compare::Difference,
    a: &[Observation],
    b: &[Observation],
) -> Result<Option<String>> {
    let Some(path) = d.field.strip_prefix("desktop/") else {
        return Ok(None);
    };
    let (number, property) = path.split_once('/').context("invalid desktop difference")?;
    let i = number
        .parse::<usize>()?
        .checked_sub(1)
        .context("invalid action index")?;
    let step = d.step - 1;
    let normalized = |o: &Observation| -> Result<Value> {
        let mut frame = serde_json::to_value(o.desktop.get(i).context("missing action")?)?;
        frame["action"] = Value::Null;
        Ok(frame)
    };
    let action = c.steps[step].actions.get(i).context("missing action")?;
    Ok(Some(hash(&(
        property,
        action,
        normalized(&a[step])?,
        normalized(&b[step])?,
    ))?))
}

impl Search<'_> {
    fn matches(
        &self,
        c: &Case,
        d: &compare::Difference,
        a: &[Observation],
        b: &[Observation],
    ) -> bool {
        if (a[d.step - 1].exit, b[d.step - 1].exit) != self.exits {
            return false;
        }
        match &self.witness {
            None => d.field == self.field,
            Some(expected) => witness(c, d, a, b).is_ok_and(|w| w.as_ref() == Some(expected)),
        }
    }

    fn reproduces(&self, c: &Case) -> Result<bool> {
        c.check()?;
        let a = execute(self.source, c)?;
        compare::assertions(c, &a)?;
        let b = execute(self.candidate, c)?;
        let same = compare::diff(c, &a, &b)?
            .iter()
            .any(|d| self.matches(c, d, &a, &b));
        if !same {
            return Ok(false);
        }
        for (p, expected) in [(self.source, a), (self.candidate, b)] {
            let again = execute(p, c)?;
            if !compare::diff(c, &expected, &again)?.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn shrink<T: Clone>(
        &mut self,
        case: &mut Case,
        mut items: Vec<T>,
        mut set: impl FnMut(&mut Case, &[T]),
    ) {
        let mut size = items.len();
        while size > 0 && self.attempts < self.budget {
            let mut i = 0;
            while i < items.len() && self.attempts < self.budget {
                let mut next = items.clone();
                next.drain(i..(i + size).min(items.len()));
                let mut trial = case.clone();
                set(&mut trial, &next);
                if trial.check().is_ok() {
                    self.attempts += 1;
                    if self.reproduces(&trial).unwrap_or(false) {
                        *case = trial;
                        items = next;
                        i = 0;
                        continue;
                    }
                }
                i += if size == 1 { 1 } else { size };
            }
            size = if size == 1 { 0 } else { size.div_ceil(2) };
        }
    }
}

pub fn run(
    run: &str,
    case: Option<&str>,
    profile: Option<&str>,
    out: Option<&Path>,
    budget: usize,
) -> Result<(u8, Value)> {
    ensure!((1..=1024).contains(&budget), "budget must be 1..1024");
    let e = storage::load(run)?;
    let base = storage::load(e.baseline.as_deref().context("expected failed replay")?)?;
    super::super::current(&e, &base)?;
    ensure!(
        super::super::verdict(&e, &base)?.0 == 1,
        "expected a failing comparison"
    );
    let source = Profile::load(profile.unwrap_or(&base.profile))?;
    let candidate = Profile::load(&e.profile)?;
    let original_id = source.identity(&base.cases)?;
    let mut selected = None;
    for c in e.cases.iter().filter(|c| c.matches(case)) {
        let a = &base.observations[&c.id];
        let b = &e.observations[&c.id];
        if let Some(diff) = compare::diff(c, a, b)?.into_iter().next() {
            selected = Some((
                c,
                witness(c, &diff, a, b)?,
                diff.field,
                (a[diff.step - 1].exit, b[diff.step - 1].exit),
            ));
            break;
        }
    }
    let (c, witness, field, exits) = selected.context("no failing case in scope")?;
    for (p, expected) in [(&source, &base), (&candidate, &e)] {
        let observed = execute(p, c)?;
        ensure!(
            compare::diff(c, &expected.observations[&c.id], &observed)?.is_empty(),
            "local profile cannot reproduce recorded observations"
        );
    }
    let mut search = Search {
        source: &source,
        candidate: &candidate,
        field,
        witness,
        exits,
        attempts: 0,
        budget,
    };
    ensure!(search.reproduces(c)?, "failure is unstable");
    let mut reduced = c.clone();
    let len = |c: &Case| {
        c.steps
            .iter()
            .map(|s| s.stdin.len())
            .chain(c.files.values().map(String::len))
            .sum::<usize>()
    };
    let count = |c: &Case| c.steps.iter().map(|s| s.actions.len()).sum::<usize>();
    let size = |c: &Case| {
        (
            c.steps.len(),
            len(c),
            c.files.len(),
            c.binary_files.len(),
            count(c),
        )
    };
    loop {
        let before = size(&reduced);
        for i in 0..reduced.steps.len() {
            let actions = reduced.steps[i].actions.clone();
            search.shrink(&mut reduced, actions, |c, v| {
                c.steps[i].actions = v.to_vec()
            });
        }
        let fixtures: Vec<_> = reduced.binary_files.keys().cloned().collect();
        search.shrink(&mut reduced, fixtures, |c, v| {
            c.binary_files.retain(|k, _| v.contains(k))
        });
        let steps = reduced.steps.clone();
        search.shrink(&mut reduced, steps, |c, v| c.steps = v.to_vec());
        let files: Vec<_> = reduced.files.keys().cloned().collect();
        search.shrink(&mut reduced, files, |c, v| {
            c.files.retain(|k, _| v.contains(k))
        });
        for key in reduced.files.keys().cloned().collect::<Vec<_>>() {
            let data = reduced.files[&key].chars().collect();
            search.shrink(&mut reduced, data, |c, v| {
                c.files.insert(key.clone(), v.iter().collect());
            });
        }
        for i in 0..reduced.steps.len() {
            let data = reduced.steps[i].stdin.chars().collect();
            search.shrink(&mut reduced, data, |c, v| {
                c.steps[i].stdin = v.iter().collect()
            });
        }
        if search.attempts >= budget || before == size(&reduced) {
            break;
        }
    }
    ensure!(
        search.reproduces(&reduced)?
            && original_id == source.identity(&base.cases)?
            && e.identity == candidate.identity(&e.cases)?,
        "failure or build changed during reduction"
    );
    let left = execute(&source, &reduced)?;
    let right = execute(&candidate, &reduced)?;
    let result = compare::diff(&reduced, &left, &right)?;
    let reduced_field = &result
        .iter()
        .find(|d| search.matches(&reduced, d, &left, &right))
        .context("failure disappeared")?
        .field;
    if let Some(path) = out {
        let text = toml::to_string_pretty(&reduced)?;
        ensure!(
            toml::from_str::<Case>(&text)? == reduced,
            "scenario cannot be represented"
        );
        storage::write(path, text.as_bytes(), false)?;
    }
    Ok((
        0,
        json!({"status":"reproduced","run":run,"case":c.id,"field":search.field,"attempts":search.attempts,"budget_exhausted":search.attempts>=budget,
        "reduced_field":reduced_field,"before":{"actions":count(c),"steps":c.steps.len(),"input_bytes":len(c)},"after":{"actions":count(&reduced),"steps":reduced.steps.len(),"input_bytes":len(&reduced)},"scenario":reduced,"differences":result,"out":out}),
    ))
}
