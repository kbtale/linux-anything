use super::{model::*, runner::preference_value};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct Difference {
    pub case: String,
    pub step: usize,
    pub field: String,
    pub expected: String,
    pub observed: String,
}
fn preview(b: &[u8]) -> String {
    let sample = &b[..b.len().min(120)];
    let s = std::str::from_utf8(sample)
        .map(|s| format!("{s:?}"))
        .unwrap_or_else(|_| format!("base64:{}", encode(sample)));
    if b.len() > sample.len() {
        format!("{s}… ({} bytes, SHA256 {})", b.len(), digest(b))
    } else {
        s
    }
}

pub fn assertions(c: &Case, obs: &[Observation]) -> Result<()> {
    for (s, o) in c.steps.iter().zip(obs) {
        ensure!(
            o.observer_errors.is_empty(),
            "missing observer evidence: {:?}",
            o.observer_errors
        );
        let check = |pass: bool, field: &str| -> Result<()> {
            ensure!(pass, "{} step {}: original violates {field}", c.id, o.step);
            Ok(())
        };
        for effect in &s.effects {
            check(
                super::discovery::find(o, effect).is_some(),
                &format!("required effect {effect}"),
            )?;
        }
        if let Some(code) = s.expect_exit {
            let err_bytes = decode(&o.stderr).unwrap_or_default();
            let tail = String::from_utf8_lossy(&err_bytes[err_bytes.len().saturating_sub(400)..]);
            check(
                o.exit == code,
                &format!(
                    "expect_exit (expected {code}, observed {}, stderr={tail:?})",
                    o.exit
                ),
            )?
        }
        if let Some(v) = &s.expect_stdout {
            check(
                s.compare.normalize(&decode(&o.stdout)?) == s.compare.normalize(v.as_bytes()),
                "expect_stdout",
            )?
        }
        if let Some(v) = &s.expect_stderr {
            check(decode(&o.stderr)? == v.as_bytes(), "expect_stderr")?
        }
        if let Some(v) = &s.expect_preference {
            check(
                o.preference.as_ref().and_then(|p| p.value.as_ref()) == Some(v),
                "expect_preference",
            )?
        }
        super::video::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::graphics::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::multimedia::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::enterprise::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::hw_obs::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::audio::assertions(s, o).with_context(|| format!("{} step {}", c.id, o.step))?;
        super::desktop::assertions(s, &o.desktop)
            .with_context(|| format!("{} step {}", c.id, o.step))?;
        check(s.requests.len() == o.responses.len(), "exchange count")?;
        for (index, (req, reply)) in s.requests.iter().zip(&o.responses).enumerate() {
            check(
                req.expect_outcome == reply.outcome,
                &format!(
                    "request {} outcome (observed {:?})",
                    index + 1,
                    reply.outcome
                ),
            )?;
            if let Some(status) = req.expect_status {
                check(
                    reply.status == Some(status),
                    &format!("request {} status (observed {:?})", index + 1, reply.status),
                )?;
            }
            if let Some(body) = &req.expect_body {
                check(
                    decode(&reply.body)? == body.as_bytes(),
                    &format!("request {} body", index + 1),
                )?;
            }
        }
    }
    Ok(())
}

pub fn diff(c: &Case, a: &[Observation], b: &[Observation]) -> Result<Vec<Difference>> {
    ensure!(
        a.len() == c.steps.len() && b.len() == a.len(),
        "missing observations"
    );
    let mut differences = vec![];
    for ((s, x), y) in c.steps.iter().zip(a).zip(b) {
        let mut add = |field: &str, expected: String, observed: String| {
            differences.push(Difference {
                case: c.id.clone(),
                step: x.step,
                field: field.into(),
                expected,
                observed,
            })
        };
        for (name, error) in &y.observer_errors {
            add(
                &format!("{name}/evidence"),
                "harness observation".into(),
                error.clone(),
            );
        }
        for effect in &s.effects {
            let a = super::discovery::find(x, effect);
            let b = super::discovery::find(y, effect);
            if a.is_some() != b.is_some() {
                let describe = |event: Option<&super::discovery::Event>| {
                    event.map_or_else(
                        || "missing".into(),
                        |e| format!("{} at {}", e.effect, e.source),
                    )
                };
                add(&format!("effect/{effect}"), describe(a), describe(b))
            }
        }
        super::video::diff(s, x, y, &mut add)?;
        super::graphics::diff(s, x, y, &mut add)?;
        super::multimedia::diff(s, x, y, &mut add)?;
        super::enterprise::diff(s, x, y, &mut add)?;
        super::hw_obs::diff(s, x, y, &mut add)?;
        super::audio::diff(s, x, y, &mut add)?;
        if x.exit != y.exit {
            add("exit", x.exit.to_string(), y.exit.to_string())
        }
        super::desktop::validate(s, &x.desktop)?;
        super::desktop::validate(s, &y.desktop)?;
        for (left, right) in x.desktop.iter().zip(&y.desktop) {
            let field = |property: &str| format!("desktop/{}/{property}", left.action);
            if let (Some(r), Some(a), Some(b)) =
                (s.actions[left.action - 1].region(), &left.rgb, &right.rgb)
                && let Some((expected, observed)) = r.difference(a, b)?
            {
                add(&field("visual"), expected, observed)
            }
            if left.buttons != right.buttons {
                add(
                    &field("buttons"),
                    preview(&serde_json::to_vec(&left.buttons)?),
                    preview(&serde_json::to_vec(&right.buttons)?),
                )
            }
            if left.name != right.name {
                add(
                    &field("name"),
                    preview(left.name.as_bytes()),
                    preview(right.name.as_bytes()),
                )
            }
            if left.enabled != right.enabled {
                add(
                    &field("enabled"),
                    left.enabled.to_string(),
                    right.enabled.to_string(),
                )
            }
            if let (Some(a), Some(b)) = (&left.value, &right.value)
                && a != b
            {
                add(
                    &field("value"),
                    preview(a.as_bytes()),
                    preview(b.as_bytes()),
                )
            }
            if let (Some(a), Some(b)) = (left.read_only, right.read_only)
                && a != b
            {
                add(&field("read_only"), a.to_string(), b.to_string())
            }
        }
        ensure!(
            x.responses.len() == s.requests.len() && y.responses.len() == s.requests.len(),
            "missing exchange observations"
        );
        for (i, (expected, actual)) in x.responses.iter().zip(&y.responses).enumerate() {
            let field = format!("{:?}/{}", expected.protocol, i + 1).to_lowercase();
            if expected.outcome != actual.outcome {
                add(
                    &format!("{field}/outcome"),
                    format!("{:?}", expected.outcome),
                    format!("{:?}", actual.outcome),
                );
            }
            if expected.status != actual.status {
                let display = |status: Option<u16>| {
                    status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "no response".into())
                };
                add(
                    &format!("{field}/status"),
                    display(expected.status),
                    display(actual.status),
                );
            }
            if expected.body != actual.body {
                add(
                    &format!("{field}/body"),
                    preview(&decode(&expected.body)?),
                    preview(&decode(&actual.body)?),
                );
            }
        }
        for (field, left, right, mode) in [
            ("stdout", &x.stdout, &y.stdout, s.compare),
            ("stderr", &x.stderr, &y.stderr, Compare::Exact),
        ] {
            let left = decode(left)?;
            let right = decode(right)?;
            if mode.normalize(&left) != mode.normalize(&right) {
                add(field, preview(&left), preview(&right))
            }
        }
        if c.observes("preferences") {
            let left = &x.preference.as_ref().context("missing preference")?.value;
            let right = &y.preference.as_ref().context("missing preference")?.value;
            if left != right {
                let display = |value: &Option<String>| match value {
                    Some(s) => preview(s.as_bytes()),
                    None => "<unset>".to_owned(),
                };
                add("preference", display(left), display(right))
            }
        }
        if c.observes("filesystem") {
            let left = x.filesystem.as_ref().context("missing filesystem")?;
            let right = y.filesystem.as_ref().context("missing filesystem")?;
            for name in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
                if left.get(name) != right.get(name) {
                    let describe =
                        |map: &Map| map.get(name).cloned().unwrap_or_else(|| "<absent>".into());
                    add(
                        &format!("filesystem/{name}"),
                        describe(left),
                        describe(right),
                    )
                }
            }
        }
    }
    Ok(differences)
}

pub fn validate(e: &Evidence) -> Result<()> {
    let digest_valid = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    ensure!(
        !e.runner.trim().is_empty() && e.baseline_digest.as_deref().is_none_or(digest_valid),
        "missing runner or bad baseline digest"
    );
    for (task, fingerprint) in &e.task_inputs {
        id(task)?;
        ensure!(digest_valid(fingerprint), "bad task fingerprint");
    }
    ensure!(e.schema_version == 1, "unsupported evidence schema");
    id(&e.id)?;
    id(&e.profile)?;
    ensure!(
        e.baseline.is_some() == e.baseline_digest.is_some(),
        "incomplete baseline reference"
    );
    if let Some(name) = &e.baseline {
        id(name)?
    }
    ensure!(
        !e.cases.is_empty() && e.observations.len() == e.cases.len(),
        "missing or extra cases"
    );
    ensure!(
        digest_valid(&e.identity) && !e.os.is_empty() && !e.arch.is_empty(),
        "missing run identity"
    );
    ensure!(
        if e.baseline.is_some() {
            matches!(e.repetitions, 1 | 4)
        } else {
            matches!(e.repetitions, 2 | 4)
        },
        "invalid run repetitions"
    );
    let mut seen = BTreeSet::new();
    let mut library = None;
    let mut preference_store = None;
    for c in &e.cases {
        c.check()?;
        ensure!(
            seen.insert(&c.id) && c.matches(e.scope.as_deref()),
            "duplicate or out-of-scope case"
        );
        let obs = e
            .observations
            .get(&c.id)
            .context("missing case observations")?;
        ensure!(obs.len() == c.steps.len(), "missing step in {}", c.id);
        for (i, o) in obs.iter().enumerate() {
            ensure!(i + 1 == o.step, "missing or duplicate step");
            super::discovery::validate(&c.steps[i], o)?;
            decode(&o.stdout)?;
            decode(&o.stderr)?;
            ensure!(
                o.samples.len() == if e.repetitions == 4 { 3 } else { 0 },
                "incomplete resource sample set"
            );
            ensure!(
                o.library_sha256.is_some() == c.observes("library")
                    && o.library_sha256
                        .as_ref()
                        .is_none_or(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
                "missing or invalid library identity"
            );
            if let Some(hash) = &o.library_sha256 {
                ensure!(
                    library.get_or_insert(hash) == &hash,
                    "library identity changed across observations"
                );
            }
            for name in o.observer_errors.keys() {
                ensure!(
                    e.baseline.is_some()
                        && match name.as_str() {
                            "graphics" => c.steps[i].graphics.is_some() && o.graphics.is_none(),
                            "multimedia" =>
                                c.steps[i].multimedia.is_some() && o.multimedia.is_none(),
                            _ => false,
                        },
                    "unexpected observer error"
                );
            }
            super::video::validate(&c.steps[i], o, e.repetitions, &e.os)?;
            if !o.observer_errors.contains_key("graphics") {
                super::graphics::validate(&c.steps[i], o)?;
            }
            if !o.observer_errors.contains_key("multimedia") {
                super::multimedia::validate(&c.steps[i], o)?;
            }
            super::enterprise::validate(&c.steps[i], o)?;
            super::hw_obs::validate(&c.steps[i], o)?;
            super::audio::validate(&c.steps[i], o, e.repetitions, &e.os)?;
            super::desktop::validate(&c.steps[i], &o.desktop)?;
            let requests = &c.steps[i].requests;
            ensure!(
                requests.len() == o.responses.len(),
                "missing or extra exchanges"
            );
            for (req, reply) in requests.iter().zip(&o.responses) {
                reply.validate(req)?
            }
            ensure!(
                o.filesystem.is_some() == c.observes("filesystem")
                    && o.preference.is_some() == c.observes("preferences"),
                "missing or unexpected observer in {}",
                c.id
            );
            if let Some(m) = &o.filesystem {
                for (p, h) in m {
                    safe_path(p)?;
                    ensure!(
                        h == "directory"
                            || (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
                        "invalid file digest"
                    );
                }
            }
            if let Some(p) = &o.preference {
                id(&p.key)?;
                ensure!(
                    *preference_store.get_or_insert((&p.key, &p.backend)) == (&p.key, &p.backend),
                    "preference store changed across observations"
                );
                ensure!(
                    matches!(p.backend.as_str(), "registry" | "plist" | "text"),
                    "unknown preference backend"
                );
                let value = match &p.raw {
                    Some(raw) => preference_value(&p.backend, &p.key, &decode(raw)?)?,
                    None => None,
                };
                ensure!(value == p.value, "inconsistent preference evidence");
            }
        }
        super::audio::validate_routes(c, obs)?;
        if e.baseline.is_none() {
            assertions(c, obs)?
        }
    }
    Ok(())
}
