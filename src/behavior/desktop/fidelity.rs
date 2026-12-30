use super::{Action, Role};
use crate::behavior::model::Evidence;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Contract {
    required_cases: BTreeSet<String>,
    windows: BTreeSet<String>,
    controls: BTreeSet<String>,
    shortcuts: BTreeSet<String>,
    buttons: BTreeSet<String>,
}

#[derive(Default, Serialize)]
pub(crate) struct Coverage {
    cases: BTreeSet<String>,
    windows: BTreeSet<String>,
    controls: BTreeSet<String>,
    shortcuts: BTreeSet<String>,
    invoked: BTreeSet<String>,
    visual_checks: usize,
    missing: Vec<String>,
}

pub(crate) fn desktop_task(name: &str) -> bool {
    matches!(
        name,
        "desktop" | "gui" | "ui" | "windowing" | "accessibility"
    )
}

pub(crate) fn assess(e: &Evidence) -> Result<Option<Coverage>> {
    if (e.desktop_contract.is_none() || e.scope.is_some())
        && !e
            .cases
            .iter()
            .any(|c| c.observes("desktop") || desktop_task(&c.capability))
    {
        return Ok(None);
    }
    let contract = e.desktop_contract.clone().unwrap_or_default();
    let mut out = Coverage::default();
    let mut windows = contract.windows;
    let mut key_effect = BTreeSet::new();
    let mut invoke_effect = BTreeSet::new();
    for case in e
        .cases
        .iter()
        .filter(|c| c.required && c.observes("desktop"))
    {
        let observations = e
            .observations
            .get(&case.id)
            .context("missing desktop observations")?;
        ensure!(
            case.steps.len() == observations.len(),
            "missing desktop step"
        );
        out.cases.insert(case.id.clone());
        for (step, obs) in case.steps.iter().zip(observations) {
            super::validate(step, &obs.desktop)?;
            let mut previous = Vec::new();
            let mut pending = None;
            let mut boundary = 0;
            for (a, frame) in step.actions.iter().zip(&obs.desktop) {
                let t = a.target();
                if t.role == Role::Window {
                    windows.insert(frame.name.clone());
                } else if let Some(window) = &t.window {
                    windows.insert(window.clone());
                }
                match a {
                    Action::Key { key, .. } | Action::Chord { key, .. } => {
                        out.shortcuts.insert(key.clone());
                        if pending.is_some() {
                            previous
                                .retain(|(_, f): &(&Action, &super::Frame)| f.action > boundary);
                        }
                        boundary = frame.action;
                        pending = Some((true, key.as_str()));
                    }
                    Action::Invoke { .. } => {
                        out.invoked.insert(frame.name.clone());
                        if pending.is_some() {
                            previous
                                .retain(|(_, f): &(&Action, &super::Frame)| f.action > boundary);
                        }
                        boundary = frame.action;
                        pending = Some((false, frame.name.as_str()));
                    }
                    Action::Catalog { .. } | Action::Wait { .. } => {}
                    Action::Pointer { .. }
                    | Action::Resize { .. }
                    | Action::Type { .. }
                    | Action::Close { .. } => {
                        previous.clear();
                        pending = None;
                    }
                    Action::Observe { visual, .. } => {
                        if t.role != Role::Window {
                            out.controls.insert(frame.name.clone());
                        }
                        if let Some(r) = visual {
                            if r.channel_tolerance != 0 || r.max_changed_pixels != 0 {
                                out.missing.push(format!(
                                    "{} action {} needs exact pixels",
                                    case.id, frame.action
                                ));
                                continue;
                            }
                            let pixels = r.rgb(frame.rgb.as_deref().context("missing pixels")?)?;
                            if pixels.as_chunks::<3>().0.iter().any(|p| p != &pixels[..3]) {
                                out.visual_checks += 1;
                                out.windows.insert(frame.name.clone());
                            }
                        }
                        let prior = previous.iter().rev().copied().find(
                            |(old, _): &(&Action, &super::Frame)| {
                                old.target() == t && old.region() == visual.as_ref()
                            },
                        );
                        if let Some((_, before)) = prior
                            && before.action < boundary
                            && (before.value != frame.value
                                || before.enabled != frame.enabled
                                || before.read_only != frame.read_only
                                || before.rgb != frame.rgb)
                        {
                            match pending {
                                Some((true, key)) => {
                                    key_effect.insert(key.to_owned());
                                }
                                Some((false, name)) => {
                                    invoke_effect.insert(name.to_owned());
                                }
                                None => {}
                            }
                        }
                        previous.push((a, frame));
                    }
                }
            }
        }
    }
    for (kind, expected, seen) in [
        ("case", &contract.required_cases, &out.cases),
        ("visual window", &windows, &out.windows),
        ("control", &contract.controls, &out.controls),
        ("button effect", &contract.buttons, &invoke_effect),
        ("shortcut effect", &contract.shortcuts, &key_effect),
    ] {
        for name in expected.difference(seen) {
            out.missing.push(format!("{kind} {name}"));
        }
    }
    for (met, requirement) in [
        (!out.cases.is_empty(), "required desktop scenario"),
        (
            out.visual_checks > 0,
            "non-uniform exact visual observation",
        ),
        (!out.controls.is_empty(), "accessible control observation"),
        (
            !key_effect.is_empty(),
            "keyboard action with observable state change",
        ),
        (
            !invoke_effect.is_empty(),
            "button activation with observable state change",
        ),
    ] {
        if !met {
            out.missing.push(requirement.to_owned());
        }
    }
    Ok(Some(out))
}

pub(crate) fn enforce(e: &Evidence) -> Result<()> {
    if let Some(out) = assess(e)? {
        ensure!(
            out.missing.is_empty(),
            "incomplete desktop fidelity: {}",
            out.missing.join(", ")
        );
    }
    Ok(())
}
