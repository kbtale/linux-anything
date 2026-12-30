use super::{
    super::{
        desktop::{Action, Frame, interaction::Gesture},
        model::Evidence,
    },
    Requirement,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub(super) struct Interaction {
    case: String,
    step: usize,
    action: usize,
}

pub(super) fn validate(rows: &super::Contract) -> Result<()> {
    let mut claimed = BTreeSet::new();
    for (key, row) in rows {
        if let Some(p) = &row.interaction {
            ensure!(
                p.step > 0 && p.action > 0 && row.cases.contains(&p.case),
                "invalid interaction location for {key}"
            );
            ensure!(
                claimed.insert((&row.source.kind, p)),
                "duplicate interaction credit for {key}"
            );
        }
    }
    Ok(())
}

fn qualifies(row: &Requirement, action: &Action) -> bool {
    match row.source.kind.as_str() {
        "shortcut" => match action {
            Action::Key { key, .. } | Action::Chord { key, .. } => {
                key.eq_ignore_ascii_case(&row.source.name.replace(' ', ""))
            }
            _ => false,
        },
        "drop" => matches!(
            action,
            Action::Pointer {
                gesture: Gesture::Drag { .. },
                ..
            }
        ),
        "command" => matches!(
            action,
            Action::Key { .. }
                | Action::Chord { .. }
                | Action::Invoke { .. }
                | Action::Pointer {
                    gesture: Gesture::Click
                        | Gesture::Right
                        | Gesture::Double
                        | Gesture::Hold { .. },
                    ..
                }
        ),
        _ => false,
    }
}

fn effect(actions: &[Action], frames: &[Frame], i: usize) -> bool {
    let passive = |a: &Action| {
        matches!(
            a,
            Action::Observe { .. } | Action::Wait { .. } | Action::Catalog { .. }
        )
    };
    let start = actions[..i]
        .iter()
        .rposition(|a| !passive(a))
        .map_or(0, |k| k + 1);
    let end = actions[i + 1..]
        .iter()
        .position(|a| !passive(a))
        .map_or(actions.len(), |k| i + 1 + k);
    for j in i + 1..end {
        let action = &actions[j];
        if !matches!(action, Action::Observe { .. })
            || action
                .region()
                .is_some_and(|r| r.channel_tolerance != 0 || r.max_changed_pixels != 0)
        {
            continue;
        }
        let prior = (start..i).rev().find(|&k| {
            matches!(actions[k], Action::Observe { .. })
                && actions[k].target() == action.target()
                && actions[k].region() == action.region()
        });
        if let Some(k) = prior {
            let (a, b) = (&frames[k], &frames[j]);
            if a.enabled != b.enabled
                || a.value != b.value
                || a.read_only != b.read_only
                || a.rgb != b.rgb
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn demonstrated(row: &Requirement, e: &Evidence) -> bool {
    if !matches!(row.source.kind.as_str(), "command" | "drop" | "shortcut") {
        return true;
    }
    let Some(p) = &row.interaction else {
        return false;
    };
    let Some(step) = e
        .cases
        .iter()
        .find(|c| c.id == p.case)
        .and_then(|c| c.steps.get(p.step - 1))
    else {
        return false;
    };
    let Some(obs) = e.observations.get(&p.case).and_then(|o| o.get(p.step - 1)) else {
        return false;
    };
    let i = p.action - 1;
    step.actions.get(i).is_some_and(|a| qualifies(row, a))
        && obs.desktop.len() == step.actions.len()
        && effect(&step.actions, &obs.desktop, i)
}
