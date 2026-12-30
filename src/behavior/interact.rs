use super::{
    approved,
    desktop::{Action, Role, Target},
    model::id,
    storage,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn generate(
    recording: &str,
    case: &str,
    button: &str,
    name: &str,
    out: &Path,
) -> Result<Value> {
    id(name)?;
    let base = storage::load(recording)?;
    let mut scenario = approved(&base, Some(case))?
        .into_iter()
        .find(|c| c.id == case)
        .context("unknown recorded case")?;
    let idx = scenario
        .steps
        .iter()
        .enumerate()
        .flat_map(|(s, step)| {
            step.actions
                .iter()
                .enumerate()
                .filter_map(move |(i, a)| matches!(a, Action::Catalog { .. }).then_some((s, i)))
        })
        .collect::<Vec<_>>();
    ensure!(idx.len() == 1, "use a case with exactly one catalog");
    let (s, i) = idx[0];
    let frame = &base.observations[case][s].desktop[i];
    let names = frame.buttons.as_ref().context("missing catalog")?;
    ensure!(
        names.iter().filter(|n| *n == button).count() == 1,
        "expected a unique recorded button"
    );
    let actions = &mut scenario.steps[s].actions;
    let mut after = i
        .checked_sub(1)
        .and_then(|j| actions.get(j))
        .cloned()
        .context("observe a control or region before catalog")?;
    if let Action::Observe {
        expect_value,
        expect_enabled,
        expect_read_only,
        ..
    } = &mut after
    {
        *expect_value = None;
        *expect_enabled = None;
        *expect_read_only = None;
    } else {
        anyhow::bail!("catalog must follow an observation")
    }
    actions[i] = Action::Invoke {
        target: Target {
            role: Role::Button,
            name: Some(button.to_owned()),
            window: Some(frame.name.clone()),
            id: None,
        },
    };
    actions.insert(i + 1, after);
    scenario.id = name.to_owned();
    scenario.check()?;
    storage::write(out, toml::to_string_pretty(&scenario)?.as_bytes(), false)?;
    Ok(
        json!({"status":"generated","id":name,"button":button,"window":frame.name,"out":out,"cases":1}),
    )
}
