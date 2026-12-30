use super::model::{Case, Step};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub(crate) mod fidelity;

pub(super) mod interaction;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
mod visual;
#[cfg(target_os = "linux")]
pub use linux::drive;
#[cfg(target_os = "macos")]
pub use macos::native::{drive, trusted};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::drive;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Window,
    Edit,
    Button,
    Text,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    pub role: Role,
    pub name: Option<String>,
    pub id: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Action {
    Catalog {
        target: Target,
    },
    Wait {
        target: Target,
        ms: u16,
    },
    Resize {
        target: Target,
        width: u16,
        height: u16,
    },
    Chord {
        target: Target,
        key: String,
    },
    Pointer {
        target: Target,
        x: u16,
        y: u16,
        gesture: interaction::Gesture,
    },
    Observe {
        target: Target,
        expect_value: Option<String>,
        expect_enabled: Option<bool>,
        expect_read_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visual: Option<visual::Region>,
    },
    Key {
        target: Target,
        key: String,
    },
    Type {
        target: Target,
        text: String,
    },
    Invoke {
        target: Target,
    },
    Close {
        target: Target,
    },
}
impl Action {
    pub fn target(&self) -> &Target {
        match self {
            Self::Catalog { target }
            | Self::Wait { target, .. }
            | Self::Resize { target, .. }
            | Self::Chord { target, .. }
            | Self::Pointer { target, .. }
            | Self::Observe { target, .. }
            | Self::Key { target, .. }
            | Self::Type { target, .. }
            | Self::Invoke { target }
            | Self::Close { target } => target,
        }
    }
    pub fn region(&self) -> Option<&visual::Region> {
        match self {
            Self::Observe { visual, .. } => visual.as_ref(),
            _ => None,
        }
    }
    pub fn captures_value(&self) -> bool {
        matches!(self, Self::Observe { target, .. } if target.role == Role::Edit)
    }
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buttons: Option<Vec<String>>,
    pub action: usize,
    pub role: Role,
    pub name: String,
    pub id: Option<String>,
    pub enabled: bool,
    pub value: Option<String>,
    pub read_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rgb: Option<String>,
}

fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 512 && !s.contains('\0')
}
fn function_number(key: &str) -> Option<usize> {
    let n = key.strip_prefix('F')?.parse::<usize>().ok()?;
    ((1..=12).contains(&n) && key == format!("F{n}")).then_some(n)
}
pub fn keycode(key: &str) -> Option<usize> {
    Some(match key {
        "PageUp" => 0x21,
        "PageDown" => 0x22,
        "Home" => 0x24,
        "End" => 0x23,
        "Left" => 0x25,
        "Right" => 0x27,
        "Down" => 0x28,
        "Up" => 0x26,
        "Delete" => 0x2e,
        "Enter" => 0x0d,
        "Escape" => 0x1b,
        "Tab" => 9,
        "Backspace" => 8,
        _ => 0x6f + function_number(key)?,
    })
}
pub fn check(case: &Case) -> Result<()> {
    let desktop = case.observes("desktop");
    ensure!(
        !desktop || (!case.observes("library") && !case.observes("service")),
        "desktop requires a separate case"
    );
    for step in &case.steps {
        ensure!(
            desktop != step.actions.is_empty(),
            "desktop observer and actions must be declared together for every step"
        );
        if !desktop {
            continue;
        }
        ensure!(
            step.stdin.is_empty() && step.actions.len() <= 128,
            "desktop steps accept at most 128 actions and no stdin"
        );
        ensure!(
            matches!(step.actions.last(), Some(Action::Close { .. })),
            "desktop step must end with close"
        );
        ensure!(
            step.actions
                .iter()
                .any(|a| matches!(a, Action::Observe { .. })),
            "desktop step requires an explicit observation"
        );
        for (i, a) in step.actions.iter().enumerate() {
            let t = a.target();
            ensure!(
                (t.name.is_some() || t.id.is_some())
                    && t.name.as_deref().is_none_or(label)
                    && t.id.as_deref().is_none_or(label),
                "action {} requires an accessible name or ID",
                i + 1
            );
            ensure!(
                t.window
                    .as_deref()
                    .is_none_or(|name| label(name) && t.role != Role::Window),
                "window scope requires a named parent and a control"
            );
            if let Some(r) = a.region() {
                ensure!(
                    t.role == Role::Window,
                    "visual observations require a window"
                );
                r.check()?;
            }
            match a {
                Action::Wait { .. }
                | Action::Resize { .. }
                | Action::Chord { .. }
                | Action::Pointer { .. } => interaction::check(a)?,
                Action::Catalog { .. } => {
                    ensure!(t.role == Role::Window, "catalog requires a window")
                }
                Action::Close { .. } => ensure!(
                    t.role == Role::Window && i + 1 == step.actions.len(),
                    "only the last action may close a window"
                ),
                Action::Key { key, .. } => ensure!(
                    t.role != Role::Text && keycode(key).is_some(),
                    "unsupported desktop key or target"
                ),
                Action::Type { text, .. } => ensure!(
                    t.role == Role::Edit
                        && !text.is_empty()
                        && text.len() <= 4096
                        && !text.chars().any(char::is_control),
                    "type requires a single line of text and an edit control"
                ),
                Action::Invoke { .. } => {
                    ensure!(t.role == Role::Button, "invoke requires a button")
                }
                Action::Observe {
                    expect_value,
                    expect_read_only,
                    ..
                } => {
                    ensure!(
                        t.role == Role::Edit
                            || (expect_value.is_none() && expect_read_only.is_none()),
                        "only edit controls support value and read-only assertions"
                    );
                    ensure!(
                        expect_value.as_ref().is_none_or(|v| v.len() <= 65536),
                        "expected edit value too long"
                    );
                }
            }
        }
    }
    Ok(())
}
pub fn available(case: &Case) -> Result<()> {
    ensure!(
        cfg!(any(windows, target_os = "macos", target_os = "linux")) || !case.observes("desktop"),
        "desktop capture unavailable on this host (requires Windows UI Automation, macOS Accessibility or Linux AT-SPI)"
    );
    #[cfg(target_os = "linux")]
    if case.observes("desktop") {
        linux::available(case)?;
    }
    #[cfg(target_os = "macos")]
    if case.observes("desktop") {
        ensure!(
            !case.steps.iter().flat_map(|s| &s.actions).any(|a| matches!(
                a,
                Action::Catalog { .. }
                    | Action::Resize { .. }
                    | Action::Chord { .. }
                    | Action::Pointer { .. }
            )),
            "extended input requires Windows or X11"
        );
        macos::native::require_access()?;
    }
    Ok(())
}
pub fn validate(s: &Step, frames: &[Frame]) -> Result<()> {
    ensure!(
        s.actions.len() == frames.len(),
        "missing or extra desktop evidence"
    );
    for (index, (a, f)) in s.actions.iter().zip(frames).enumerate() {
        let t = a.target();
        ensure!(
            f.action == index + 1
                && t.role == f.role
                && t.id == f.id
                && t.name.as_ref().is_none_or(|name| name == &f.name)
                && f.name.len() <= 4096,
            "invalid desktop target or action order"
        );
        ensure!(
            a.captures_value() == f.value.is_some()
                && a.captures_value() == f.read_only.is_some()
                && f.value.as_ref().is_none_or(|v| v.len() <= 65536),
            "missing, oversized or unexpected edit evidence"
        );
        ensure!(
            matches!(a, Action::Catalog { .. }) == f.buttons.is_some()
                && f.buttons
                    .as_ref()
                    .is_none_or(|v| v.len() <= 4096 && v.is_sorted() && v.iter().all(|s| label(s))),
            "invalid desktop button inventory"
        );
        match (a.region(), &f.rgb) {
            (Some(region), Some(rgb)) => {
                region.rgb(rgb)?;
            }
            (None, None) => {}
            _ => anyhow::bail!("missing or unexpected visual evidence"),
        }
        ensure!(
            f.enabled || matches!(a, Action::Observe { .. }),
            "action on disabled control"
        );
    }
    Ok(())
}
pub fn assertions(s: &Step, frames: &[Frame]) -> Result<()> {
    validate(s, frames)?;
    for (a, f) in s.actions.iter().zip(frames) {
        if let Action::Observe {
            expect_value,
            expect_enabled,
            expect_read_only,
            ..
        } = a
        {
            ensure!(
                expect_value.is_none() || expect_value == &f.value,
                "desktop action {} violates expect_value",
                f.action
            );
            ensure!(
                expect_enabled.is_none_or(|v| v == f.enabled),
                "desktop action {} violates expect_enabled",
                f.action
            );
            ensure!(
                expect_read_only.is_none() || expect_read_only == &f.read_only,
                "desktop action {} violates expect_read_only",
                f.action
            );
        }
    }
    Ok(())
}
pub fn vary(c: &mut Case, value: &str) -> Result<()> {
    let text = c
        .steps
        .iter_mut()
        .flat_map(|s| &mut s.actions)
        .find_map(|a| {
            if let Action::Type { text, .. } = a {
                Some(text)
            } else {
                None
            }
        })
        .context("desktop fuzzing requires a type action")?;
    text.push_str(value);
    Ok(())
}
