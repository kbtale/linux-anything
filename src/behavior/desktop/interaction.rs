use super::{Action, Role, keycode};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Gesture {
    Hover,
    Click,
    Right,
    Double,
    Drag { x: u16, y: u16 },
    Wheel { ticks: i8 },
    Hold { ms: u16 },
}

pub fn chord(key: &str) -> Option<Vec<u16>> {
    let mut parts = key.split('+');
    let main = parts.next_back()?;
    let mut codes = vec![];
    for part in parts {
        let code = match part {
            "Ctrl" => 17,
            "Shift" => 16,
            "Alt" => 18,
            _ => return None,
        };
        if codes.contains(&code) {
            return None;
        }
        codes.push(code);
    }
    if codes.is_empty() || codes.contains(&18) && codes.contains(&17) {
        return None;
    }
    let code = if main.len() == 1 && main.as_bytes()[0].is_ascii_uppercase() {
        main.as_bytes()[0] as u16
    } else if !codes.contains(&18)
        && matches!(
            main,
            "Tab"
                | "Left"
                | "Right"
                | "Up"
                | "Down"
                | "Home"
                | "End"
                | "PageUp"
                | "PageDown"
                | "Backspace"
                | "Delete"
        )
    {
        keycode(main)? as u16
    } else {
        return None;
    };
    codes.push(code);
    Some(codes)
}

pub fn check(a: &Action) -> Result<()> {
    let role = a.target().role;
    match a {
        Action::Pointer { x, y, gesture, .. } => {
            ensure!(
                role == Role::Window && *x < 32768 && *y < 32768,
                "pointer requires client coordinates and a window"
            );
            match gesture {
                Gesture::Wheel { ticks } => ensure!(
                    ticks.unsigned_abs() <= 16 && *ticks != 0,
                    "invalid wheel ticks"
                ),
                Gesture::Drag { x, y } => {
                    ensure!(*x < 32768 && *y < 32768, "invalid drag endpoint")
                }
                Gesture::Hold { ms } => ensure!((1..=2000).contains(ms), "invalid hold time"),
                _ => (),
            }
        }
        Action::Wait { ms, .. } => ensure!((1..=5000).contains(ms), "invalid wait time"),
        Action::Resize { width, height, .. } => ensure!(
            role == Role::Window && (32..=8192).contains(width) && (32..=8192).contains(height),
            "invalid resize"
        ),
        Action::Chord { key, .. } => ensure!(
            matches!(role, Role::Window | Role::Edit) && chord(key).is_some(),
            "unsupported modifier combination"
        ),
        _ => (),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modifiers_are_bounded() {
        assert_eq!(chord("Ctrl+Shift+Left"), Some(vec![17, 16, 37]));
        for k in [
            "Alt+Tab",
            "Ctrl+Alt+Delete",
            "Ctrl+Ctrl+C",
            "Shift+",
            "A",
            "Ctrl+Escape",
        ] {
            assert!(chord(k).is_none())
        }
    }
}
