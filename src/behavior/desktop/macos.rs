use super::{Action, Frame, Role, Target};
use anyhow::{Result, ensure};

#[cfg(target_os = "macos")]
pub mod native;

fn role(raw: &str) -> Option<Role> {
    Some(match raw {
        "AXWindow" => Role::Window,
        "AXTextField" | "AXTextArea" | "AXSecureTextField" => Role::Edit,
        "AXButton" => Role::Button,
        "AXStaticText" => Role::Text,
        _ => return None,
    })
}

struct Control {
    role: Role,
    title: Option<String>,
    description: Option<String>,
    id: Option<String>,
    secure: bool,
    enabled: bool,
}
impl Control {
    fn name(&self) -> &str {
        let title = self.title.as_deref().filter(|s| !s.is_empty());
        let description = self.description.as_deref().filter(|s| !s.is_empty());
        if self.role == Role::Edit {
            description.or(title)
        } else {
            title.or(description)
        }
        .unwrap_or_default()
    }
    fn matches(&self, t: &Target) -> bool {
        self.role == t.role
            && t.name.as_deref().is_none_or(|n| n == self.name())
            && t.id.as_ref().is_none_or(|id| Some(id) == self.id.as_ref())
    }
    fn frame(&self, index: usize, a: &Action) -> Result<Frame> {
        ensure!(self.matches(a.target()), "accessibility target changed");
        ensure!(!self.secure, "refusing password control");
        ensure!(
            self.enabled || matches!(a, Action::Observe { .. }),
            "desktop target disabled"
        );
        ensure!(self.name().len() <= 4096, "oversized accessibility label");
        Ok(Frame {
            action: index,
            role: self.role,
            name: self.name().into(),
            id: a.target().id.clone(),
            enabled: self.enabled,
            value: None,
            read_only: None,
            buttons: None,
            rgb: None,
        })
    }
}

fn unique<T>(found: &mut Option<T>, value: T) -> Result<()> {
    ensure!(found.is_none(), "ambiguous desktop selector");
    *found = Some(value);
    Ok(())
}

fn virtual_key(key: &str) -> Option<u16> {
    Some(match key {
        "PageUp" => 116,
        "PageDown" => 121,
        "Home" => 115,
        "End" => 119,
        "Left" => 123,
        "Right" => 124,
        "Down" => 125,
        "Up" => 126,
        "Delete" => 117,
        "Enter" => 36,
        "Escape" => 53,
        "Tab" => 48,
        "Backspace" => 51,
        _ => {
            let code = super::function_number(key)? - 1;
            *[122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111].get(code)?
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn edit() -> Control {
        Control {
            role: role("AXTextArea").unwrap(),
            title: Some(String::new()),
            description: Some("Document".into()),
            id: Some("doc".into()),
            secure: false,
            enabled: true,
        }
    }
    #[test]
    fn document_selector_and_frame_are_portable() {
        let case: crate::behavior::model::Case = toml::from_str(include_str!(
            "../../../examples/desktop/scenarios/document.toml"
        ))
        .unwrap();
        let a = &case.steps[0].actions[1];
        let control = edit();
        let frame = control.frame(2, a).unwrap();
        assert_eq!(frame.name, "Document");
        assert_eq!(frame.role, Role::Edit);
        assert_eq!(frame.id, None);
        let mut wrong = a.target().clone();
        wrong.id = Some("other".into());
        assert!(!control.matches(&wrong));
        assert_eq!(role("AXTextField"), Some(Role::Edit));
        assert_eq!(role("AXButton"), Some(Role::Button));
        assert_eq!(role("AXStaticText"), Some(Role::Text));
        assert_eq!(role("AXWindow"), Some(Role::Window));
        assert_eq!(role("AXGroup"), None);
    }
    #[test]
    fn unsafe_or_nonunique_controls_are_refused() {
        let a = Action::Type {
            target: Target {
                window: None,
                role: Role::Edit,
                id: Some("doc".into()),
                name: None,
            },
            text: "a".into(),
        };
        let mut control = edit();
        assert_eq!(control.frame(1, &a).unwrap().id.as_deref(), Some("doc"));
        control.secure = true;
        assert!(control.frame(1, &a).is_err());
        control.secure = false;
        control.enabled = false;
        assert!(control.frame(1, &a).is_err());
        let mut selected = None;
        unique(&mut selected, 1).unwrap();
        assert!(unique(&mut selected, 2).is_err());
    }
    #[test]
    fn all_supported_keys_have_distinct_mac_codes() {
        let mut codes = std::collections::BTreeSet::new();
        for k in [
            "PageUp",
            "PageDown",
            "Home",
            "End",
            "Left",
            "Right",
            "Up",
            "Down",
            "Delete",
            "Enter",
            "Escape",
            "Tab",
            "Backspace",
            "F1",
            "F2",
            "F3",
            "F4",
            "F5",
            "F6",
            "F7",
            "F8",
            "F9",
            "F10",
            "F11",
            "F12",
        ] {
            assert!(super::super::keycode(k).is_some());
            assert!(codes.insert(virtual_key(k).unwrap()));
        }
        assert_eq!(virtual_key("F2"), Some(120));
        assert_eq!(virtual_key("F4"), Some(118));
        assert_eq!(virtual_key("End"), Some(119));
        assert_eq!(virtual_key("F13"), None);
        assert_eq!(virtual_key("Cmd+Q"), None);
    }
}
