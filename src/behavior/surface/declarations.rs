use super::Source;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn accepts(ext: &str) -> bool {
    matches!(
        ext,
        "rc" | "cs" | "vb" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "cpp" | "py"
    )
}

struct Pattern {
    framework: &'static str,
    kind: &'static str,
    expression: Regex,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    [
  ("WinForms","window",r"(?:class\s+(\w+)\s*:\s*(?:System\.Windows\.Forms\.)?Form\b)"),
  ("WinForms","control",r"(\w+)\s*=\s*(?:new|New)\s+(?:System\.Windows\.Forms\.)?(Button|ToolStripMenuItem|ContextMenuStrip|ToolStrip|MenuStrip|NotifyIcon|TabPage)\b"),
  ("WinForms","shortcut",r"(\w+)\.ShortcutKeys\s*=\s*([^;]+)"),
  ("WinForms","drop",r"(\w+)\.DragDrop\s*\+=\s*([^;]+)"),
  ("Windows","setting",r"Settings\.Default\.(\w+)"),
  ("Windows","background",r"(?:new\s+|:\s*)(ServiceBase|BackgroundWorker|Thread|ProcessStartInfo)\b"),
  ("Windows","format",r#"\.Filter\s*=\s*"([^"]+)""#),
  ("Win32","window",r"^\s*(\w+)\s+DIALOG(?:EX)?\b"),
  ("Win32","menu",r#"MENUITEM\s+"([^"]+)"\s*,\s*(\w+)"#),
  ("Win32","shortcut",r#"^\s*("[^"]+"|VK_\w+)\s*,\s*(\w+\s*,\s*(?:VIRTKEY|ASCII).*)"#),
  ("Win32","asset",r#"^\s*(\w+)\s+(?:ICON|BITMAP)\s+"([^"]+)""#),
  ("Electron","window",r"(\w+)\s*=\s*new BrowserWindow\b"),
  ("Electron","menu",r#"\blabel\s*:\s*['"]([^'"]+)['"]"#),
  ("Electron","shortcut",r#"(?:accelerator\s*:\s*|globalShortcut\.register\(\s*)['"]([^'"]+)['"]"#),
  ("Electron","drop",r#"addEventListener\(\s*['"](drop|dragover)['"]"#),
  ("Electron","background",r"new (Tray|Worker)\("),
  ("Qt","command",r#"(?:addAction|QAction)\(\s*"([^"]+)""#),
  ("Qt","shortcut",r#"(?:setShortcut|QKeySequence)\(\s*"([^"]+)""#),
  ("GTK","window",r"class\s+(\w+)\(Gtk\.(?:ApplicationWindow|Window|Dialog)\)"),
  ("GTK","control",r#"Gtk\.(?:Button|MenuItem)\(\s*label\s*=\s*['"]([^'"]+)['"]"#),
  ("GTK","shortcut",r#"set_accels_for_action\(\s*['"]([^'"]+)['"]\s*,\s*(.+)\)"#),
].into_iter().map(|(framework,kind,re)|Pattern{framework,kind,expression:Regex::new(re).expect("static declaration pattern")}).collect()
});

impl Source<'_> {
    pub(super) fn declarations(&mut self, text: &str, ext: &str) {
        let selected = PATTERNS
            .iter()
            .filter(|p| match p.framework {
                "WinForms" | "Windows" => matches!(ext, "cs" | "vb"),
                "Win32" => ext == "rc",
                "Electron" => {
                    text.contains("electron") && matches!(ext, "js" | "mjs" | "ts" | "jsx" | "tsx")
                }
                "Qt" => matches!(ext, "cpp" | "py"),
                "GTK" => ext == "py",
                _ => false,
            })
            .collect::<Vec<_>>();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if ["//", "/*", "* ", "#", "'"]
                .iter()
                .any(|s| line.starts_with(s))
            {
                continue;
            }
            for rule in &selected {
                for cap in rule.expression.captures_iter(line) {
                    self.add(
                        rule.framework,
                        rule.kind,
                        &cap[1],
                        index as u32 + 1,
                        cap.get(2).map_or("", |v| v.as_str()),
                    );
                }
            }
        }
    }
}
