use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn surface_extracts_declarations_without_running_applications() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (name, data) in [
        (
            "Editor.xaml",
            r#"<Window xmlns:x="x" x:Class="Demo.Editor"><CommandBinding Command="{StaticResource Command.Save}" Executed="Save_Executed"/><Button Content="File" Drop="OnDrop"/><KeyGesture>Ctrl + S</KeyGesture></Window>"#,
        ),
        (
            "Qt.ui",
            r#"<ui><widget class="QDialog" name="About"/><action name="actionSave"><property name="shortcut"><string>Ctrl+S</string></property></action></ui>"#,
        ),
        ("App.rc", r#"MENUITEM "Save", ID_SAVE"#),
        (
            "Form.Designer.cs",
            "this.save = new System.Windows.Forms.ToolStripMenuItem();",
        ),
        (
            "menu.ts",
            r#"import { Menu } from 'electron'
 const template = [{ label: 'Run', accelerator: 'CmdOrCtrl+R' }];"#,
        ),
        ("bad.xaml", "<Window>"),
        ("main.py", "button = Gtk.Button(label='Go')"),
    ] {
        fs::write(root.join(name), data).unwrap()
    }
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_linux-anything"))
            .args(["surface", ".", "--json", "--out", "features.json"])
            .current_dir(root)
            .output()
            .unwrap()
    };
    let a = run();
    assert!(a.status.success(), "{a:?}");
    let result: Value = serde_json::from_slice(&a.stdout).unwrap();
    let rows = result["features"].as_array().unwrap();
    for (framework, kind, name) in [
        ("WPF", "window", "Demo.Editor"),
        ("WPF", "command", "Command.Save"),
        ("WPF", "drop", "OnDrop"),
        ("Qt", "shortcut", "Ctrl+S"),
        ("WinForms", "control", "save"),
        ("Electron", "shortcut", "CmdOrCtrl+R"),
        ("Win32", "menu", "Save"),
        ("GTK", "control", "Go"),
    ] {
        assert!(
            rows.iter()
                .any(|r| r["framework"] == framework && r["kind"] == kind && r["name"] == name),
            "{framework} {kind} {name}: {rows:?}"
        );
    }
    assert_eq!(result["warnings"].as_array().unwrap().len(), 1);
    assert!(!run().status.success());
}
