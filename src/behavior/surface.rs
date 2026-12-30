mod declarations;
use super::{model::digest, storage};
use anyhow::{Context, Result, ensure};
use roxmltree::Document;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use walkdir::WalkDir;

#[derive(Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Feature {
    pub file: String,
    pub framework: String,
    pub kind: String,
    pub name: String,
    pub line: u32,
    pub detail: String,
}

#[derive(Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory {
    pub files: BTreeMap<String, String>,
    pub features: BTreeSet<Feature>,
    pub warnings: Vec<String>,
}

struct Source<'a> {
    file: &'a str,
    rows: &'a mut BTreeSet<Feature>,
}

impl Source<'_> {
    fn add(&mut self, framework: &str, kind: &str, name: &str, line: u32, detail: &str) {
        let name = name.trim();
        if !name.is_empty() {
            self.rows.insert(Feature {
                file: self.file.into(),
                framework: framework.into(),
                kind: kind.into(),
                name: name.into(),
                line,
                detail: detail.trim().into(),
            });
        }
    }
    fn markup(&mut self, xml: &str, ext: &str) -> Result<()> {
        let doc = Document::parse(xml)?;
        let breaks: Vec<_> = xml.match_indices('\n').map(|(at, _)| at).collect();
        let framework = match ext {
            "ui" if doc.root_element().has_tag_name("ui") => "Qt",
            "ui" => "GTK",
            "settings" => "Settings",
            _ => "WPF",
        };
        for node in doc.descendants().filter(|n| n.is_element()) {
            let line = breaks.partition_point(|&at| at < node.range().start) as u32 + 1;
            let tag = node.tag_name().name();
            let attr = |name| {
                node.attributes()
                    .find(|a| a.name() == name)
                    .map_or("", |a| a.value())
            };
            let mut add = |kind: &str, name: &str, detail: &str| {
                self.add(framework, kind, name, line, detail)
            };
            let id = ["Name", "Key", "name", "id", "Header", "Title", "Content"]
                .into_iter()
                .map(attr)
                .find(|s| !s.is_empty())
                .unwrap_or("");
            let command = attr("Command")
                .trim_start_matches("{StaticResource ")
                .trim_end_matches('}');
            match tag {
                "CommandBinding" => add("command", command, attr("Executed")),
                "RoutedUICommand" | "RoutedCommand" => add("definition", id, attr("Text")),
                "KeyGesture" => add(
                    "shortcut",
                    node.text().unwrap_or(""),
                    node.ancestors()
                        .filter_map(|n| n.attributes().find(|a| a.name() == "Key"))
                        .next()
                        .map_or("", |a| a.value()),
                ),
                "KeyBinding" | "MouseBinding" => {
                    let keys = [attr("Modifiers"), attr("Key")]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("+");
                    add(
                        "shortcut",
                        if attr("Gesture").is_empty() {
                            &keys
                        } else {
                            attr("Gesture")
                        },
                        command,
                    )
                }
                "Window" | "Page" | "UserControl" | "NavigationWindow" => add(
                    "window",
                    if id.is_empty() { attr("Class") } else { id },
                    tag,
                ),
                "Setting" => add("setting", id, attr("Type")),
                "ResourceDictionary" => add("dictionary", attr("Source"), ""),
                "DrawingBrush" | "VisualBrush" | "DrawingImage" | "Geometry" | "PathGeometry"
                | "BitmapImage" | "Viewbox" => add("asset", id, tag),
                "Style" | "ControlTemplate" | "DataTemplate" => {
                    add("template", id, attr("TargetType"))
                }
                "widget" | "object" | "action" => {
                    let class = attr("class");
                    let kind = match class {
                        "QMainWindow" | "QDialog" | "GtkWindow" | "GtkDialog" => "window",
                        "QMenu" | "QMenuBar" | "GtkMenu" => "menu",
                        "QToolBar" | "GtkToolbar" => "toolbar",
                        _ if tag == "action" => "command",
                        _ => "control",
                    };
                    add(kind, id, class);
                }
                "property" if matches!(id, "shortcut" | "accelerator") => add(
                    "shortcut",
                    node.descendants()
                        .find(|n| n.is_text())
                        .and_then(|n| n.text())
                        .unwrap_or(""),
                    node.parent_element()
                        .and_then(|p| p.attribute("name"))
                        .unwrap_or(""),
                ),
                "MenuItem" | "ContextMenu" | "ToolBar" | "Ribbon" | "Button" | "Menu" => {
                    add(tag, if id.is_empty() { command } else { id }, command)
                }
                _ if tag.contains("Ribbon") || tag.ends_with("Button") => {
                    add("control", if id.is_empty() { command } else { id }, tag)
                }
                _ => (),
            }
            for a in node.attributes() {
                match a.name() {
                    "Drop" | "DragEnter" | "DragOver" | "PreviewDrop" => {
                        add("drop", a.value(), a.name())
                    }
                    "Icon" | "ImageSource" | "Source" if tag != "ResourceDictionary" => {
                        add("image", a.value(), tag)
                    }
                    "Filter" => add("format", a.value(), tag),
                    "UseLayoutRounding" | "BitmapScalingMode" | "SnapsToDevicePixels" => {
                        add("rendering", a.name(), a.value())
                    }
                    _ if a.value().starts_with("{Binding") => add("binding", a.value(), a.name()),
                    _ => (),
                }
            }
        }
        Ok(())
    }
}

pub(super) fn scan(root: &Path) -> Result<Inventory> {
    ensure!(root.is_dir(), "expected a source directory");
    let mut out = Inventory::default();
    for item in WalkDir::new(root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !matches!(
                    e.file_name().to_str(),
                    Some(
                        ".git"
                            | ".linux-anything"
                            | "node_modules"
                            | "target"
                            | "obj"
                            | "bin"
                            | ".venv"
                    )
                )
        })
    {
        let entry = item?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file = path
            .strip_prefix(root)?
            .to_str()
            .context("non-UTF8 source path")?
            .replace('\\', "/");
        let ext = path
            .extension()
            .and_then(|v| v.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let markup = matches!(ext.as_str(), "xaml" | "ui" | "settings");
        if !markup && !declarations::accepts(&ext) {
            continue;
        }
        if entry.metadata()?.len() > 8 * 1024 * 1024 {
            out.warnings.push(format!("{file} exceeds 8 MiB"));
            continue;
        }
        let bytes = fs::read(path)?;
        out.files.insert(file.clone(), digest(&bytes));
        let Ok(text) = std::str::from_utf8(&bytes) else {
            out.warnings.push(format!("{file} is not UTF-8"));
            continue;
        };
        let mut src = Source {
            file: &file,
            rows: &mut out.features,
        };
        if !markup {
            src.declarations(text, &ext);
        } else if let Err(err) = src.markup(text, &ext) {
            out.warnings.push(format!("{file} {err}"))
        }
    }
    Ok(out)
}

pub(super) fn run(root: &Path, out: Option<&Path>) -> Result<Value> {
    let inventory = scan(root)?;
    let mut counts = BTreeMap::<&str, usize>::new();
    for f in &inventory.features {
        *counts.entry(&f.kind).or_default() += 1;
    }
    if let Some(path) = out {
        storage::write(path, &serde_json::to_vec_pretty(&inventory)?, false)?;
    }
    Ok(
        json!({"files":inventory.files.len(),"counts":counts,"features":inventory.features,"warnings":inventory.warnings}),
    )
}
