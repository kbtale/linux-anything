use crate::build::{Target, relative};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

type Files = BTreeMap<String, String>;
pub fn system(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next()?;
    Some(match name {
        "Cargo.toml" => "Cargo",
        "go.mod" => "Go modules",
        "package.json" => "npm",
        "binding.gyp" => "node-gyp",
        "pyproject.toml" | "setup.py" | "setup.cfg" | "requirements.txt" => "Python",
        "pubspec.yaml" => "Dart pub",
        "pom.xml" => "Maven",
        "build.gradle" | "build.gradle.kts" => "Gradle",
        "meson.build" => "Meson",
        "Makefile" | "GNUmakefile" => "Make",
        "build.sbt" => "sbt",
        "Gemfile" => "Bundler",
        "composer.json" => "Composer",
        "build.zig" => "Zig",
        "dub.json" | "dub.sdl" => "DUB",
        "Project.toml" => "Julia",
        "Makefile.PL" | "Build.PL" => "Perl",
        "pkgIndex.tcl" => "Tcl",
        _ => match name.rsplit_once('.')?.1.to_lowercase().as_str() {
            "csproj" | "fsproj" | "vbproj" => "MSBuild",
            "pro" => "qmake",
            "spec" => "PyInstaller",
            "dproj" => "Delphi",
            "lpi" | "lpk" => "Lazarus",
            "vbp" => "VB6",
            "nimble" => "Nimble",
            "rockspec" => "LuaRocks",
            _ => return None,
        },
    })
}

fn accepts(system: &str, lang: &str) -> bool {
    match system {
        "Cargo" => lang == "Rust",
        "Go modules" => lang == "Go",
        "npm" => matches!(lang, "JavaScript" | "TypeScript"),
        "Python" | "PyInstaller" => lang == "Python",
        "Dart pub" => lang == "Dart",
        "Gradle" | "Maven" | "sbt" => matches!(lang, "Java" | "Scala" | "Kotlin"),
        "qmake" => matches!(lang, "C++" | "C" | "C/C++ header" | "Objective-C++"),
        "Bundler" => lang == "Ruby",
        "Composer" => lang == "PHP",
        "Zig" => lang == "Zig",
        "DUB" => lang == "D",
        "Julia" => lang == "Julia",
        "Lazarus" => matches!(lang, "Free Pascal" | "Delphi"),
        "Delphi" => lang == "Delphi",
        "VB6" => lang == "Visual Basic 6",
        "Nimble" => lang == "Nim",
        "LuaRocks" => lang == "Lua",
        "Perl" => lang == "Perl",
        "Tcl" => lang == "Tcl",
        _ => false,
    }
}
fn dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |p| p.0)
}
fn stem(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

fn managed(
    t: &mut Target,
    text: &str,
    local: &[&String],
    warnings: &mut Vec<String>,
) -> Result<()> {
    let path = &t.manifest;
    let folder = dir(path);
    let doc = roxmltree::Document::parse(text)?;
    let nodes = || doc.descendants().filter(|n| n.is_element());
    t.frameworks.push(".NET");
    let lang = match path.to_lowercase().rsplit('.').next().unwrap() {
        "csproj" => "C#",
        "fsproj" => "F#",
        _ => "VB.NET",
    };
    let defaults = doc.root_element().attribute("Sdk").is_some()
        && lang != "F#"
        && !nodes().any(|n| {
            matches!(
                n.tag_name().name(),
                "EnableDefaultCompileItems" | "EnableDefaultItems"
            ) && n.text() == Some("false")
        });
    if defaults {
        t.sources.extend(
            local
                .iter()
                .filter(|s| crate::language(s) == Some(lang))
                .map(|s| (*s).clone()),
        )
    }
    for n in nodes() {
        if n.has_attribute("Condition") {
            warnings.push(format!(
                "{path}: MSBuild conditions require configuration review"
            ));
        }
        let item = n.attribute("Include").unwrap_or_default();
        let value = n.text().unwrap_or("").trim();
        match n.tag_name().name() {
            "Compile" => {
                for (pattern, remove) in [
                    (item, false),
                    (n.attribute("Remove").unwrap_or(""), true),
                    (n.attribute("Exclude").unwrap_or(""), true),
                ] {
                    for raw in pattern.split(';').filter(|s| !s.is_empty()) {
                        if raw.contains('$') {
                            warnings.push(format!("{path}: unresolved compile item {raw}"));
                            continue;
                        }
                        let full = relative(folder, raw);
                        let glob = glob::Pattern::new(&full)?;
                        if remove {
                            t.sources.retain(|s| !glob.matches(s))
                        } else if full.contains(['?', '*']) {
                            t.sources.extend(
                                local
                                    .iter()
                                    .filter(|s| glob.matches(s))
                                    .map(|s| (*s).clone()),
                            )
                        } else {
                            t.sources.push(full)
                        }
                    }
                }
            }
            "ProjectReference" if !item.is_empty() => t.links.push(stem(&item.replace('\\', "/"))),
            "PackageReference" | "Reference" | "FrameworkReference" if !item.is_empty() => {
                t.links.push(item.to_string())
            }
            "UseWPF" if value.eq_ignore_ascii_case("true") => t.frameworks.push("WPF"),
            "UseWindowsForms" if value.eq_ignore_ascii_case("true") => {
                t.frameworks.push("Windows Forms")
            }
            "TargetFramework" | "TargetFrameworks" => {
                t.links.extend(value.split(';').map(String::from))
            }
            _ => {}
        }
    }
    Ok(())
}
pub fn discover(
    path: &str,
    text: &str,
    files: &Files,
    sources: &[String],
    warnings: &mut Vec<String>,
) -> Result<Vec<Target>> {
    let system = system(path).context("unknown build system")?;
    let folder = dir(path);
    let name = if matches!(
        system,
        "MSBuild" | "PyInstaller" | "qmake" | "Delphi" | "Lazarus" | "VB6" | "Nimble" | "LuaRocks"
    ) {
        stem(path)
    } else {
        folder
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty())
            .unwrap_or("root")
            .to_string()
    };
    let mut t = Target {
        name,
        manifest: path.into(),
        system,
        ..Default::default()
    };
    let nested: Vec<_> = files
        .keys()
        .filter(|p| {
            dir(p) != folder
                && self::system(p) == Some(system)
                && Path::new(dir(p)).starts_with(folder)
        })
        .map(|p| dir(p))
        .collect();
    let local: Vec<_> = sources
        .iter()
        .filter(|s| {
            Path::new(s).starts_with(folder) && !nested.iter().any(|d| Path::new(s).starts_with(d))
        })
        .collect();
    t.sources = local
        .iter()
        .filter(|s| crate::language(s).is_some_and(|l| accepts(system, l)))
        .map(|s| (*s).clone())
        .collect();
    match system {
        "Python" if path.ends_with("requirements.txt") => {
            for line in text
                .lines()
                .map(str::trim)
                .filter(|s| !s.starts_with(['#', '-']))
            {
                let name = line
                    .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                    .next()
                    .unwrap_or_default();
                if name.eq_ignore_ascii_case("pyinstaller") {
                    t.frameworks.push("PyInstaller")
                }
                if !name.is_empty() {
                    t.links.push(name.into())
                }
            }
        }
        "MSBuild" => managed(&mut t, text, &local, warnings)?,
        "npm" => {
            let v: Value = serde_json::from_str(text)?;
            if let Some(name) = v["name"].as_str() {
                t.name = name.to_string()
            }
            for field in [
                "dependencies",
                "optionalDependencies",
                "devDependencies",
                "peerDependencies",
            ] {
                if let Some(obj) = v[field].as_object() {
                    t.links.extend(obj.keys().cloned())
                }
            }
            if t.links.iter().any(|s| s == "electron") {
                t.frameworks.push("Electron")
            }
            if let Some(main) = v["main"].as_str() {
                let entry = relative(folder, main);
                if !sources.contains(&entry) {
                    warnings.push(format!("{path}: entry {main} is unavailable or generated"))
                }
                t.entries.push(entry);
            }
            let patterns = if v["workspaces"].is_array() {
                strings(&v["workspaces"])
            } else {
                strings(&v["workspaces"]["packages"])
            };
            for pattern in patterns {
                let glob =
                    glob::Pattern::new(&relative(folder, &format!("{pattern}/package.json")))?;
                let mut resolved = false;
                for (p, body) in files.iter().filter(|(p, _)| glob.matches(p)) {
                    if let Ok(member) = serde_json::from_str::<Value>(body) {
                        t.links.push(
                            member["name"]
                                .as_str()
                                .unwrap_or(dir(p).rsplit('/').next().unwrap_or("root"))
                                .into(),
                        );
                        resolved = true
                    }
                }
                if !resolved {
                    warnings.push(format!("{path}: unresolved workspace {pattern}"))
                }
            }
            if let Some(gyp) = files.get(&relative(folder, "binding.gyp"))
                && let Ok(g) = json5::from_str::<Value>(gyp)
            {
                t.links.extend(
                    g["targets"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v["target_name"].as_str().map(String::from)),
                )
            }
        }
        "node-gyp" => {
            let g: Value = json5::from_str(text)?;
            let mut out = vec![];
            for v in g["targets"].as_array().context("missing gyp targets")? {
                let mut addon = Target {
                    name: v["target_name"]
                        .as_str()
                        .context("missing target_name")?
                        .into(),
                    system,
                    manifest: path.into(),
                    frameworks: vec!["Native addon"],
                    ..Default::default()
                };
                for source in strings(&v["sources"]) {
                    if source.contains(['<', '!', '$']) {
                        warnings.push(format!("{path}: dynamic gyp source skipped"))
                    } else {
                        addon.sources.push(relative(folder, &source))
                    }
                }
                for field in ["dependencies", "libraries"] {
                    let vals = strings(&v[field]);
                    addon.links.extend(vals.iter().cloned());
                    if field == "libraries" {
                        addon.linker_inputs.extend(vals);
                    }
                }
                addon.defines.extend(strings(&v["defines"]));
                addon.flags.extend(strings(&v["cflags"]));
                if strings(&v["include_dirs"])
                    .iter()
                    .any(|d| d.contains(['!', '<', '$']))
                {
                    warnings.push(format!(
                        "{path}: dynamic include directories were not evaluated"
                    ))
                }
                if v.get("conditions").is_some() || g.get("target_defaults").is_some() {
                    warnings.push(format!(
                        "{path}: gyp conditions or inherited inputs require review"
                    ))
                }
                out.push(addon)
            }
            return Ok(out);
        }
        "Cargo" | "Python" if path.ends_with(".toml") => {
            let v: toml::Value = toml::from_str(text)?;
            let section = if system == "Cargo" {
                "package"
            } else {
                "project"
            };
            if let Some(name) = v
                .get(section)
                .and_then(|s| s.get("name"))
                .and_then(|n| n.as_str())
            {
                t.name = name.into()
            }
            if let Some(deps) = v.get("dependencies").and_then(|v| v.as_table()) {
                t.links.extend(deps.keys().cloned())
            }
            if let Some(deps) = v
                .get(section)
                .and_then(|v| v.get("dependencies"))
                .and_then(|v| v.as_array())
            {
                t.links
                    .extend(deps.iter().filter_map(|d| d.as_str().map(String::from)))
            }
            if let Some(members) = v
                .get("workspace")
                .and_then(|v| v.get("members"))
                .and_then(|v| v.as_array())
            {
                for member in members.iter().filter_map(|m| m.as_str()) {
                    let pattern =
                        glob::Pattern::new(&relative(folder, &format!("{member}/Cargo.toml")))?;
                    for (_, body) in files.iter().filter(|(p, _)| pattern.matches(p)) {
                        let pkg: toml::Value = toml::from_str(body)?;
                        if let Some(name) = pkg
                            .get("package")
                            .and_then(|p| p.get("name"))
                            .and_then(|n| n.as_str())
                        {
                            t.links.push(name.into())
                        }
                    }
                }
            }
            if v.get("target").is_some() {
                warnings.push(format!(
                    "{path}: Cargo target-specific dependencies need review"
                ))
            }
        }
        "Go modules" => {
            for line in text.lines() {
                let words: Vec<_> = line.split_whitespace().collect();
                match words.as_slice() {
                    ["module", name, ..] => t.name = name.to_string(),
                    ["require", name, version, ..] | [name, version, ..]
                        if version.starts_with('v') =>
                    {
                        t.links.push(name.to_string())
                    }
                    _ => {}
                }
            }
        }
        "Dart pub" => {
            if t.sources.contains(&relative(folder, "lib/main.dart")) {
                t.entries.push(relative(folder, "lib/main.dart"))
            }
            let mut dependencies = false;
            for line in text.lines() {
                if let Some(name) = line.strip_prefix("name:") {
                    t.name = name.trim().into()
                }
                if !line.starts_with(' ') && !line.trim().is_empty() {
                    dependencies = line.starts_with("dependencies:")
                }
                if dependencies
                    && line.starts_with("  ")
                    && !line.starts_with("   ")
                    && let Some((name, _)) = line.trim().split_once(':')
                    && !name.starts_with('#')
                {
                    t.links.push(name.into())
                }
                if line.trim_start().starts_with("flutter:") {
                    t.frameworks.push("Flutter")
                }
            }
        }
        "Maven" => {
            let doc = roxmltree::Document::parse(text)?;
            for node in doc.descendants().filter(|n| n.has_tag_name("artifactId")) {
                if let Some(name) = node.text() {
                    if node.parent() == Some(doc.root_element()) {
                        t.name = name.into()
                    } else if node.parent().is_some_and(|n| n.has_tag_name("dependency")) {
                        t.links.push(name.into())
                    }
                }
            }
        }
        "Gradle" => {
            let dependency =
                Regex::new(r#"(?m)^\s*(?:api|implementation|runtimeOnly)\s*\(?\s*['"]([^'"]+)"#)?;
            t.links
                .extend(dependency.captures_iter(text).map(|c| c[1].into()));
            warnings.push(format!(
                "{path}: Gradle discovery uses conventional roots and literal dependencies"
            ));
        }
        "Meson" => {
            let words = Regex::new(r"[\w./-]+\.\w+")?;
            let dep_re = Regex::new(r#"\bdependency\s*\(\s*'([^']+)'"#)?;
            let gen_re = Regex::new(
                r#"(?s)\b(?:configure_file|custom_target)\s*\([^)]*?output\s*:\s*'([^']+)'"#,
            )?;
            let args_re = Regex::new(r#"(?s)\b(?:c_args|cpp_args)\s*:\s*\[([^\]]*)\]"#)?;
            let lit_re = Regex::new(r#"'([^']+)'|"([^"]+)""#)?;
            let tgt_re = Regex::new(
                r#"\b(?:executable|library|shared_library|static_library)\s*\(\s*'([^']+)'"#,
            )?;
            if let Some(cap) = tgt_re.captures(text) {
                t.name = cap[1].to_string();
            }
            for line in text.lines() {
                for word in words.find_iter(line.split('#').next().unwrap_or_default()) {
                    let source = relative(folder, word.as_str());
                    if sources.contains(&source) {
                        t.sources.push(source)
                    }
                }
            }
            for cap in dep_re.captures_iter(text) {
                t.links.push(cap[1].to_string());
                t.linker_inputs.push(cap[1].to_string());
            }
            for cap in gen_re.captures_iter(text) {
                t.generated_sources.push(relative(folder, &cap[1]));
            }
            let mut toks = Vec::new();
            for cap in args_re.captures_iter(text) {
                for m in lit_re.captures_iter(&cap[1]) {
                    if let Some(v) = m.get(1).or_else(|| m.get(2)) {
                        toks.push(v.as_str().to_string());
                    }
                }
            }
            let mut undefs = Vec::new();
            crate::build::classify_tokens(
                &toks,
                &mut t.defines,
                &mut undefs,
                &mut t.includes,
                &mut t.flags,
                &mut t.linker_inputs,
            );
            warnings.push(format!("{path}: only literal source paths resolved"));
        }
        "Make" => {
            let words = Regex::new(r"[\w./-]+\.\w+")?;
            let var_re = Regex::new(r"\$\(([^)]+)\)|\$\{([^}]+)\}")?;
            let gen_rule_re = Regex::new(r"(?m)^([\w./-]+\.(?:c|cpp|cc|h|hpp))\s*:")?;
            let mut vars = BTreeMap::<String, String>::new();
            for line in text.lines() {
                let clean = line.split('#').next().unwrap_or_default();
                for word in words.find_iter(clean) {
                    let source = relative(folder, word.as_str());
                    if sources.contains(&source) {
                        t.sources.push(source)
                    }
                }
                if let Some(cap) = gen_rule_re.captures(clean) {
                    let rel = relative(folder, &cap[1]);
                    if !sources.contains(&rel) {
                        t.generated_sources.push(rel);
                    }
                }
                let (key, op_plus, rhs) = if let Some((k, v)) = clean.split_once("+=") {
                    (k.trim(), true, v.trim())
                } else if let Some((k, v)) = clean.split_once(":=") {
                    (k.trim(), false, v.trim())
                } else if let Some((k, v)) = clean.split_once('=') {
                    (k.trim(), false, v.trim())
                } else {
                    continue;
                };
                let expanded = var_re.replace_all(rhs, |m: &regex::Captures| {
                    let name = m.get(1).or_else(|| m.get(2)).unwrap().as_str();
                    vars.get(name).cloned().unwrap_or_default()
                });
                let entry = vars.entry(key.to_string()).or_default();
                if op_plus && !entry.is_empty() {
                    entry.push(' ');
                } else if !op_plus {
                    entry.clear();
                }
                entry.push_str(&expanded);
            }
            let mut toks = Vec::new();
            for key in [
                "CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LDLIBS", "DEFS",
            ] {
                if let Some(val) = vars.get(key) {
                    toks.extend(val.split_whitespace().map(String::from));
                }
            }
            let mut undefs = Vec::new();
            crate::build::classify_tokens(
                &toks,
                &mut t.defines,
                &mut undefs,
                &mut t.includes,
                &mut t.flags,
                &mut t.linker_inputs,
            );
            warnings.push(format!("{path}: only literal source paths resolved"));
        }
        "PyInstaller" => {
            t.frameworks.push("PyInstaller");
            let mut parser = crate::syntax::parser("Python")?;
            let tree = parser
                .parse(text, None)
                .context("invalid Python specification")?;
            crate::syntax::walk(tree.root_node(), |call| {
                if call.kind() != "call"
                    || !call
                        .child_by_field_name("function")
                        .is_some_and(|n| crate::syntax::text(n, text) == "Analysis")
                {
                    return;
                }
                let Some(args) = call.child_by_field_name("arguments") else {
                    return;
                };
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    let (name, list) = match arg.kind() {
                        "list" if args.named_child(0) == Some(arg) => ("scripts", arg),
                        "keyword_argument" => {
                            let (Some(k), Some(v)) = (
                                arg.child_by_field_name("name"),
                                arg.child_by_field_name("value"),
                            ) else {
                                continue;
                            };
                            (crate::syntax::text(k, text), v)
                        }
                        _ => continue,
                    };
                    if matches!(name, "scripts" | "hiddenimports") && list.kind() == "list" {
                        let mut inner = list.walk();
                        for s in list
                            .named_children(&mut inner)
                            .filter(|s| s.kind() == "string")
                        {
                            let item = crate::syntax::text(s, text).trim_matches(['\'', '"']);
                            if name == "scripts" {
                                t.entries.push(relative(folder, item))
                            } else {
                                t.links.push(item.into())
                            }
                        }
                    }
                }
            });
            warnings.push(format!(
                "{path}: Python packaging scope inferred, spec code not run"
            ))
        }
        "qmake" => {
            t.frameworks.push("Qt");
            for line in text.lines() {
                let Some((key, values)) =
                    line.split('#').next().unwrap_or_default().split_once('=')
                else {
                    continue;
                };
                match key.trim().trim_end_matches(['+', ' ']) {
                    "QT" => t
                        .links
                        .extend(values.split_whitespace().map(|m| format!("Qt::{m}"))),
                    "TARGET" if !values.contains('$') => t.name = values.trim().to_owned(),
                    _ => {}
                }
            }
            warnings.push(format!(
                "{path}: qmake source scope inferred from project directory"
            ));
        }
        _ => warnings.push(format!(
            "{path}: inferred source scope, dependency resolution incomplete"
        )),
    }
    ensure!(!t.name.is_empty(), "missing project name");
    Ok(vec![t])
}
