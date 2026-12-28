use crate::conditions::MacroEnv;
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
    process::{Command, Stdio},
};

#[derive(Default, Debug, Serialize)]
pub struct Target {
    pub name: String,
    pub manifest: String,
    pub system: &'static str,
    pub sources: Vec<String>,
    pub links: Vec<String>,
    pub optional: bool,
    pub frameworks: Vec<&'static str>,
    pub entries: Vec<String>,
    #[serde(default)]
    pub defines: Vec<String>,
    #[serde(default)]
    pub includes: Vec<String>,
    #[serde(default)]
    pub generated_sources: Vec<String>,
    #[serde(default)]
    pub linker_inputs: Vec<String>,
    #[serde(default)]
    pub flags: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CompileEntry {
    pub file: String,
    pub directory: String,
    pub output: Option<String>,
    pub defines: Vec<String>,
    pub undefs: Vec<String>,
    pub includes: Vec<String>,
    pub flags: Vec<String>,
    pub linker_inputs: Vec<String>,
}

pub(crate) fn relative(dir: &str, raw: &str) -> String {
    let mut path = Path::new(dir).to_path_buf();
    for part in Path::new(&raw.replace('\\', "/")).components() {
        match part {
            Component::Normal(x) => path.push(x),
            Component::ParentDir => {
                if !path.pop() {
                    return raw.into();
                }
            }
            Component::CurDir => {}
            _ => return raw.into(),
        }
    }
    path.to_string_lossy().replace('\\', "/")
}

pub fn manifest(path: &str) -> bool {
    crate::projects::system(path).is_some()
        || path.ends_with(".vcxproj")
        || path.ends_with(".sln")
        || matches!(
            path.rsplit('/').next(),
            Some("CMakeLists.txt" | "Package.swift" | "project.pbxproj" | "compile_commands.json")
        )
}

fn split_cmd(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (None, '"' | '\'') => quote = Some(ch),
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(&next) = chars.peek() {
                    cur.push(next);
                    chars.next();
                }
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn classify_tokens(
    tokens: &[String],
    defines: &mut Vec<String>,
    undefs: &mut Vec<String>,
    includes: &mut Vec<String>,
    flags: &mut Vec<String>,
    linker_inputs: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if let Some(rest) = tok.strip_prefix("-D").or_else(|| tok.strip_prefix("/D")) {
            let val = if rest.is_empty() {
                i += 1;
                tokens.get(i).map(String::as_str).unwrap_or("")
            } else {
                rest
            };
            if !val.is_empty() && !val.contains('$') {
                defines.push(val.to_string());
            }
        } else if let Some(rest) = tok.strip_prefix("-U").or_else(|| tok.strip_prefix("/U")) {
            let val = if rest.is_empty() {
                i += 1;
                tokens.get(i).map(String::as_str).unwrap_or("")
            } else {
                rest
            };
            if !val.is_empty() {
                undefs.push(val.to_string());
            }
        } else if let Some(rest) = tok.strip_prefix("-I").or_else(|| tok.strip_prefix("/I")) {
            let val = if rest.is_empty() {
                i += 1;
                tokens.get(i).map(String::as_str).unwrap_or("")
            } else {
                rest
            };
            if !val.is_empty() && !val.contains('$') {
                includes.push(val.to_string());
            }
        } else if tok == "-isystem" {
            i += 1;
            if let Some(val) = tokens.get(i) {
                includes.push(val.clone());
            }
        } else if tok.starts_with("-l")
            || tok.starts_with("-L")
            || tok.starts_with("-Wl,-rpath")
            || tok.starts_with("-Wl,--rpath")
            || tok.ends_with(".lib")
            || tok.ends_with(".a")
            || tok.ends_with(".so")
        {
            linker_inputs.push(tok.to_string());
        } else if tok.starts_with("-fpack-struct")
            || tok == "-fshort-wchar"
            || tok == "-funsigned-char"
            || tok == "-m32"
            || tok == "-m64"
            || tok.starts_with("/Zp")
            || matches!(tok, "/MD" | "/MT" | "/MDd" | "/MTd")
            || tok.starts_with("-std=")
        {
            flags.push(tok.to_string());
        }
        i += 1;
    }
}

#[derive(Deserialize)]
struct RawCompileCommand {
    #[serde(default)]
    directory: String,
    file: String,
    #[serde(default)]
    arguments: Vec<String>,
    #[serde(default)]
    command: String,
    #[serde(default)]
    output: Option<String>,
}

pub fn parse_compile_commands(text: &str, root: &Path) -> Result<Vec<CompileEntry>> {
    let raw: Vec<RawCompileCommand> =
        serde_json::from_str(text).context("parse compile_commands.json")?;
    let root_norm = root
        .canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .to_string_lossy()
        .replace('\\', "/");
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let tokens = if !item.arguments.is_empty() {
            item.arguments
        } else {
            split_cmd(&item.command)
        };
        let mut entry = CompileEntry {
            directory: item.directory.clone(),
            output: item.output,
            ..Default::default()
        };
        let raw_file = item.file.replace('\\', "/");
        let file_path = if Path::new(&raw_file).is_absolute() {
            Path::new(&raw_file).to_path_buf()
        } else {
            Path::new(&item.directory.replace('\\', "/")).join(&raw_file)
        };
        let file_str = file_path.to_string_lossy().replace('\\', "/");
        entry.file = file_str
            .strip_prefix(&format!("{root_norm}/"))
            .map(String::from)
            .or_else(|| {
                let norm = file_path.canonicalize().ok()?;
                let s = norm.to_string_lossy().replace('\\', "/");
                s.strip_prefix(&format!("{root_norm}/")).map(String::from)
            })
            .unwrap_or_else(|| raw_file.trim_start_matches("./").to_string());
        classify_tokens(
            &tokens,
            &mut entry.defines,
            &mut entry.undefs,
            &mut entry.includes,
            &mut entry.flags,
            &mut entry.linker_inputs,
        );
        out.push(entry);
    }
    Ok(out)
}

pub fn probe_compiler_macros(compiler: &str, flags: &[String]) -> Result<MacroEnv> {
    ensure!(!compiler.trim().is_empty(), "empty compiler path");
    let mut cmd = Command::new(compiler);
    cmd.args(["-dM", "-E", "-x", "c", "-"])
        .args(flags)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd
        .output()
        .with_context(|| format!("probe compiler macros via {compiler}"))?;
    ensure!(
        output.status.success(),
        "compiler macro probe failed ({compiler}): {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(400)
            .collect::<String>()
    );
    let mut env = MacroEnv::default();
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Some(rest) = line.trim_start().strip_prefix("#define ") else {
            continue;
        };
        let mut parts = rest.splitn(2, |c: char| c.is_whitespace());
        if let Some(name) = parts.next().filter(|s| !s.is_empty())
            && !name.contains('(')
        {
            let val = parts.next().map(|v| v.trim().to_string());
            env.defines.insert(name.to_string(), val);
        }
    }
    Ok(env)
}

fn parse_sln(path: &str, text: &str) -> Vec<(String, String, Vec<String>)> {
    let proj_re = Regex::new(
        r#"(?m)^Project\("[^"]+"\)\s*=\s*"([^"]+)"\s*,\s*"([^"]+\.vcxproj)"\s*,\s*"(\{[^"]+\})""#,
    )
    .unwrap();
    let end_re = Regex::new(r"(?m)^EndProject\s*$").unwrap();
    let guid_re = Regex::new(r"(?m)^\s*(\{[^}]+\})\s*=\s*(\{[^}]+\})\s*$").unwrap();
    let dir = path.rsplit_once('/').map_or("", |x| x.0);
    let mut by_guid = BTreeMap::new();
    let mut raw_deps = Vec::new();
    for m in proj_re.captures_iter(text) {
        let name = m[1].to_string();
        let proj_path = relative(dir, &m[2]);
        let guid = m[3].to_ascii_uppercase();
        by_guid.insert(guid.clone(), (name.clone(), proj_path));
        let start = m.get(0).unwrap().end();
        let end = end_re
            .find_at(text, start)
            .map_or(text.len(), |x| x.start());
        let block = &text[start..end];
        if let Some(sec_start) = block.find("ProjectSection(ProjectDependencies)")
            && let Some(sec_end) = block[sec_start..].find("EndProjectSection")
        {
            let section = &block[sec_start..sec_start + sec_end];
            let mut deps = Vec::new();
            for gm in guid_re.captures_iter(section) {
                deps.push(gm[1].to_ascii_uppercase());
            }
            if !deps.is_empty() {
                raw_deps.push((name, deps));
            }
        }
    }
    let mut links = Vec::new();
    for (owner_name, deps) in raw_deps {
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        for g in deps {
            if let Some((dep_name, _)) = by_guid.get(&g)
                && seen.insert(dep_name.clone())
            {
                names.push(dep_name.clone());
            }
        }
        if !names.is_empty() {
            links.push((owner_name, dir.to_string(), names));
        }
    }
    links
}

pub fn discover(
    files: &BTreeMap<String, String>,
    sources: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Target> {
    let mut out = vec![];
    let commands = Regex::new(
        r"(?is)\b(if|else|endif|set|option|add_executable|add_library|target_sources|target_link_libraries|link_libraries|target_compile_definitions|add_definitions|add_compile_definitions|target_include_directories|include_directories|configure_file|add_custom_command)\s*\(([^()]*)\)",
    )
    .unwrap();
    let word = Regex::new(r#""[^"]*"|[^\s;"]+"#).unwrap();
    let var = Regex::new(r"\$\{([^}]+)\}").unwrap();
    let swift = Regex::new(
        r#"(?s)\.(?:executableTarget|target|testTarget)\s*\(\s*name:\s*"([^"]+)"([^)]*)"#,
    )
    .unwrap();
    let swift_path = Regex::new(r#"path:\s*"([^"]+)""#).unwrap();
    let mut scopes = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut scope_defines = BTreeMap::<String, Vec<String>>::new();
    let mut sln_links = Vec::new();
    for (path, text) in files {
        if path.ends_with("compile_commands.json") {
            continue;
        }
        if path.ends_with(".sln") {
            sln_links.extend(parse_sln(path, text));
            continue;
        }
        let dir = path.rsplit_once('/').map_or("", |x| x.0);
        let target = |name: String, system| Target {
            name,
            system,
            manifest: path.clone(),
            ..Default::default()
        };
        let before = out.len();
        if crate::projects::system(path).is_some() {
            match crate::projects::discover(path, text, files, sources, warnings) {
                Ok(items) => out.extend(items),
                Err(e) => warnings.push(format!("{path}: {e}")),
            }
        } else if path.ends_with("CMakeLists.txt") {
            let mut vars = scopes
                .iter()
                .filter(|(p, _)| p.is_empty() || Path::new(dir).starts_with(p))
                .max_by_key(|(p, _)| p.len())
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let mut global_defs = scope_defines
                .iter()
                .filter(|(p, _)| p.is_empty() || Path::new(dir).starts_with(p))
                .max_by_key(|(p, _)| p.len())
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let mut global_incs = Vec::new();
            let mut global_libs = Vec::new();
            let mut generated = Vec::new();
            let clean = text
                .lines()
                .map(|s| s.split('#').next().unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            let mut cond_stack: Vec<(bool, bool)> = Vec::new();
            let mut active = true;
            for cap in commands.captures_iter(&clean) {
                let cmd = cap[1].to_ascii_lowercase();
                let args = var.replace_all(&cap[2], |m: &regex::Captures| {
                    vars.get(&m[1]).cloned().unwrap_or_else(|| m[0].to_owned())
                });
                let words_vec: Vec<&str> = word
                    .find_iter(&args)
                    .map(|m| m.as_str().trim_matches('"'))
                    .collect();
                if cmd == "if" {
                    let eval = match words_vec.as_slice() {
                        ["NOT", name] => {
                            let v = vars.get(*name).map(String::as_str).unwrap_or("OFF");
                            v.eq_ignore_ascii_case("OFF")
                                || v.eq_ignore_ascii_case("FALSE")
                                || v == "0"
                        }
                        [name] => {
                            let v = vars.get(*name).map(String::as_str).unwrap_or("OFF");
                            v.eq_ignore_ascii_case("ON")
                                || v.eq_ignore_ascii_case("TRUE")
                                || v == "1"
                        }
                        _ => true,
                    };
                    cond_stack.push((active, !eval));
                    active = active && eval;
                    continue;
                }
                if cmd == "else" {
                    if let Some((parent, remaining)) = cond_stack.last_mut() {
                        active = *parent && *remaining;
                        *remaining = false;
                    }
                    continue;
                }
                if cmd == "endif" {
                    active = cond_stack.pop().is_none_or(|(parent, _)| parent);
                    continue;
                }
                if !active {
                    continue;
                }
                let Some(&name) = words_vec.first() else {
                    continue;
                };
                match cmd.as_str() {
                    "set" => {
                        let values = &words_vec[1..];
                        if values.last() != Some(&"PARENT_SCOPE") {
                            vars.insert(name.into(), values.join(" "));
                        }
                        continue;
                    }
                    "option" => {
                        if let Some(val) = words_vec.last()
                            && (val.eq_ignore_ascii_case("ON") || val.eq_ignore_ascii_case("TRUE"))
                        {
                            global_defs.push(format!("{name}=1"));
                            vars.insert(name.into(), "ON".into());
                        }
                        continue;
                    }
                    "add_definitions" | "add_compile_definitions" => {
                        for &w in &words_vec {
                            if let Some(d) = w.strip_prefix("-D").or_else(|| w.strip_prefix("/D")) {
                                if !d.is_empty() && !d.contains('$') {
                                    global_defs.push(d.into());
                                }
                            } else if cmd == "add_compile_definitions"
                                && !w.is_empty()
                                && !w.contains('$')
                            {
                                global_defs.push(w.into());
                            }
                        }
                        continue;
                    }
                    "include_directories" => {
                        for &w in &words_vec {
                            if !matches!(w, "BEFORE" | "AFTER" | "SYSTEM") && !w.contains('$') {
                                global_incs.push(relative(dir, w));
                            }
                        }
                        continue;
                    }
                    "link_libraries" => {
                        for &w in &words_vec {
                            if !w.contains('$') {
                                global_libs.push(w.into());
                            }
                        }
                        continue;
                    }
                    "configure_file" => {
                        if let Some(&out_file) = words_vec.get(1)
                            && !out_file.contains('$')
                        {
                            generated.push(relative(dir, out_file));
                        }
                        continue;
                    }
                    "add_custom_command" => {
                        let mut collecting = false;
                        for &w in &words_vec {
                            if w == "OUTPUT" {
                                collecting = true;
                                continue;
                            }
                            if matches!(
                                w,
                                "COMMAND"
                                    | "DEPENDS"
                                    | "COMMENT"
                                    | "WORKING_DIRECTORY"
                                    | "VERBATIM"
                            ) {
                                collecting = false;
                            } else if collecting && !w.contains('$') {
                                generated.push(relative(dir, w));
                            }
                        }
                        continue;
                    }
                    _ => {}
                }
                if cmd.starts_with("add_") {
                    let mut t = target(name.into(), "CMake");
                    t.defines.extend(global_defs.iter().cloned());
                    t.includes.extend(global_incs.iter().cloned());
                    t.linker_inputs.extend(global_libs.iter().cloned());
                    t.generated_sources.extend(generated.iter().cloned());
                    out.push(t);
                }
                let Some(t) = out
                    .iter_mut()
                    .rev()
                    .find(|t| t.name == name && t.manifest == *path)
                else {
                    warnings.push(format!("{path}: unresolved {cmd} target {name}"));
                    continue;
                };
                for &w in &words_vec[1..] {
                    match w {
                        "PRIVATE" | "PUBLIC" | "INTERFACE" | "WIN32" | "SHARED" | "STATIC"
                        | "MODULE" | "MACOSX_BUNDLE" => {}
                        "EXCLUDE_FROM_ALL" => t.optional = true,
                        _ if w.contains('$') => {
                            warnings.push(format!("{path}: unresolved input {w}"))
                        }
                        _ if cmd == "target_link_libraries" => {
                            t.links.push(w.into());
                            t.linker_inputs.push(w.into());
                        }
                        _ if cmd == "target_compile_definitions" => {
                            let d = w
                                .strip_prefix("-D")
                                .or_else(|| w.strip_prefix("/D"))
                                .unwrap_or(w);
                            if !d.is_empty() {
                                t.defines.push(d.into());
                            }
                        }
                        _ if cmd == "target_include_directories" => {
                            t.includes.push(relative(dir, w));
                        }
                        _ if crate::language(w).is_some() => t.sources.push(relative(dir, w)),
                        _ => {}
                    }
                }
            }
            for t in out.iter_mut().filter(|t| t.manifest == *path) {
                t.generated_sources.extend(generated.iter().cloned());
            }
            scopes.insert(dir.into(), vars);
            scope_defines.insert(dir.into(), global_defs);
        } else if path.ends_with(".vcxproj") {
            match roxmltree::Document::parse(text) {
                Err(e) => warnings.push(format!("{path}: {e}")),
                Ok(doc) => {
                    let mut t = target(
                        Path::new(path)
                            .file_stem()
                            .unwrap()
                            .to_string_lossy()
                            .into(),
                        "MSBuild",
                    );
                    for n in doc.descendants().filter(|n| n.is_element()) {
                        let item = n.attribute("Include").unwrap_or("");
                        match n.tag_name().name() {
                            "ClCompile" | "ClInclude" if !item.is_empty() => {
                                t.sources.push(relative(dir, item))
                            }
                            "AdditionalDependencies" => {
                                for dep in n
                                    .text()
                                    .unwrap_or("")
                                    .split(';')
                                    .filter(|s| !s.is_empty() && !s.starts_with('%'))
                                {
                                    t.links.push(dep.into());
                                    t.linker_inputs.push(dep.into());
                                }
                            }
                            "PreprocessorDefinitions" => {
                                for def in
                                    n.text()
                                        .unwrap_or("")
                                        .split(';')
                                        .map(str::trim)
                                        .filter(|s| {
                                            !s.is_empty() && !s.starts_with('%') && !s.contains('$')
                                        })
                                {
                                    t.defines.push(def.into());
                                }
                            }
                            "AdditionalIncludeDirectories" => {
                                for inc in
                                    n.text()
                                        .unwrap_or("")
                                        .split(';')
                                        .map(str::trim)
                                        .filter(|s| {
                                            !s.is_empty() && !s.starts_with('%') && !s.contains('$')
                                        })
                                {
                                    t.includes.push(relative(dir, inc));
                                }
                            }
                            "AdditionalLibraryDirectories" => {
                                for libdir in n
                                    .text()
                                    .unwrap_or("")
                                    .split(';')
                                    .map(str::trim)
                                    .filter(|s| {
                                        !s.is_empty() && !s.starts_with('%') && !s.contains('$')
                                    })
                                {
                                    t.linker_inputs.push(format!("-L{}", relative(dir, libdir)));
                                }
                            }
                            "StructMemberAlignment" => {
                                let v = n.text().unwrap_or("").trim();
                                if !v.is_empty() {
                                    t.flags.push(format!("StructMemberAlignment={v}"));
                                }
                            }
                            "RuntimeLibrary" => {
                                let v = n.text().unwrap_or("").trim();
                                if !v.is_empty() {
                                    t.flags.push(format!("RuntimeLibrary={v}"));
                                }
                            }
                            "Outputs"
                                if n.parent()
                                    .is_some_and(|p| p.tag_name().name() == "CustomBuild") =>
                            {
                                for gen_file in n
                                    .text()
                                    .unwrap_or("")
                                    .split(';')
                                    .map(str::trim)
                                    .filter(|s| {
                                        !s.is_empty() && !s.starts_with('%') && !s.contains('$')
                                    })
                                {
                                    t.generated_sources.push(relative(dir, gen_file));
                                }
                            }
                            "ProjectReference" => t.links.push(
                                Path::new(&item.replace('\\', "/"))
                                    .file_stem()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into(),
                            ),
                            _ => {}
                        }
                    }
                    out.push(t)
                }
            }
        } else if path.ends_with("Package.swift") {
            for cap in swift.captures_iter(text) {
                let mut t = target(cap[1].into(), "SwiftPM");
                t.optional = cap[0].starts_with(".testTarget");
                let base = if t.optional { "Tests" } else { "Sources" };
                let folder = swift_path
                    .captures(&cap[2])
                    .map(|p| p[1].to_string())
                    .unwrap_or_else(|| format!("{base}/{}", t.name));
                let prefix = relative(dir, &folder);
                t.sources = sources
                    .iter()
                    .filter(|s| Path::new(s).starts_with(&prefix))
                    .cloned()
                    .collect();
                out.push(t)
            }
        } else {
            out.extend(xcode(path, text, sources, warnings));
        }
        if before == out.len() && !text.contains("add_subdirectory(") {
            warnings.push(format!("{path}: no local target declarations recognized"))
        }
    }
    for (owner, _dir, deps) in sln_links {
        if let Some(t) = out.iter_mut().find(|t| t.name == owner) {
            t.links.extend(deps);
        }
    }
    for t in &mut out {
        if t.links
            .iter()
            .any(|s| s.starts_with("Qt5::") || s.starts_with("Qt6::") || s.starts_with("Qt::"))
        {
            t.frameworks.push("Qt")
        }
        t.frameworks.sort();
        t.frameworks.dedup();
        t.sources.sort();
        t.sources.dedup();
        t.links.sort();
        t.links.dedup();
        t.defines.sort();
        t.defines.dedup();
        t.includes.sort();
        t.includes.dedup();
        t.generated_sources.sort();
        t.generated_sources.dedup();
        t.linker_inputs.sort();
        t.linker_inputs.dedup();
        t.flags.sort();
        t.flags.dedup();
        for s in &t.sources {
            if !sources.contains(s) {
                warnings.push(format!("{}: source not indexed: {s}", t.name))
            }
        }
        if t.sources.is_empty() && t.links.is_empty() {
            warnings.push(format!("{}: no sources resolved", t.name))
        }
    }
    out
}

fn xcode(path: &str, text: &str, files: &[String], warnings: &mut Vec<String>) -> Vec<Target> {
    let base = Path::new(path)
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new(""));
    let clean = Regex::new(r"(?s)/\*.*?\*/").unwrap().replace_all(text, "");
    let objects = Regex::new(r"(?s)([A-Fa-f0-9]{24})\s*=\s*\{\s*isa\s*=\s*(\w+);(.*?)\};").unwrap();
    let fields = Regex::new(r"\b(name|path|fileRef|files|buildPhases)\s*=\s*([^;]*);").unwrap();
    let ids = Regex::new("[A-Fa-f0-9]{24}").unwrap();
    let mut map = BTreeMap::new();
    for cap in objects.captures_iter(&clean) {
        let mut props = BTreeMap::new();
        for f in fields.captures_iter(&cap[3]) {
            props.insert(f[1].to_owned(), f[2].trim().trim_matches('"').to_string());
        }
        map.insert(cap[1].to_string(), (cap[2].to_string(), props));
    }
    let mut targets = vec![];
    for (kind, obj) in map.values() {
        if kind != "PBXNativeTarget" {
            continue;
        }
        let Some(name) = obj.get("name") else {
            continue;
        };
        let mut t = Target {
            name: name.clone(),
            manifest: path.into(),
            system: "Xcode",
            ..Default::default()
        };
        for phase in ids.find_iter(obj.get("buildPhases").map_or("", String::as_str)) {
            let Some((kind, p)) = map.get(phase.as_str()) else {
                continue;
            };
            if kind != "PBXSourcesBuildPhase" {
                continue;
            }
            for id in ids.find_iter(p.get("files").map_or("", String::as_str)) {
                let Some(file) = map
                    .get(id.as_str())
                    .and_then(|b| b.1.get("fileRef"))
                    .and_then(|r| map.get(r))
                    .and_then(|r| r.1.get("path"))
                else {
                    warnings.push(format!("{path}: unresolved build file {}", id.as_str()));
                    continue;
                };
                let matches: Vec<_> = files
                    .iter()
                    .filter(|s| Path::new(s).starts_with(base) && Path::new(s).ends_with(file))
                    .collect();
                if let [s] = matches.as_slice() {
                    t.sources.push(s.to_string())
                } else {
                    warnings.push(format!("{path}: cannot uniquely locate {file}"))
                }
            }
        }
        targets.push(t);
    }
    targets
}
