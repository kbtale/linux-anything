pub mod abi;
pub mod behavior;
mod bindings;
mod build;
pub mod cleanroom;
mod conditions;
pub mod hardware;
pub mod ingest;
mod languages;
pub mod mcp;
pub mod planner;
mod projects;
pub mod qualify;
pub mod recomp;
pub mod rules;
pub mod setup;
mod syntax;
mod trace;
pub mod traps;
use anyhow::{Result, ensure};
pub use build::Target;
pub use conditions::State;
pub use languages::LANGUAGES;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
pub use syntax::Site;
pub use trace::Trace;
use walkdir::WalkDir;

#[derive(Default)]
pub struct Options {
    pub platform: Option<String>,
    pub target: Option<String>,
    pub unavailable: Vec<String>,
    pub defines: Vec<String>,
    pub undefs: Vec<String>,
    pub compile_commands: Option<std::path::PathBuf>,
    pub compiler: Option<String>,
}
#[derive(Serialize)]
pub struct Source {
    pub file: String,
    pub analysis: &'static str,
    pub build_hint: &'static str,
    pub entry_line: Option<usize>,
    pub language: &'static str,
    pub platform: String,
    pub targets: Vec<String>,
}
#[derive(Serialize)]
pub struct Finding {
    pub id: String,
    pub rule: &'static str,
    pub api: String,
    pub platform: &'static str,
    pub capability: &'static str,
    pub class: &'static str,
    pub recommendation: &'static str,
    pub evidence: &'static str,
    pub confidence: &'static str,
    pub targets: Vec<String>,
    #[serde(flatten)]
    pub site: Site,
    pub callers: Vec<Site>,
    pub traces: Vec<trace::Trace>,
}
#[derive(Serialize)]
pub struct Blocker {
    pub target: String,
    pub optional: bool,
    pub path: Vec<String>,
}
#[derive(Serialize)]
pub struct Group {
    pub rule: &'static str,
    pub capability: &'static str,
    pub class: &'static str,
    pub findings: Vec<String>,
    pub recommendation: &'static str,
}
#[derive(Serialize)]
pub struct Report {
    pub trap_signals: Vec<traps::Signal>,
    pub runtime_plugins: Vec<syntax::RuntimePlugin>,
    pub schema_version: u8,
    pub targets: Vec<Target>,
    pub sources: Vec<Source>,
    pub symbols: Vec<Site>,
    pub findings: Vec<Finding>,
    pub blockers: Vec<Blocker>,
    pub groups: Vec<Group>,
    pub strategy: &'static str,
    pub warnings: Vec<String>,
}

fn language(path: &str) -> Option<&'static str> {
    languages::lookup(path).map(|lang| lang.name)
}
fn inventory(
    root: &Path,
    warnings: &mut Vec<String>,
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    ensure!(
        root.is_dir(),
        "expected a project directory: {}",
        root.display()
    );
    let mut manifests = BTreeMap::new();
    let mut sources = Vec::new();
    for entry in WalkDir::new(root)
        .follow_root_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !matches!(
                    e.file_name().to_str(),
                    Some(
                        ".git"
                            | ".linux-anything"
                            | "target"
                            | "node_modules"
                            | "build"
                            | ".build"
                            | "DerivedData"
                            | ".vs"
                            | ".svn"
                            | ".venv"
                            | "venv"
                            | "__pycache__"
                            | ".gradle"
                            | ".dart_tool"
                            | "obj"
                            | "vendor"
                    )
                )
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warnings.push(e.to_string());
                continue;
            }
        };
        let rel = entry.path().strip_prefix(root)?;
        let Some(s) = rel.to_str() else {
            warnings.push("non-UTF8 path skipped".into());
            continue;
        };
        let path = s.replace(std::path::MAIN_SEPARATOR, "/");
        if entry.file_type().is_symlink() {
            warnings.push(format!("{path}: skipped symlink"));
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let manifest = build::manifest(&path);
        if !manifest && language(&path).is_none() {
            continue;
        }
        if entry.metadata()?.len() > 8 * 1024 * 1024 {
            warnings.push(format!("{path}: exceeds 8 MiB limit"));
            continue;
        }
        if manifest {
            match fs::read_to_string(entry.path()) {
                Ok(text) => {
                    manifests.insert(path, text);
                }
                Err(e) => warnings.push(format!("{path}: {e}")),
            }
        } else {
            sources.push(path)
        }
    }
    Ok((manifests, sources))
}

fn collect_dependencies(t: &Target, all: &[Target], bad: &[String], out: &mut Vec<Blocker>) {
    if bad.is_empty() {
        return;
    }
    let mut seen = BTreeSet::from([&t.name]);
    let mut queue = std::collections::VecDeque::from([(t, vec![t.name.clone()])]);
    while let Some((item, path)) = queue.pop_front() {
        for dep in &item.links {
            if !seen.insert(dep) {
                continue;
            }
            let mut next = path.clone();
            next.push(dep.clone());
            if bad.contains(dep) {
                out.push(Blocker {
                    target: t.name.clone(),
                    optional: t.optional,
                    path: next,
                });
            } else if let Some(other) = all.iter().find(|x| x.name == *dep) {
                queue.push_back((other, next))
            }
        }
    }
}

fn select(name: &str, targets: &[Target], selected: &mut BTreeSet<String>) {
    let mut pending = vec![name.to_owned()];
    while let Some(n) = pending.pop() {
        if selected.insert(n.clone()) {
            for t in targets.iter().filter(|t| t.name == n) {
                pending.extend(t.links.iter().cloned())
            }
        }
    }
}
pub fn analyze(root: &Path, opt: &Options) -> Result<Report> {
    let mut warnings = vec![];
    let (manifests, files) = inventory(root, &mut warnings)?;
    let mut build_warnings = Vec::new();
    let mut targets = build::discover(&manifests, &files, &mut build_warnings);
    let mut compile_entries: BTreeMap<String, build::CompileEntry> = BTreeMap::new();
    let cc_text = if let Some(ref cc_path) = opt.compile_commands {
        let raw = fs::read_to_string(cc_path)?;
        Some(raw)
    } else {
        manifests.get("compile_commands.json").cloned()
    };
    if let Some(raw) = cc_text {
        match build::parse_compile_commands(&raw, root) {
            Ok(list) => {
                for e in list {
                    compile_entries.insert(e.file.clone(), e);
                }
            }
            Err(e) => warnings.push(format!("compile_commands.json: {e}")),
        }
    }
    let probed_macros = if let Some(ref cc) = opt.compiler {
        match build::probe_compiler_macros(cc, &[]) {
            Ok(env) => Some(env),
            Err(e) => {
                warnings.push(format!("{e:#}"));
                None
            }
        }
    } else {
        None
    };
    let cli_macros = conditions::MacroEnv::from_flags(&opt.defines, &opt.undefs);
    let mut selected = BTreeSet::new();
    if let Some(name) = &opt.target {
        ensure!(
            targets.iter().filter(|t| &t.name == name).count() == 1,
            "target '{name}' missing or ambiguous"
        );
        select(name, &targets, &mut selected);
    } else {
        selected.extend(targets.iter().map(|t| t.name.clone()));
    }
    let mut sources = vec![];
    let mut index = syntax::Index::default();
    let mut parsers = BTreeMap::new();
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for t in targets.iter().filter(|t| selected.contains(&t.name)) {
        for file in &t.sources {
            owners
                .entry(file.clone())
                .or_default()
                .insert(t.name.clone());
        }
    }
    let mut queue: std::collections::VecDeque<_> = files
        .iter()
        .filter(|file| opt.target.is_none() || owners.contains_key(*file))
        .cloned()
        .collect();
    let available: BTreeSet<_> = files.into_iter().collect();
    let mut includes = BTreeMap::new();
    let mut visited = BTreeSet::new();
    while let Some(file) = queue.pop_front() {
        if !visited.insert(file.clone()) {
            continue;
        }
        let mut spec = languages::lookup(&file).unwrap();
        if file.to_lowercase().ends_with(".pas")
            && targets
                .iter()
                .any(|t| t.system == "Lazarus" && t.sources.contains(&file))
        {
            spec = languages::lookup("unit.pp").unwrap()
        }
        let language = spec.name;
        let platform = opt.platform.clone().unwrap_or_else(|| {
            if file.split('/').any(|p| p.eq_ignore_ascii_case("linux"))
                || file.ends_with("_linux.go")
            {
                "linux"
            } else if file.ends_with("_darwin.go")
                || matches!(language, "Swift" | "Objective-C" | "Objective-C++")
                || file.split('/').any(|p| p.eq_ignore_ascii_case("macos"))
            {
                "macos"
            } else {
                "windows"
            }
            .into()
        });
        let src = match fs::read_to_string(root.join(&file)) {
            Ok(s) => s,
            Err(e) => {
                warnings.push(format!("{file}: {e}"));
                continue;
            }
        };
        let entry_line = languages::entry(&file, language, &src);
        match spec.analysis {
            "inventory" => warnings.push(format!("{file}: inventory only for {language}")),
            "bindings" => bindings::targeted(&mut index, &file, language, &src),
            _ => {
                let key = if file.to_ascii_lowercase().ends_with(".tsx") {
                    "TSX"
                } else {
                    language
                };
                let parser = match parsers.entry(key) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => e.insert(syntax::parser(key)?),
                };
                let mut macro_env = conditions::MacroEnv::default();
                if let Some(ref probed) = probed_macros {
                    macro_env.merge(probed);
                }
                for t in targets.iter().filter(|t| t.sources.contains(&file)) {
                    let t_env = conditions::MacroEnv::from_flags(&t.defines, &[]);
                    macro_env.merge(&t_env);
                }
                if let Some(ce) = compile_entries.get(&file) {
                    let ce_env = conditions::MacroEnv::from_flags(&ce.defines, &ce.undefs);
                    macro_env.merge(&ce_env);
                }
                macro_env.merge(&cli_macros);
                index.add_with_macros(parser, &file, &src, &platform, &macro_env, &mut warnings)?;
            }
        }
        for lib in index.bridges.libraries(&file) {
            let choices: Vec<_> = targets
                .iter()
                .filter(|t| t.name.eq_ignore_ascii_case(lib) && !t.frameworks.contains(&".NET"))
                .map(|t| t.name.clone())
                .collect();
            if let [name] = choices.as_slice() {
                for parent in targets
                    .iter_mut()
                    .filter(|t| t.sources.contains(&file) && t.name != *name)
                {
                    if !parent.links.contains(name) {
                        parent.links.push(name.clone());
                        parent.links.sort();
                    }
                }
                if !selected.contains(name) {
                    let previous = selected.clone();
                    select(name, &targets, &mut selected);
                    for target in targets
                        .iter()
                        .filter(|t| selected.contains(&t.name) && !previous.contains(&t.name))
                    {
                        for source in target.sources.iter().filter(|s| available.contains(*s)) {
                            owners
                                .entry(source.clone())
                                .or_default()
                                .insert(target.name.clone());
                            queue.push_back(source.clone());
                        }
                    }
                }
            }
        }
        let local: Vec<_> = index
            .includes
            .drain(..)
            .filter(|f| available.contains(f))
            .collect();
        queue.extend(local.iter().cloned());
        includes.insert(file.clone(), local);
        sources.push(Source {
            file,
            language,
            build_hint: spec.build_hint,
            analysis: spec.analysis,
            entry_line,
            platform,
            targets: vec![],
        });
    }
    if opt.target.is_some() {
        let mut inactive = BTreeSet::new();
        let mut active = BTreeSet::new();
        for target in &targets {
            let keys = if selected.contains(&target.name) {
                &mut active
            } else {
                &mut inactive
            };
            keys.insert(target.manifest.as_str());
            keys.insert(target.name.as_str());
        }
        build_warnings.retain(|w| {
            w.split_once(": ")
                .is_none_or(|(key, _)| active.contains(key) || !inactive.contains(key))
        });
    }
    warnings.extend(build_warnings);
    targets.retain(|t| selected.contains(&t.name));
    let mut blockers = vec![];
    for t in &targets {
        if opt.target.as_ref().is_none_or(|n| n == &t.name) {
            collect_dependencies(t, &targets, &opt.unavailable, &mut blockers)
        }
    }
    let mut pending: std::collections::VecDeque<_> = owners.keys().cloned().collect();
    while let Some(file) = pending.pop_front() {
        let Some(headers) = includes.get(&file) else {
            continue;
        };
        let names = owners[&file].clone();
        for h in headers {
            let targets = owners.entry(h.clone()).or_default();
            let old = targets.len();
            targets.extend(names.iter().cloned());
            if targets.len() > old {
                pending.push_back(h.clone())
            }
        }
    }
    for s in &mut sources {
        s.targets = owners
            .remove(&s.file)
            .unwrap_or_default()
            .into_iter()
            .collect();
    }
    if sources.is_empty() {
        warnings.push("No readable supported source files in scope".into())
    }
    let by_file: BTreeMap<_, _> = sources.iter().map(|f| (&f.file, &f.targets)).collect();
    let mut defs = BTreeMap::<&str, Vec<&Site>>::new();
    for d in &index.definitions {
        if d.state != State::Disabled {
            defs.entry(&d.symbol).or_default().push(d)
        }
    }
    let mut calls = BTreeMap::<&str, Vec<&Site>>::new();
    for r in &index.references {
        if r.kind == "call" && r.site.state != State::Disabled {
            calls.entry(&r.name).or_default().push(&r.site)
        }
    }
    let mut findings = vec![];
    let mut counts = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for r in &index.references {
        let Some(rule) = rules::lookup(&r.name) else {
            continue;
        };
        let s = &r.site;
        let owners = by_file[&s.file];
        let related = |other: &Site| {
            s.file == other.file || owners.iter().any(|t| by_file[&other.file].contains(t))
        };
        let mut callers = vec![];
        if s.state != State::Disabled
            && let Some(sites) = calls.get(s.symbol.as_str())
        {
            let n = defs
                .get(s.symbol.as_str())
                .map_or(0, |ds| ds.iter().filter(|d| related(d)).count());
            if n == 1 {
                callers.extend(
                    sites
                        .iter()
                        .filter(|site| related(site))
                        .map(|v| (*v).clone()),
                )
            } else if n > 1 {
                warnings.push(format!("{}: ambiguous callers for {}", s.file, s.symbol))
            }
        }
        let key = format!("{}:{}:{}", s.file, s.symbol, r.name);
        let count = counts.entry(key.clone()).or_insert(0);
        *count += 1;
        let id = format!("{key}#{count}");
        let ambiguous = defs
            .get(r.name.as_str())
            .is_some_and(|ds| ds.iter().any(|d| related(d)));
        if ambiguous {
            warnings.push(format!(
                "{id}: local definition shares API name; check binding"
            ))
        }
        if s.state == State::Conditional {
            warnings.push(format!("{id}: unresolved build condition"))
        }
        if s.state == State::Active && rule.platform != "linux" && !ambiguous {
            let g = groups.entry(rule.id).or_insert_with(|| Group {
                rule: rule.id,
                capability: rule.capability,
                class: rule.class,
                findings: vec![],
                recommendation: rule.recommendation,
            });
            g.findings.push(id.clone());
        }
        findings.push(Finding {
            id,
            rule: rule.id,
            api: r.name.clone(),
            platform: rule.platform,
            capability: rule.capability,
            class: rule.class,
            recommendation: r.advice.unwrap_or(rule.recommendation),
            evidence: r.kind,
            confidence: if ambiguous || r.kind == "literal" || s.state == State::Conditional {
                "low"
            } else if r.kind == "binding" {
                "binding"
            } else {
                "syntax"
            },
            targets: owners.clone(),
            site: s.clone(),
            callers,
            traces: vec![],
        });
    }
    trace::connect(&index, &targets, &mut findings, &mut warnings);
    let groups: Vec<_> = groups.into_values().collect();
    let strategy = if blockers.iter().any(|b| !b.optional) {
        "Resolve required external dependencies first"
    } else if groups.iter().any(|g| g.class == "subsystem replacement") {
        "Replace platform subsystems incrementally"
    } else if !groups.is_empty() {
        "Preserve core logic and adapt platform boundaries"
    } else {
        "Insufficient evidence to certify portability"
    };
    warnings.sort();
    warnings.dedup();
    Ok(Report {
        trap_signals: traps::signals(&index),
        runtime_plugins: index.plugins,
        schema_version: 1,
        targets,
        sources,
        symbols: index.definitions,
        findings,
        blockers,
        groups,
        strategy,
        warnings,
    })
}

pub fn doctor() -> Result<()> {
    for l in LANGUAGES.iter().filter(|l| l.analysis == "syntax") {
        syntax::parser(l.name)?;
    }
    syntax::parser("TSX")?;
    Ok(())
}
