use super::elf::{self, Elf};
use super::*;
use std::io::Read;

pub fn host() -> &'static str {
    match (std::env::consts::ARCH, cfg!(target_env = "musl")) {
        ("aarch64", true) => "linux-arm64-musl",
        ("aarch64", false) => "linux-arm64",
        (_, true) => "linux-x86_64-musl",
        _ => "linux-x86_64",
    }
}

struct Audit {
    arch: &'static str,
    musl: bool,
    root: Option<PathBuf>,
    extra: Vec<PathBuf>,
    objects: BTreeMap<PathBuf, Elf>,
    edges: Vec<Value>,
    issues: BTreeSet<String>,
    hashes: Map,
}

fn rooted(root: &Path, path: &str) -> Option<PathBuf> {
    let mut path = path.to_string();
    for _ in 0..32 {
        let mut out = root.to_owned();
        let mut parts = path.split('/').peekable();
        let mut again = None;
        while let Some(part) = parts.next() {
            match part {
                "" | "." => continue,
                ".." => {
                    if out == root {
                        return None;
                    }
                    out.pop();
                    continue;
                }
                _ => {}
            }
            if part.contains([':', '\\']) {
                return None;
            }
            out.push(part);
            if out.symlink_metadata().ok()?.file_type().is_symlink() {
                let link = fs::read_link(&out).ok()?;
                let prefix = if link.is_absolute() {
                    String::new()
                } else {
                    out.parent()?
                        .strip_prefix(root)
                        .ok()?
                        .to_string_lossy()
                        .replace('\\', "/")
                };
                again = Some(format!(
                    "{prefix}/{}/{}",
                    link.to_str()?.replace('\\', "/"),
                    parts.collect::<Vec<_>>().join("/")
                ));
                break;
            }
        }
        if let Some(p) = again {
            path = p
        } else {
            return Some(out);
        }
    }
    None
}

impl Audit {
    fn system(&self, name: &str) -> Option<PathBuf> {
        rooted(self.root.as_deref()?, name)
    }
    fn resolve(&self, origin: &Path, e: &Elf, name: &str, parents: &[PathBuf]) -> Option<PathBuf> {
        if name.starts_with('/') {
            return self.system(name).filter(|p| p.is_file());
        }
        if name.contains(['/', '\\', ':']) || matches!(name, "." | "..") {
            return None;
        }
        let mut dirs = self.paths(origin, &e.rpath);
        if !e.runpath.is_empty() {
            dirs.clear()
        }
        dirs.extend_from_slice(parents);
        dirs.extend_from_slice(&self.extra);
        dirs.extend(self.paths(origin, &e.runpath));
        for dir in dirs {
            let path = dir.join(name);
            if path.is_file() {
                let p = path.canonicalize().ok()?;
                if self
                    .root
                    .as_ref()
                    .is_some_and(|r| dir.starts_with(r) && !p.starts_with(r))
                {
                    return None;
                }
                return Some(p);
            }
        }
        let triplet = if self.arch == "arm64" {
            "aarch64"
        } else {
            "x86_64"
        };
        let suffix = if self.musl { "musl" } else { "gnu" };
        for base in ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"] {
            for sub in [format!("{triplet}-linux-{suffix}/"), String::new()] {
                if let Some(p) = self
                    .system(&format!("{base}/{sub}{name}"))
                    .filter(|p| p.is_file())
                {
                    return Some(p);
                }
            }
        }
        None
    }
    fn paths(&self, origin: &Path, paths: &[String]) -> Vec<PathBuf> {
        paths
            .iter()
            .filter_map(|s| {
                let s = s.replace("\u{24}{ORIGIN}", "$ORIGIN");
                if s == "$ORIGIN" {
                    Some(origin.to_owned())
                } else if let Some(p) = s.strip_prefix("$ORIGIN/") {
                    Some(origin.join(p))
                } else if s.starts_with('/') {
                    self.system(&s)
                } else {
                    None
                }
            })
            .collect()
    }
    fn visit(&mut self, path: PathBuf, parents: Vec<PathBuf>) -> Result<()> {
        let path = path.canonicalize()?;
        if self.objects.contains_key(&path) {
            return Ok(());
        }
        ensure!(
            self.objects.len() < 1024,
            "native audit exceeds 1024 objects"
        );
        let raw = read(&path, 256 * 1024 * 1024)?;
        let e = elf::parse(&raw).with_context(|| format!("inspect {}", path.display()))?;
        let file = path.display().to_string();
        self.hashes.insert(file.clone(), digest(&raw));
        drop(raw);
        if e.arch != self.arch {
            self.issues
                .insert(format!("{file}: expected {}, found {}", self.arch, e.arch));
        }
        if let Some(loader) = &e.interpreter
            && (!loader.starts_with('/')
                || loader.contains("musl") != self.musl
                || (!self.musl && !loader.contains("ld-linux")))
        {
            self.issues
                .insert(format!("{file}: incompatible interpreter {loader}"));
        }
        let mut later = vec![];
        for name in e.interpreter.iter().chain(&e.needed) {
            if (self.musl && name == "libc.so.6") || (!self.musl && name.contains("musl")) {
                self.issues
                    .insert(format!("{file}: incompatible libc dependency {name}"));
            }
            let target = self.resolve(path.parent().unwrap(), &e, name, &parents);
            self.edges.push(
                json!({"from":file,"name":name,"resolved":target,"versions":e.requires.get(name)}),
            );
            if let Some(dep) = target {
                later.push(dep)
            } else {
                self.issues.insert(format!("{file}: unresolved {name}"));
            }
        }
        for name in e.requires.keys() {
            if !e.needed.contains(name) {
                self.issues
                    .insert(format!("{file}: unbound version provider {name}"));
            }
        }
        let mut inherited = parents;
        if e.runpath.is_empty() {
            inherited.extend(self.paths(path.parent().unwrap(), &e.rpath))
        }
        self.objects.insert(path, e);
        for dep in later {
            self.visit(dep, inherited.clone())?;
        }
        Ok(())
    }
}

pub fn run(
    path: &Path,
    target: Option<&str>,
    sysroot: Option<&Path>,
    libraries: &[PathBuf],
    source: Option<&Path>,
    plugins: &[String],
) -> Result<(u8, Value)> {
    let target = target.unwrap_or_else(|| host());
    let bare = target
        .strip_suffix("-musl")
        .or_else(|| target.strip_suffix("-gnu"))
        .unwrap_or(target);
    let arch = match bare {
        "linux-x86_64" | "linux-x64" | "linux-amd64" => "x86_64",
        "linux-arm64" | "linux-aarch64" => "arm64",
        _ => bail!("unsupported Linux target {target}"),
    };
    let root = if let Some(dir) = sysroot {
        ensure!(dir.is_dir(), "expected sysroot directory");
        Some(dir.canonicalize()?)
    } else {
        cfg!(target_os = "linux").then(|| PathBuf::from("/"))
    };
    let mut audit = Audit {
        arch,
        musl: target.ends_with("-musl"),
        root,
        extra: vec![],
        objects: BTreeMap::new(),
        edges: vec![],
        issues: BTreeSet::new(),
        hashes: Map::new(),
    };
    for p in libraries {
        ensure!(p.is_dir(), "invalid library path");
        audit.extra.push(p.canonicalize()?)
    }
    let mut inputs = vec![];
    if path.is_file() {
        inputs.push(path.to_owned())
    } else {
        ensure!(path.is_dir(), "expected executable or inventory directory");
        for entry in walkdir::WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !matches!(e.file_name().to_str(), Some(".git" | ".linux-anything")))
        {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let mut header = [0u8; 4];
            let mut file = fs::File::open(entry.path())?;
            let n = file.read(&mut header)?;
            if n == 4 && &header == b"\x7fELF" {
                inputs.push(entry.into_path());
            } else if header.starts_with(b"MZ")
                || matches!(
                    header,
                    [0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xca, 0xfe, 0xba, 0xbe]
                ) && entry.path().extension().is_none_or(|v| v != "class")
                || entry
                    .path()
                    .extension()
                    .is_some_and(|x| x == "so" || x == "dylib" || x == "dll")
            {
                audit.issues.insert(format!(
                    "{}: non-Linux or malformed native object",
                    entry.path().display()
                ));
            }
        }
    }
    inputs.sort();
    ensure!(
        !inputs.is_empty() || !audit.issues.is_empty(),
        "no native objects in inventory"
    );
    for path in &inputs {
        if let Err(e) = audit.visit(path.clone(), vec![]) {
            audit.issues.insert(format!("{e:#}"));
        }
    }
    let mut lineage = Vec::<Value>::new();
    let mut plugin_requests = Vec::<(String, String)>::new();
    for p in plugins {
        plugin_requests.push((p.clone(), "cli".into()));
    }
    if let Some(src_path) = source {
        ensure!(
            src_path.exists(),
            "source path does not exist: {}",
            src_path.display()
        );
        let prov_file = src_path.join("provenance.json");
        if prov_file.is_file()
            && let Ok(raw) = fs::read(&prov_file)
            && let Ok(val) = serde_json::from_slice::<Value>(&raw)
            && let Some(entries) = val["entries"].as_array()
        {
            for e in entries {
                if let (Some(kind), Some(epath), Some(origin)) =
                    (e["kind"].as_str(), e["path"].as_str(), e["origin"].as_str())
                    && kind == "native-extension"
                {
                    let name = epath.rsplit('/').next().unwrap_or(epath).to_string();
                    plugin_requests.push((name, origin.to_string()));
                }
            }
        }
        let scan_root = if src_path.join("extracted").is_dir() {
            src_path.join("extracted")
        } else {
            src_path.to_path_buf()
        };
        if scan_root.is_dir()
            && let Ok(report) = crate::analyze(&scan_root, &crate::Options::default())
        {
            for t in &report.targets {
                for input in &t.linker_inputs {
                    lineage.push(json!({
                        "origin": format!("{}:{}", t.manifest, t.name),
                        "kind": "linker-input",
                        "name": input,
                        "status": "declared",
                    }));
                }
            }
            for rp in &report.runtime_plugins {
                if rp.state != crate::State::Disabled {
                    plugin_requests.push((
                        rp.library.clone(),
                        format!("{}:{} ({})", rp.file, rp.line, rp.api),
                    ));
                }
            }
        }
    }
    let search_roots: Vec<(PathBuf, Vec<PathBuf>)> = audit
        .objects
        .iter()
        .map(|(p, e)| {
            let parent = p.parent().unwrap_or(Path::new("."));
            let mut dirs = audit.paths(parent, &e.rpath);
            dirs.extend(audit.paths(parent, &e.runpath));
            dirs.extend_from_slice(&audit.extra);
            dirs.push(parent.to_path_buf());
            (p.clone(), dirs)
        })
        .collect();
    let mut seen_plugins = BTreeSet::new();
    for (plugin_name, origin) in plugin_requests {
        if !seen_plugins.insert(plugin_name.clone()) {
            continue;
        }
        let candidates = if plugin_name.contains('.') || plugin_name.starts_with('/') {
            vec![plugin_name.clone()]
        } else {
            vec![
                plugin_name.clone(),
                format!("lib{plugin_name}.so"),
                format!("{plugin_name}.so"),
            ]
        };
        let mut resolved = None;
        for cand in &candidates {
            if cand.starts_with('/') {
                if let Some(p) = audit.system(cand).filter(|p| p.is_file()) {
                    resolved = Some(p);
                    break;
                }
            } else {
                for (_, dirs) in &search_roots {
                    for d in dirs {
                        let p = d.join(cand);
                        if p.is_file() {
                            resolved = Some(p);
                            break;
                        }
                    }
                    if resolved.is_some() {
                        break;
                    }
                }
                if resolved.is_some() {
                    break;
                }
                for dir in &audit.extra {
                    let p = dir.join(cand);
                    if p.is_file() {
                        resolved = Some(p);
                        break;
                    }
                }
            }
            if resolved.is_some() {
                break;
            }
        }
        if let Some(found) = resolved {
            let found_canon = found.canonicalize().unwrap_or(found.clone());
            let mut valid = true;
            if let Ok(mut f) = fs::File::open(&found_canon) {
                let mut hdr = [0u8; 4];
                if f.read(&mut hdr).is_ok_and(|n| n == 4 && &hdr == b"\x7fELF") {
                    if let Err(e) = audit.visit(found_canon.clone(), vec![]) {
                        audit.issues.insert(format!("{e:#}"));
                        valid = false;
                    }
                } else {
                    audit.issues.insert(format!(
                        "{}: runtime plugin is not a Linux ELF object",
                        found_canon.display()
                    ));
                    valid = false;
                }
            }
            lineage.push(json!({
                "origin": origin,
                "kind": "runtime-plugin",
                "name": plugin_name,
                "resolved": found_canon,
                "status": if valid { "resolved" } else { "incompatible" },
            }));
        } else {
            audit.issues.insert(format!(
                "missing runtime plugin: {plugin_name} (from {origin})"
            ));
            lineage.push(json!({
                "origin": origin,
                "kind": "runtime-plugin",
                "name": plugin_name,
                "resolved": null,
                "status": "missing",
            }));
        }
    }
    for edge in &audit.edges {
        if let (Some(path), Some(versions)) =
            (edge["resolved"].as_str(), edge["versions"].as_array())
            && let Some(provider) = audit.objects.get(Path::new(path))
        {
            for ver in versions.iter().filter_map(Value::as_str) {
                if !provider.provides.contains(ver) {
                    audit.issues.insert(format!(
                        "{path}: missing version {ver} required by {}",
                        edge["from"]
                    ));
                }
            }
        }
    }
    let ok = audit.issues.is_empty();
    Ok((
        u8::from(!ok),
        json!({"status":if ok{"resolved"}else{"unresolved"},"target":target,"sysroot":audit.root,"inputs":inputs,
        "objects":audit.objects,"sha256":audit.hashes,"edges":audit.edges,"lineage":lineage,"issues":audit.issues,"scope":"ELF load-time dependencies, symbol versions, source/artifact lineage and explicitly discovered or declared runtime plugins."}),
    ))
}
