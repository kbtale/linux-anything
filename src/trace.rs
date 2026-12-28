use crate::{
    Finding, Site, State, Target,
    syntax::{Index, text},
};
use regex::Regex;
use serde::Serialize;
use std::{path::Path, sync::LazyLock};
use tree_sitter::Node;

#[derive(Serialize)]
pub struct Trace {
    pub mechanism: &'static str,
    pub library: String,
    pub export: String,
    pub path: Vec<Site>,
}
struct Load {
    site: Site,
    local: String,
    library: String,
    mechanism: &'static str,
    entry: Option<String>,
}
struct Export {
    site: Site,
    public: String,
    implementation: String,
}
#[derive(Default)]
pub struct Bridges {
    loads: Vec<Load>,
    exports: Vec<Export>,
    members: Vec<(Site, String, String)>,
}
fn literal<'a>(n: Node, src: &'a str) -> Option<&'a str> {
    let raw = text(n, src).trim_start_matches('@');
    if !matches!(
        n.kind(),
        "string" | "string_literal" | "verbatim_string_literal" | "template_string"
    ) || raw.contains("${")
    {
        return None;
    }
    let quote = raw.chars().next()?;
    raw.strip_prefix(quote)?.strip_suffix(quote)
}
fn variable<'a>(n: Node, src: &'a str) -> Option<&'a str> {
    let parent = n.parent()?;
    parent
        .child_by_field_name("name")
        .or_else(|| parent.child_by_field_name("left"))
        .map(|s| text(s, src))
}
fn libname(path: &str) -> &str {
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    for suffix in [".node", ".dll", ".so", ".dylib"] {
        if let Some(root) = file.strip_suffix(suffix) {
            return if matches!(suffix, ".so" | ".dylib") {
                root.strip_prefix("lib").unwrap_or(root)
            } else {
                root
            };
        }
    }
    file
}
impl Bridges {
    pub fn libraries(&self, file: &str) -> impl Iterator<Item = &str> {
        self.loads
            .iter()
            .filter(move |l| l.site.state == State::Active && l.site.file == file)
            .map(|l| l.library.as_str())
    }
    pub fn native(&mut self, node: Node, src: &str, site: impl Fn(Node) -> Site) {
        if node.kind() == "initializer_list"
            && let Some(key) = node.named_child(0)
            && let Some(public) = literal(key, src)
            && let Some(method) = node.named_child(2)
        {
            let mut parent = node.parent();
            while let Some(p) = parent {
                if p.kind() == "declaration" {
                    if p.child_by_field_name("type")
                        .is_some_and(|t| text(t, src) == "napi_property_descriptor")
                    {
                        let implementation = text(method, src).trim_start_matches('&');
                        let mut s = site(key);
                        s.symbol = format!("exports.{public}");
                        self.exports.push(Export {
                            site: s,
                            public: public.into(),
                            implementation: implementation.into(),
                        });
                    }
                    break;
                }
                parent = p.parent()
            }
        }
        if node.kind() != "call_expression" {
            return;
        }
        let Some(fun) = node.child_by_field_name("function") else {
            return;
        };
        let Some(args) = node.child_by_field_name("arguments") else {
            return;
        };
        let name = text(fun, src);
        let (key, method) = if matches!(name, "NODE_SET_METHOD" | "NODE_SET_PROTOTYPE_METHOD") {
            (args.named_child(1), args.named_child(2))
        } else if matches!(name, "DECLARE_NAPI_METHOD" | "NAPI_METHOD") {
            (args.named_child(0), args.named_child(1))
        } else if name.ends_with(".Set") || name.ends_with("->Set") {
            let Some(value) = args.named_child(1) else {
                return;
            };
            let method = if value.kind() == "call_expression" {
                value
                    .child_by_field_name("arguments")
                    .and_then(|a| a.named_child(1))
            } else {
                Some(value)
            };
            (args.named_child(0), method)
        } else {
            return;
        };
        let (Some(key), Some(method)) = (key, method) else {
            return;
        };
        let Some(public) = literal(key, src) else {
            return;
        };
        let implementation = text(method, src)
            .trim_start_matches('&')
            .rsplit("::")
            .next()
            .unwrap_or("");
        let mut s = site(key);
        s.symbol = format!("exports.{public}");
        self.exports.push(Export {
            site: s,
            public: public.into(),
            implementation: implementation.into(),
        });
    }
    pub fn managed(
        &mut self,
        n: Node,
        src: &str,
        site: impl Fn(Node) -> Site,
        warnings: &mut Vec<String>,
    ) {
        static ENTRY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"EntryPoint\s*=\s*"([^"]+)""#).unwrap());
        let Some(name) = n.child_by_field_name("name") else {
            return;
        };
        let mut cursor = n.walk();
        for list in n
            .named_children(&mut cursor)
            .filter(|c| c.kind() == "attribute_list")
        {
            let mut c = list.walk();
            for attr in list
                .named_children(&mut c)
                .filter(|c| c.kind() == "attribute")
            {
                let Some(key) = attr.child_by_field_name("name") else {
                    continue;
                };
                if !matches!(
                    text(key, src)
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .trim_end_matches("Attribute"),
                    "DllImport" | "LibraryImport"
                ) {
                    continue;
                }
                let raw = text(attr, src);
                let Some(lib) = raw
                    .split_once('(')
                    .and_then(|(_, s)| s.trim_start().trim_start_matches('@').strip_prefix('"'))
                    .and_then(|s| s.split('"').next())
                else {
                    warnings.push(format!("{}: nonliteral P/Invoke library", site(name).file));
                    continue;
                };
                let local = text(name, src);
                let entry = ENTRY
                    .captures(raw)
                    .map(|c| c[1].to_string())
                    .unwrap_or_else(|| local.into());
                self.loads.push(Load {
                    site: site(name),
                    local: local.into(),
                    library: libname(lib).into(),
                    entry: Some(entry),
                    mechanism: "P/Invoke",
                })
            }
        }
    }
    pub fn member(&mut self, site: Site, receiver: &str, name: &str) {
        self.members.push((site, receiver.into(), name.into()))
    }
    pub fn load(
        &mut self,
        node: Node,
        src: &str,
        lang: &str,
        site: Site,
        warnings: &mut Vec<String>,
    ) {
        let Some(fun) = node.child_by_field_name("function") else {
            return;
        };
        let f = text(fun, src);
        let mechanism = match (lang, f) {
            ("Python", "ctypes.CDLL" | "ctypes.WinDLL" | "CDLL" | "WinDLL") => "ctypes",
            (
                "JavaScript" | "TypeScript",
                "require" | "bindings" | "require('bindings')" | "require(\"bindings\")",
            ) => "Node addon",
            _ => return,
        };
        let Some(local) = variable(node, src) else {
            return;
        };
        let Some(path) = node
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .and_then(|n| literal(n, src))
        else {
            warnings.push(format!(
                "{}:{}: dynamic loader argument unresolved",
                site.file, site.line
            ));
            return;
        };
        if f == "require" && !path.ends_with(".node") {
            return;
        }
        self.loads.push(Load {
            site,
            local: local.into(),
            library: libname(path).into(),
            entry: None,
            mechanism,
        })
    }
    pub fn import(&mut self, node: Node, src: &str, site: Site, warnings: &mut Vec<String>) {
        let Some(path) = node
            .child_by_field_name("source")
            .and_then(|p| literal(p, src))
            .filter(|s| s.ends_with(".node"))
        else {
            return;
        };
        let Some(clause) = node.named_child(0) else {
            return;
        };
        let local = text(clause, src).trim_start_matches("* as ");
        if local.contains(['{', ',']) {
            warnings.push(format!(
                "{}:{}: destructured native import unresolved",
                site.file, site.line
            ));
            return;
        }
        self.loads.push(Load {
            site,
            local: local.into(),
            library: libname(path).into(),
            entry: None,
            mechanism: "Node addon",
        })
    }
}

fn related(a: &str, b: &str, targets: &[Target]) -> bool {
    a == b
        || targets
            .iter()
            .any(|t| t.sources.iter().any(|s| s == a) && t.sources.iter().any(|s| s == b))
}

fn native_routes(index: &Index, target: &Target, entry: &str) -> Vec<(String, String, Vec<Site>)> {
    let mut routes = vec![];
    let mut todo = std::collections::VecDeque::from([(entry.to_owned(), Vec::new())]);
    let mut visited = std::collections::BTreeSet::new();
    while let Some((symbol, path)) = todo.pop_front() {
        if !visited.insert(symbol.clone()) {
            continue;
        }
        let mut defs = index.definitions.iter().filter(|s| {
            s.symbol == symbol && s.state == State::Active && target.sources.contains(&s.file)
        });
        let Some(def) = defs.next() else { continue };
        if defs.next().is_some() {
            continue;
        }
        for r in index.references.iter().filter(|r| {
            r.kind == "call"
                && r.site.file == def.file
                && r.site.symbol == symbol
                && r.site.state == State::Active
        }) {
            let mut next = path.clone();
            next.push(r.site.clone());
            todo.push_back((r.name.clone(), next))
        }
        routes.push((symbol, def.file.clone(), path))
    }
    routes
}
pub fn connect(
    index: &Index,
    targets: &[Target],
    findings: &mut [Finding],
    warnings: &mut Vec<String>,
) {
    let bridges = &index.bridges;
    for load in bridges
        .loads
        .iter()
        .filter(|b| b.site.state == State::Active)
    {
        let loc = format!("{}:{}", load.site.file, load.site.line);
        let mut candidates: Vec<_> = targets
            .iter()
            .filter(|t| {
                t.name.eq_ignore_ascii_case(&load.library)
                    && if load.mechanism == "Node addon" {
                        t.system == "node-gyp"
                    } else {
                        !t.frameworks.contains(&".NET")
                            && t.sources.iter().any(|file| {
                                matches!(
                                    crate::language(file),
                                    Some(
                                        "C" | "C++"
                                            | "Rust"
                                            | "Objective-C"
                                            | "Objective-C++"
                                            | "Go"
                                            | "Swift"
                                    )
                                )
                            })
                    }
            })
            .collect();
        if bridges.loads.iter().any(|other| {
            other.site.state == State::Active
                && other.site.file == load.site.file
                && other.local == load.local
                && !std::ptr::eq(load, other)
        }) {
            warnings.push(format!("{loc}: ambiguous native binding {}", load.local));
            continue;
        }
        if candidates.len() > 1 {
            let scoped: Vec<_> = candidates
                .iter()
                .copied()
                .filter(|t| {
                    Path::new(&load.site.file)
                        .starts_with(Path::new(&t.manifest).parent().unwrap_or(Path::new("")))
                })
                .collect();
            if scoped.len() == 1 {
                candidates = scoped
            }
        }
        let [target] = candidates.as_slice() else {
            warnings.push(format!(
                "{loc}: missing or ambiguous native target {}",
                load.library
            ));
            continue;
        };
        let mut callers = vec![];
        if let Some(entry) = &load.entry {
            for r in &index.references {
                if r.name == load.local
                    && r.kind == "call"
                    && related(&r.site.file, &load.site.file, targets)
                {
                    callers.push((&r.site, entry.as_str()))
                }
            }
        } else {
            for (site, object, member) in &bridges.members {
                if object == &load.local && site.file == load.site.file {
                    callers.push((site, member.as_str()))
                }
            }
        }
        if callers.is_empty() {
            warnings.push(format!(
                "{loc}: no direct caller resolved for {}",
                load.local
            ))
        }
        for (caller, public) in callers
            .into_iter()
            .filter(|(s, _)| s.state == State::Active)
        {
            let mut binding = load.site.clone();
            binding.symbol = load.local.clone();
            let mut path = vec![caller.clone(), binding];
            let entry = if load.mechanism == "Node addon" {
                let exports: Vec<_> = bridges
                    .exports
                    .iter()
                    .filter(|e| {
                        e.public == public
                            && e.site.state == State::Active
                            && target.sources.contains(&e.site.file)
                    })
                    .collect();
                let [export] = exports.as_slice() else {
                    warnings.push(format!("{loc}: missing or ambiguous addon export {public}"));
                    continue;
                };
                path.push(export.site.clone());
                &export.implementation
            } else {
                public
            };
            let routes = native_routes(index, target, entry);
            if routes.is_empty() {
                warnings.push(format!(
                    "{loc}: cannot uniquely resolve {}::{entry}",
                    load.library
                ))
            }
            for (symbol, file, route) in routes {
                for finding in findings.iter_mut().filter(|f| {
                    f.site.file == file && f.site.symbol == symbol && f.site.state == State::Active
                }) {
                    let mut full = path.clone();
                    full.extend(route.clone());
                    full.push(finding.site.clone());
                    finding.traces.push(Trace {
                        mechanism: load.mechanism,
                        library: load.library.clone(),
                        export: public.into(),
                        path: full,
                    })
                }
            }
        }
    }
}
