use crate::{
    conditions::{MacroEnv, State, states_with_macros},
    rules::lookup,
};
use anyhow::{Context, Result};
use serde::Serialize;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Serialize)]
pub struct Site {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub end_column: usize,
    pub symbol: String,
    pub state: State,
    pub linux_state: State,
}
pub struct Reference {
    pub advice: Option<&'static str>,
    pub site: Site,
    pub name: String,
    pub kind: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct RuntimePlugin {
    pub file: String,
    pub line: usize,
    pub api: String,
    pub library: String,
    pub state: State,
}
#[derive(Default)]
pub struct Index {
    pub definitions: Vec<Site>,
    pub references: Vec<Reference>,
    pub includes: Vec<String>,
    pub bridges: crate::trace::Bridges,
    pub plugins: Vec<RuntimePlugin>,
}

pub fn parser(lang: &str) -> Result<Parser> {
    let mut p = Parser::new();
    let grammar = match lang {
        "Swift" => tree_sitter_swift::LANGUAGE,
        "Rust" => tree_sitter_rust::LANGUAGE,
        "C#" => tree_sitter_c_sharp::LANGUAGE,
        "Go" => tree_sitter_go::LANGUAGE,
        "JavaScript" => tree_sitter_javascript::LANGUAGE,
        "TypeScript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        "TSX" => tree_sitter_typescript::LANGUAGE_TSX,
        "Objective-C" | "Objective-C++" => tree_sitter_objc::LANGUAGE,
        "Python" => tree_sitter_python::LANGUAGE,
        _ => tree_sitter_cpp::LANGUAGE,
    };
    p.set_language(&grammar.into())?;
    Ok(p)
}
pub(crate) fn text<'a>(node: Node, src: &'a str) -> &'a str {
    &src[node.byte_range()]
}
fn name_node(mut n: Node) -> Node {
    loop {
        let field = match n.kind() {
            "function_definition"
            | "function_declarator"
            | "pointer_declarator"
            | "reference_declarator" => "declarator",
            "function_declaration"
            | "init_declaration"
            | "qualified_identifier"
            | "template_function" => "name",
            "field_expression" => "field",
            "navigation_expression" | "navigation_suffix" => "suffix",
            _ => break,
        };
        let Some(inner) = n.child_by_field_name(field) else {
            break;
        };
        n = inner;
    }
    n
}

pub(crate) fn walk(root: Node, mut visit: impl FnMut(Node)) {
    let mut c = root.walk();
    loop {
        visit(c.node());
        if c.goto_first_child() {
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                return;
            }
        }
    }
}

impl Index {
    pub fn add(
        &mut self,
        parser: &mut Parser,
        file: &str,
        src: &str,
        os: &str,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        self.add_with_macros(parser, file, src, os, &MacroEnv::default(), warnings)
    }
    pub fn add_with_macros(
        &mut self,
        parser: &mut Parser,
        file: &str,
        src: &str,
        os: &str,
        macros: &MacroEnv,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        let tree = parser.parse(src, None).context("parser did not finish")?;
        let root = tree.root_node();
        if root.has_error() {
            warnings.push(format!(
                "{file}: syntax recovery used; some references may be missing"
            ))
        }
        let lang = crate::language(file).unwrap();
        if !matches!(
            lang,
            "C" | "C++" | "C/C++ header" | "Swift" | "Objective-C" | "Objective-C++"
        ) {
            crate::bindings::syntax(self, root, src, file, lang, os, warnings);
            return Ok(());
        }
        let mut ignored = vec![false; src.lines().count()];
        walk(root, |n| {
            if n.kind().contains("comment") || n.kind().contains("string_literal") {
                for row in n.start_position().row + 1..=n.end_position().row {
                    if let Some(v) = ignored.get_mut(row) {
                        *v = true
                    }
                }
            }
        });
        let source = states_with_macros(src, os, &ignored, macros);
        let linux = states_with_macros(src, "linux", &ignored, macros);
        let site = |n: Node, symbol: &str| {
            let p = n.start_position();
            Site {
                file: file.into(),
                line: p.row + 1,
                column: p.column + 1,
                end_column: n.end_position().column + 1,
                symbol: symbol.into(),
                state: source.get(p.row).copied().unwrap_or_default(),
                linux_state: linux.get(p.row).copied().unwrap_or_default(),
            }
        };
        walk(root, |node| {
            self.bridges.native(node, src, |n| site(n, "<export>"));
            let (token, name, kind) = match node.kind() {
                "function_definition" | "function_declaration" | "init_declaration" => {
                    let n = name_node(node);
                    if n != node {
                        self.definitions.push(site(n, text(n, src)))
                    }
                    return;
                }
                "call_expression" => {
                    let Some(f) = node
                        .child_by_field_name("function")
                        .or_else(|| node.named_child(0))
                    else {
                        return;
                    };
                    let n = name_node(f);
                    if !matches!(
                        n.kind(),
                        "identifier" | "simple_identifier" | "field_identifier"
                    ) {
                        return;
                    }
                    (n, text(n, src), "call")
                }
                "system_lib_string" | "string_literal"
                    if node.parent().is_some_and(|p| p.kind() == "preproc_include") =>
                {
                    let s = text(node, src).trim_matches(['"', '<', '>']);
                    if node.kind() == "string_literal" {
                        let dir = file.rsplit_once('/').map_or("", |parts| parts.0);
                        self.includes.push(crate::build::relative(dir, s));
                    }
                    let Some(api) = [
                        "windows.h",
                        "winreg.h",
                        "winsock2.h",
                        "shellapi.h",
                        "linux/input.h",
                        "sys/epoll.h",
                    ]
                    .into_iter()
                    .find(|api| api.eq_ignore_ascii_case(s)) else {
                        return;
                    };
                    (node, api, "include")
                }
                "identifier" | "type_identifier"
                    if lang.starts_with("Objective-C")
                        && lookup(text(node, src)).is_some_and(|r| r.platform == "macos")
                        && !node.parent().is_some_and(|n| n.kind() == "call_expression") =>
                {
                    (node, text(node, src), "reference")
                }
                "simple_identifier" | "type_identifier" if lang == "Swift" => {
                    let name = text(node, src);
                    if lookup(name).is_none()
                        || node.parent().is_some_and(|p| {
                            matches!(
                                p.kind(),
                                "call_expression"
                                    | "navigation_suffix"
                                    | "function_declaration"
                                    | "pattern"
                            )
                        })
                    {
                        return;
                    }
                    (node, name, "reference")
                }
                "sizeof_expression"
                    if text(node, src).split_whitespace().collect::<String>() == "sizeof(long)" =>
                {
                    (node, "sizeof(long)", "expression")
                }
                "string_literal" => {
                    let s = text(node, src).trim_start_matches(['L', '"']).as_bytes();
                    if s.len() < 3
                        || !s[0].is_ascii_alphabetic()
                        || s[1] != b':'
                        || !matches!(s[2], b'\\' | b'/')
                    {
                        return;
                    }
                    (node, "drive path", "literal")
                }
                _ => return,
            };
            let mut owner = node.parent();
            let mut symbol = "<file>";
            while let Some(n) = owner {
                if matches!(
                    n.kind(),
                    "function_definition" | "function_declaration" | "init_declaration"
                ) {
                    let f = name_node(n);
                    if f != n {
                        symbol = text(f, src)
                    }
                    break;
                }
                owner = n.parent();
            }
            let advice = if kind == "call"
                && matches!(name, "CreateFileW" | "CreateFileA" | "CreateFile")
                && let Some(args) = node.child_by_field_name("arguments")
                && let Some(mode) = args
                    .named_children(&mut args.walk())
                    .filter(|c| !c.is_extra())
                    .nth(2)
                && matches!(text(mode, src), "0" | "0u" | "0U" | "0L" | "0x0")
            {
                Some(
                    "Zero sharing flags request exclusive access. Test a second concurrent open while the first handle is live, then retry after close.",
                )
            } else {
                None
            };
            let site_val = site(token, symbol);
            if kind == "call"
                && matches!(
                    name,
                    "dlopen" | "LoadLibraryW" | "LoadLibraryA" | "LoadLibraryExW"
                )
                && site_val.state != State::Disabled
                && let Some(args) = node.child_by_field_name("arguments")
                && let Some(first) = args
                    .named_children(&mut args.walk())
                    .find(|c| !c.is_extra())
                && first.kind() == "string_literal"
            {
                let raw_lit = text(first, src)
                    .trim_start_matches(['L', 'u', 'U'])
                    .trim_matches('"');
                if !raw_lit.is_empty() {
                    self.plugins.push(RuntimePlugin {
                        file: file.to_owned(),
                        line: site_val.line,
                        api: name.to_owned(),
                        library: raw_lit.to_owned(),
                        state: site_val.state,
                    });
                }
            }
            self.references.push(Reference {
                advice,
                site: site_val,
                name: name.to_owned(),
                kind,
            });
        });
        Ok(())
    }
}
