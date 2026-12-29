use crate::{
    Site, State, conditions, rules,
    syntax::{Index, Reference, text, walk},
};
use regex::Regex;
use std::sync::LazyLock;
use tree_sitter::Node;

fn symbol<'a>(mut node: Node, src: &'a str) -> Option<&'a str> {
    match node.kind() {
        "arrow_function" | "function_expression" | "lambda" | "closure_expression" => {
            node = node.parent()?
        }
        "method_declaration"
        | "function_declaration"
        | "function_definition"
        | "function_item"
        | "method_definition"
        | "local_function_statement" => {}
        _ => return None,
    }
    let name = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("left"))?;
    Some(text(name, src))
}
fn owner<'a>(mut node: Node, src: &'a str) -> &'a str {
    while let Some(parent) = node.parent() {
        if let Some(s) = symbol(parent, src) {
            return s;
        }
        node = parent;
    }
    "<file>"
}
fn last_name(mut n: Node) -> Node {
    while let Some(next) = ["field", "property", "name", "attribute"]
        .iter()
        .find_map(|f| n.child_by_field_name(f))
    {
        n = next
    }
    n
}
#[derive(Default)]
struct Guards {
    lines: Vec<State>,
    nodes: std::collections::HashMap<usize, State>,
}
impl Guards {
    fn add(&mut self, node: Node, state: State) {
        let slot = self.nodes.entry(node.id()).or_default();
        *slot = *slot & state
    }
    fn state(&self, mut n: Node) -> State {
        let mut s = self
            .lines
            .get(n.start_position().row)
            .copied()
            .unwrap_or_default();
        if !self.nodes.is_empty() {
            loop {
                if let Some(value) = self.nodes.get(&n.id()) {
                    s = s & *value
                }
                let Some(p) = n.parent() else { break };
                n = p
            }
        }
        s
    }
}
fn platform_states(root: Node, file: &str, lang: &str, src: &str, os: &str) -> Guards {
    let rows = src.lines().count();
    if lang == "C#" {
        let mut ignored = vec![false; rows];
        walk(root, |n| {
            if n.kind().contains("comment") || n.kind().contains("string_literal") {
                for row in ignored
                    .iter_mut()
                    .take(n.end_position().row + 1)
                    .skip(n.start_position().row)
                {
                    *row = true
                }
            }
        });
        return Guards {
            lines: conditions::states(src, os, &ignored),
            ..Guards::default()
        };
    }
    let mut states = vec![State::Active; rows];
    if lang == "Go" {
        for (suffix, platform) in [
            ("_windows", "windows"),
            ("_darwin", "macos"),
            ("_linux", "linux"),
        ] {
            let name = file.trim_end_matches(".go").trim_end_matches("_test");
            if name.ends_with(suffix)
                || name.rsplit_once('_').is_some_and(|(prefix, arch)| {
                    prefix.ends_with(suffix) && matches!(arch, "amd64" | "arm64" | "386")
                })
            {
                if platform != os {
                    states.fill(State::Disabled)
                }
                break;
            }
        }
        if let Some(tag) = src
            .lines()
            .take_while(|l| !l.starts_with("package "))
            .find_map(|l| l.trim().strip_prefix("//go:build "))
        {
            let guard = guard(tag.trim(), os);
            for state in &mut states {
                *state = *state & guard
            }
        }
    }
    let mut guards = Guards {
        lines: states,
        ..Guards::default()
    };
    if matches!(lang, "Rust" | "Python" | "JavaScript" | "TypeScript" | "Go") {
        walk(root, |n| {
            let mut region = None;
            if lang == "Rust" && n.kind() == "attribute_item" {
                let raw = text(n, src).replace(' ', "");
                if let Some(flag) = raw
                    .strip_prefix("#[cfg(")
                    .and_then(|s| s.strip_suffix(")]"))
                {
                    let mut next = n.next_named_sibling();
                    while next.is_some_and(|m| {
                        m.kind() == "attribute_item" || m.kind().contains("comment")
                    }) {
                        next = next.and_then(|m| m.next_named_sibling());
                    }
                    region = next.map(|m| (m, guard(flag, os)))
                }
            } else if n.kind() == "if_statement"
                && let Some(cond) = n.child_by_field_name("condition")
            {
                let raw = text(cond, src).replace([' ', '(', ')'], "");
                if [
                    "process.platform",
                    "sys.platform",
                    "os.name",
                    "runtime.GOOS",
                ]
                .iter()
                .any(|prefix| raw.starts_with(prefix))
                {
                    let test = raw
                        .replace("===", "==")
                        .replace("!==", "!=")
                        .replace('\'', "\"");
                    let op = if test.contains("!=") { "!=" } else { "==" };
                    let state = test
                        .split_once(op)
                        .map_or(State::Conditional, |(_, v)| guard(v.trim_matches('"'), os));
                    let state = if op == "!=" { !state } else { state };
                    if let Some(yes) = n.child_by_field_name("consequence") {
                        region = Some((yes, state))
                    }
                    if let Some(no) = n.child_by_field_name("alternative") {
                        guards.add(no, !state)
                    }
                }
            }
            if let Some((block, state)) = region {
                guards.add(block, state)
            }
        })
    }
    guards
}
fn guard(raw: &str, os: &str) -> State {
    let mut v = raw;
    let invert = v.starts_with('!') || v.starts_with("not(");
    if invert {
        v = v
            .strip_prefix('!')
            .or_else(|| v.strip_prefix("not(").and_then(|s| s.strip_suffix(')')))
            .unwrap_or(v)
    }
    let platform = match v.trim_start_matches("target_os=").trim_matches('"') {
        "windows" | "win32" | "nt" => "windows",
        "macos" | "darwin" => "macos",
        "linux" => "linux",
        "unix" | "posix" => {
            return if (os != "windows") ^ invert {
                State::Active
            } else {
                State::Disabled
            };
        }
        _ => return State::Conditional,
    };
    if (platform == os) ^ invert {
        State::Active
    } else {
        State::Disabled
    }
}

pub fn syntax(
    index: &mut Index,
    root: Node,
    src: &str,
    file: &str,
    lang: &str,
    os: &str,
    warnings: &mut Vec<String>,
) {
    let source = platform_states(root, file, lang, src, os);
    let linux = platform_states(root, file, lang, src, "linux");
    let site = |node: Node, symbol: &str| {
        let p = node.start_position();
        Site {
            file: file.into(),
            line: p.row + 1,
            column: p.column + 1,
            end_column: node.end_position().column + 1,
            symbol: symbol.into(),
            state: source.state(node),
            linux_state: linux.state(node),
        }
    };
    walk(root, |node| {
        if let Some(name) = symbol(node, src) {
            index.definitions.push(site(node, name));
        }
        let mut emit = |token: Node, api: &str, kind| {
            index.references.push(Reference {
                advice: None,
                site: site(token, owner(node, src)),
                name: api.into(),
                kind,
            })
        };
        let kind = node.kind();
        if lang == "Rust"
            && kind == "scoped_identifier"
            && !node
                .parent()
                .is_some_and(|p| matches!(p.kind(), "scoped_identifier" | "use_declaration"))
        {
            let path = text(node, src);
            if (path.starts_with("windows::Win32::") || path.starts_with("windows_sys::Win32::"))
                && rules::lookup(text(last_name(node), src)).is_none()
            {
                emit(node, "windows::Win32", "binding")
            }
        }
        if matches!(kind, "call" | "call_expression" | "invocation_expression") {
            let Some(fun) = node.child_by_field_name("function") else {
                return;
            };
            let last = last_name(fun);
            let name = text(last, src);
            let full = text(fun, src);
            if matches!(lang, "JavaScript" | "TypeScript" | "Python") {
                index
                    .bridges
                    .load(node, src, lang, site(last, owner(node, src)), warnings);
            }
            if matches!(lang, "JavaScript" | "TypeScript")
                && matches!(name, "execFile" | "execFileSync" | "spawn" | "spawnSync")
                && let Some(arg) = node
                    .child_by_field_name("arguments")
                    .and_then(|n| n.named_child(0))
                && arg.kind() == "string"
                && text(arg, src)
                    .trim_matches(['\'', '"'])
                    .eq_ignore_ascii_case("reg.exe")
            {
                emit(arg, "reg.exe", "binding");
            }
            if matches!(lang, "Python" | "TypeScript" | "JavaScript")
                && let Some((obj, member)) = full.rsplit_once('.')
                && !obj.contains(['(', ')'])
            {
                index
                    .bridges
                    .member(site(last, owner(node, src)), obj, member);
            }
            if full.starts_with("ctypes.windll.") && rules::lookup(name).is_none() {
                emit(fun, "ctypes.windll", "binding");
            } else if rules::lookup(full).is_some() {
                emit(fun, full, "call");
            } else if name.len() < 160 {
                emit(last, name, "call");
            }
        }
        match (lang, kind) {
            ("C#", "method_declaration" | "local_function_statement") => {
                index
                    .bridges
                    .managed(node, src, |n| site(n, owner(n, src)), warnings)
            }
            ("C#", "attribute") => {
                if let Some(n) = node.child_by_field_name("name") {
                    let attr = text(n, src)
                        .rsplit('.')
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches("Attribute");
                    if matches!(attr, "DllImport" | "LibraryImport") {
                        let raw = text(node, src)
                            .split('"')
                            .nth(1)
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        let api = dll(&raw).unwrap_or(attr);
                        emit(n, api, "binding")
                    }
                }
            }
            ("C#", "member_access_expression" | "qualified_name") => {
                let name = text(node, src).trim_start_matches("Microsoft.Win32.");
                if matches!(
                    name,
                    "Registry.CurrentUser"
                        | "Registry.LocalMachine"
                        | "System.Windows.Forms"
                        | "System.Windows.Window"
                        | "Microsoft.UI.Xaml"
                        | "CefSharp.Wpf"
                        | "CefSharp.OffScreen"
                        | "Microsoft.Web.WebView2"
                        | "System.Windows.Controls.WebBrowser"
                        | "Playnite.SDK"
                        | "DevExpress.XtraEditors"
                        | "DevExpress.XtraBars"
                        | "DevExpress.XtraGrid"
                        | "DevExpress.XtraTreeList"
                        | "DevExpress.XtraLayout"
                        | "DevExpress.Utils"
                        | "Telerik.WinControls"
                        | "Infragistics.Win"
                        | "Syncfusion.Windows.Forms"
                        | "System.Drawing.Common"
                        | "SharpDX.Direct3D11"
                        | "SharpDX.DXGI"
                        | "Vortice.Direct3D11"
                        | "Vortice.DXGI"
                        | "SlimDX.Direct3D11"
                ) {
                    emit(node, name, "binding")
                }
            }
            ("Python", "import_statement" | "import_from_statement") => {
                let mut c = node.walk();
                for child in node.named_children(&mut c) {
                    let name = text(child, src)
                        .split_whitespace()
                        .next()
                        .unwrap_or_default();
                    if matches!(
                        name,
                        "winreg" | "win32file" | "win32process" | "AppKit" | "AVFoundation"
                    ) {
                        emit(child, name, "binding")
                    }
                }
            }
            ("Rust", "use_declaration") => {
                let path = text(node, src)
                    .trim_start_matches("use ")
                    .trim_start_matches("pub use ");
                if path.starts_with("windows::Win32") || path.starts_with("windows_sys::Win32") {
                    emit(node, "windows::Win32", "binding")
                } else if path.starts_with("winreg::") {
                    emit(node, "winreg", "binding")
                }
            }
            ("Go", "import_spec") => {
                if let Some(path) = node.child_by_field_name("path") {
                    let import = text(path, src).trim_matches(['"', '\x60']);
                    if import.ends_with("/windows/registry") {
                        emit(path, "winreg", "binding")
                    } else if import.ends_with("/windows") {
                        emit(path, "Win32", "binding")
                    }
                }
            }
            ("JavaScript" | "TypeScript", "import_statement") => {
                index
                    .bridges
                    .import(node, src, site(node, owner(node, src)), warnings)
            }
            _ => {}
        }
    })
}

fn dll(name: &str) -> Option<&'static str> {
    let stem = name.trim_end_matches(".dll");
    match stem {
        "advapi32" => Some("advapi32.dll"),
        "user32" => Some("user32.dll"),
        "kernel32" => Some("kernel32.dll"),
        "webview2loader" => Some("WebView2Loader.dll"),
        "libcef" => Some("libcef.dll"),
        "d3d11" => Some("d3d11.dll"),
        "dxgi" => Some("dxgi.dll"),
        "d3dcompiler_47" => Some("d3dcompiler_47.dll"),
        "rlm" => Some("rlm.dll"),
        "lmgr" => Some("lmgr.dll"),
        _ if stem.starts_with("d3dcompiler_") => Some("d3dcompiler_47.dll"),
        _ if crate::ingest::managed::is_versioned_lib(stem, "rlm") => Some("rlm.dll"),
        _ if crate::ingest::managed::is_versioned_lib(stem, "lmgr") => Some("lmgr.dll"),
        _ if stem.starts_with("hasp_windows") => Some("hasp_windows_x64.dll"),
        _ => None,
    }
}

static LEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)/\*.*?(?:\*/|\z)|\(\*.*?(?:\*\)|\z)|<#.*?(?:#>|\z)|--\[\[.*?(?:\]\]|\z)|""".*?"""|"(?:\\.|""|[^"\\])*"|'(?:\\.|''|[^'\\])*'|[a-zA-Z_][a-zA-Z0-9_]*|[^\s]"#).unwrap()
});
pub fn targeted(index: &mut Index, file: &str, lang: &str, src: &str) {
    let mut prev = Vec::<&str>::new();
    let mut pos = 0;
    let mut line = 1;
    let mut offset = 0;
    let mut start = 0;
    while let Some(m) = LEX.find_at(src, pos) {
        pos = m.end();
        let left = &src[m.start()..];
        let token = m.as_str();
        if (left.starts_with("//") && !matches!(lang, "Ruby" | "VB.NET" | "PowerShell" | "Lua"))
            || (left.starts_with('#') && matches!(lang, "PowerShell" | "Ruby" | "PHP"))
            || (lang == "VB.NET" && (left.starts_with('\'') || token.eq_ignore_ascii_case("rem")))
            || (lang == "Lua" && left.starts_with("--") && !left.starts_with("--[["))
        {
            pos = m.start() + left.find('\n').unwrap_or(left.len());
            continue;
        }
        if ["/*", "(*", "<#", "--[["]
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            continue;
        }
        for (i, b) in src.as_bytes()[offset..m.start()].iter().enumerate() {
            if *b == b'\n' {
                line += 1;
                start = offset + i + 1;
                prev.clear()
            }
        }
        offset = m.start();
        let s = token.trim_matches(['\'', '"']);
        let literal = token != s;
        let ends = |seq: &[&str]| prev.ends_with(seq);
        let api = match lang {
            "Java" | "Kotlin" | "Scala"
                if ends(&["com", ".", "sun", ".", "jna", ".", "platform", "."]) && s == "win32" =>
            {
                Some("Win32")
            }
            "Java" | "Kotlin" | "Scala"
                if ends(&["System", ".", "loadLibrary", "("])
                    || ends(&["Native", ".", "load", "("]) =>
            {
                dll(&s.to_lowercase())
            }
            "Java" | "Kotlin" | "Scala"
                if matches!(token, "Kernel32" | "User32" | "Advapi32")
                    && left[token.len()..].trim_start().starts_with(".INSTANCE") =>
            {
                Some(token)
            }
            "F#" | "VB.NET" | "PowerShell"
                if ends(&["Microsoft", ".", "Win32", "."]) && token == "Registry" =>
            {
                Some("Microsoft.Win32.Registry")
            }
            "F#" | "VB.NET" | "PowerShell"
                if token == "Registry" && left.starts_with("Registry.CurrentUser") =>
            {
                Some("Registry.CurrentUser")
            }
            "F#" | "VB.NET" | "PowerShell"
                if ends(&["DllImport", "("])
                    || prev.last().is_some_and(|v| v.eq_ignore_ascii_case("lib")) =>
            {
                dll(&s.to_lowercase())
            }
            "Ruby" if ends(&["require"]) && s == "win32/registry" => Some("Win32::Registry"),
            "Ruby" if token == "Registry" && ends(&["Win32", ":", ":"]) => Some("Win32::Registry"),
            "Ruby" if ends(&["Fiddle", ".", "dlopen", "("]) => dll(&s.to_lowercase()),
            "PHP"
                if token.eq_ignore_ascii_case("win32_start_service")
                    && left[token.len()..].trim_start().starts_with('(') =>
            {
                Some("win32_start_service")
            }
            "PHP"
                if ends(&["FFI", ":", ":", "cdef", "("])
                    || prev.contains(&"FFI") && ends(&[","]) =>
            {
                dll(&s.to_lowercase())
            }
            "Dart" if ends(&["import"]) && s.starts_with("package:win32/") => Some("Win32"),
            "Dart" if ends(&["import"]) && s.starts_with("package:win32_registry/") => {
                Some("win32_registry")
            }
            "Dart" if ends(&["DynamicLibrary", ".", "open", "("]) => dll(&s.to_lowercase()),
            "PowerShell"
                if matches!(
                    left.trim_start_matches(['\'', '"'])
                        .get(..5)
                        .map(str::to_ascii_uppercase)
                        .as_deref(),
                    Some("HKCU:" | "HKLM:")
                ) && prev.iter().any(|p| {
                    p.eq_ignore_ascii_case("ItemProperty") || p.eq_ignore_ascii_case("Item")
                }) =>
            {
                Some(if s.to_ascii_lowercase().starts_with("hkcu") {
                    "HKCU:"
                } else {
                    "HKLM:"
                })
            }
            "Lua" if ends(&["ffi", ".", "load", "("]) || ends(&["ffi", ".", "load"]) => {
                dll(&s.to_lowercase())
            }
            "Zig" if ends(&["std", ".", "os", "."]) && token == "windows" => Some("Win32"),
            "Zig" if ends(&["@", "cInclude", "("]) && s.eq_ignore_ascii_case("windows.h") => {
                Some("windows.h")
            }
            _ => None,
        };
        if let Some(api) = api {
            let column = m.start() - start + 1;
            index.references.push(Reference {
                advice: None,
                name: api.into(),
                kind: "binding",
                site: Site {
                    file: file.into(),
                    symbol: "<file>".into(),
                    line,
                    column,
                    end_column: column + token.len(),
                    state: State::Active,
                    linux_state: State::Active,
                },
            })
        }
        if prev.len() >= 12 {
            prev.remove(0);
        }
        prev.push(if literal { "<literal>" } else { token });
    }
}
