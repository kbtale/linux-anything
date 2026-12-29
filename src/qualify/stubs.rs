use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::Path,
    sync::LazyLock,
};
use walkdir::WalkDir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StubFinding {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub symbol: String,
    pub detail: String,
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "build",
    "dist",
    "out",
    "node_modules",
    ".linux-anything",
    "bin",
    "obj",
    "vendor",
    "ports",
    "tests",
    "test",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "examples",
    "testdata",
    "mocks",
];

const SOURCE_EXTS: &[&str] = &[
    "rs", "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "cs", "java", "kt", "ts", "tsx", "js", "jsx",
    "py", "go", "swift",
];

fn is_test_or_mock_filename(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if low.starts_with("test_")
        || low.starts_with("mock_")
        || low.starts_with("stub_")
        || low.starts_with("fake_")
    {
        return true;
    }
    low.contains("_test.")
        || low.contains(".test.")
        || low.contains(".spec.")
        || low.ends_with("_tests.rs")
}

fn is_source_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let low = ext.to_ascii_lowercase();
            SOURCE_EXTS.contains(&low.as_str())
        })
}

fn is_stub_ident(name: &str) -> bool {
    if name.ends_with("Finding")
        || name.ends_with("Notice")
        || name.ends_with("Report")
        || name.ends_with("Summary")
        || name.ends_with("Config")
        || name.ends_with("Stats")
    {
        return false;
    }
    for prefix in ["Stub", "Mock", "Fake", "Dummy", "Noop", "NoOp"] {
        if let Some(rest) = name.strip_prefix(prefix)
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        {
            return true;
        }
        if let Some(stem) = name.strip_suffix(prefix)
            && stem
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return true;
        }
    }
    false
}

fn strip_rust_cfg_test(text: &str) -> &str {
    let bytes = text.as_bytes();
    let needle = concat!("#[cfg(", "test)]");
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(needle) {
        let abs = pos + rel;
        let line_start = text[..abs].rfind('\n').map_or(0, |i| i + 1);
        if text[line_start..abs].trim().is_empty() && abs < bytes.len() {
            return &text[..line_start];
        }
        pos = abs + needle.len();
    }
    text
}

fn strip_line_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let quote = c;
            out.push(' ');
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn strip_code_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(q as char);
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\' && i + 1 < bytes.len() {
                    out.push(b as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(b as char);
                i += 1;
                if b == q {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_noop_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    matches!(
        trimmed,
        "return;"
            | "return null;"
            | "return nullptr;"
            | "return \"\";"
            | "return string.Empty;"
            | "return String.Empty;"
            | "return false;"
            | "return true;"
            | "return 0;"
            | "return undefined;"
            | "pass"
    )
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn line_number_at(src: &str, byte_idx: usize) -> usize {
    src[..byte_idx.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

fn scan_silent_noop_classes(rel: &str, raw_text: &str, out: &mut Vec<StubFinding>) {
    static CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"\b(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::|implements)\s*[^{;\n]+\{",
        )
        .unwrap()
    });
    static METHOD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\)\s*(?:const|override|noexcept|async|final)?\s*\{").unwrap()
    });

    let clean = strip_code_comments(raw_text);
    let bytes = clean.as_bytes();
    for cap in CLASS_RE.captures_iter(&clean) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let Some(name_m) = cap.get(1) else {
            continue;
        };
        let class_name = name_m.as_str();
        let open_idx = full.end() - 1;
        let Some(close_idx) = find_matching_brace(bytes, open_idx) else {
            continue;
        };
        let class_body = &clean[open_idx + 1..close_idx];
        let body_bytes = class_body.as_bytes();
        let mut total_methods = 0usize;
        let mut noop_methods = 0usize;
        let mut pos = 0usize;
        while let Some(m) = METHOD_RE.find_at(class_body, pos) {
            let m_open = m.end() - 1;
            let prefix = class_body[..m.start()].trim_end();
            let line_prefix = prefix.rsplit(['\n', ';', '}']).next().unwrap_or("").trim();
            if line_prefix.starts_with("if ")
                || line_prefix.starts_with("if(")
                || line_prefix.starts_with("for ")
                || line_prefix.starts_with("for(")
                || line_prefix.starts_with("while ")
                || line_prefix.starts_with("while(")
                || line_prefix.starts_with("switch ")
                || line_prefix.starts_with("switch(")
                || line_prefix.starts_with("catch ")
                || line_prefix.starts_with("catch(")
                || line_prefix.starts_with("using ")
                || line_prefix.starts_with("using(")
                || line_prefix.starts_with("lock ")
                || line_prefix.starts_with("lock(")
                || !line_prefix.contains('(')
            {
                pos = m.end();
                continue;
            }
            if let Some(m_close) = find_matching_brace(body_bytes, m_open) {
                let inner = &class_body[m_open + 1..m_close];
                total_methods += 1;
                if is_noop_body(inner) {
                    noop_methods += 1;
                }
                pos = m_close + 1;
            } else {
                break;
            }
        }
        if noop_methods >= 3 && noop_methods * 2 >= total_methods {
            out.push(StubFinding {
                file: rel.to_string(),
                line: line_number_at(&clean, name_m.start()),
                kind: "silent_noop_class".to_string(),
                symbol: class_name.to_string(),
                detail: format!(
                    "implements {noop_methods}/{total_methods} methods as silent no-ops"
                ),
            });
        }
    }
}

fn scan_file_text(rel: &str, ext: &str, raw_text: &str, out: &mut Vec<StubFinding>) {
    static TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:class|struct|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
    });
    static GO_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b").unwrap()
    });

    let text = if ext == "rs" {
        strip_rust_cfg_test(raw_text)
    } else {
        raw_text
    };

    let not_impl_tokens: &[&str] = &[
        concat!("Not", "ImplementedException"),
        concat!("Not", "ImplementedError"),
        concat!("to", "do!("),
        concat!("un", "implemented!("),
    ];
    let not_impl_strings: &[&str] = &[
        concat!("panic!(\"", "not implemented"),
        concat!("UnsupportedOperationException(\"", "not implemented"),
        concat!("Error(\"", "not implemented"),
        concat!("Error('", "not implemented"),
    ];
    let placeholder_markers: &[&str] = &[
        concat!("PLACEHOLDER", "_IMPL"),
        concat!("STUB", "_IMPL"),
        concat!("LA_", "STUB"),
        concat!("TODO: ", "implement"),
        concat!("FIXME: ", "stub"),
    ];

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = idx + 1;
        let low = trimmed.to_ascii_lowercase();

        for &marker in placeholder_markers {
            if low.contains(&marker.to_ascii_lowercase()) {
                out.push(StubFinding {
                    file: rel.to_string(),
                    line: line_no,
                    kind: "placeholder_marker".to_string(),
                    symbol: marker.to_string(),
                    detail: format!("explicit placeholder marker '{marker}' in production source"),
                });
            }
        }

        let is_comment = trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || (ext == "py" && trimmed.starts_with('#'));
        if is_comment {
            continue;
        }

        let code_only = strip_line_strings(trimmed);
        for cap in TYPE_RE.captures_iter(&code_only) {
            let sym = &cap[1];
            if is_stub_ident(sym) {
                out.push(StubFinding {
                    file: rel.to_string(),
                    line: line_no,
                    kind: "stub_type_name".to_string(),
                    symbol: sym.to_string(),
                    detail: format!("stub/mock/fake type declaration '{sym}' in production source"),
                });
            }
        }
        if ext == "go" {
            for cap in GO_TYPE_RE.captures_iter(&code_only) {
                let sym = &cap[1];
                if is_stub_ident(sym) {
                    out.push(StubFinding {
                        file: rel.to_string(),
                        line: line_no,
                        kind: "stub_type_name".to_string(),
                        symbol: sym.to_string(),
                        detail: format!(
                            "stub/mock/fake type declaration '{sym}' in production source"
                        ),
                    });
                }
            }
        }

        for &tok in not_impl_tokens {
            if code_only.contains(tok) {
                out.push(StubFinding {
                    file: rel.to_string(),
                    line: line_no,
                    kind: "not_implemented_body".to_string(),
                    symbol: tok.to_string(),
                    detail: format!("unimplemented path '{tok}' in production source"),
                });
            }
        }
        for &pat in not_impl_strings {
            if low.contains(&pat.to_ascii_lowercase()) {
                out.push(StubFinding {
                    file: rel.to_string(),
                    line: line_no,
                    kind: "not_implemented_body".to_string(),
                    symbol: pat.to_string(),
                    detail: "explicit 'not implemented' throw or panic in production source"
                        .to_string(),
                });
            }
        }
    }

    if matches!(
        ext,
        "cs" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "h" | "java" | "kt" | "ts" | "tsx" | "js"
            | "jsx" | "swift"
    ) {
        scan_silent_noop_classes(rel, text, out);
    }
}

pub fn scan_project(root: &Path) -> anyhow::Result<Vec<StubFinding>> {
    let mut findings = Vec::new();
    if !root.is_dir() {
        return Ok(findings);
    }
    let mut count = 0usize;
    for entry in WalkDir::new(root)
        .follow_root_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !e
                    .file_name()
                    .to_str()
                    .is_some_and(|n| SKIP_DIRS.contains(&n.to_ascii_lowercase().as_str()))
        })
    {
        let e = entry?;
        if e.depth() == 0 || !e.file_type().is_file() {
            continue;
        }
        count += 1;
        if count > 5000 {
            break;
        }
        let path = e.path();
        let fname = e.file_name().to_string_lossy();
        if is_test_or_mock_filename(&fname) || !is_source_file(path) {
            continue;
        }
        let meta = match path.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        scan_file_text(&rel, &ext, text, &mut findings);
    }
    Ok(findings)
}
