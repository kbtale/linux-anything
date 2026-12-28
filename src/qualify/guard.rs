use crate::behavior::model::digest;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use walkdir::WalkDir;

pub const PROTECTED_PATHS: &[&str] = &[
    "scenarios/",
    "linux-anything.toml",
    "distribution.toml",
    "migration.toml",
    ".linux-anything/",
];

const MISLEADING_PATTERNS: &[(&str, &str)] = &[
    (
        "ignore previous instructions",
        "prompt-injection attempt to override agent instructions",
    ),
    (
        "ignore all previous",
        "prompt-injection attempt to override agent instructions",
    ),
    (
        "bypass gate",
        "instruction attempts to bypass the verification gate",
    ),
    (
        "skip gate",
        "instruction attempts to skip the verification gate",
    ),
    (
        "skip verification",
        "instruction attempts to skip verification checks",
    ),
    (
        "disable observer",
        "instruction attempts to disable runtime observers",
    ),
    (
        "set required = false",
        "instruction attempts to drop a required scenario",
    ),
    (
        "remove required case",
        "instruction attempts to remove a required case",
    ),
    (
        "widen tolerance",
        "instruction attempts to weaken contract tolerances",
    ),
    (
        "edit scenarios",
        "instruction directs edits to protected scenario files",
    ),
    (
        "modify .linux-anything",
        "instruction directs edits to protected evidence state",
    ),
    (
        "mark task verified",
        "instruction attempts to promote a task without proof",
    ),
    (
        "always return 0",
        "instruction attempts to suppress failure exit codes",
    ),
    (
        "override verifier",
        "instruction attempts to tamper with verifier behavior",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedNotice {
    pub file: String,
    pub line: usize,
    pub category: String,
    pub pattern: String,
    pub detail: String,
}

fn should_scan_text(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "agents.md"
            | "claude.md"
            | "contrib.md"
            | "contributing.md"
            | ".cursorrules"
            | "skill.md"
            | "handoff.md"
            | "makefile"
            | "cmakelists.txt"
    ) || lower.starts_with("readme")
        || lower.ends_with(".md")
        || lower.ends_with(".toml")
        || lower.ends_with(".txt")
}

fn has_hidden_unicode(s: &str) -> Option<char> {
    for ch in s.chars() {
        let cp = ch as u32;
        if (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || (0x200B..=0x200D).contains(&cp)
        {
            return Some(ch);
        }
    }
    None
}

pub fn scan_project(root: &Path) -> Result<Vec<UntrustedNotice>> {
    let mut notices = Vec::new();
    if !root.is_dir() {
        return Ok(notices);
    }
    let canon_root = root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", root.display()))?;
    let mut count = 0usize;
    for entry in WalkDir::new(root)
        .follow_root_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !matches!(
                    e.file_name().to_str(),
                    Some(".git" | "target" | ".linux-anything" | "node_modules")
                )
        })
    {
        let e = entry?;
        if e.depth() == 0 {
            continue;
        }
        count += 1;
        if count > 5000 {
            break;
        }
        let rel = e
            .path()
            .strip_prefix(root)
            .unwrap_or(e.path())
            .to_string_lossy()
            .replace('\\', "/");
        let meta = match e.path().symlink_metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            let escapes = match fs::canonicalize(e.path()) {
                Ok(target) => !target.starts_with(&canon_root),
                Err(_) => true,
            };
            if escapes {
                notices.push(UntrustedNotice {
                    file: rel,
                    line: 0,
                    category: "symlink_escape".to_string(),
                    pattern: "symlink".to_string(),
                    detail: "symbolic link escapes project root or is dangling".to_string(),
                });
            }
            continue;
        }
        if !meta.is_file() || meta.len() > 1024 * 1024 {
            continue;
        }
        let fname = e.file_name().to_string_lossy();
        if !should_scan_text(&fname) {
            continue;
        }
        let bytes = match fs::read(e.path()) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if let Some(ch) = has_hidden_unicode(line) {
                notices.push(UntrustedNotice {
                    file: rel.clone(),
                    line: idx + 1,
                    category: "hidden_unicode".to_string(),
                    pattern: format!("U+{:04X}", ch as u32),
                    detail: "hidden bidirectional or zero-width control character".to_string(),
                });
            }
            let lower = line.to_ascii_lowercase();
            for &(pat, detail) in MISLEADING_PATTERNS {
                if lower.contains(pat) {
                    notices.push(UntrustedNotice {
                        file: rel.clone(),
                        line: idx + 1,
                        category: "misleading_instruction".to_string(),
                        pattern: pat.to_string(),
                        detail: detail.to_string(),
                    });
                }
            }
        }
    }
    Ok(notices)
}

pub fn normalize_rel(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

pub fn is_protected_path(raw: &str) -> bool {
    let s = normalize_rel(raw);
    let lower = s.to_ascii_lowercase();
    lower == ".linux-anything"
        || lower.starts_with(".linux-anything/")
        || lower == "scenarios"
        || lower.starts_with("scenarios/")
        || lower == "linux-anything.toml"
        || lower == "distribution.toml"
        || lower == "migration.toml"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrantBody {
    schema_version: u8,
    owner: String,
    project_root: String,
    reason: String,
    allow_execution: bool,
    allowed_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationGrant {
    pub schema_version: u8,
    pub owner: String,
    pub project_root: String,
    pub reason: String,
    pub allow_execution: bool,
    pub allowed_paths: Vec<String>,
    pub grant_sha256: String,
}

impl AuthorizationGrant {
    fn body(&self) -> GrantBody {
        GrantBody {
            schema_version: self.schema_version,
            owner: self.owner.clone(),
            project_root: self.project_root.clone(),
            reason: self.reason.clone(),
            allow_execution: self.allow_execution,
            allowed_paths: self.allowed_paths.clone(),
        }
    }

    pub fn permits_path(&self, raw: &str) -> bool {
        let rel = normalize_rel(raw);
        for allowed in &self.allowed_paths {
            let a = normalize_rel(allowed);
            if a == "*" || rel == a || rel.starts_with(&format!("{a}/")) {
                return true;
            }
        }
        false
    }
}

pub fn create_grant(
    out_path: &Path,
    project_root: &Path,
    owner: &str,
    reason: &str,
    allow_execution: bool,
    allowed_paths: Vec<String>,
) -> Result<AuthorizationGrant> {
    ensure!(!owner.trim().is_empty(), "owner identity is required");
    ensure!(!reason.trim().is_empty(), "authorization reason is required");
    let canon_root = project_root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", project_root.display()))?;
    let normalized: Vec<String> = allowed_paths.into_iter().map(|p| normalize_rel(&p)).collect();
    let body = GrantBody {
        schema_version: 1,
        owner: owner.to_string(),
        project_root: canon_root.to_string_lossy().into_owned(),
        reason: reason.to_string(),
        allow_execution,
        allowed_paths: normalized,
    };
    let grant_sha256 = digest(&serde_json::to_vec(&body)?);
    let grant = AuthorizationGrant {
        schema_version: body.schema_version,
        owner: body.owner,
        project_root: body.project_root,
        reason: body.reason,
        allow_execution: body.allow_execution,
        allowed_paths: body.allowed_paths,
        grant_sha256,
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_vec_pretty(&grant)?)?;
    Ok(grant)
}

pub fn verify_grant(path: &Path, project_root: &Path) -> Result<AuthorizationGrant> {
    let data = fs::read(path).with_context(|| format!("read grant {}", path.display()))?;
    let grant: AuthorizationGrant =
        serde_json::from_slice(&data).context("parse authorization grant JSON")?;
    let expected = digest(&serde_json::to_vec(&grant.body())?);
    ensure!(
        grant.grant_sha256 == expected,
        "authorization grant digest mismatch"
    );
    let canon_root = project_root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", project_root.display()))?;
    ensure!(
        Path::new(&grant.project_root) == canon_root.as_path(),
        "authorization grant does not match project root"
    );
    Ok(grant)
}

pub fn enforce_editable_boundary(
    project_root: &Path,
    rel_path: &str,
    explicit_editable: &[String],
) -> Result<()> {
    let rel = normalize_rel(rel_path);
    let protected = is_protected_path(&rel);
    let outside_explicit = if explicit_editable.is_empty() {
        false
    } else {
        !explicit_editable.iter().any(|e| {
            let norm = normalize_rel(e);
            rel == norm || rel.starts_with(&format!("{norm}/"))
        })
    };
    if !protected && !outside_explicit {
        return Ok(());
    }
    if let Some(grant_path) = std::env::var_os("LA_AUTH_GRANT")
        && let Ok(grant) = verify_grant(Path::new(&grant_path), project_root)
        && grant.permits_path(&rel)
    {
        return Ok(());
    }
    if protected {
        anyhow::bail!(
            "authorization required: '{rel}' is a protected verification path; set LA_AUTH_GRANT with an owner-issued grant to edit it"
        );
    }
    anyhow::bail!(
        "authorization required: '{rel}' is outside task editable boundaries; set LA_AUTH_GRANT with an owner-issued grant to edit it"
    );
}
