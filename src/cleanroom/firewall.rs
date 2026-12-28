use crate::behavior::{model::digest, release::elf};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use walkdir::WalkDir;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallState {
    pub schema_version: u8,
    pub app_name: String,
    pub original_path: String,
    pub original_sha256: String,
    pub observer: String,
    pub implementer: String,
    pub evaluator: String,
    pub forbidden_markers: Vec<String>,
    pub active_revision: Option<String>,
    pub active_transfer_digest: Option<String>,
    pub approved_reviewers: BTreeMap<String, String>,
    pub last_verdict_revision: Option<String>,
    pub last_verdict_passed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessBody {
    seq: u64,
    timestamp_ms: u64,
    actor: String,
    role: String,
    context: String,
    action: String,
    allowed: bool,
    detail: String,
    artifact_sha256: Option<String>,
    prev_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub role: String,
    pub context: String,
    pub action: String,
    pub allowed: bool,
    pub detail: String,
    pub artifact_sha256: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferManifest {
    pub schema_version: u8,
    pub revision: String,
    pub reviewer: String,
    pub note: String,
    pub files: BTreeMap<String, String>,
    pub transfer_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContaminationHit {
    pub file: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: u8,
    pub strategy: String,
    pub passed: bool,
    pub log_entries: usize,
    pub log_chain_ok: bool,
    pub roles_distinct: bool,
    pub active_revision: Option<String>,
    pub transfer_manifest_ok: bool,
    pub clean_contamination: Vec<ContaminationHit>,
    pub violations: Vec<String>,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
    pub elf_arch: Option<String>,
    pub elf_needed: Vec<String>,
    pub native_linux_verified: bool,
    pub windows_runtime_detected: bool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hash_entry(body: &AccessBody) -> Result<String> {
    let raw = serde_json::to_vec(body)?;
    Ok(digest(&raw))
}

pub fn load_state(root: &Path) -> Result<FirewallState> {
    let p = root.join("firewall.json");
    let data = fs::read(&p).with_context(|| format!("read {}", p.display()))?;
    serde_json::from_slice(&data).context("parse firewall.json")
}

pub fn save_state(root: &Path, state: &FirewallState) -> Result<()> {
    let p = root.join("firewall.json");
    fs::write(&p, serde_json::to_vec_pretty(state)?)?;
    Ok(())
}

pub fn load_log(root: &Path) -> Result<Vec<AccessEntry>> {
    let p = root.join("access.jsonl");
    if !p.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: AccessEntry = serde_json::from_str(line)
            .with_context(|| format!("parse access.jsonl line {}", idx + 1))?;
        out.push(entry);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn append_log(
    root: &Path,
    actor: &str,
    role: &str,
    context: &str,
    action: &str,
    allowed: bool,
    detail: &str,
    artifact_sha256: Option<String>,
) -> Result<AccessEntry> {
    let existing = load_log(root)?;
    let (seq, prev_hash) = match existing.last() {
        Some(last) => (last.seq + 1, last.entry_hash.clone()),
        None => (0, GENESIS_HASH.to_string()),
    };
    let body = AccessBody {
        seq,
        timestamp_ms: now_ms(),
        actor: actor.to_string(),
        role: role.to_string(),
        context: context.to_string(),
        action: action.to_string(),
        allowed,
        detail: detail.to_string(),
        artifact_sha256,
        prev_hash,
    };
    let entry_hash = hash_entry(&body)?;
    let entry = AccessEntry {
        seq: body.seq,
        timestamp_ms: body.timestamp_ms,
        actor: body.actor,
        role: body.role,
        context: body.context,
        action: body.action,
        allowed: body.allowed,
        detail: body.detail,
        artifact_sha256: body.artifact_sha256,
        prev_hash: body.prev_hash,
        entry_hash,
    };
    let line = serde_json::to_string(&entry)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("access.jsonl"))?;
    writeln!(file, "{line}")?;
    Ok(entry)
}

pub fn verify_log_chain(entries: &[AccessEntry]) -> Result<()> {
    ensure!(!entries.is_empty(), "access.jsonl is empty");
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, e) in entries.iter().enumerate() {
        ensure!(
            e.seq == idx as u64,
            "access.jsonl sequence mismatch at index {idx}: got {}",
            e.seq
        );
        ensure!(
            e.prev_hash == expected_prev,
            "access.jsonl chain break at seq {}: expected prev {}, got {}",
            e.seq,
            expected_prev,
            e.prev_hash
        );
        let body = AccessBody {
            seq: e.seq,
            timestamp_ms: e.timestamp_ms,
            actor: e.actor.clone(),
            role: e.role.clone(),
            context: e.context.clone(),
            action: e.action.clone(),
            allowed: e.allowed,
            detail: e.detail.clone(),
            artifact_sha256: e.artifact_sha256.clone(),
            prev_hash: e.prev_hash.clone(),
        };
        let recomputed = hash_entry(&body)?;
        ensure!(
            recomputed == e.entry_hash,
            "access.jsonl entry hash tampered at seq {}",
            e.seq
        );
        expected_prev = e.entry_hash.clone();
    }
    Ok(())
}

pub fn hash_path(path: &Path) -> Result<String> {
    let meta = path
        .symlink_metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink(),
        "symlink rejected: {}",
        path.display()
    );
    if meta.is_file() {
        let data = fs::read(path)?;
        return Ok(digest(&data));
    }
    ensure!(meta.is_dir(), "expected file or directory: {}", path.display());
    let mut manifest = BTreeMap::new();
    for entry in WalkDir::new(path).min_depth(1).follow_root_links(false) {
        let e = entry?;
        let em = e.path().symlink_metadata()?;
        ensure!(
            !em.file_type().is_symlink(),
            "symlink rejected inside {}",
            path.display()
        );
        if em.is_file() {
            let rel = e
                .path()
                .strip_prefix(path)?
                .to_string_lossy()
                .replace('\\', "/");
            manifest.insert(rel, digest(&fs::read(e.path())?));
        }
    }
    Ok(digest(&serde_json::to_vec(&manifest)?))
}

fn is_binary_container_magic(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"MZ") {
        return Some("PE executable magic (MZ)");
    }
    if data.starts_with(b"\x7fELF") {
        return Some("ELF executable magic");
    }
    if data.len() >= 4 {
        let m = &data[0..4];
        if m == [0xFE, 0xED, 0xFA, 0xCE]
            || m == [0xCE, 0xFA, 0xED, 0xFE]
            || m == [0xFE, 0xED, 0xFA, 0xCF]
            || m == [0xCF, 0xFA, 0xED, 0xFE]
            || m == [0xCA, 0xFE, 0xBA, 0xBE]
        {
            return Some("Mach-O executable magic");
        }
        if m == [0x50, 0x4B, 0x03, 0x04] {
            return Some("ZIP/JAR archive magic");
        }
        if m == [0x04, 0x00, 0x00, 0x00] && data.len() >= 16 && data.get(16) == Some(&b'{') {
            return Some("Electron ASAR archive header");
        }
    }
    None
}

pub fn scan_directory_contamination(
    dir: &Path,
    original_sha256: &str,
    forbidden_markers: &[String],
    allow_elf_rel_paths: &BTreeSet<String>,
) -> Result<Vec<ContaminationHit>> {
    let mut hits = Vec::new();
    if !dir.exists() {
        return Ok(hits);
    }
    let hex_disasm = Regex::new(r"(?m)^\s*[0-9a-fA-F]{6,}:\s+([0-9a-fA-F]{2}\s+){3,}")?;
    let markers_lower: Vec<(String, String)> = forbidden_markers
        .iter()
        .filter(|m| !m.trim().is_empty())
        .map(|m| (m.clone(), m.to_ascii_lowercase()))
        .collect();

    for entry in WalkDir::new(dir).min_depth(1).follow_root_links(false) {
        let e = entry?;
        let rel = e
            .path()
            .strip_prefix(dir)?
            .to_string_lossy()
            .replace('\\', "/");
        let meta = e.path().symlink_metadata()?;
        if meta.file_type().is_symlink() {
            hits.push(ContaminationHit {
                file: rel,
                kind: "symlink".to_string(),
                detail: "symbolic links are prohibited across the clean-room boundary".to_string(),
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let data = fs::read(e.path())?;
        let file_sha = digest(&data);
        if file_sha == original_sha256 {
            hits.push(ContaminationHit {
                file: rel,
                kind: "original_binary_match".to_string(),
                detail: "file SHA-256 matches the dirty original artifact".to_string(),
            });
            continue;
        }
        if let Some(magic) = is_binary_container_magic(&data)
            && !(magic == "ELF executable magic" && allow_elf_rel_paths.contains(&rel))
        {
            hits.push(ContaminationHit {
                file: rel.clone(),
                kind: "binary_magic".to_string(),
                detail: magic.to_string(),
            });
        }
        if let Ok(text) = std::str::from_utf8(&data) {
            let lower = text.to_ascii_lowercase();
            for (orig, ml) in &markers_lower {
                if lower.contains(ml) {
                    hits.push(ContaminationHit {
                        file: rel.clone(),
                        kind: "forbidden_marker".to_string(),
                        detail: format!("contains proprietary marker '{orig}'"),
                    });
                }
            }
            if lower.contains("disassembly of section")
                || lower.contains("objdump -d")
                || hex_disasm.is_match(text)
            {
                hits.push(ContaminationHit {
                    file: rel,
                    kind: "disassembly_dump".to_string(),
                    detail: "contains disassembly listing or raw opcode dump indicators".to_string(),
                });
            }
        }
    }
    Ok(hits)
}

pub fn transfer_digest_of(files: &BTreeMap<String, String>) -> Result<String> {
    Ok(digest(&serde_json::to_vec(files)?))
}

fn is_windows_runtime_dep(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("wine")
        || lower.contains("ntdll")
        || lower.contains("kernel32")
        || lower.contains("msvcrt")
        || lower.contains("advapi32")
        || lower.contains("user32")
        || lower.ends_with(".dll")
}

pub fn verify_clean_binary(bin: &Path) -> Result<(String, String, Vec<String>, bool)> {
    let data = fs::read(bin).with_context(|| format!("read binary {}", bin.display()))?;
    let sha = digest(&data);
    let parsed = elf::parse(&data)?;
    let has_win = parsed.needed.iter().any(|n| is_windows_runtime_dep(n));
    Ok((sha, parsed.arch, parsed.needed, has_win))
}

pub fn audit_workspace(root: &Path, binary: Option<&Path>) -> Result<AuditReport> {
    let state = load_state(root)?;
    let mut violations = Vec::new();

    let roles_distinct = state.observer != state.implementer
        && state.evaluator != state.observer
        && state.evaluator != state.implementer;
    if !roles_distinct {
        violations.push("observer, implementer and evaluator identities must all be distinct".to_string());
    }
    for (rev, reviewer) in &state.approved_reviewers {
        if reviewer == &state.observer || reviewer == &state.implementer {
            violations.push(format!(
                "gateway reviewer '{reviewer}' for revision '{rev}' is not independent of observer/implementer"
            ));
        }
    }

    let entries = load_log(root).unwrap_or_default();
    let log_chain_ok = match verify_log_chain(&entries) {
        Ok(()) => true,
        Err(e) => {
            violations.push(format!("access log integrity failed: {e}"));
            false
        }
    };

    let clean_dir = root.join("clean");
    let mut allowed_elfs = BTreeSet::new();
    if let Some(bin) = binary
        && let Ok(canon_clean) = clean_dir.canonicalize()
        && let Ok(canon_bin) = bin.canonicalize()
        && let Ok(rel) = canon_bin.strip_prefix(&canon_clean)
    {
        allowed_elfs.insert(rel.to_string_lossy().replace('\\', "/"));
    }
    let clean_contamination = scan_directory_contamination(
        &clean_dir,
        &state.original_sha256,
        &state.forbidden_markers,
        &allowed_elfs,
    )?;
    for hit in &clean_contamination {
        violations.push(format!(
            "clean workspace contamination in {} [{}]: {}",
            hit.file, hit.kind, hit.detail
        ));
    }

    let mut transfer_manifest_ok = true;
    if let Some(rev) = &state.active_revision {
        let tm_path = clean_dir.join("spec/transfer.json");
        if !tm_path.is_file() {
            transfer_manifest_ok = false;
            violations.push(format!(
                "active revision '{rev}' is missing clean/spec/transfer.json"
            ));
        } else {
            let tm: TransferManifest = serde_json::from_slice(&fs::read(&tm_path)?)
                .context("parse clean/spec/transfer.json")?;
            let recomputed = transfer_digest_of(&tm.files)?;
            if tm.revision != *rev
                || tm.transfer_digest != recomputed
                || state.active_transfer_digest.as_deref() != Some(tm.transfer_digest.as_str())
            {
                transfer_manifest_ok = false;
                violations.push("clean/spec/transfer.json digest or revision mismatch".to_string());
            }
            for (rel, expected_sha) in &tm.files {
                let fp = clean_dir.join("spec").join(rel);
                if !fp.is_file() {
                    transfer_manifest_ok = false;
                    violations.push(format!("transferred spec file missing: {rel}"));
                    continue;
                }
                let got_sha = digest(&fs::read(&fp)?);
                if got_sha != *expected_sha {
                    transfer_manifest_ok = false;
                    violations.push(format!("transferred spec file modified: {rel}"));
                }
            }
        }
    }

    let mut binary_path = None;
    let mut binary_sha256 = None;
    let mut elf_arch = None;
    let mut elf_needed = Vec::new();
    let mut native_linux_verified = false;
    let mut windows_runtime_detected = false;
    if let Some(bin) = binary {
        binary_path = Some(bin.to_string_lossy().into_owned());
        match verify_clean_binary(bin) {
            Ok((sha, arch, needed, has_win)) => {
                binary_sha256 = Some(sha);
                elf_arch = Some(arch);
                elf_needed = needed;
                windows_runtime_detected = has_win;
                native_linux_verified = !has_win;
                if has_win {
                    violations.push(format!(
                        "candidate binary depends on Windows/Wine libraries: {:?}",
                        elf_needed
                    ));
                }
            }
            Err(e) => {
                violations.push(format!("candidate ELF verification failed: {e}"));
            }
        }
    }

    let passed = violations.is_empty();
    Ok(AuditReport {
        schema_version: 1,
        strategy: "strategy-5-clean-room".to_string(),
        passed,
        log_entries: entries.len(),
        log_chain_ok,
        roles_distinct,
        active_revision: state.active_revision,
        transfer_manifest_ok,
        clean_contamination,
        violations,
        binary_path,
        binary_sha256,
        elf_arch,
        elf_needed,
        native_linux_verified,
        windows_runtime_detected,
    })
}

pub fn ensure_safe_rel(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && !name.contains("..")
            && !name.contains('\\')
            && !name.starts_with('/')
            && !name.contains(':'),
        "unsafe relative path '{name}'"
    );
    Ok(())
}

pub fn check_revision_name(rev: &str) -> Result<()> {
    ensure!(
        !rev.is_empty()
            && rev.len() <= 64
            && rev
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
        "invalid revision name '{rev}'"
    );
    Ok(())
}

pub fn reject_if_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = path.symlink_metadata()
        && meta.file_type().is_symlink()
    {
        bail!("symlink rejected: {}", path.display());
    }
    Ok(())
}
