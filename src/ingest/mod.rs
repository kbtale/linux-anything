pub mod archive;
mod cache;
mod causes;
mod delta;
pub mod bundles;
pub mod closure;
pub mod managed;
pub mod native;
pub mod plugins;
mod workflow;

use crate::{
    behavior::{model::digest, storage},
    bindings, languages, rules, syntax,
};
use anyhow::{Context, Result, bail, ensure};
use bundles::{BundleInfo, ExtractedFile, OpaqueItem};
use clap::Subcommand;
use managed::{ManagedInfo, UiTrace};
use native::{AppBundleInfo, MachOInfo, MsiInfo, PeInfo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Cursor, Read, Seek, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use walkdir::WalkDir;

pub(crate) const DEFAULT_MAX_FILES: usize = 16_384;
pub(crate) const DEFAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CFBF_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const MAX_STANDALONE_SCRIPT: u64 = 4 * 1024 * 1024;

#[derive(Subcommand)]
pub enum Action {
    #[command(
        about = "Analyze distributed bundles, managed assemblies and native binaries without executing them"
    )]
    Ingest {
        path: Option<PathBuf>,
        #[arg(long, value_name = "DIR")]
        unpack: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["unpack", "verify"], help = "Reuse managed inventory metadata in a trusted directory outside the input")]
        cache_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "verify", help = "Analyze dependencies from this exact managed path, repeatable")]
        entry: Vec<String>,
        #[arg(long, conflicts_with = "verify", help = "Compare this inventory with a previous JSON ingest report")]
        compare_ingest: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        verify: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_FILES)]
        max_files: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    #[command(
        name = "plugins-audit",
        about = "Classify packaged .NET plugins and extract the minimal host SDK ABI surface"
    )]
    PluginsAudit {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(
            long,
            value_name = "FILE",
            help = "Reference host SDK assembly (.dll) to compute minimal ABI coverage"
        )]
        sdk: Option<PathBuf>,
        #[arg(
            long,
            value_name = "CMD",
            help = "Run candidate plugin host command against each audited plugin ({plugin} placeholder or trailing arg)"
        )]
        verify_host: Option<String>,
        #[arg(
            long,
            default_value_t = 1,
            help = "Minimum number of audited plugins that must instantiate cleanly under --verify-host"
        )]
        min_loaded: usize,
        #[arg(
            long,
            value_name = "FILE",
            help = "Write SHA-256 plugin host verification receipt for migration gate enforcement"
        )]
        save_proof: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_MAX_FILES)]
        max_files: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    #[command(
        name = "dotnet-probe",
        about = "Probe .NET closure assemblies against a live CoreCLR host and save SHA-256 verification receipts"
    )]
    DotnetProbe {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(
            long,
            default_value = "tier1-2",
            value_parser = ["tier1", "tier1-2", "all"],
            help = "Assembly tiers to probe (tier1, tier1-2, all)"
        )]
        tiers: String,
        #[arg(
            long,
            value_name = "CMD",
            help = "Run candidate CoreCLR host command against each selected assembly ({assembly} placeholder or trailing arg)"
        )]
        verify_host: Option<String>,
        #[arg(
            long,
            default_value_t = 1,
            help = "Minimum number of selected assemblies that must load cleanly under --verify-host"
        )]
        min_loaded: usize,
        #[arg(
            long,
            value_name = "FILE",
            help = "Write SHA-256 CoreCLR verification receipt for migration gate enforcement"
        )]
        save_proof: Option<PathBuf>,
        #[arg(
            long,
            value_name = "DIR",
            help = "Scaffold a standalone CoreCLR AssemblyLoadContext probe host project in DIR"
        )]
        emit_host: Option<PathBuf>,
        #[arg(long, requires = "emit_host", help = "Target framework for the generated host, e.g. net10.0")]
        tfm: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_FILES)]
        max_files: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestFinding {
    pub artifact: String,
    pub source: String,
    pub line: usize,
    pub rule: String,
    pub api: String,
    pub capability: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncompatibleDep {
    pub artifact: String,
    pub name: String,
    pub kind: String,
    pub platform: String,
    pub reason: String,
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactReport {
    pub path: String,
    pub track: u8,
    pub kind: String,
    pub size: u64,
    pub sha256: String,
    pub entry_points: Vec<String>,
    pub bundle: Option<BundleInfo>,
    pub managed: Option<ManagedInfo>,
    pub pe: Option<PeInfo>,
    pub msi: Option<MsiInfo>,
    pub macho: Option<MachOInfo>,
    pub app_bundle: Option<AppBundleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceEntry {
    pub path: String,
    pub origin: String,
    pub kind: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceHashable {
    schema_version: u8,
    source_path: String,
    source_sha256: String,
    source_size: u64,
    entries: Vec<ProvenanceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub schema_version: u8,
    pub source_path: String,
    pub source_sha256: String,
    pub source_size: u64,
    pub entries: Vec<ProvenanceEntry>,
    pub provenance_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<Value>,
    pub workflows: Vec<workflow::Workflow>,
    pub root_causes: Vec<causes::Cause>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<cache::CacheStats>,
    pub schema_version: u8,
    pub input: String,
    pub strategy: String,
    pub entry_points: Vec<String>,
    pub artifacts: Vec<ArtifactReport>,
    pub findings: Vec<IngestFinding>,
    pub incompatible_dependencies: Vec<IncompatibleDep>,
    pub ui_traces: Vec<UiTrace>,
    pub opaque: Vec<OpaqueItem>,
    pub warnings: Vec<String>,
    pub provenance: Option<Provenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dotnet_closure: Option<closure::DotnetClosureReport>,
}

fn is_windows_system_dll(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = lower.trim_end_matches(".dll");
    matches!(
        stem,
        "kernel32"
            | "user32"
            | "advapi32"
            | "gdi32"
            | "shell32"
            | "ole32"
            | "oleaut32"
            | "ws2_32"
            | "winhttp"
            | "wininet"
            | "winmm"
            | "comdlg32"
            | "comctl32"
            | "shlwapi"
            | "ntdll"
            | "crypt32"
            | "secur32"
            | "setupapi"
            | "hid"
            | "winusb"
            | "d3d9"
            | "d3d10"
            | "d3d11"
            | "d3d12"
            | "dxgi"
            | "mfplat"
            | "mfreadwrite"
            | "xinput1_3"
            | "xinput1_4"
            | "version"
            | "imm32"
            | "dwmapi"
            | "ucrtbase"
            | "msvcrt"
    ) || stem.starts_with("api-ms-win-")
        || stem.starts_with("vcruntime")
        || stem.starts_with("msvcp")
}

fn rule_for_dll(dll: &str) -> Option<&'static rules::Rule> {
    let lower = dll.to_ascii_lowercase();
    let stem = lower.trim_end_matches(".dll");
    match stem {
        "advapi32" => rules::lookup("advapi32.dll"),
        "user32" => rules::lookup("user32.dll"),
        "kernel32" => rules::lookup("kernel32.dll"),
        "ws2_32" => rules::lookup("WSAStartup"),
        "winmm" => rules::lookup("waveOutOpen"),
        "mfplat" | "mfreadwrite" => rules::lookup("MFStartup"),
        "d3d11" => rules::lookup("d3d11.dll"),
        "dxgi" => rules::lookup("dxgi.dll"),
        _ if stem.starts_with("d3dcompiler_") => rules::lookup("d3dcompiler_47.dll"),
        _ if managed::is_versioned_lib(stem, "rlm") => rules::lookup("rlm.dll"),
        _ if managed::is_versioned_lib(stem, "lmgr") => rules::lookup("lmgr.dll"),
        _ if stem.starts_with("hasp_windows") => rules::lookup("hasp_windows_x64.dll"),
        _ => rules::lookup(dll),
    }
}

fn mac_framework_rule(dylib: &str) -> Option<(&'static str, &'static str)> {
    let checks = [
        ("AppKit", "mac.window"),
        ("Cocoa", "mac.window"),
        ("SwiftUI", "mac.window"),
        ("CoreAudio", "mac.media"),
        ("AVFoundation", "mac.media"),
        ("CoreMIDI", "mac.midi"),
        ("Security", "mac.keychain"),
        ("IOKit", "mac.power"),
    ];
    for (fw, rule_id) in checks {
        if dylib.contains(&format!("/{fw}.framework/"))
            || dylib.contains(&format!("{fw}.framework"))
        {
            return Some((fw, rule_id));
        }
    }
    None
}

fn scan_script_bytes(
    artifact: &str,
    rel_path: &str,
    bytes: &[u8],
    findings: &mut Vec<IngestFinding>,
    warnings: &mut Vec<String>,
) {
    let Some(spec) = languages::lookup(rel_path) else {
        return;
    };
    if spec.analysis == "inventory" || bytes.len() > 4 * 1024 * 1024 {
        return;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut index = syntax::Index::default();
    let platform = "windows";
    match spec.analysis {
        "bindings" => bindings::targeted(&mut index, rel_path, spec.name, text),
        "syntax" => {
            let key = if rel_path.to_ascii_lowercase().ends_with(".tsx") {
                "TSX"
            } else {
                spec.name
            };
            if let Ok(mut parser) = syntax::parser(key)
                && let Err(e) = index.add(&mut parser, rel_path, text, platform, warnings)
            {
                warnings.push(format!("{artifact}!{rel_path}: {e}"));
                return;
            }
        }
        _ => return,
    }
    for r in index.references {
        if let Some(rule) = rules::lookup(&r.name)
            && rule.platform != "linux"
        {
            findings.push(IngestFinding {
                artifact: artifact.to_string(),
                source: rel_path.to_string(),
                line: r.site.line,
                rule: rule.id.to_string(),
                api: r.name,
                capability: rule.capability.to_string(),
                recommendation: r.advice.unwrap_or(rule.recommendation).to_string(),
            });
        }
    }
}

fn record_pe_findings(
    artifact: &str,
    pe: &PeInfo,
    findings: &mut Vec<IngestFinding>,
    incompat: &mut Vec<IncompatibleDep>,
    opaque: &mut Vec<OpaqueItem>,
    raw: &[u8],
    is_native_only: bool,
) {
    for imp in &pe.imports {
        let win_dll =
            is_windows_system_dll(&imp.dll) || imp.dll.to_ascii_lowercase().ends_with(".dll");
        if win_dll {
            let matched = imp
                .functions
                .iter()
                .find_map(|f| rules::lookup(f))
                .or_else(|| rule_for_dll(&imp.dll));
            incompat.push(IncompatibleDep {
                artifact: artifact.to_string(),
                name: imp.dll.clone(),
                kind: if imp.delay_loaded {
                    "pe-delay-import"
                } else {
                    "pe-import"
                }
                .into(),
                platform: "windows".into(),
                reason: format!("PE {} imports Windows library {}", pe.arch, imp.dll),
                rule: matched.map(|r| r.id.to_string()),
            });
        }
        for func in &imp.functions {
            if let Some(rule) = rules::lookup(func)
                && rule.platform != "linux"
            {
                findings.push(IngestFinding {
                    artifact: artifact.to_string(),
                    source: imp.dll.clone(),
                    line: 0,
                    rule: rule.id.to_string(),
                    api: func.clone(),
                    capability: rule.capability.to_string(),
                    recommendation: rule.recommendation.to_string(),
                });
            }
        }
    }
    if is_native_only
        && let Some(text_sec) = pe.sections.iter().find(|s| s.name == ".text")
        && text_sec.raw_size > 0
    {
        let start = text_sec.raw_offset as usize;
        let end = start.saturating_add(text_sec.raw_size as usize);
        let sha = raw.get(start..end).map(digest);
        opaque.push(OpaqueItem {
            path: format!("{artifact}#.text"),
            kind: "native-machine-code".into(),
            reason: format!(
                "stripped or compiled {} machine code section (.text)",
                pe.arch
            ),
            size: u64::from(text_sec.raw_size),
            sha256: sha,
        });
    }
}

fn record_macho_findings(
    artifact: &str,
    macho: &MachOInfo,
    findings: &mut Vec<IngestFinding>,
    incompat: &mut Vec<IncompatibleDep>,
) {
    let mut seen_dylibs = BTreeSet::new();
    for slice in &macho.slices {
        for dylib in &slice.dylibs {
            if !seen_dylibs.insert(dylib.clone()) {
                continue;
            }
            let fw_rule = mac_framework_rule(dylib);
            incompat.push(IncompatibleDep {
                artifact: artifact.to_string(),
                name: dylib.clone(),
                kind: "macho-dylib".into(),
                platform: "macos".into(),
                reason: format!("Mach-O {} slice links Apple library {dylib}", slice.arch),
                rule: fw_rule.map(|(_, r)| r.to_string()),
            });
            if let Some((api, rule_id)) = fw_rule
                && let Some(rule) = rules::RULES.iter().find(|r| r.id == rule_id)
            {
                findings.push(IngestFinding {
                    artifact: artifact.to_string(),
                    source: dylib.clone(),
                    line: 0,
                    rule: rule.id.to_string(),
                    api: api.to_string(),
                    capability: rule.capability.to_string(),
                    recommendation: rule.recommendation.to_string(),
                });
            }
        }
    }
}

fn sniff_file_head(path: &Path) -> Result<([u8; 8], usize, u64)> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut head = [0u8; 8];
    let mut got = 0usize;
    while got < head.len() {
        let n = f.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok((head, got, meta.len()))
}

fn hash_file(path: &Path) -> Result<(String, u64)> {
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    native::stream_sha256(&mut BufReader::new(f))
}

#[allow(clippy::too_many_arguments)]
fn record_managed_findings(
    display_rel: &str,
    data: &[u8],
    pe: &PeInfo,
    ext: &str,
    findings: &mut Vec<IngestFinding>,
    incompat: &mut Vec<IncompatibleDep>,
    ui_traces: &mut Vec<UiTrace>,
    opaque: &mut Vec<OpaqueItem>,
    pending_writes: &mut Staging,
    managed_snapshots: &mut Vec<closure::ManagedSnapshot>,
) -> Result<ManagedInfo> {
    let mut mgd = match &mut pending_writes.cache {
        Some(cache) => cache.analyze(data, pe, ext)?,
        None => managed::parse_managed(data, pe, ext)?,
    };
    let mut seen_ref_findings = BTreeSet::new();
    for r in &mgd.references {
        if let Some((rule_id, api)) = closure::classify_managed_reference(&r.name)
            && seen_ref_findings.insert((rule_id, api))
            && let Some(rule) = rules::RULES.iter().find(|ru| ru.id == rule_id)
        {
            findings.push(IngestFinding {
                artifact: display_rel.to_string(),
                source: mgd.assembly_name.clone(),
                line: 0,
                rule: rule.id.to_string(),
                api: r.name.clone(),
                capability: rule.capability.to_string(),
                recommendation: rule.recommendation.to_string(),
            });
        }
    }
    for imp in &mgd.native_imports {
        if closure::import_platform(&imp.library) != "windows" {
            continue;
        }
        incompat.push(IncompatibleDep {
            artifact: display_rel.to_string(),
            name: format!("{}!{}", imp.library, imp.entry_point),
            kind: "pinvoke".into(),
            platform: "windows".into(),
            reason: format!(
                "managed method {}.{} P/Invokes {}!{}",
                imp.owner_type, imp.method, imp.library, imp.entry_point
            ),
            rule: imp.rule.clone(),
        });
        if let Some(ref rid) = imp.rule
            && let Some(rule) = rules::RULES.iter().find(|r| r.id == rid.as_str())
        {
            findings.push(IngestFinding {
                artifact: display_rel.to_string(),
                source: imp.owner_type.clone(),
                line: 0,
                rule: rule.id.to_string(),
                api: imp.entry_point.clone(),
                capability: rule.capability.to_string(),
                recommendation: rule.recommendation.to_string(),
            });
        }
    }
    for api in &mgd.os_api_calls {
        let rule_id = if api.starts_with("Microsoft.Win32.Registry") {
            Some("win.registry")
        } else if api.contains("MessageBox") {
            Some("win.window")
        } else {
            let owner = api.rsplit_once('.').map_or(api.as_str(), |(o, _)| o);
            rules::lookup(api)
                .or_else(|| rules::lookup(owner))
                .map(|r| r.id)
                .or_else(|| closure::classify_managed_reference(owner).map(|(r, _)| r))
        };
        if let Some(rid) = rule_id
            && let Some(rule) = rules::RULES.iter().find(|r| r.id == rid)
        {
            findings.push(IngestFinding {
                artifact: display_rel.to_string(),
                source: mgd.assembly_name.clone(),
                line: 0,
                rule: rule.id.to_string(),
                api: api.clone(),
                capability: rule.capability.to_string(),
                recommendation: rule.recommendation.to_string(),
            });
        }
    }
    for msg in &mgd.opaque_baml {
        opaque.push(OpaqueItem {
            path: display_rel.to_string(),
            kind: "baml-unknown-record".into(),
            reason: msg.clone(),
            size: 0,
            sha256: None,
        });
    }
    let owner = digest(display_rel.as_bytes());
    for (index, res) in mgd.resources.iter_mut().enumerate() {
        if let Some(ref raw_res) = res.data {
            let clean_name = archive::safe_rel_path(&res.name.replace('!', "/"))
                .unwrap_or_else(|_| "resource.bin".into());
            pending_writes.push(PendingWrite {
                rel: format!("resources/{owner}/{index}/{clean_name}"),
                origin: format!("{display_rel}!{}", res.name),
                kind: res.kind.clone(),
                data: raw_res.clone(),
            });
            res.data = None;
        }
    }
    ui_traces.extend(mgd.ui_traces.clone());
    managed_snapshots.push(closure::ManagedSnapshot {
        path: display_rel.to_string(),
        info: mgd.clone(),
    });
    Ok(mgd)
}

#[allow(clippy::too_many_arguments)]
fn inspect_msi<R: Read + Seek>(
    display_rel: &str,
    reader: &mut R,
    max_files: usize,
    max_bytes: u64,
    unpacking: bool,
    findings: &mut Vec<IngestFinding>,
    incompat: &mut Vec<IncompatibleDep>,
    ui_traces: &mut Vec<UiTrace>,
    opaque: &mut Vec<OpaqueItem>,
    warnings: &mut Vec<String>,
    pending_writes: &mut Staging,
    managed_snapshots: &mut Vec<closure::ManagedSnapshot>,
) -> Result<MsiInfo> {
    let outcome = native::parse_msi_reader(reader, max_files, max_bytes, unpacking, &mut |ef| {
        let origin = format!("{display_rel}!{}!{}", ef.cab_name, ef.cab_entry);
        let lower = ef.path.to_ascii_lowercase();
        let ext = Path::new(&lower)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        scan_script_bytes(display_rel, &ef.path, &ef.data, findings, warnings);
        let mut kind = "asset";
        if ef.data.starts_with(b"MZ")
            && let Ok(pe) = native::parse_pe(&ef.data)
        {
            if pe.clr_header.is_some() {
                kind = "dotnet-assembly";
                if let Err(e) = record_managed_findings(
                    &origin,
                    &ef.data,
                    &pe,
                    ext,
                    findings,
                    incompat,
                    ui_traces,
                    opaque,
                    pending_writes,
                    managed_snapshots,
                ) {
                    warnings.push(format!("{origin}: managed analysis failed: {e}"));
                }
            } else {
                kind = if pe.is_dll { "pe-dll" } else { "pe-exe" };
                record_pe_findings(&origin, &pe, findings, incompat, opaque, &ef.data, true);
            }
        }
        pending_writes.push(PendingWrite {
            rel: format!("extracted/{}", ef.path),
            origin,
            kind: kind.to_string(),
            data: ef.data,
        });
        Ok(())
    })?;
    for mut item in outcome.opaque {
        item.path = format!("{display_rel}!{}", item.path);
        opaque.push(item);
    }
    Ok(outcome.info)
}

struct Staging {
    cache: Option<cache::Cache>,
    spool: Option<File>,
    entries: Vec<ProvenanceEntry>,
    max_files: usize,
    remaining: u64,
    failure: Option<anyhow::Error>,
}

impl Staging {
    fn new(enabled: bool, max_files: usize, remaining: u64) -> Result<Self> {
        Ok(Self {
            cache: None,
            spool: enabled.then(tempfile::tempfile).transpose()?,
            entries: Vec::new(),
            max_files,
            remaining,
            failure: None,
        })
    }

    fn push(&mut self, item: PendingWrite) {
        if self.failure.is_none() {
            self.failure = self.stage(item).err();
        }
    }

    fn stage(&mut self, item: PendingWrite) -> Result<()> {
        let Some(file) = &mut self.spool else { return Ok(()) };
        ensure!(self.entries.len() < self.max_files, "extracted file count exceeds limit");
        let size = item.data.len() as u64;
        self.remaining = self.remaining.checked_sub(size).context("extracted bytes exceed limit")?;
        let path = archive::safe_rel_path(&item.rel)?;
        file.write_all(&item.data)?;
        self.entries.push(ProvenanceEntry {
            path, origin: item.origin, kind: item.kind, size, sha256: digest(&item.data),
        });
        Ok(())
    }
}

struct PendingWrite {
    rel: String,
    origin: String,
    kind: String,
    data: Vec<u8>,
}

struct IngestCtx {
    max_files: usize,
    max_bytes: u64,
    unpacking: bool,
    findings: Vec<IngestFinding>,
    incompat: Vec<IncompatibleDep>,
    ui_traces: Vec<UiTrace>,
    opaque: Vec<OpaqueItem>,
    warnings: Vec<String>,
    pending: Staging,
    managed_snapshots: Vec<closure::ManagedSnapshot>,
}

fn ingest_single_file(
    file_path: &Path,
    display_rel: &str,
    ctx: &mut IngestCtx,
) -> Result<Option<ArtifactReport>> {
    let max_files = ctx.max_files;
    let max_bytes = ctx.max_bytes;
    let unpacking = ctx.unpacking;
    let findings = &mut ctx.findings;
    let incompat = &mut ctx.incompat;
    let ui_traces = &mut ctx.ui_traces;
    let opaque = &mut ctx.opaque;
    let warnings = &mut ctx.warnings;
    let pending_writes = &mut ctx.pending;
    let managed_snapshots = &mut ctx.managed_snapshots;
    let (head_buf, head_len, size) = sniff_file_head(file_path)?;
    let head = &head_buf[..head_len];
    let lower = display_rel.to_ascii_lowercase();
    let ext = Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    if ext == "asar" {
        let (sha256, _) = hash_file(file_path)?;
        let mut bundle = bundles::parse_asar_file(file_path, max_files, max_bytes)?;
        for ef in &bundle.extracted {
            scan_script_bytes(display_rel, &ef.path, &ef.data, findings, warnings);
            if ef.kind == "native-extension" {
                let mut pe_reason = format!("native extension {} inside ASAR bundle", ef.path);
                let mut dep_rule = None;
                if ef.data.starts_with(b"MZ")
                    && let Ok(pe) = native::parse_pe(&ef.data)
                {
                    pe_reason = format!(
                        "Windows PE {} native addon {} inside ASAR bundle",
                        pe.arch, ef.path
                    );
                    dep_rule = pe
                        .imports
                        .iter()
                        .find_map(|i| {
                            i.functions
                                .iter()
                                .find_map(|f| rules::lookup(f))
                                .or_else(|| rule_for_dll(&i.dll))
                        })
                        .map(|r| r.id.to_string());
                    record_pe_findings(
                        &format!("{display_rel}!{}", ef.path),
                        &pe,
                        findings,
                        incompat,
                        opaque,
                        &ef.data,
                        true,
                    );
                }
                incompat.push(IncompatibleDep {
                    artifact: display_rel.to_string(),
                    name: ef.path.clone(),
                    kind: "native-extension".into(),
                    platform: if ef.data.starts_with(b"MZ")
                        || ef.path.to_ascii_lowercase().ends_with(".dll")
                    {
                        "windows"
                    } else if native::is_macho(&ef.data)
                        || ef.path.to_ascii_lowercase().ends_with(".dylib")
                    {
                        "macos"
                    } else {
                        "unknown"
                    }
                    .into(),
                    reason: pe_reason,
                    rule: dep_rule,
                });
            }
            pending_writes.push(PendingWrite {
                rel: format!("extracted/{}", ef.path),
                origin: format!("{display_rel}!{}", ef.path),
                kind: ef.kind.to_string(),
                data: ef.data.clone(),
            });
        }
        opaque.extend(bundle.opaque.clone());
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "electron-asar".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    if ext == "jar" {
        let (sha256, _) = hash_file(file_path)?;
        let entries = archive::parse_zip_file(file_path, max_files, max_bytes, false)?;
        let mut bundle = bundles::parse_jar_entries(entries)?;
        for r in &bundle.java_native_refs {
            let rule_id = if r.contains("win32") {
                Some("win.dll".to_string())
            } else {
                None
            };
            incompat.push(IncompatibleDep {
                artifact: display_rel.to_string(),
                name: r.clone(),
                kind: "java-native-binding".into(),
                platform: if r.contains("win32") {
                    "windows"
                } else {
                    "cross-platform"
                }
                .into(),
                reason: "Java bytecode references JNI/JNA native boundary".into(),
                rule: rule_id,
            });
        }
        for ef in &bundle.extracted {
            if ef.kind == "native-extension" {
                incompat.push(IncompatibleDep {
                    artifact: display_rel.to_string(),
                    name: ef.path.clone(),
                    kind: "jar-native-library".into(),
                    platform: if ef.data.starts_with(b"MZ")
                        || ef.path.to_ascii_lowercase().ends_with(".dll")
                    {
                        "windows"
                    } else if native::is_macho(&ef.data) {
                        "macos"
                    } else {
                        "unknown"
                    }
                    .into(),
                    reason: format!("bundled native library {} inside JAR", ef.path),
                    rule: Some("win.dll".into()),
                });
            }
            pending_writes.push(PendingWrite {
                rel: format!("extracted/{}", ef.path),
                origin: format!("{display_rel}!{}", ef.path),
                kind: ef.kind.to_string(),
                data: ef.data.clone(),
            });
        }
        opaque.extend(bundle.opaque.clone());
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "jar".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    if ext == "nw" || lower.ends_with("package.nw") {
        let (sha256, _) = hash_file(file_path)?;
        let entries = archive::parse_zip_file(file_path, max_files, max_bytes, false)?;
        let mut bundle = bundles::parse_nw_zip_entries(entries, "nwjs", max_bytes)?;
        process_bundle_extracted(
            display_rel,
            &bundle.extracted,
            false,
            max_files,
            max_bytes,
            unpacking,
            findings,
            incompat,
            ui_traces,
            opaque,
            warnings,
            pending_writes,
            managed_snapshots,
        );
        opaque.extend(bundle.opaque.clone());
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "nwjs".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    if ext == "pyz" {
        let (sha256, _) = hash_file(file_path)?;
        let entries = archive::parse_zip_file(file_path, max_files, max_bytes, false)?;
        let mut bundle = bundles::parse_pyz_zipapp_entries(entries)?;
        process_bundle_extracted(
            display_rel,
            &bundle.extracted,
            false,
            max_files,
            max_bytes,
            unpacking,
            findings,
            incompat,
            ui_traces,
            opaque,
            warnings,
            pending_writes,
            managed_snapshots,
        );
        opaque.extend(bundle.opaque.clone());
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "python-zipapp".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    if ext == "msi" || head.starts_with(&CFBF_MAGIC) {
        let (sha256, _) = hash_file(file_path)?;
        let mut msi_reader = BufReader::new(
            File::open(file_path).with_context(|| format!("open {}", file_path.display()))?,
        );
        let msi = inspect_msi(
            display_rel,
            &mut msi_reader, max_files, max_bytes, unpacking,
            findings,
            incompat,
            ui_traces,
            opaque,
            warnings,
            pending_writes,
            managed_snapshots,
        )?;
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 4,
            kind: "msi".into(),
            size,
            sha256,
            entry_points: Vec::new(),
            bundle: None,
            managed: None,
            pe: None,
            msi: Some(msi),
            macho: None,
            app_bundle: None,
        }));
    }

    if head.starts_with(b"MZ") {
        let data = fs::read(file_path).with_context(|| format!("read {}", file_path.display()))?;
        let sha256 = digest(&data);
        let pe = native::parse_pe(&data)?;
        if pe.clr_header.is_some() {
            let mgd = record_managed_findings(
                display_rel,
                &data,
                &pe,
                ext,
                findings,
                incompat,
                ui_traces,
                opaque,
                pending_writes,
                managed_snapshots,
            )?;
            let entry_points = mgd.entry_point.iter().cloned().collect();
            let kind = if mgd.is_winrt {
                "winrt-metadata"
            } else {
                "dotnet-assembly"
            };
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 3,
                kind: kind.into(),
                size,
                sha256,
                entry_points,
                bundle: None,
                managed: Some(mgd),
                pe: Some(pe),
                msi: None,
                macho: None,
                app_bundle: None,
            }));
        }

        let mut container_opaque = Vec::new();
        let attached = native::burn::attached_msi(
            &data, &pe, max_files, max_bytes, unpacking, &mut container_opaque,
        )?;
        for mut item in container_opaque {
            item.path = format!("{display_rel}!{}", item.path);
            opaque.push(item);
        }
        if let Some(payload) = attached {
            record_pe_findings(display_rel, &pe, findings, incompat, opaque, &data, true);
            drop(data);
            let origin = format!("{display_rel}!{}", payload.origin);
            let msi = inspect_msi(
                &origin,
                &mut std::io::Cursor::new(&payload.data),
                payload.remaining_files,
                payload.remaining_bytes,
                unpacking,
                findings,
                incompat,
                ui_traces,
                opaque,
                warnings,
                pending_writes,
                managed_snapshots,
            )?;
            pending_writes.push(PendingWrite {
                rel: "containers/installer.msi".into(),
                origin,
                kind: "msi".into(),
                data: payload.data,
            });
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 4,
                kind: "wix-burn".into(),
                size,
                sha256,
                entry_points: Vec::new(),
                bundle: None,
                managed: None,
                pe: Some(pe),
                msi: Some(msi),
                macho: None,
                app_bundle: None,
            }));
        }

        if let Some(sea_res) = bundles::parse_node_sea(&data, Some(&pe), None, max_files, max_bytes)
        {
            let mut bundle = sea_res?;
            process_bundle_extracted(
                display_rel,
                &bundle.extracted,
                false,
                max_files,
                max_bytes,
                unpacking,
                findings,
                incompat,
                ui_traces,
                opaque,
                warnings,
                pending_writes,
                managed_snapshots,
            );
            opaque.extend(bundle.opaque.clone());
            let entry_points = bundle.entry_points.clone();
            bundle.extracted = Vec::new();
            record_pe_findings(display_rel, &pe, findings, incompat, opaque, &data, false);
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 2,
                kind: "node-sea".into(),
                size,
                sha256,
                entry_points,
                bundle: Some(bundle),
                managed: None,
                pe: Some(pe),
                msi: None,
                macho: None,
                app_bundle: None,
            }));
        }

        if bundles::has_pyinstaller(&data) {
            let mut bundle = bundles::parse_pyinstaller(&data, max_files, max_bytes)?;
            process_bundle_extracted(
                display_rel,
                &bundle.extracted,
                false,
                max_files,
                max_bytes,
                unpacking,
                findings,
                incompat,
                ui_traces,
                opaque,
                warnings,
                pending_writes,
                managed_snapshots,
            );
            opaque.extend(bundle.opaque.clone());
            let entry_points = bundle.entry_points.clone();
            bundle.extracted = Vec::new();
            record_pe_findings(display_rel, &pe, findings, incompat, opaque, &data, false);
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 2,
                kind: "pyinstaller".into(),
                size,
                sha256,
                entry_points,
                bundle: Some(bundle),
                managed: None,
                pe: Some(pe),
                msi: None,
                macho: None,
                app_bundle: None,
            }));
        }

        if let Some(_overlay) = archive::find_zip_overlay(&data) {
            let mut bundle = bundles::parse_nw_zip(&data, "nwjs-exe", max_files, max_bytes)?;
            process_bundle_extracted(
                display_rel,
                &bundle.extracted,
                false,
                max_files,
                max_bytes,
                unpacking,
                findings,
                incompat,
                ui_traces,
                opaque,
                warnings,
                pending_writes,
                managed_snapshots,
            );
            opaque.extend(bundle.opaque.clone());
            let entry_points = bundle.entry_points.clone();
            bundle.extracted = Vec::new();
            record_pe_findings(display_rel, &pe, findings, incompat, opaque, &data, false);
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 2,
                kind: "nwjs-exe".into(),
                size,
                sha256,
                entry_points,
                bundle: Some(bundle),
                managed: None,
                pe: Some(pe),
                msi: None,
                macho: None,
                app_bundle: None,
            }));
        }

        record_pe_findings(display_rel, &pe, findings, incompat, opaque, &data, true);
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 4,
            kind: if pe.is_dll { "pe-dll" } else { "pe-exe" }.into(),
            size,
            sha256,
            entry_points: Vec::new(),
            bundle: None,
            managed: None,
            pe: Some(pe),
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    let might_be_macho = head.len() >= 4
        && (matches!(
            &head[..4],
            b"\xCE\xFA\xED\xFE" | b"\xFE\xED\xFA\xCE" | b"\xCF\xFA\xED\xFE" | b"\xFE\xED\xFA\xCF"
        ) || (head.len() >= 8
            && matches!(&head[..4], b"\xCA\xFE\xBA\xBE" | b"\xCA\xFE\xBA\xBF")
            && (1..=32).contains(&u32::from_be_bytes([head[4], head[5], head[6], head[7]]))));
    if might_be_macho {
        let data = fs::read(file_path).with_context(|| format!("read {}", file_path.display()))?;
        if native::is_macho(&data) {
            let sha256 = digest(&data);
            let macho = native::parse_macho(&data)?;
            if let Some(sea_res) =
                bundles::parse_node_sea(&data, None, Some(&macho), max_files, max_bytes)
            {
                let mut bundle = sea_res?;
                process_bundle_extracted(
                    display_rel,
                    &bundle.extracted,
                    false,
                    max_files,
                    max_bytes,
                    unpacking,
                    findings,
                    incompat,
                    ui_traces,
                    opaque,
                    warnings,
                    pending_writes,
                    managed_snapshots,
                );
                opaque.extend(bundle.opaque.clone());
                let entry_points = bundle.entry_points.clone();
                bundle.extracted = Vec::new();
                record_macho_findings(display_rel, &macho, findings, incompat);
                return Ok(Some(ArtifactReport {
                    path: display_rel.to_string(),
                    track: 2,
                    kind: "node-sea".into(),
                    size,
                    sha256,
                    entry_points,
                    bundle: Some(bundle),
                    managed: None,
                    pe: None,
                    msi: None,
                    macho: Some(macho),
                    app_bundle: None,
                }));
            }
            record_macho_findings(display_rel, &macho, findings, incompat);
            return Ok(Some(ArtifactReport {
                path: display_rel.to_string(),
                track: 4,
                kind: "macho".into(),
                size,
                sha256,
                entry_points: Vec::new(),
                bundle: None,
                managed: None,
                pe: None,
                msi: None,
                macho: Some(macho),
                app_bundle: None,
            }));
        }
    }

    if matches!(
        ext,
        "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "sh" | "py" | "js" | "mjs" | "cjs"
    ) {
        if size > MAX_STANDALONE_SCRIPT {
            warnings.push(format!(
                "{display_rel}: skipped script scan ({size} bytes exceeds {MAX_STANDALONE_SCRIPT} byte script cap)"
            ));
            return Ok(None);
        }
        let data = fs::read(file_path).with_context(|| format!("read {}", file_path.display()))?;
        let sha256 = digest(&data);
        let mut bundle = bundles::parse_script(display_rel, &data);
        scan_script_bytes(display_rel, display_rel, &data, findings, warnings);
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "packaged-script".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    if ext == "zip" {
        let (sha256, _) = hash_file(file_path)?;
        let entries = archive::parse_zip_file(file_path, max_files, max_bytes, !unpacking)?;
        let mut bundle = bundles::parse_nw_zip_entries(entries, "zip-bundle", max_bytes)?;
        process_bundle_extracted(
            display_rel,
            &bundle.extracted,
            true,
            max_files,
            max_bytes,
            unpacking,
            findings,
            incompat,
            ui_traces,
            opaque,
            warnings,
            pending_writes,
            managed_snapshots,
        );
        opaque.extend(bundle.opaque.clone());
        let entry_points = bundle.entry_points.clone();
        bundle.extracted = Vec::new();
        return Ok(Some(ArtifactReport {
            path: display_rel.to_string(),
            track: 2,
            kind: "zip-bundle".into(),
            size,
            sha256,
            entry_points,
            bundle: Some(bundle),
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: None,
        }));
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn process_bundle_extracted(
    artifact: &str,
    extracted: &[ExtractedFile],
    allow_nested_msi: bool,
    max_files: usize,
    max_bytes: u64,
    unpacking: bool,
    findings: &mut Vec<IngestFinding>,
    incompat: &mut Vec<IncompatibleDep>,
    ui_traces: &mut Vec<UiTrace>,
    opaque: &mut Vec<OpaqueItem>,
    warnings: &mut Vec<String>,
    pending_writes: &mut Staging,
    managed_snapshots: &mut Vec<closure::ManagedSnapshot>,
) {
    for ef in extracted {
        let lower = ef.path.to_ascii_lowercase();
        let ext = Path::new(&lower)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if allow_nested_msi && (ext == "msi" || ef.data.starts_with(&CFBF_MAGIC)) {
            let nested_origin = format!("{artifact}!{}", ef.path);
            let mut cur = Cursor::new(ef.data.as_slice());
            if let Err(e) = inspect_msi(
                &nested_origin, &mut cur, max_files, max_bytes, unpacking, findings, incompat,
                ui_traces, opaque, warnings, pending_writes, managed_snapshots,
            ) {
                if unpacking {
                    pending_writes.failure = Some(e.context("nested MSI extraction failed"));
                } else {
                    warnings.push(format!("{nested_origin}: nested MSI parse failed: {e}"));
                }
            }
            pending_writes.push(PendingWrite {
                rel: format!("extracted/{}", ef.path),
                origin: nested_origin,
                kind: "msi".to_string(),
                data: ef.data.clone(),
            });
            continue;
        }
        scan_script_bytes(artifact, &ef.path, &ef.data, findings, warnings);
        if ef.kind == "native-extension" {
            let mut platform = "unknown";
            let mut rule = None;
            let mut reason = format!("native extension {} inside {artifact}", ef.path);
            let nested_origin = format!("{artifact}!{}", ef.path);
            if ef.data.starts_with(b"MZ")
                && let Ok(pe) = native::parse_pe(&ef.data)
            {
                platform = "windows";
                rule = pe
                    .imports
                    .iter()
                    .find_map(|i| rule_for_dll(&i.dll))
                    .map(|r| r.id.to_string());
                if pe.clr_header.is_some() {
                    reason = format!(".NET assembly {} inside {artifact}", ef.path);
                    if let Err(e) = record_managed_findings(
                        &nested_origin,
                        &ef.data,
                        &pe,
                        ext,
                        findings,
                        incompat,
                        ui_traces,
                        opaque,
                        pending_writes,
                        managed_snapshots,
                    ) {
                        warnings.push(format!("{nested_origin}: managed analysis failed: {e}"));
                    }
                } else {
                    reason = format!("Windows PE {} native extension {}", pe.arch, ef.path);
                    record_pe_findings(
                        &nested_origin,
                        &pe,
                        findings,
                        incompat,
                        opaque,
                        &ef.data,
                        true,
                    );
                }
            } else if native::is_macho(&ef.data)
                && let Ok(macho) = native::parse_macho(&ef.data)
            {
                platform = "macos";
                reason = format!("Mach-O native extension {}", ef.path);
                record_macho_findings(&nested_origin, &macho, findings, incompat);
            }
            incompat.push(IncompatibleDep {
                artifact: artifact.to_string(),
                name: ef.path.clone(),
                kind: "native-extension".into(),
                platform: platform.into(),
                reason,
                rule,
            });
        }
        pending_writes.push(PendingWrite {
            rel: format!("extracted/{}", ef.path),
            origin: format!("{artifact}!{}", ef.path),
            kind: ef.kind.to_string(),
            data: ef.data.clone(),
        });
    }
}

fn write_unpacked(
    target_dir: &Path,
    source_path: &Path,
    mut pending: Staging,
) -> Result<Provenance> {
    if let Some(error) = pending.failure {
        return Err(error);
    }
    if target_dir.exists() {
        ensure!(
            target_dir.is_dir(),
            "unpack target is not a directory: {}",
            target_dir.display()
        );
        ensure!(
            fs::read_dir(target_dir)?.next().is_none(),
            "unpack target directory must be empty: {}",
            target_dir.display()
        );
    } else {
        fs::create_dir_all(target_dir)?;
    }
    let root = target_dir.canonicalize()?;
    let mut entries = pending.entries;
    let spool = pending.spool.as_mut().context("missing unpack spool")?;
    spool.rewind()?;
    for item in &entries {
        let rel = &item.path;
        let dest = root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
            let cp = parent.canonicalize()?;
            ensure!(
                cp.starts_with(&root),
                "unpack path escapes workspace: {rel}"
            );
        }
        let mut bytes = vec![0; usize::try_from(item.size)?];
        spool.read_exact(&mut bytes)?;
        storage::write(&dest, &bytes, false)?;
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let (source_sha256, source_size) = if source_path.is_file() {
        hash_file(source_path)?
    } else {
        let mut dir_digests = BTreeMap::new();
        let mut total_src = 0u64;
        for e in WalkDir::new(source_path)
            .follow_links(false)
            .sort_by_file_name()
        {
            let e = e?;
            if e.file_type().is_file() {
                let rel = e
                    .path()
                    .strip_prefix(source_path)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let (h, sz) = hash_file(e.path())?;
                total_src = total_src.saturating_add(sz);
                dir_digests.insert(rel, h);
            }
        }
        (digest(&serde_json::to_vec(&dir_digests)?), total_src)
    };
    let hashable = ProvenanceHashable {
        schema_version: 1,
        source_path: source_path.display().to_string(),
        source_sha256,
        source_size,
        entries,
    };
    let provenance_sha256 = digest(&serde_json::to_vec(&hashable)?);
    let prov = Provenance {
        schema_version: hashable.schema_version,
        source_path: hashable.source_path,
        source_sha256: hashable.source_sha256,
        source_size: hashable.source_size,
        entries: hashable.entries,
        provenance_sha256,
    };
    storage::write(
        &root.join("provenance.json"),
        &serde_json::to_vec_pretty(&prov)?,
        false,
    )?;
    Ok(prov)
}

pub fn verify_provenance(path: &Path) -> Result<Value> {
    let prov_file = if path.is_dir() {
        path.join("provenance.json")
    } else {
        path.to_path_buf()
    };
    let raw =
        fs::read(&prov_file).with_context(|| format!("read provenance {}", prov_file.display()))?;
    let prov: Provenance = serde_json::from_slice(&raw).context("invalid provenance JSON")?;
    ensure!(
        prov.schema_version == 1,
        "unsupported provenance schema version"
    );
    let hashable = ProvenanceHashable {
        schema_version: prov.schema_version,
        source_path: prov.source_path.clone(),
        source_sha256: prov.source_sha256.clone(),
        source_size: prov.source_size,
        entries: prov.entries.clone(),
    };
    let expected = digest(&serde_json::to_vec(&hashable)?);
    ensure!(
        expected == prov.provenance_sha256,
        "provenance manifest digest mismatch"
    );
    let root = prov_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    for entry in &prov.entries {
        let rel = archive::safe_rel_path(&entry.path)?;
        let candidate = root.join(&rel);
        let meta = fs::symlink_metadata(&candidate)
            .with_context(|| format!("missing extracted file {rel}"))?;
        ensure!(
            meta.file_type().is_file(),
            "extracted entry is not a regular file: {rel}"
        );
        let canon = candidate.canonicalize()?;
        ensure!(
            canon.starts_with(&root),
            "extracted file escapes root: {rel}"
        );
        let (actual_sha, actual_size) = hash_file(&canon)?;
        ensure!(
            actual_size == entry.size && actual_sha == entry.sha256,
            "extracted file digest or size mismatch: {rel}"
        );
    }
    Ok(json!({
        "schema_version": 1,
        "status": "verified",
        "provenance": prov_file.display().to_string(),
        "source_sha256": prov.source_sha256,
        "files_verified": prov.entries.len(),
    }))
}

pub fn ingest_path(
    path: &Path,
    unpack: Option<&Path>,
    cache_dir: Option<&Path>,
    entries: &[String],
    max_files: usize,
    max_bytes: u64,
) -> Result<IngestReport> {
    ensure!(
        path.exists(),
        "input path does not exist: {}",
        path.display()
    );
    ensure!(max_files > 0 && max_bytes > 0, "limits must be positive");
    let mut artifacts = Vec::new();
    let mut ctx = IngestCtx {
        max_files,
        max_bytes,
        unpacking: unpack.is_some(),
        findings: Vec::new(),
        incompat: Vec::new(),
        ui_traces: Vec::new(),
        opaque: Vec::new(),
        warnings: Vec::new(),
        pending: Staging::new(unpack.is_some(), max_files, max_bytes)?,
        managed_snapshots: Vec::new(),
    };

    ctx.pending.cache = cache_dir.map(|dir| cache::Cache::new(dir, path)).transpose()?;
    if path.is_dir()
        && path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        let app = native::inspect_app_bundle(path)?;
        let rel = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.app")
            .to_string();
        if let Some(ref macho) = app.macho {
            record_macho_findings(&rel, macho, &mut ctx.findings, &mut ctx.incompat);
        }
        for res in &app.opaque_resources {
            ctx.opaque.push(OpaqueItem {
                path: format!("{rel}/Contents/Resources/{res}"),
                kind: "apple-compiled-resource".into(),
                reason: "compiled macOS resource bundle or asset catalog".into(),
                size: 0,
                sha256: None,
            });
        }
        let entry_points = app.executable.iter().cloned().collect();
        artifacts.push(ArtifactReport {
            path: rel,
            track: 4,
            kind: "macos-app-bundle".into(),
            size: 0,
            sha256: String::new(),
            entry_points,
            bundle: None,
            managed: None,
            pe: None,
            msi: None,
            macho: None,
            app_bundle: Some(app),
        });
    } else if path.is_file() {
        let rel = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact")
            .to_string();
        if let Some(art) = ingest_single_file(path, &rel, &mut ctx)? {
            artifacts.push(art);
        } else {
            bail!("unrecognized binary or bundle format: {}", path.display());
        }
    } else {
        for entry in WalkDir::new(path)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !matches!(e.file_name().to_str(), Some(".git" | ".linux-anything"))
            })
        {
            let entry = entry?;
            let rel = entry
                .path()
                .strip_prefix(path)?
                .to_string_lossy()
                .replace('\\', "/");
            if entry.file_type().is_symlink() {
                ctx.warnings.push(format!("{rel}: skipped symlink"));
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            if rel.contains(".asar.unpacked/") {
                continue;
            }
            if let Some(art) = ingest_single_file(entry.path(), &rel, &mut ctx)? {
                artifacts.push(art);
            }
        }
    }

    let mut entry_points = Vec::new();
    for a in &artifacts {
        for ep in &a.entry_points {
            entry_points.push(format!("{}: {ep}", a.path));
        }
    }
    let has_s2 = artifacts.iter().any(|a| a.track == 2 || a.track == 3);
    let strategy = if has_s2 {
        "Framework / Runtime Migration"
    } else {
        "Binary Analysis and Subsystem Replacement"
    }
    .to_string();

    let cache = ctx.pending.cache.take().map(|c| c.stats);
    let provenance = if let Some(dir) = unpack {
        Some(write_unpacked(
            dir,
            path,
            ctx.pending,
        )?)
    } else {
        None
    };

    let dotnet_closure = closure::build_dotnet_closure(&ctx.managed_snapshots);

    let workflows = workflow::analyze(dotnet_closure.as_ref(), &ctx.managed_snapshots, entries)?;
    let root_causes = causes::rank(&ctx.findings, &ctx.incompat, &workflows);
    Ok(IngestReport {
        delta: None,
        root_causes,
        workflows,
        cache,
        schema_version: 1,
        input: path.display().to_string(),
        strategy,
        entry_points,
        artifacts,
        findings: ctx.findings,
        incompatible_dependencies: ctx.incompat,
        ui_traces: ctx.ui_traces,
        opaque: ctx.opaque,
        warnings: ctx.warnings,
        provenance,
        dotnet_closure,
    })
}

impl Action {
    pub fn run(&self, json_output: bool) -> Result<ExitCode> {
        match self {
            Self::Ingest {
                path,
                unpack,
                cache_dir,
                entry,
                compare_ingest,
                verify,
                max_files,
                max_bytes,
            } => {
                if let Some(prov) = verify {
                    let v = verify_provenance(prov)?;
                    if json_output {
                        println!("{v}");
                    } else {
                        println!(
                            "verified {} files from {}",
                            v["files_verified"],
                            v["provenance"].as_str().unwrap_or("")
                        );
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                let target = path.as_deref().unwrap_or_else(|| Path::new("."));
                let mut report = ingest_path(target, unpack.as_deref(), cache_dir.as_deref(), entry, *max_files, *max_bytes)?;
                if let Some(path) = compare_ingest {
                    report.delta = Some(delta::compare(path, &report)?);
                }
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "{} artifacts | {} findings | {} incompatible dependencies | {} UI traces | {} opaque | {}",
                        report.artifacts.len(),
                        report.findings.len(),
                        report.incompatible_dependencies.len(),
                        report.ui_traces.len(),
                        report.opaque.len(),
                        report.strategy
                    );
                    if let Some(ref cl) = report.dotnet_closure {
                        println!(
                            "  .NET closure: {} assemblies ({:.2}% Tier 1 portable) | tiers: {:?} | {} native DLL shims",
                            cl.total_assemblies,
                            cl.portable_percent,
                            cl.tier_counts,
                            cl.native_shims.len()
                        );
                    }
                    if let Some(delta) = &report.delta {
                        println!("  Inventory changes: {delta}");
                    }
                    for cause in report.root_causes.iter().take(5) {
                        println!("  {} affects {} workflows and {} artifacts", cause.key, cause.workflows.len(), cause.artifacts.len());
                    }
                    for flow in &report.workflows {
                        println!("  {} reaches {} assemblies, {} blocked, {} unresolved (static)", flow.entry, flow.reachable.len(), flow.blockers.len(), flow.unresolved.len());
                    }
                    for a in &report.artifacts {
                        println!(
                            "  [track {}] {} ({}){}",
                            a.track,
                            a.path,
                            a.kind,
                            if a.entry_points.is_empty() {
                                String::new()
                            } else {
                                format!(" -> {}", a.entry_points.join(", "))
                            }
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Self::PluginsAudit {
                path,
                sdk,
                verify_host,
                min_loaded,
                save_proof,
                max_files,
                max_bytes,
            } => {
                let mut report =
                    plugins::audit_plugins(path, sdk.as_deref(), *max_files, *max_bytes)?;
                if let Some(cmd) = verify_host.as_deref() {
                    plugins::verify_with_host(
                        &mut report,
                        path,
                        cmd,
                        *min_loaded,
                        save_proof.as_deref(),
                    )?;
                }
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "{} plugins audited | tiers: {:?}",
                        report.plugin_count, report.tier_counts
                    );
                    if let Some(surface) = &report.sdk_surface {
                        println!(
                            "SDK {} {} (strong_name={}): {}/{} types referenced ({:.2}%)",
                            surface.sdk_assembly,
                            surface.sdk_version,
                            surface.strong_name_signed,
                            surface.referenced_type_count,
                            surface.total_sdk_types,
                            surface.coverage_percent
                        );
                    }
                    if let Some(hv) = &report.host_verification {
                        println!(
                            "Host verification: {}/{} loaded (min {}): {}",
                            hv.loaded_count,
                            hv.total_tested,
                            hv.min_loaded,
                            if hv.passed { "passed" } else { "FAILED" }
                        );
                        if !hv.missing_assemblies.is_empty() {
                            println!("  missing assemblies: {}", hv.missing_assemblies.join(", "));
                        }
                        if !hv.missing_types.is_empty() {
                            println!("  missing types: {}", hv.missing_types.join(", "));
                        }
                    }
                    for p in &report.plugins {
                        println!(
                            "  [{}] {} | {} assemblies | {} native bins | {} P/Invoke libs | {} SDK types",
                            p.tier,
                            p.package,
                            p.assemblies.len(),
                            p.native_binaries.len(),
                            p.pinvoke_libraries.len(),
                            p.sdk_types_used.len()
                        );
                    }
                }
                if report.host_verification.as_ref().is_some_and(|v| !v.passed) {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
            Self::DotnetProbe {
                path,
                tiers,
                verify_host,
                min_loaded,
                save_proof,
                emit_host,
                tfm,
                max_files,
                max_bytes,
            } => {
                let report = ingest_path(path, None, None, &[], *max_files, *max_bytes)?;
                let cl = report
                    .dotnet_closure
                    .unwrap_or_else(closure::empty_closure);
                let selected = closure::select_probe_assemblies(&cl, tiers);
                let emitted_host = match emit_host.as_deref() {
                    Some(dir) => {
                        let target = closure::probe_target(path, &selected, tfm.as_deref())?;
                        Some(closure::emit_coreclr_probe_host(dir, &target)?)
                    }
                    None => None,
                };
                let verification = match verify_host.as_deref() {
                    Some(cmd) => Some(closure::verify_coreclr_with_host(
                        &selected,
                        path,
                        tiers,
                        cmd,
                        *min_loaded,
                        save_proof.as_deref(),
                    )?),
                    None => None,
                };
                let failed = verification.as_ref().is_some_and(|v| !v.passed);
                let probe_report = closure::DotnetProbeReport {
                    schema_version: 1,
                    input: path.display().to_string(),
                    tiers: tiers.clone(),
                    selected_count: selected.len(),
                    closure: cl,
                    selected,
                    emitted_host,
                    verification,
                };
                if json_output {
                    println!("{}", serde_json::to_string_pretty(&probe_report)?);
                } else {
                    println!(
                        "{} assemblies total | {} selected (tiers={}) | tiers: {:?}",
                        probe_report.closure.total_assemblies,
                        probe_report.selected_count,
                        probe_report.tiers,
                        probe_report.closure.tier_counts
                    );
                    if let Some(dir) = &probe_report.emitted_host {
                        println!("  emitted CoreCLR probe host: {dir}");
                    }
                    if let Some(v) = &probe_report.verification {
                        println!(
                            "CoreCLR verification: {}/{} loaded (min {}): {}",
                            v.loaded_count,
                            v.total_tested,
                            v.min_loaded,
                            if v.passed { "passed" } else { "FAILED" }
                        );
                        if !v.missing_assemblies.is_empty() {
                            println!("  missing assemblies: {}", v.missing_assemblies.join(", "));
                        }
                        if !v.missing_types.is_empty() {
                            println!("  missing types: {}", v.missing_types.join(", "));
                        }
                        if !v.missing_pinvokes.is_empty() {
                            println!("  missing P/Invokes: {}", v.missing_pinvokes.join(", "));
                        }
                    }
                }
                if failed {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
    }
}

#[test]
fn staging_discards_scan_payloads_and_enforces_shared_unpack_limits() {
    let item = || PendingWrite {
        rel: "extracted/member".into(),
        origin: "a.msi".into(),
        kind: "asset".into(),
        data: vec![0; 65536],
    };
    let mut scan = Staging::new(false, 20, 65536).unwrap();
    for _ in 0..128 {
        scan.push(item());
    }
    assert!(scan.entries.is_empty() && scan.spool.is_none());
    let mut staged = Staging::new(true, 20, 65536).unwrap();
    staged.push(item());
    staged.push(item());
    assert_eq!(staged.entries.len(), 1);
    assert!(staged.failure.is_some());
    assert_eq!(staged.spool.unwrap().metadata().unwrap().len(), 65536);
}
