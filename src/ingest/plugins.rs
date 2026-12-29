use super::{archive, managed, native};
use crate::behavior::model::file_hash;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExtensionManifest {
    pub id: Option<String>,
    pub name: Option<String>,
    pub author: Option<String>,
    pub version: Option<String>,
    pub module: Option<String>,
    pub extension_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginAssemblyReport {
    pub path: String,
    pub assembly_name: String,
    pub assembly_version: String,
    pub target_framework: Option<String>,
    pub il_only: bool,
    pub requires_32bit: bool,
    pub strong_name_signed: bool,
    pub has_wpf_ui: bool,
    pub pinvoke_libraries: Vec<String>,
    pub win_boundary_apis: Vec<String>,
    pub sdk_types_used: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginReport {
    pub package: String,
    pub kind: String,
    pub manifest: Option<ExtensionManifest>,
    pub tier: String,
    pub reasons: Vec<String>,
    pub il_only: bool,
    pub primary_assembly: Option<String>,
    pub assemblies: Vec<PluginAssemblyReport>,
    pub native_binaries: Vec<String>,
    pub pinvoke_libraries: Vec<String>,
    pub wpf_ui_detected: bool,
    pub win_boundary_apis: Vec<String>,
    pub sdk_types_used: Vec<String>,
    pub sdk_members_used: BTreeMap<String, Vec<String>>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SdkTypeSurface {
    pub type_name: String,
    pub referenced_by_plugins: Vec<String>,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SdkSurfaceSummary {
    pub sdk_assembly: String,
    pub sdk_version: String,
    pub strong_name_signed: bool,
    pub total_sdk_types: usize,
    pub referenced_type_count: usize,
    pub coverage_percent: f64,
    pub types: Vec<SdkTypeSurface>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHostCheck {
    pub package: String,
    pub path: String,
    pub sha256: String,
    pub tier: String,
    pub ok: bool,
    pub exit_code: i32,
    pub instantiated_plugins: usize,
    pub missing_assemblies: Vec<String>,
    pub missing_types: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHostVerification {
    pub schema_version: u8,
    pub host_command: String,
    pub total_tested: usize,
    pub loaded_count: usize,
    pub min_loaded: usize,
    pub passed: bool,
    pub missing_assemblies: Vec<String>,
    pub missing_types: Vec<String>,
    pub results: Vec<PluginHostCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginAuditReport {
    pub schema_version: u8,
    pub input: String,
    pub plugin_count: usize,
    pub tier_counts: BTreeMap<String, usize>,
    pub sdk_surface: Option<SdkSurfaceSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_verification: Option<PluginHostVerification>,
    pub plugins: Vec<PluginReport>,
}

struct SdkReference {
    assembly_name: String,
    version: String,
    strong_name_signed: bool,
    total_types: usize,
}

fn parse_yaml_scalar(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn parse_extension_yaml(raw: &str) -> ExtensionManifest {
    let mut m = ExtensionManifest::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let v = parse_yaml_scalar(val);
        if v.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "id" => m.id = Some(v),
            "name" => m.name = Some(v),
            "author" => m.author = Some(v),
            "version" => m.version = Some(v),
            "module" => m.module = Some(v),
            "type" => m.extension_type = Some(v),
            _ => {}
        }
    }
    m
}

fn parse_manifest_json(raw: &str) -> Option<ExtensionManifest> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    let get = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(str::to_string);
    Some(ExtensionManifest {
        id: get("id").or_else(|| get("Id")),
        name: get("name").or_else(|| get("Name")),
        author: get("author").or_else(|| get("Author")),
        version: get("version").or_else(|| get("Version")),
        module: get("module").or_else(|| get("Module")).or_else(|| get("main")),
        extension_type: get("type").or_else(|| get("Type")),
    })
}

fn is_pe_ext(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".dll") || low.ends_with(".exe")
}

fn is_archive_ext(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "pext" | "zip" | "nupkg")
}

fn is_wpf_or_winforms_ref(asm: &str) -> bool {
    let low = asm.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "presentationframework"
            | "presentationcore"
            | "windowsbase"
            | "system.windows.forms"
            | "system.xaml"
    )
}

fn is_win_boundary_prefix(owner: &str) -> bool {
    owner.starts_with("Microsoft.Win32.Registry")
        || owner.starts_with("Microsoft.Web.WebView2")
        || owner.starts_with("CefSharp")
        || owner.starts_with("Windows.")
        || owner.starts_with("System.Windows.Controls.WebBrowser")
        || owner.starts_with("System.Management")
        || owner.starts_with("System.DirectoryServices")
}

fn is_windows_pinvoke_lib(lib: &str) -> bool {
    let low = lib.to_ascii_lowercase();
    !low.is_empty()
}

pub fn classify_tier(
    all_il_only: bool,
    has_native_binaries: bool,
    has_pinvoke: bool,
    has_wpf_ui: bool,
    has_win_boundary: bool,
) -> (&'static str, Vec<String>) {
    let mut reasons = Vec::new();
    if !all_il_only || has_native_binaries {
        if !all_il_only {
            reasons.push("contains mixed-mode (!il_only) assembly".into());
        }
        if has_native_binaries {
            reasons.push("bundles native PE binary (.dll/.exe)".into());
        }
        return ("tier4_native_blocked", reasons);
    }
    if has_pinvoke || has_win_boundary {
        if has_pinvoke {
            reasons.push("declares P/Invoke native library imports".into());
        }
        if has_win_boundary {
            reasons.push("calls Windows-specific boundary APIs (Registry/WebView/WinRT/WMI)".into());
        }
        if has_wpf_ui {
            reasons.push("references WPF/WinForms UI (headless logic requires UI separation)".into());
        }
        return ("tier3_il_win_boundary", reasons);
    }
    if has_wpf_ui {
        reasons.push("pure IL with WPF/WinForms/BAML UI references (settings/view UI only)".into());
        return ("tier2_il_wpf_ui", reasons);
    }
    reasons.push("pure IL with zero native binaries, zero P/Invoke, and zero WPF/WinForms refs".into());
    ("tier1_pure_il", reasons)
}

fn load_sdk_reference(sdk_path: &Path) -> Result<SdkReference> {
    let bytes = fs::read(sdk_path)
        .with_context(|| format!("read SDK assembly {}", sdk_path.display()))?;
    let pe = native::parse_pe(&bytes)
        .with_context(|| format!("parse PE header of SDK {}", sdk_path.display()))?;
    let managed = managed::parse_managed(&bytes, &pe, "dll")
        .with_context(|| format!("parse CLR metadata of SDK {}", sdk_path.display()))?;
    Ok(SdkReference {
        assembly_name: managed.assembly_name,
        version: managed.assembly_version,
        strong_name_signed: managed.strong_name_signed,
        total_types: managed.defined_types.len(),
    })
}

fn is_target_sdk(asm_name: &str, expected: Option<&str>) -> bool {
    if let Some(exp) = expected {
        asm_name.eq_ignore_ascii_case(exp)
    } else {
        asm_name.eq_ignore_ascii_case("Playnite.SDK") || asm_name.ends_with(".SDK")
    }
}

fn analyze_plugin_files(
    package_name: String,
    kind: &str,
    files: Vec<(String, Vec<u8>)>,
    sdk_name: Option<&str>,
) -> PluginReport {
    let mut manifest: Option<ExtensionManifest> = None;
    let mut assemblies = Vec::new();
    let mut native_binaries = BTreeSet::new();
    let mut pinvoke_libs = BTreeSet::new();
    let mut win_boundary_apis = BTreeSet::new();
    let mut sdk_types = BTreeSet::new();
    let mut sdk_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut all_il_only = true;
    let mut wpf_ui_detected = false;

    for (rel_path, bytes) in &files {
        let lower = rel_path.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);
        if file_name == "extension.yaml" || file_name == "extension.yml" {
            let text = String::from_utf8_lossy(bytes);
            manifest = Some(parse_extension_yaml(&text));
            continue;
        }
        if manifest.is_none() && file_name == "manifest.json" {
            let text = String::from_utf8_lossy(bytes);
            manifest = parse_manifest_json(&text);
            continue;
        }
        if !is_pe_ext(file_name) {
            continue;
        }
        let Ok(pe) = native::parse_pe(bytes) else {
            warnings.push(format!("{rel_path}: skipped unreadable PE file"));
            continue;
        };
        if pe.clr_header.is_none() {
            native_binaries.insert(rel_path.clone());
            continue;
        }
        let ext = if file_name.ends_with(".exe") {
            "exe"
        } else {
            "dll"
        };
        let info = match managed::parse_managed(bytes, &pe, ext) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(format!("{rel_path}: CLR metadata error: {err}"));
                all_il_only = false;
                continue;
            }
        };
        if !info.il_only {
            all_il_only = false;
        }
        let has_wpf_refs = info
            .references
            .iter()
            .any(|r| is_wpf_or_winforms_ref(&r.name))
            || info.resources.iter().any(|r| r.kind == "baml" || r.kind == "xaml")
            || !info.ui_bindings.is_empty();
        if has_wpf_refs {
            wpf_ui_detected = true;
        }

        let mut asm_pinvokes = BTreeSet::new();
        for imp in &info.native_imports {
            if is_windows_pinvoke_lib(&imp.library) {
                asm_pinvokes.insert(imp.library.clone());
                pinvoke_libs.insert(imp.library.clone());
            }
        }

        let mut asm_win_apis = BTreeSet::new();
        for call in &info.os_api_calls {
            asm_win_apis.insert(call.clone());
            win_boundary_apis.insert(call.clone());
        }
        for tr in &info.external_types {
            if is_win_boundary_prefix(&tr.full_name) {
                asm_win_apis.insert(tr.full_name.clone());
                win_boundary_apis.insert(tr.full_name.clone());
            }
            if is_target_sdk(&tr.assembly, sdk_name) {
                sdk_types.insert(tr.full_name.clone());
            }
        }
        let mut asm_sdk_types = BTreeSet::new();
        for tr in &info.external_types {
            if is_target_sdk(&tr.assembly, sdk_name) {
                asm_sdk_types.insert(tr.full_name.clone());
            }
        }
        for mr in &info.external_members {
            if is_target_sdk(&mr.assembly, sdk_name) {
                sdk_types.insert(mr.owner_type.clone());
                asm_sdk_types.insert(mr.owner_type.clone());
                sdk_members
                    .entry(mr.owner_type.clone())
                    .or_default()
                    .insert(mr.member.clone());
            }
        }

        assemblies.push(PluginAssemblyReport {
            path: rel_path.clone(),
            assembly_name: info.assembly_name,
            assembly_version: info.assembly_version,
            target_framework: info.target_framework,
            il_only: info.il_only,
            requires_32bit: info.requires_32bit,
            strong_name_signed: info.strong_name_signed,
            has_wpf_ui: has_wpf_refs,
            pinvoke_libraries: asm_pinvokes.into_iter().collect(),
            win_boundary_apis: asm_win_apis.into_iter().collect(),
            sdk_types_used: asm_sdk_types.into_iter().collect(),
        });
    }

    let primary_assembly = manifest
        .as_ref()
        .and_then(|m| m.module.clone())
        .or_else(|| assemblies.first().map(|a| a.path.clone()));

    let (tier, reasons) = classify_tier(
        all_il_only,
        !native_binaries.is_empty(),
        !pinvoke_libs.is_empty(),
        wpf_ui_detected,
        !win_boundary_apis.is_empty(),
    );

    let sdk_members_used = sdk_members
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    PluginReport {
        package: package_name,
        kind: kind.to_string(),
        manifest,
        tier: tier.to_string(),
        reasons,
        il_only: all_il_only,
        primary_assembly,
        assemblies,
        native_binaries: native_binaries.into_iter().collect(),
        pinvoke_libraries: pinvoke_libs.into_iter().collect(),
        wpf_ui_detected,
        win_boundary_apis: win_boundary_apis.into_iter().collect(),
        sdk_types_used: sdk_types.into_iter().collect(),
        sdk_members_used,
        warnings,
    }
}

fn audit_archive(path: &Path, sdk_name: Option<&str>, max_files: usize, max_bytes: u64) -> Result<PluginReport> {
    let raw = fs::read(path).with_context(|| format!("read plugin archive {}", path.display()))?;
    let entries = archive::parse_zip(&raw, max_files, max_bytes)
        .with_context(|| format!("parse plugin archive {}", path.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let low = entry.path.to_ascii_lowercase();
        let name = low.rsplit('/').next().unwrap_or(&low);
        if (is_pe_ext(name) || name == "extension.yaml" || name == "extension.yml" || name == "manifest.json")
            && let Some(data) = entry.data
        {
            files.push((entry.path, data));
        }
    }
    let pkg = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("plugin")
        .to_string();
    Ok(analyze_plugin_files(pkg, "archive", files, sdk_name))
}

fn audit_dir_as_plugin(dir: &Path, sdk_name: Option<&str>) -> Result<PluginReport> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let rel = p
            .strip_prefix(dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let low = rel.to_ascii_lowercase();
        let name = low.rsplit('/').next().unwrap_or(&low);
        if is_pe_ext(name) || name == "extension.yaml" || name == "extension.yml" || name == "manifest.json" {
            files.push((rel, fs::read(p)?));
        }
    }
    let pkg = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("plugin")
        .to_string();
    Ok(analyze_plugin_files(pkg, "directory", files, sdk_name))
}

pub fn audit_plugins(
    path: &Path,
    sdk: Option<&Path>,
    max_files: usize,
    max_bytes: u64,
) -> Result<PluginAuditReport> {
    let sdk_ref = sdk.map(load_sdk_reference).transpose()?;
    let sdk_name = sdk_ref.as_ref().map(|s| s.assembly_name.as_str());
    let mut plugins = Vec::new();

    if !path.exists() {
        bail!("plugin path does not exist: {}", path.display());
    }

    if path.is_file() {
        if is_archive_ext(path) {
            plugins.push(audit_archive(path, sdk_name, max_files, max_bytes)?);
        } else {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("plugin.dll")
                .to_string();
            let bytes = fs::read(path)?;
            plugins.push(analyze_plugin_files(
                name.clone(),
                "assembly",
                vec![(name, bytes)],
                sdk_name,
            ));
        }
    } else {
        let has_direct_manifest = path.join("extension.yaml").is_file()
            || path.join("extension.yml").is_file()
            || path.join("manifest.json").is_file();
        if has_direct_manifest {
            plugins.push(audit_dir_as_plugin(path, sdk_name)?);
        } else {
            let mut children: Vec<PathBuf> = fs::read_dir(path)?
                .filter_map(|e| e.ok().map(|x| x.path()))
                .collect();
            children.sort();
            for child in children {
                if child.is_file() && is_archive_ext(&child) {
                    plugins.push(audit_archive(&child, sdk_name, max_files, max_bytes)?);
                } else if child.is_file()
                    && child
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(is_pe_ext)
                {
                    let name = child
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("plugin.dll")
                        .to_string();
                    let bytes = fs::read(&child)?;
                    plugins.push(analyze_plugin_files(
                        name.clone(),
                        "assembly",
                        vec![(name, bytes)],
                        sdk_name,
                    ));
                } else if child.is_dir()
                    && (child.join("extension.yaml").is_file()
                        || child.join("extension.yml").is_file()
                        || child.join("manifest.json").is_file())
                {
                    plugins.push(audit_dir_as_plugin(&child, sdk_name)?);
                }
            }
        }
    }

    let mut tier_counts: BTreeMap<String, usize> = BTreeMap::new();
    for p in &plugins {
        *tier_counts.entry(p.tier.clone()).or_insert(0) += 1;
    }

    let sdk_surface = sdk_ref.map(|sr| {
        let mut by_type: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        for p in &plugins {
            let label = p
                .manifest
                .as_ref()
                .and_then(|m| m.id.clone().or_else(|| m.name.clone()))
                .unwrap_or_else(|| p.package.clone());
            for t in &p.sdk_types_used {
                by_type
                    .entry(t.clone())
                    .or_default()
                    .0
                    .insert(label.clone());
            }
            for (t, members) in &p.sdk_members_used {
                let entry = by_type.entry(t.clone()).or_default();
                entry.0.insert(label.clone());
                for m in members {
                    entry.1.insert(m.clone());
                }
            }
        }
        let referenced_type_count = by_type.len();
        let coverage_percent = if sr.total_types == 0 {
            0.0
        } else {
            ((referenced_type_count as f64 / sr.total_types as f64) * 10000.0).round() / 100.0
        };
        let types = by_type
            .into_iter()
            .map(|(type_name, (refs, members))| SdkTypeSurface {
                type_name,
                referenced_by_plugins: refs.into_iter().collect(),
                members: members.into_iter().collect(),
            })
            .collect();
        SdkSurfaceSummary {
            sdk_assembly: sr.assembly_name,
            sdk_version: sr.version,
            strong_name_signed: sr.strong_name_signed,
            total_sdk_types: sr.total_types,
            referenced_type_count,
            coverage_percent,
            types,
        }
    });

    Ok(PluginAuditReport {
        schema_version: 1,
        input: path.display().to_string(),
        plugin_count: plugins.len(),
        tier_counts,
        sdk_surface,
        host_verification: None,
        plugins,
    })
}

pub(crate) fn split_command_line(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None if !cfg!(windows) && c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn verify_with_host(
    report: &mut PluginAuditReport,
    base_path: &Path,
    host_cmd: &str,
    min_loaded: usize,
    save_proof: Option<&Path>,
) -> Result<()> {
    let argv = split_command_line(host_cmd);
    if argv.is_empty() {
        bail!("--verify-host command is empty");
    }
    let asm_re = Regex::new(r"Could not load file or assembly '([^']+)'").unwrap();
    let type_re = Regex::new(r"Could not load type '([^']+)'").unwrap();

    let mut all_missing_asm = BTreeSet::new();
    let mut all_missing_types = BTreeSet::new();
    let mut results = Vec::new();
    let mut loaded_count = 0usize;

    for p in &report.plugins {
        let plugin_path = if base_path.is_file() {
            base_path.to_path_buf()
        } else {
            base_path.join(&p.package)
        };
        let sha256 = if plugin_path.is_file() {
            file_hash(&plugin_path).unwrap_or_default()
        } else {
            String::new()
        };
        let plugin_str = plugin_path.display().to_string();

        let mut cmd = Command::new(&argv[0]);
        let mut substituted = false;
        for arg in &argv[1..] {
            if arg.contains("{plugin}") {
                cmd.arg(arg.replace("{plugin}", &plugin_str));
                substituted = true;
            } else {
                cmd.arg(arg);
            }
        }
        if !substituted {
            cmd.arg(&plugin_str);
        }

        let output = cmd
            .output()
            .with_context(|| format!("execute plugin host command '{}'", argv[0]))?;
        let exit_code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let combined = format!("{stdout}\n{stderr}");

        let mut missing_asm = BTreeSet::new();
        for cap in asm_re.captures_iter(&combined) {
            missing_asm.insert(cap[1].to_string());
            all_missing_asm.insert(cap[1].to_string());
        }
        let mut missing_types = BTreeSet::new();
        for cap in type_re.captures_iter(&combined) {
            missing_types.insert(cap[1].to_string());
            all_missing_types.insert(cap[1].to_string());
        }

        let mut ok = output.status.success();
        let mut instantiated_plugins = usize::from(ok);
        let mut error = None;

        if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout.trim())
            && let Some(obj) = v.as_object()
        {
            if let Some(flag) = obj.get("ok").and_then(|x| x.as_bool()) {
                ok = ok && flag;
            }
            if let Some(arr) = obj.get("plugins").and_then(|x| x.as_array()) {
                instantiated_plugins = arr.len();
                if arr.is_empty() {
                    ok = false;
                    error = Some("host returned 0 instantiated plugins".to_string());
                }
            } else if !ok {
                instantiated_plugins = 0;
            }
            if !ok && error.is_none() {
                error = obj
                    .get("error")
                    .and_then(|x| x.as_str())
                    .map(str::to_string);
            }
        } else if !ok {
            let trimmed_err = stderr.trim();
            let fallback = if !trimmed_err.is_empty() {
                trimmed_err
            } else {
                stdout.trim()
            };
            if !fallback.is_empty() {
                error = Some(fallback.to_string());
            } else {
                error = Some(format!("host exited with code {exit_code}"));
            }
            instantiated_plugins = 0;
        }

        if ok {
            loaded_count += 1;
        }

        results.push(PluginHostCheck {
            package: p.package.clone(),
            path: plugin_str,
            sha256,
            tier: p.tier.clone(),
            ok,
            exit_code,
            instantiated_plugins,
            missing_assemblies: missing_asm.into_iter().collect(),
            missing_types: missing_types.into_iter().collect(),
            error,
        });
    }

    let total_tested = results.len();
    let passed = total_tested > 0 && loaded_count >= min_loaded;
    let verification = PluginHostVerification {
        schema_version: 1,
        host_command: host_cmd.to_string(),
        total_tested,
        loaded_count,
        min_loaded,
        passed,
        missing_assemblies: all_missing_asm.into_iter().collect(),
        missing_types: all_missing_types.into_iter().collect(),
        results,
    };

    if let Some(dest) = save_proof {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest, serde_json::to_vec_pretty(&verification)?)
            .with_context(|| format!("write plugin verification proof {}", dest.display()))?;
    }

    report.host_verification = Some(verification);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_playnite_extension_yaml() {
        let raw = r#"
Id: SteamLibrary_Builtin
Name: Steam library integration
Author: Playnite
Version: 2.44
Module: SteamLibrary.dll
Type: GameLibrary
"#;
        let m = parse_extension_yaml(raw);
        assert_eq!(m.id.as_deref(), Some("SteamLibrary_Builtin"));
        assert_eq!(m.name.as_deref(), Some("Steam library integration"));
        assert_eq!(m.author.as_deref(), Some("Playnite"));
        assert_eq!(m.version.as_deref(), Some("2.44"));
        assert_eq!(m.module.as_deref(), Some("SteamLibrary.dll"));
        assert_eq!(m.extension_type.as_deref(), Some("GameLibrary"));
    }

    #[test]
    fn classifies_all_four_plugin_tiers() {
        assert_eq!(
            classify_tier(true, false, false, false, false).0,
            "tier1_pure_il"
        );
        assert_eq!(
            classify_tier(true, false, false, true, false).0,
            "tier2_il_wpf_ui"
        );
        assert_eq!(
            classify_tier(true, false, true, false, false).0,
            "tier3_il_win_boundary"
        );
        assert_eq!(
            classify_tier(true, false, false, true, true).0,
            "tier3_il_win_boundary"
        );
        assert_eq!(
            classify_tier(false, false, false, false, false).0,
            "tier4_native_blocked"
        );
        assert_eq!(
            classify_tier(true, true, false, false, false).0,
            "tier4_native_blocked"
        );
    }

    #[test]
    fn webview_and_plugin_host_rules_resolve() {
        assert_eq!(
            crate::rules::lookup("CefSharp.Wpf").map(|r| r.id),
            Some("win.webview")
        );
        assert_eq!(
            crate::rules::lookup("Microsoft.Web.WebView2").map(|r| r.id),
            Some("win.webview")
        );
        assert_eq!(
            crate::rules::lookup("Playnite.SDK").map(|r| r.id),
            Some("win.plugin_host")
        );
        assert_eq!(
            crate::rules::lookup("Assembly.LoadFrom").map(|r| r.id),
            Some("win.plugin_host")
        );
    }
}
