use super::managed::{ManagedInfo, is_versioned_lib};
use super::plugins::split_command_line;
use crate::behavior::model::file_hash;
use crate::rules;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const TIER1: &str = "tier1-portable-coreclr";
pub const TIER2: &str = "tier2-pinvoke-shimmable";
pub const TIER3: &str = "tier3-ui-shell";
pub const TIER4: &str = "tier4-native-gpu";

#[derive(Debug, Clone)]
pub struct ManagedSnapshot {
    pub path: String,
    pub info: ManagedInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssemblyClosureEntry {
    pub path: String,
    pub assembly_name: String,
    pub assembly_version: String,
    pub target_framework: Option<String>,
    pub il_only: bool,
    pub requires_32bit: bool,
    pub tier: String,
    pub reasons: Vec<String>,
    #[serde(default)]
    pub culture: String,
    #[serde(default)]
    pub public_key_token: String,
    #[serde(default)]
    pub dependency_paths: Vec<String>,
    #[serde(default)]
    pub resolution_issues: Vec<String>,
    pub internal_dependencies: Vec<String>,
    pub missing_dependencies: Vec<String>,
    pub pinvoke_libraries: Vec<String>,
    #[serde(default)]
    pub platform_imports: BTreeMap<String, String>,
    pub ui_frameworks: Vec<String>,
    pub graphics_frameworks: Vec<String>,
    pub licensing_libraries: Vec<String>,
    pub webview_frameworks: Vec<String>,
    pub plugin_host_apis: Vec<String>,
    pub ui_trace_count: usize,
    pub transitive_blockers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeDllShimSpec {
    pub library: String,
    pub category: String,
    pub suggested_linux_target: String,
    pub rule: Option<String>,
    pub callers: Vec<String>,
    pub entry_points: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DotnetClosureReport {
    pub total_assemblies: usize,
    pub portable_percent: f64,
    pub tier_counts: BTreeMap<String, usize>,
    pub assemblies: Vec<AssemblyClosureEntry>,
    pub native_shims: Vec<NativeDllShimSpec>,
    pub ui_frameworks: Vec<String>,
    pub graphics_frameworks: Vec<String>,
    pub licensing_libraries: Vec<String>,
    pub webview_frameworks: Vec<String>,
    pub plugin_host_detected: bool,
    pub total_pinvokes: usize,
    pub total_ui_traces: usize,
}

pub fn classify_managed_reference(asm_name: &str) -> Option<(&'static str, &'static str)> {
    let low = asm_name.to_ascii_lowercase();
    if low.starts_with("devexpress.xtra")
        || low.starts_with("devexpress.utils")
        || low.starts_with("devexpress.skins")
    {
        return Some(("win.winforms_suite", "DevExpress.XtraEditors"));
    }
    if low.starts_with("telerik.wincontrols") {
        return Some(("win.winforms_suite", "Telerik.WinControls"));
    }
    if low.starts_with("infragistics.win") {
        return Some(("win.winforms_suite", "Infragistics.Win"));
    }
    if low.starts_with("syncfusion.windows.forms") {
        return Some(("win.winforms_suite", "Syncfusion.Windows.Forms"));
    }
    if low == "system.drawing.common" {
        return Some(("win.winforms_suite", "System.Drawing.Common"));
    }
    if low == "system.windows.forms" {
        return Some(("win.window", "System.Windows.Forms"));
    }
    if low == "presentationframework"
        || low == "presentationcore"
        || low == "windowsbase"
    {
        return Some(("win.window", "System.Windows.Window"));
    }
    if low.starts_with("sharpdx.direct3d11") || low.starts_with("sharpdx.dxgi") || low.starts_with("sharpdx") {
        return Some(("win.graphics_managed", "SharpDX.Direct3D11"));
    }
    if low.starts_with("vortice.direct3d11") || low.starts_with("vortice.dxgi") {
        return Some(("win.graphics_managed", "Vortice.Direct3D11"));
    }
    if low.starts_with("slimdx") {
        return Some(("win.graphics_managed", "SlimDX.Direct3D11"));
    }
    if low.starts_with("cefsharp") {
        return Some(("win.webview", "CefSharp"));
    }
    if low.starts_with("microsoft.web.webview2") {
        return Some(("win.webview", "Microsoft.Web.WebView2"));
    }
    if low == "playnite.sdk" {
        return Some(("win.plugin_host", "Playnite.SDK"));
    }
    None
}

pub fn import_platform(lib: &str) -> &'static str {
    let name = lib.trim().to_ascii_lowercase();
    let stem = name.strip_suffix(".dll").unwrap_or(&name);
    if matches!(stem, "" | "." | "..") {
        return "invalid";
    }
    if stem.ends_with(".dylib") || stem.contains(".framework/") || stem.ends_with(".framework") {
        return "macos";
    }
    if stem.ends_with(".so") || stem.contains(".so.") {
        return "linux";
    }
    if !stem.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)) {
        return "unknown";
    }
    if name.ends_with(".dll") || crate::rules::lookup(&format!("{stem}.dll")).is_some()
        || matches!(stem, "kernel32" | "user32" | "gdi32" | "advapi32" | "d3d11" | "dxgi" | "ntdll" | "ole32")
    {
        "windows"
    } else {
        "unknown"
    }
}

pub fn classify_native_dll(lib: &str) -> (String, &'static str, String, Option<String>) {
    let lower = lib.trim().to_ascii_lowercase();
    let stem = lower.trim_end_matches(".dll");
    let canonical = format!("{stem}.dll");
    if stem == "d3d11" {
        return (
            canonical,
            "graphics",
            "libdxvk_d3d11.so".to_string(),
            Some("win.graphics_managed".to_string()),
        );
    }
    if stem == "dxgi" {
        return (
            canonical,
            "graphics",
            "libdxvk_dxgi.so".to_string(),
            Some("win.graphics_managed".to_string()),
        );
    }
    if stem.starts_with("d3dcompiler_") {
        return (
            canonical,
            "graphics",
            "libvkd3d-shader.so.1".to_string(),
            Some("win.graphics_managed".to_string()),
        );
    }
    if matches!(stem, "d3d9" | "d3d10" | "d3d12" | "opengl32") {
        return (
            canonical,
            "graphics",
            "libdxvk_d3d11.so / libvulkan.so.1".to_string(),
            Some("win.graphics_managed".to_string()),
        );
    }
    if is_versioned_lib(stem, "rlm") {
        return (
            canonical,
            "licensing",
            "librlm.so (vendor native Linux library)".to_string(),
            Some("win.licensing".to_string()),
        );
    }
    if is_versioned_lib(stem, "lmgr") {
        return (
            canonical,
            "licensing",
            "liblmgr.so (vendor native Linux library)".to_string(),
            Some("win.licensing".to_string()),
        );
    }
    if stem.starts_with("hasp_windows") {
        return (
            canonical,
            "licensing",
            "libhasp_linux_x86_64.so (vendor native Linux library)".to_string(),
            Some("win.licensing".to_string()),
        );
    }
    if matches!(stem, "webview2loader" | "libcef") {
        return (
            canonical,
            "webview",
            "libwebkit2gtk-4.1.so / libcef.so".to_string(),
            Some("win.webview".to_string()),
        );
    }
    let is_sys = matches!(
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
            | "version"
            | "imm32"
            | "dwmapi"
    ) || stem.starts_with("api-ms-win-");
    let rule = match stem {
        "advapi32" => rules::lookup("advapi32.dll").map(|r| r.id.to_string()),
        "user32" => rules::lookup("user32.dll").map(|r| r.id.to_string()),
        "kernel32" => rules::lookup("kernel32.dll").map(|r| r.id.to_string()),
        "ws2_32" => rules::lookup("WSAStartup").map(|r| r.id.to_string()),
        "winmm" => rules::lookup("waveOutOpen").map(|r| r.id.to_string()),
        "mfplat" | "mfreadwrite" => rules::lookup("MFStartup").map(|r| r.id.to_string()),
        _ => rules::lookup(&canonical).map(|r| r.id.to_string()),
    };
    let category = if is_sys { "win32" } else { "other" };
    (
        canonical,
        category,
        format!("libla_shim_{stem}.so"),
        rule,
    )
}

fn is_bcl_assembly(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "mscorlib" | "netstandard" | "system" | "windowsbase"
    ) || low.starts_with("system.")
        || low.starts_with("microsoft.csharp")
        || low.starts_with("microsoft.netcore")
        || low.starts_with("microsoft.visualbasic")
}

fn tier_rank(tier: &str) -> u8 {
    match tier {
        TIER1 => 1,
        TIER2 => 2,
        TIER3 => 3,
        TIER4 => 4,
        _ => 0,
    }
}

fn resolve_dependencies(snapshots: &[ManagedSnapshot], entries: &mut [AssemblyClosureEntry]) {
    let mut index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (id, item) in entries.iter().enumerate() {
        index.entry(item.assembly_name.to_ascii_lowercase()).or_default().push(id);
    }
    let mut edges = vec![BTreeSet::new(); entries.len()];
    for (id, snap) in snapshots.iter().enumerate() {
        for reference in &snap.info.references {
            let Some(ids) = index.get(&reference.name.to_ascii_lowercase()) else { continue };
            let candidates: Vec<_> = ids.iter().copied().filter(|&i| {
                let e = &entries[i];
                e.assembly_version == reference.version
                    && e.culture.eq_ignore_ascii_case(&reference.culture)
                    && e.public_key_token == reference.public_key_token
            }).collect();
            let siblings: Vec<_> = candidates.iter().copied().filter(|&i| {
                let parent = |i:usize| entries[i].path.rsplit_once(['!', '/', '\\']).map(|pair| pair.0);
                parent(i) == parent(id)
            }).collect();
            let chosen = if siblings.is_empty() { &candidates } else { &siblings };
            if let [target] = chosen.as_slice() {
                edges[id].insert(*target);
            } else {
                let reason = if chosen.is_empty() { "identity mismatch" } else { "ambiguous" };
                entries[id].resolution_issues.push(format!("{reason}: {} {}", reference.name, reference.version));
            }
        }
    }
    for id in 0..entries.len() {
        let mut paths: Vec<_> = edges[id].iter().map(|&i|entries[i].path.clone()).collect();
        paths.sort();
        entries[id].dependency_paths = paths;
        let mut queue = VecDeque::from([id]);
        let mut seen = BTreeSet::from([id]);
        let mut blockers = BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            for &dep in &edges[cur] {
                if seen.insert(dep) {
                    let target = &entries[dep];
                    if tier_rank(&target.tier) > tier_rank(&entries[id].tier) {
                        blockers.insert(format!("{} ({})", target.assembly_name, target.tier));
                    }
                    queue.push_back(dep);
                }
            }
        }
        entries[id].transitive_blockers = blockers.into_iter().collect();
    }
}

pub fn build_dotnet_closure(snapshots: &[ManagedSnapshot]) -> Option<DotnetClosureReport> {
    if snapshots.is_empty() {
        return None;
    }

    let known_names: BTreeSet<String> = snapshots
        .iter()
        .map(|s| s.info.assembly_name.to_ascii_lowercase())
        .collect();

    let mut tier_counts = BTreeMap::new();
    for key in [TIER1, TIER2, TIER3, TIER4] {
        tier_counts.insert(key.to_string(), 0usize);
    }

    let mut all_ui = BTreeSet::new();
    let mut all_gfx = BTreeSet::new();
    let mut all_lic = BTreeSet::new();
    let mut all_web = BTreeSet::new();
    let mut plugin_host_detected = false;
    let mut total_pinvokes = 0usize;
    let mut total_ui_traces = 0usize;

    struct ShimAccum {
        category: &'static str,
        target: String,
        rule: Option<String>,
        callers: BTreeSet<String>,
        entry_points: BTreeSet<String>,
    }
    let mut shims: BTreeMap<String, ShimAccum> = BTreeMap::new();

    let mut entries: Vec<AssemblyClosureEntry> = Vec::with_capacity(snapshots.len());
    for snap in snapshots {
        let m = &snap.info;
        let mut internal_deps = BTreeSet::new();
        let mut missing_deps = BTreeSet::new();
        let mut ui_fws = BTreeSet::new();
        let mut gfx_fws = BTreeSet::new();
        let mut web_fws = BTreeSet::new();
        let mut plugin_apis = BTreeSet::new();
        let mut lic_libs = BTreeSet::new();
        let mut pinvoke_libs = BTreeSet::new();
        let mut platform_imports = BTreeMap::new();
        let mut reasons = Vec::new();

        for r in &m.references {
            let low = r.name.to_ascii_lowercase();
            if known_names.contains(&low) {
                internal_deps.insert(r.name.clone());
            } else if !is_bcl_assembly(&r.name) && classify_managed_reference(&r.name).is_none() {
                missing_deps.insert(r.name.clone());
            }
            if let Some((rule_id, _)) = classify_managed_reference(&r.name) {
                match rule_id {
                    "win.winforms_suite" | "win.window" => {
                        ui_fws.insert(r.name.clone());
                        all_ui.insert(r.name.clone());
                    }
                    "win.graphics_managed" => {
                        gfx_fws.insert(r.name.clone());
                        all_gfx.insert(r.name.clone());
                    }
                    "win.webview" => {
                        web_fws.insert(r.name.clone());
                        all_web.insert(r.name.clone());
                    }
                    "win.plugin_host" => {
                        plugin_apis.insert(r.name.clone());
                        plugin_host_detected = true;
                    }
                    _ => {}
                }
            }
        }

        for api in &m.os_api_calls {
            let low = api.to_ascii_lowercase();
            if low.starts_with("devexpress.")
                || low.starts_with("telerik.wincontrols")
                || low.starts_with("infragistics.win")
                || low.starts_with("syncfusion.windows.forms")
                || low.starts_with("system.windows.forms")
                || low.contains("messagebox")
            {
                let label = api.split('.').take(2).collect::<Vec<_>>().join(".");
                ui_fws.insert(label.clone());
                all_ui.insert(label);
            } else if low.starts_with("sharpdx.")
                || low.starts_with("vortice.")
                || low.starts_with("slimdx.")
            {
                let label = api.split('.').take(2).collect::<Vec<_>>().join(".");
                gfx_fws.insert(label.clone());
                all_gfx.insert(label);
            } else if low.starts_with("cefsharp.") || low.starts_with("microsoft.web.webview2") {
                let label = api.split('.').take(2).collect::<Vec<_>>().join(".");
                web_fws.insert(label.clone());
                all_web.insert(label);
            } else if low.starts_with("playnite.sdk") {
                plugin_apis.insert(api.clone());
                plugin_host_detected = true;
            }
        }

        total_pinvokes += m.native_imports.len();
        total_ui_traces += m.ui_traces.len();
        for imp in &m.native_imports {
            let platform = import_platform(&imp.library);
            platform_imports.insert(imp.library.clone(), platform.into());
            if platform != "windows" {
                continue;
            }
            let (canon, category, target, rule) = classify_native_dll(&imp.library);
            pinvoke_libs.insert(canon.clone());
            if category == "licensing" {
                lic_libs.insert(canon.clone());
                all_lic.insert(canon.clone());
            } else if category == "graphics" {
                gfx_fws.insert(canon.clone());
                all_gfx.insert(canon.clone());
            } else if category == "webview" {
                web_fws.insert(canon.clone());
                all_web.insert(canon.clone());
            }
            let acc = shims.entry(canon).or_insert_with(|| ShimAccum {
                category,
                target,
                rule: rule.or_else(|| imp.rule.clone()),
                callers: BTreeSet::new(),
                entry_points: BTreeSet::new(),
            });
            acc.callers.insert(m.assembly_name.clone());
            acc.entry_points.insert(imp.entry_point.clone());
        }

        let tier = if !m.il_only || !gfx_fws.is_empty() {
            if !m.il_only {
                reasons.push("mixed-mode or non-IL-only assembly".to_string());
            }
            if !gfx_fws.is_empty() {
                reasons.push(format!(
                    "graphics/Direct3D bindings: {}",
                    gfx_fws.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            TIER4
        } else if !ui_fws.is_empty() || !web_fws.is_empty() || !m.ui_bindings.is_empty() {
            if !ui_fws.is_empty() {
                reasons.push(format!(
                    "UI framework coupling: {}",
                    ui_fws.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !web_fws.is_empty() {
                reasons.push(format!(
                    "embedded WebView coupling: {}",
                    web_fws.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !m.ui_bindings.is_empty() {
                reasons.push(format!("{} XAML/BAML UI bindings", m.ui_bindings.len()));
            }
            TIER3
        } else if !pinvoke_libs.is_empty()
            || !lic_libs.is_empty()
            || !m.os_api_calls.is_empty()
            || !m.winrt_types.is_empty()
            || !plugin_apis.is_empty()
        {
            if !pinvoke_libs.is_empty() {
                reasons.push(format!(
                    "P/Invoke libraries: {}",
                    pinvoke_libs.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !lic_libs.is_empty() {
                reasons.push(format!(
                    "vendor licensing libraries: {}",
                    lic_libs.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !m.os_api_calls.is_empty() {
                reasons.push(format!("{} OS API calls", m.os_api_calls.len()));
            }
            if !m.winrt_types.is_empty() {
                reasons.push(format!("{} WinRT type references", m.winrt_types.len()));
            }
            if !plugin_apis.is_empty() {
                reasons.push(format!(
                    "plugin host APIs: {}",
                    plugin_apis.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            TIER2
        } else {
            reasons.push("pure IL with zero Windows UI, GPU, or P/Invoke coupling".to_string());
            TIER1
        };

        *tier_counts.entry(tier.to_string()).or_insert(0) += 1;

        entries.push(AssemblyClosureEntry {
            path: snap.path.clone(),
            assembly_name: m.assembly_name.clone(),
            assembly_version: m.assembly_version.clone(),
            target_framework: m.target_framework.clone(),
            il_only: m.il_only,
            requires_32bit: m.requires_32bit,
            tier: tier.to_string(),
            reasons,
            culture: m.culture.clone(),
            public_key_token: m.public_key_token.clone(),
            dependency_paths: Vec::new(),
            resolution_issues: Vec::new(),
            internal_dependencies: internal_deps.into_iter().collect(),
            missing_dependencies: missing_deps.into_iter().collect(),
            platform_imports,
            pinvoke_libraries: pinvoke_libs.into_iter().collect(),
            ui_frameworks: ui_fws.into_iter().collect(),
            graphics_frameworks: gfx_fws.into_iter().collect(),
            licensing_libraries: lic_libs.into_iter().collect(),
            webview_frameworks: web_fws.into_iter().collect(),
            plugin_host_apis: plugin_apis.into_iter().collect(),
            ui_trace_count: m.ui_traces.len(),
            transitive_blockers: Vec::new(),
        });
    }

    resolve_dependencies(snapshots, &mut entries);

    entries.sort_by(|a, b| a.assembly_name.cmp(&b.assembly_name).then(a.path.cmp(&b.path)));

    let mut native_shims: Vec<NativeDllShimSpec> = shims
        .into_iter()
        .map(|(library, acc)| NativeDllShimSpec {
            library,
            category: acc.category.to_string(),
            suggested_linux_target: acc.target,
            rule: acc.rule,
            callers: acc.callers.into_iter().collect(),
            entry_points: acc.entry_points.into_iter().collect(),
        })
        .collect();
    native_shims.sort_by(|a, b| a.category.cmp(&b.category).then(a.library.cmp(&b.library)));

    let total_assemblies = entries.len();
    let tier1_count = *tier_counts.get(TIER1).unwrap_or(&0);
    let portable_percent =
        ((tier1_count as f64 / total_assemblies as f64) * 10000.0).round() / 100.0;

    Some(DotnetClosureReport {
        total_assemblies,
        portable_percent,
        tier_counts,
        assemblies: entries,
        native_shims,
        ui_frameworks: all_ui.into_iter().collect(),
        graphics_frameworks: all_gfx.into_iter().collect(),
        licensing_libraries: all_lic.into_iter().collect(),
        webview_frameworks: all_web.into_iter().collect(),
        plugin_host_detected,
        total_pinvokes,
        total_ui_traces,
    })
}

pub fn empty_closure() -> DotnetClosureReport {
    DotnetClosureReport {
        total_assemblies: 0,
        portable_percent: 0.0,
        tier_counts: BTreeMap::new(),
        assemblies: Vec::new(),
        native_shims: Vec::new(),
        ui_frameworks: Vec::new(),
        graphics_frameworks: Vec::new(),
        licensing_libraries: Vec::new(),
        webview_frameworks: Vec::new(),
        plugin_host_detected: false,
        total_pinvokes: 0,
        total_ui_traces: 0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreClrAssemblyCheck {
    pub assembly_name: String,
    pub path: String,
    pub sha256: String,
    pub tier: String,
    pub ok: bool,
    pub exit_code: i32,
    pub loaded_types: usize,
    #[serde(default)]
    pub outcome: String,
    pub attestation: Option<ProbeIdentity>,
    pub missing_assemblies: Vec<String>,
    pub missing_types: Vec<String>,
    pub missing_pinvokes: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeIdentity {
    pub schema_version: u32,
    pub assembly_sha256: String,
    pub host_sha256: String,
    pub runtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreClrVerification {
    pub complete: bool,
    pub schema_version: u32,
    pub host_command: String,
    pub tiers: String,
    pub total_tested: usize,
    pub loaded_count: usize,
    pub min_loaded: usize,
    pub passed: bool,
    pub missing_assemblies: Vec<String>,
    pub missing_types: Vec<String>,
    pub missing_pinvokes: Vec<String>,
    pub results: Vec<CoreClrAssemblyCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotnetProbeReport {
    pub schema_version: u32,
    pub input: String,
    pub tiers: String,
    pub selected_count: usize,
    pub closure: DotnetClosureReport,
    pub selected: Vec<AssemblyClosureEntry>,
    pub emitted_host: Option<String>,
    pub verification: Option<CoreClrVerification>,
}

pub fn select_probe_assemblies(
    closure: &DotnetClosureReport,
    tiers: &str,
) -> Vec<AssemblyClosureEntry> {
    closure
        .assemblies
        .iter()
        .filter(|a| match tiers {
            "tier1" => a.tier == TIER1,
            "tier1-2" => a.tier == TIER1 || a.tier == TIER2,
            _ => true,
        })
        .cloned()
        .collect()
}

pub fn probe_target(path: &Path, entries: &[AssemblyClosureEntry], requested: Option<&str>) -> Result<String> {
    let valid = Regex::new(r"^net([89]|[1-9][0-9])\.0$")?;
    if let Some(tfm) = requested {
        if !valid.is_match(tfm) {
            bail!("expected a CoreCLR host target such as net8.0 or net10.0");
        }
        return Ok(tfm.into());
    }
    let configs = if path.is_dir() {
        fs::read_dir(path)?.map(|e| e.map(|d| d.path())).collect::<std::io::Result<Vec<_>>>()?
    } else {
        vec![path.with_extension("runtimeconfig.json")]
    };
    let mut targets = BTreeSet::new();
    for config in configs {
        if config.is_file() && config.to_string_lossy().ends_with(".runtimeconfig.json") {
            let value: serde_json::Value = serde_json::from_reader(fs::File::open(&config)?)
                .with_context(|| format!("read {}", config.display()))?;
            if let Some(tfm) = value["runtimeOptions"]["tfm"].as_str().filter(|v| valid.is_match(v)) {
                targets.insert(tfm.to_string());
            }
        }
    }
    if targets.is_empty() {
        for framework in entries.iter().filter_map(|e| e.target_framework.as_deref()) {
            let tfm = framework.replace(".NETCoreApp,Version=v", "net");
            if valid.is_match(&tfm) {
                targets.insert(tfm);
            }
        }
    }
    if targets.len() > 1 {
        bail!("multiple runtimes detected {targets:?}, select the entry runtime with --tfm");
    }
    Ok(targets.pop_first().unwrap_or_else(|| "net8.0".into()))
}

pub fn emit_coreclr_probe_host(dest: &Path, target: &str) -> Result<String> {
    fs::create_dir_all(dest)
        .with_context(|| format!("create probe host directory {}", dest.display()))?;
    let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
</Project>
"#;
    let program = r#"using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Text.Json;
using System.Text.RegularExpressions;

if (args.Length < 1)
{
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        ok = false,
        loaded_types = 0,
        missing_assemblies = Array.Empty<string>(),
        missing_types = Array.Empty<string>(),
        missing_pinvokes = Array.Empty<string>(),
        error = "usage: CoreClrProbe <assembly.dll>"
    }));
    return 2;
}

var asmPath = Path.GetFullPath(args[0]);
var shimDir = Environment.GetEnvironmentVariable("LA_SHIM_DIR") ?? Environment.GetEnvironmentVariable("LA_SHIM_LIB_DIR");
var missingAssemblies = new SortedSet<string>(StringComparer.Ordinal);
var missingTypes = new SortedSet<string>(StringComparer.Ordinal);
var missingPinvokes = new SortedSet<string>(StringComparer.Ordinal);

void CollectMessage(string msg)
{
    foreach (Match m in Regex.Matches(msg, @"Could not load file or assembly '([^']+)'"))
        missingAssemblies.Add(m.Groups[1].Value);
    foreach (Match m in Regex.Matches(msg, @"Could not load type '([^']+)'"))
        missingTypes.Add(m.Groups[1].Value);
    foreach (Match m in Regex.Matches(msg, @"Unable to load (?:shared library|DLL) '([^']+)'"))
        missingPinvokes.Add(m.Groups[1].Value);
}

var resolver = new AssemblyDependencyResolver(asmPath);
var alc = new ProbeLoadContext(asmPath, resolver, shimDir);
var loadedTypes = 0;
string? error = null;
var ok = true;
var outcome = "failed";

try
{
    var asm = alc.LoadFromAssemblyPath(asmPath);
    var types = asm.GetTypes();
    var forwarded = asm.GetForwardedTypes();
    loadedTypes = types.Length + forwarded.Length;
    if (types.Any(t => t.IsVisible)) outcome = "inspected";
    else if (forwarded.Length > 0) outcome = "forwarder";
    else if (types.Length > 0) outcome = "internal-only";
    else if (asm.GetName().Name?.EndsWith(".resources", StringComparison.Ordinal) == true
        && !string.IsNullOrEmpty(asm.GetName().CultureName)
        && asm.GetManifestResourceNames().Length > 0) outcome = "resource-only";
    else
    {
        ok = false;
        error = "assembly has no inspectable types or satellite resources";
    }
}
catch (ReflectionTypeLoadException ex)
{
    ok = false;
    loadedTypes = ex.Types.Count(t => t != null);
    outcome = loadedTypes > 0 ? "partial" : "failed";
    foreach (var inner in ex.LoaderExceptions)
    {
        if (inner == null) continue;
        CollectMessage(inner.Message);
        if (inner is FileNotFoundException fnf && !string.IsNullOrEmpty(fnf.FileName))
            missingAssemblies.Add(fnf.FileName);
        if (inner is TypeLoadException tle && !string.IsNullOrEmpty(tle.TypeName))
            missingTypes.Add(tle.TypeName);
        if (inner is DllNotFoundException)
            CollectMessage(inner.Message);
    }
    error = ex.Message;
}
catch (FileNotFoundException ex)
{
    ok = false;
    if (!string.IsNullOrEmpty(ex.FileName))
        missingAssemblies.Add(ex.FileName);
    CollectMessage(ex.Message);
    error = ex.Message;
}
catch (DllNotFoundException ex)
{
    ok = false;
    CollectMessage(ex.Message);
    error = ex.Message;
}
catch (TypeLoadException ex)
{
    ok = false;
    if (!string.IsNullOrEmpty(ex.TypeName))
        missingTypes.Add(ex.TypeName);
    CollectMessage(ex.Message);
    error = ex.Message;
}
catch (Exception ex)
{
    ok = false;
    CollectMessage(ex.Message);
    error = ex.Message;
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    ok,
    attestation = new {
        schema_version = 2,
        assembly_sha256 = HashFile(asmPath),
        host_sha256 = HashFile(Assembly.GetExecutingAssembly().Location),
        runtime = RuntimeInformation.FrameworkDescription + " " + RuntimeInformation.RuntimeIdentifier
    },
    outcome,
    loaded_types = loadedTypes,
    missing_assemblies = missingAssemblies.ToArray(),
    missing_types = missingTypes.ToArray(),
    missing_pinvokes = missingPinvokes.ToArray(),
    error
}));
return ok ? 0 : 1;

static string HashFile(string path)
{
    using var input = File.OpenRead(path);
    return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(input)).ToLowerInvariant();
}

sealed class ProbeLoadContext : AssemblyLoadContext
{
    private readonly AssemblyDependencyResolver _resolver;
    private readonly string _baseDir;
    private readonly string? _shimDir;

    public ProbeLoadContext(
        string asmPath,
        AssemblyDependencyResolver resolver,
        string? shimDir) : base(isCollectible: true)
    {
        _resolver = resolver;
        _baseDir = Path.GetDirectoryName(asmPath) ?? ".";
        _shimDir = shimDir;
    }

    protected override Assembly? Load(AssemblyName assemblyName)
    {
        var resolved = _resolver.ResolveAssemblyToPath(assemblyName);
        if (resolved != null && File.Exists(resolved))
            return LoadFromAssemblyPath(resolved);
        var sibling = Path.Combine(_baseDir, (assemblyName.Name ?? "") + ".dll");
        if (File.Exists(sibling))
            return LoadFromAssemblyPath(sibling);
        return null;
    }

    protected override IntPtr LoadUnmanagedDll(string unmanagedDllName)
    {
        var resolved = _resolver.ResolveUnmanagedDllToPath(unmanagedDllName);
        if (resolved != null && File.Exists(resolved))
            return LoadUnmanagedDllFromPath(resolved);
        if (!string.IsNullOrEmpty(_shimDir))
        {
            var stem = Path.GetFileNameWithoutExtension(unmanagedDllName).ToLowerInvariant();
            foreach (var candidate in new[]
            {
                Path.Combine(_shimDir, unmanagedDllName),
                Path.Combine(_shimDir, "libla_shim_" + stem + ".so"),
                Path.Combine(_shimDir, "lib" + stem + ".so"),
            })
            {
                if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out var handle))
                    return handle;
            }
        }
        return IntPtr.Zero;
    }
}
"#;
    fs::write(dest.join("CoreClrProbe.csproj"), csproj.replace("net8.0", target))
        .with_context(|| format!("write CoreClrProbe.csproj in {}", dest.display()))?;
    fs::write(dest.join("Program.cs"), program)
        .with_context(|| format!("write Program.cs in {}", dest.display()))?;
    Ok(dest.display().to_string())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TypeCount {
    Count(usize),
    Names(Vec<String>),
}

impl TypeCount {
    fn count(&self) -> usize {
        match self {
            Self::Count(n) => *n,
            Self::Names(names) if names.iter().all(|name| !name.trim().is_empty()) => names.len(),
            _ => 0,
        }
    }
}

#[derive(Deserialize)]
struct HostReport {
    ok: bool,
    loaded_types: TypeCount,
    outcome: Option<String>,
    attestation: Option<ProbeIdentity>,
    error: Option<String>,
    #[serde(default)]
    missing_assemblies: Vec<String>,
    #[serde(default)]
    missing_types: Vec<String>,
    #[serde(default)]
    missing_pinvokes: Vec<String>,
}

pub fn complete_evidence(results: &[CoreClrAssemblyCheck]) -> bool {
    let Some(identity) = results.first().and_then(|item| item.attestation.as_ref()) else {
        return false;
    };
    let valid_hash = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    valid_hash(&identity.host_sha256) && !identity.runtime.trim().is_empty() &&
        results.iter().all(|item| {
            item.ok && item.exit_code == 0 && item.error.is_none()
                && item.missing_assemblies.is_empty() && item.missing_types.is_empty() && item.missing_pinvokes.is_empty()
                && match item.outcome.as_str() {
                    "resource-only" => item.loaded_types == 0 && item.assembly_name.ends_with(".resources"),
                    "inspected" | "forwarder" | "internal-only" => item.loaded_types > 0,
                    _ => false,
                }
                && item.attestation.as_ref().is_some_and(|e|
                    e.schema_version == 2 && valid_hash(&item.sha256) && e.assembly_sha256 == item.sha256
                    && e.runtime == identity.runtime && e.host_sha256 == identity.host_sha256)
        })
}

pub fn verify_coreclr_with_host(
    selected: &[AssemblyClosureEntry],
    base_path: &Path,
    tiers: &str,
    host_cmd: &str,
    min_loaded: usize,
    save_proof: Option<&Path>,
) -> Result<CoreClrVerification> {
    let argv = split_command_line(host_cmd);
    if argv.is_empty() {
        bail!("--verify-host command is empty");
    }
    let asm_re = Regex::new(r"Could not load file or assembly '([^']+)'").unwrap();
    let type_re = Regex::new(r"Could not load type '([^']+)'").unwrap();
    let pinvoke_re = Regex::new(r"Unable to load (?:shared library|DLL) '([^']+)'").unwrap();

    let mut all_missing_asm = BTreeSet::new();
    let mut all_missing_types = BTreeSet::new();
    let mut all_missing_pinvokes = BTreeSet::new();
    let mut results = Vec::new();
    let mut loaded_count = 0usize;

    for entry in selected {
        if entry.path.contains('!') {
            results.push(CoreClrAssemblyCheck {
                assembly_name: entry.assembly_name.clone(),
                path: entry.path.clone(),
                sha256: String::new(),
                tier: entry.tier.clone(),
                ok: false,
                exit_code: -1,
                loaded_types: 0,
                outcome: "unverified".into(),
                attestation: None,
                missing_assemblies: Vec::new(),
                missing_types: Vec::new(),
                missing_pinvokes: Vec::new(),
                error: Some(
                    "assembly is inside an archive; unpack first with linux-anything ingest --unpack <dir>"
                        .to_string(),
                ),
            });
            continue;
        }
        let asm_path = if base_path.is_file() {
            base_path.to_path_buf()
        } else {
            base_path.join(&entry.path)
        };
        let sha256 = if asm_path.is_file() {
            file_hash(&asm_path).unwrap_or_default()
        } else {
            String::new()
        };
        let asm_str = asm_path.display().to_string();

        let mut cmd = Command::new(&argv[0]);
        let mut substituted = false;
        for arg in &argv[1..] {
            if arg.contains("{assembly}") {
                cmd.arg(arg.replace("{assembly}", &asm_str));
                substituted = true;
            } else {
                cmd.arg(arg);
            }
        }
        if !substituted {
            cmd.arg(&asm_str);
        }

        let output = cmd
            .output()
            .with_context(|| format!("execute CoreCLR probe host command '{}'", argv[0]))?;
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
        let mut missing_pinvokes = BTreeSet::new();
        for cap in pinvoke_re.captures_iter(&combined) {
            missing_pinvokes.insert(cap[1].to_string());
            all_missing_pinvokes.insert(cap[1].to_string());
        }

        let report = serde_json::from_str::<HostReport>(stdout.trim());
        let mut outcome = String::from("invalid");
        let mut attestation = None;
        let (ok, loaded_types, error) = match report {
            Ok(report) => {
                for (items, per, all) in [
                    (report.missing_assemblies, &mut missing_asm, &mut all_missing_asm),
                    (report.missing_types, &mut missing_types, &mut all_missing_types),
                    (report.missing_pinvokes, &mut missing_pinvokes, &mut all_missing_pinvokes),
                ] {
                    per.extend(items);
                    all.extend(per.iter().cloned());
                }
                attestation = report.attestation;
                let count = report.loaded_types.count();
                outcome = report.outcome.unwrap_or_else(|| if report.ok { "loaded" } else { "failed" }.into());
                let error = report.error.filter(|s| !s.trim().is_empty()).or_else(|| {
                    if !output.status.success() || !report.ok {
                        Some(format!("host rejected assembly (exit {exit_code})"))
                    } else if outcome == "resource-only" {
                        (count != 0 || !entry.assembly_name.ends_with(".resources"))
                            .then(|| "invalid resource-only report".into())
                    } else if !matches!(outcome.as_str(), "loaded" | "inspected" | "internal-only" | "forwarder") {
                        Some(format!("unexpected probe outcome: {outcome}"))
                    } else if count == 0 {
                        Some("host returned 0 loaded types".into())
                    } else {
                        None
                    }
                });
                (error.is_none(), count, error)
            }
            Err(err) => (false, 0, Some(format!("invalid probe response: {err} {}", stderr.trim()))),
        };

        if ok {
            loaded_count += 1;
        }

        results.push(CoreClrAssemblyCheck {
            assembly_name: entry.assembly_name.clone(),
            path: asm_str,
            sha256,
            tier: entry.tier.clone(),
            ok,
            exit_code,
            loaded_types,
            attestation,
            outcome,
            missing_assemblies: missing_asm.into_iter().collect(),
            missing_types: missing_types.into_iter().collect(),
            missing_pinvokes: missing_pinvokes.into_iter().collect(),
            error,
        });
    }

    let total_tested = results.len();
    let passed = loaded_count > 0 && loaded_count >= min_loaded;
    let verification = CoreClrVerification {
        schema_version: 2,
        complete: passed && complete_evidence(&results),
        host_command: host_cmd.to_string(),
        tiers: tiers.to_string(),
        total_tested,
        loaded_count,
        min_loaded,
        passed,
        missing_assemblies: all_missing_asm.into_iter().collect(),
        missing_types: all_missing_types.into_iter().collect(),
        missing_pinvokes: all_missing_pinvokes.into_iter().collect(),
        results,
    };

    if let Some(dest) = save_proof {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        crate::behavior::storage::write(dest, &serde_json::to_vec_pretty(&verification)?, true)
            .with_context(|| format!("write CoreCLR verification proof {}", dest.display()))?;
    }

    Ok(verification)
}
