use super::managed::{ManagedInfo, is_versioned_lib};
use crate::rules;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    pub internal_dependencies: Vec<String>,
    pub missing_dependencies: Vec<String>,
    pub pinvoke_libraries: Vec<String>,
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
            internal_dependencies: internal_deps.into_iter().collect(),
            missing_dependencies: missing_deps.into_iter().collect(),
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

    // Build lookup by lowercase assembly name to compute transitive blockers.
    let mut name_to_tier: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in &entries {
        let key = e.assembly_name.to_ascii_lowercase();
        name_to_tier.insert(key.clone(), (e.assembly_name.clone(), e.tier.clone()));
        adj.insert(
            key,
            e.internal_dependencies
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        );
    }

    for e in &mut entries {
        let own_key = e.assembly_name.to_ascii_lowercase();
        let own_rank = tier_rank(&e.tier);
        let mut seen = BTreeSet::new();
        seen.insert(own_key.clone());
        let mut queue = VecDeque::new();
        queue.push_back(own_key);
        let mut blockers = BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            if let Some(deps) = adj.get(&cur) {
                for dep in deps {
                    if !seen.insert(dep.clone()) {
                        continue;
                    }
                    if let Some((dep_name, dep_tier)) = name_to_tier.get(dep)
                        && tier_rank(dep_tier) > own_rank
                    {
                        blockers.insert(format!("{dep_name} ({dep_tier})"));
                    }
                    queue.push_back(dep.clone());
                }
            }
        }
        e.transitive_blockers = blockers.into_iter().collect();
    }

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
