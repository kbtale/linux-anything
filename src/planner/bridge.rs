use super::graph::Task;
use crate::{
    behavior::{
        model::{Map, safe_path},
        storage,
    },
    ingest::closure::NativeDllShimSpec,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path};

fn load_ingest_shims() -> Vec<NativeDllShimSpec> {
    let p = Path::new(".linux-anything/ingest-plan.json");
    let Ok(bytes) = fs::read(p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return Vec::new();
    };
    serde_json::from_value(v["native_shims"].clone()).unwrap_or_default()
}

fn csharp_resolver_source(task_id: &str, shims: &[NativeDllShimSpec]) -> String {
    let mut entries_src = String::new();
    let mut added: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for s in shims {
        if crate::ingest::closure::import_platform(&s.library) != "windows" {
            continue;
        }
        let stem = s.library.trim_end_matches(".dll");
        let linux_lib = match s.category.as_str() {
            "graphics" if stem == "d3d11" => "libdxvk_d3d11.so".to_string(),
            "graphics" if stem == "dxgi" => "libdxvk_dxgi.so".to_string(),
            "graphics" if stem.starts_with("d3dcompiler_") => "libvkd3d-shader.so.1".to_string(),
            "graphics" => "libdxvk_d3d11.so".to_string(),
            "licensing" if stem.starts_with("rlm") => "librlm.so".to_string(),
            "licensing" if stem.starts_with("lmgr") => "liblmgr.so".to_string(),
            "licensing" if stem.starts_with("hasp_windows") => "libhasp_linux_x86_64.so".to_string(),
            "webview" => "libwebkit2gtk-4.1.so".to_string(),
            _ => format!("libla_shim_{stem}.so"),
        };
        added.insert(s.library.to_ascii_lowercase(), (linux_lib, s.entry_points.clone()));
    }
    if added.is_empty() {
        if task_id.eq_ignore_ascii_case("graphics") {
            added.insert("d3d11.dll".into(), ("libdxvk_d3d11.so".into(), vec![]));
            added.insert("dxgi.dll".into(), ("libdxvk_dxgi.so".into(), vec![]));
            added.insert("d3dcompiler_47.dll".into(), ("libvkd3d-shader.so.1".into(), vec![]));
        } else if task_id.eq_ignore_ascii_case("licensing") {
            added.insert("rlm.dll".into(), ("librlm.so".into(), vec![]));
        }
    }
    for (win_dll, (linux_so, _)) in &added {
        let stem = win_dll.trim_end_matches(".dll");
        entries_src.push_str(&format!(
            "        [\"{win_dll}\"] = new[] {{ \"{linux_so}\", \"lib{stem}.so\" }},\n"
        ));
    }
    format!(
        r#"using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace LinuxAnything.Bridge;

public static class LinuxDllImportResolver
{{
    private static readonly Dictionary<string, string[]> LibraryMap = new(StringComparer.OrdinalIgnoreCase)
    {{
{entries_src}    }};

    public static void Register(params Assembly[] assemblies)
    {{
        foreach (var assembly in assemblies)
        {{
            NativeLibrary.SetDllImportResolver(assembly, Resolve);
        }}
    }}

    public static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {{
        if (string.IsNullOrWhiteSpace(libraryName))
        {{
            return IntPtr.Zero;
        }}
        string key = NormalizeKey(libraryName);
        if (!LibraryMap.TryGetValue(key, out var candidates))
        {{
            return IntPtr.Zero;
        }}
        return TryLoadCandidates(candidates, assembly, searchPath);
    }}

    private static string NormalizeKey(string libraryName)
    {{
        string trimmed = Path.GetFileName(libraryName.Trim());
        if (!trimmed.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {{
            return trimmed + ".dll";
        }}
        return trimmed;
    }}

    private static IntPtr TryLoadCandidates(string[] candidates, Assembly assembly, DllImportSearchPath? searchPath)
    {{
        string? shimDir = Environment.GetEnvironmentVariable("LA_SHIM_DIR") ?? Environment.GetEnvironmentVariable("LA_SHIM_LIB_DIR");
        string? vendorDir = Environment.GetEnvironmentVariable("LA_VENDOR_LIB_DIR");
        foreach (var candidate in candidates)
        {{
            if (!string.IsNullOrEmpty(shimDir))
            {{
                string fromShim = Path.Combine(shimDir, candidate);
                if (NativeLibrary.TryLoad(fromShim, out var handle))
                {{
                    return handle;
                }}
            }}
            if (!string.IsNullOrEmpty(vendorDir))
            {{
                string fromVendor = Path.Combine(vendorDir, candidate);
                if (NativeLibrary.TryLoad(fromVendor, out var handle))
                {{
                    return handle;
                }}
            }}
            if (NativeLibrary.TryLoad(candidate, assembly, searchPath, out var defaultHandle))
            {{
                return defaultHandle;
            }}
        }}
        return IntPtr.Zero;
    }}
}}
"#
    )
}

pub fn generate(task: &Task, domain: Option<&str>, apply: bool) -> Result<Value> {
    let name = &task.id;
    safe_path(name)?;
    let resolved = super::subsystem::resolve_domain(name, domain, &task.rules)?;
    let directory = format!("linux/{name}");
    let mut files = Map::new();
    let driver = format!(
        r#"import argparse
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("baseline")
parser.add_argument("--build", default="linux")
parser.add_argument("--cli", default="linux-anything")
args = parser.parse_args()
project = Path(__file__).resolve().parents[2]
common = dict(cwd=project, check=True)
subprocess.run([args.cli, "replay", "--baseline", args.baseline, "--build", args.build, "--case", "{name}"], **common)
subprocess.run([args.cli, "gate", "--scope", "{name}"], **common)
"#
    );
    files.insert(format!("{directory}/verify.py"), driver);
    let mut contract = json!({
        "task": name,
        "prerequisites": task.depends,
        "rules": task.rules,
        "cases": task.scenarios,
        "locations": task.locations,
    });
    if let Some(d) = resolved {
        contract["boundary_domain"] = json!(d.as_str());
        contract["interface"] = super::subsystem::domain_contract(d);
        for (path, content) in super::subsystem::domain_files(name, d) {
            files.insert(path, content);
        }
    }
    let all_shims = load_ingest_shims();
    let matched_shims: Vec<NativeDllShimSpec> = all_shims
        .into_iter()
        .filter(|s| match name.as_str() {
            "graphics" => s.category == "graphics",
            "licensing" => s.category == "licensing",
            "webview" => s.category == "webview",
            "native-shims" => s.category == "win32" || s.category == "other",
            _ => false,
        })
        .collect();
    let has_dotnet_rule = task.rules.keys().any(|r| {
        matches!(
            r.as_str(),
            "win.graphics_managed"
                | "win.licensing"
                | "win.winforms_suite"
                | "win.webview"
                | "win.plugin_host"
                | "interop.native"
        )
    });
    if has_dotnet_rule || !matched_shims.is_empty() {
        let resolver_path = format!("{directory}/DllImportResolver.cs");
        contract["csharp_resolver"] = json!(resolver_path);
        let probe_path = format!("{directory}/shim_probe.py");
        contract["native_probe"] = json!({"path":probe_path, "abi":"cdecl-i32", "imports":matched_shims});
        files.insert(probe_path, include_str!("../../templates/shim_probe.py").into());
        files.insert(
            resolver_path,
            csharp_resolver_source(name, &matched_shims),
        );
    }
    files.insert(
        format!("{directory}/contract.json"),
        serde_json::to_string_pretty(&contract)?,
    );
    if matches!(name.as_str(), "settings" | "preferences") && domain.is_none() {
        files.insert(format!("{directory}/Cargo.toml"),"[package]\nname = \"la-preferences\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n".into());
        files.insert(
            format!("{directory}/src/main.rs"),
            include_str!("../../templates/preferences.rs").into(),
        );
    }
    let mut new = vec![];
    for (file, text) in &files {
        let path = Path::new(file);
        for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(m) = fs::symlink_metadata(p) {
                ensure!(!m.is_symlink(), "refusing symbolic link {}", p.display());
            }
        }
        if path.try_exists()? {
            ensure!(
                fs::read(path)? == text.as_bytes(),
                "refusing to overwrite {file}"
            )
        } else {
            new.push(file)
        }
    }
    if apply {
        for file in &new {
            let path = Path::new(file);
            fs::create_dir_all(path.parent().unwrap())?;
            storage::write(path, files[*file].as_bytes(), false)?;
        }
    }
    Ok(json!({"task":name,"apply":apply,"new_files":new,"files":files}))
}
