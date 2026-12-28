use crate::{Options, analyze};
use anyhow::Result;
use clap::Subcommand;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};
use walkdir::WalkDir;

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Inventory local host peripherals and project driver dependencies")]
    Hardware {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Serialize)]
struct HostDevice {
    class: String,
    name: String,
    instance_id: String,
    status: String,
}

#[derive(Serialize)]
struct ProjectDriver {
    file: String,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    driver_ver: Option<String>,
    hardware_ids: Vec<String>,
    linux_replacement: &'static str,
}

fn linux_replacement(class: Option<&str>, kind: &str) -> &'static str {
    let low = class.unwrap_or("").to_ascii_lowercase();
    if low.contains("hid") {
        "hidapi / hidraw / uhid with scoped udev TAG+=\"uaccess\" rule"
    } else if low.contains("usb") {
        "libusb with scoped udev TAG+=\"uaccess\" rule"
    } else if low.contains("print") {
        "CUPS and org.freedesktop.portal.Print"
    } else if low.contains("image") || low.contains("scan") {
        "SANE scanner backend"
    } else if kind == "kext" || kind == "dext" {
        "Review IOKit/DriverKit interface for userspace libusb/hidapi/udev replacement"
    } else if kind == "sys" {
        "Kernel driver (.sys) cannot run on Linux; replace with userspace library or kernel module"
    } else {
        "Userspace libusb/hidapi/udev review"
    }
}

#[cfg(windows)]
fn host_devices(warnings: &mut Vec<String>) -> Vec<HostDevice> {
    let script = "Get-PnpDevice -Status OK -ErrorAction SilentlyContinue | Where-Object { $_.Class -eq 'HIDClass' -or $_.Class -eq 'USB' -or $_.Class -eq 'Printer' -or $_.Class -eq 'Image' } | Select-Object -First 64 Class, FriendlyName, InstanceId, Status | ConvertTo-Json -Compress";
    let out = match Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            warnings.push(format!("PnP inventory unavailable: {e}"));
            return Vec::new();
        }
    };
    if !out.status.success() {
        warnings.push("PnP inventory returned non-zero status".into());
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("PnP JSON parse failed: {e}"));
            return Vec::new();
        }
    };
    let items: Vec<Value> = if let Some(arr) = parsed.as_array() {
        arr.clone()
    } else if parsed.is_object() {
        vec![parsed]
    } else {
        Vec::new()
    };
    items
        .into_iter()
        .map(|v| HostDevice {
            class: v["Class"].as_str().unwrap_or("unknown").to_owned(),
            name: v["FriendlyName"].as_str().unwrap_or("unnamed").to_owned(),
            instance_id: v["InstanceId"].as_str().unwrap_or("").to_owned(),
            status: v["Status"].as_str().unwrap_or("unknown").to_owned(),
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn host_devices(warnings: &mut Vec<String>) -> Vec<HostDevice> {
    let mut devices = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") {
        for entry in entries.flatten().take(64) {
            let p = entry.path();
            let vid = fs::read_to_string(p.join("idVendor"))
                .ok()
                .map(|s| s.trim().to_owned());
            let pid = fs::read_to_string(p.join("idProduct"))
                .ok()
                .map(|s| s.trim().to_owned());
            let (Some(vid), Some(pid)) = (vid, pid) else {
                continue;
            };
            let product = fs::read_to_string(p.join("product"))
                .ok()
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|| "USB device".into());
            let mfg = fs::read_to_string(p.join("manufacturer"))
                .ok()
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let name = if mfg.is_empty() {
                product
            } else {
                format!("{mfg} {product}")
            };
            devices.push(HostDevice {
                class: "USB".into(),
                name,
                instance_id: format!("USB\\VID_{vid}&PID_{pid}"),
                status: "OK".into(),
            });
        }
    }
    if let Ok(entries) = fs::read_dir("/sys/bus/hid/devices") {
        for entry in entries.flatten().take(64) {
            let fname = entry.file_name().to_string_lossy().to_string();
            devices.push(HostDevice {
                class: "HIDClass".into(),
                name: format!("HID {fname}"),
                instance_id: fname,
                status: "OK".into(),
            });
        }
    }
    if let Ok(entries) = fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.starts_with("hidraw") {
                devices.push(HostDevice {
                    class: "HIDRaw".into(),
                    name: format!("/dev/{fname}"),
                    instance_id: fname,
                    status: "OK".into(),
                });
            }
        }
    }
    if let Ok(out) = Command::new("lpstat").arg("-p").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines().take(32) {
            if let Some(rest) = line.strip_prefix("printer ") {
                let name = rest.split_whitespace().next().unwrap_or("printer");
                devices.push(HostDevice {
                    class: "Printer".into(),
                    name: name.to_owned(),
                    instance_id: format!("CUPS:{name}"),
                    status: "OK".into(),
                });
            }
        }
    }
    if let Ok(out) = Command::new("scanimage").arg("-L").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines().take(32) {
            if line.starts_with("device ") {
                devices.push(HostDevice {
                    class: "Image".into(),
                    name: line.to_owned(),
                    instance_id: "SANE".into(),
                    status: "OK".into(),
                });
            }
        }
    }
    if devices.is_empty() {
        warnings.push("No USB/HID/printer/scanner devices exposed in container or host".into());
    }
    devices
}

#[cfg(not(any(windows, target_os = "linux")))]
fn host_devices(warnings: &mut Vec<String>) -> Vec<HostDevice> {
    warnings.push("Host peripheral enumeration not implemented on this OS".into());
    Vec::new()
}

fn parse_inf(text: &str) -> (Option<String>, Option<String>, Option<String>, Vec<String>) {
    let mut section = String::new();
    let mut class = None;
    let mut provider = None;
    let mut driver_ver = None;
    let mut hids = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if section == "version"
            && let Some((k, v)) = line.split_once('=')
        {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_owned();
            match key.as_str() {
                "class" => class = Some(val),
                "provider" => provider = Some(val),
                "driverver" => driver_ver = Some(val),
                _ => {}
            }
        }
        let upper = line.to_ascii_uppercase();
        for prefix in ["USB\\VID_", "HID\\VID_", "PCI\\VEN_"] {
            let mut search = upper.as_str();
            while let Some(pos) = search.find(prefix) {
                let slice = &search[pos..];
                let end = slice
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '\\' | '_' | '&')))
                    .unwrap_or(slice.len());
                hids.insert(slice[..end].to_owned());
                search = &slice[end..];
            }
        }
    }
    (class, provider, driver_ver, hids.into_iter().collect())
}

fn project_inventory(root: &Path, warnings: &mut Vec<String>) -> (Vec<ProjectDriver>, Vec<Value>) {
    let mut drivers = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !e.file_type().is_dir()
                || !matches!(
                    e.file_name().to_str(),
                    Some(".git" | "target" | "node_modules" | ".linux-anything")
                )
        })
    {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        let Some(ext) = ext else { continue };
        if !matches!(ext.as_str(), "inf" | "sys" | "kext" | "dext") {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if ext == "inf" && entry.file_type().is_file() {
            let text = fs::read_to_string(path).unwrap_or_default();
            let (class, provider, driver_ver, hardware_ids) = parse_inf(&text);
            let repl = linux_replacement(class.as_deref(), &ext);
            drivers.push(ProjectDriver {
                file: rel,
                kind: ext,
                class,
                provider,
                driver_ver,
                hardware_ids,
                linux_replacement: repl,
            });
        } else {
            let repl = linux_replacement(None, &ext);
            drivers.push(ProjectDriver {
                file: rel,
                kind: ext,
                class: None,
                provider: None,
                driver_ver: None,
                hardware_ids: Vec::new(),
                linux_replacement: repl,
            });
        }
    }
    let mut findings = Vec::new();
    match analyze(root, &Options::default()) {
        Ok(report) => {
            for f in report.findings {
                if matches!(
                    f.rule,
                    "win.drivers"
                        | "win.usb_hid"
                        | "win.print_scan"
                        | "mac.hardware"
                        | "linux.hardware"
                ) {
                    findings.push(json!({
                        "rule": f.rule,
                        "api": f.api,
                        "file": f.site.file,
                        "line": f.site.line,
                        "symbol": f.site.symbol,
                        "state": f.site.state,
                        "recommendation": f.recommendation,
                    }));
                }
            }
        }
        Err(e) => warnings.push(format!("hardware source analysis failed: {e}")),
    }
    (drivers, findings)
}

impl Action {
    pub fn run(&self, json_output: bool) -> Result<ExitCode> {
        let Self::Hardware { path } = self;
        let mut warnings = Vec::new();
        let host = host_devices(&mut warnings);
        let (drivers, findings) = match path {
            Some(root) => project_inventory(root, &mut warnings),
            None => (Vec::new(), Vec::new()),
        };
        let value = json!({
            "schema_version": 1,
            "host_os": std::env::consts::OS,
            "host_arch": std::env::consts::ARCH,
            "host_devices": host,
            "project_drivers": drivers,
            "hardware_findings": findings,
            "warnings": warnings,
        });
        if json_output {
            println!("{value}");
        } else {
            println!(
                "{} host devices | {} project drivers | {} hardware API findings",
                value["host_devices"].as_array().map_or(0, Vec::len),
                value["project_drivers"].as_array().map_or(0, Vec::len),
                value["hardware_findings"].as_array().map_or(0, Vec::len),
            );
            for d in value["project_drivers"].as_array().into_iter().flatten() {
                println!(
                    "  {} [{}] -> {}",
                    d["file"].as_str().unwrap_or_default(),
                    d["class"]
                        .as_str()
                        .unwrap_or(d["kind"].as_str().unwrap_or_default()),
                    d["linux_replacement"].as_str().unwrap_or_default()
                );
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}
