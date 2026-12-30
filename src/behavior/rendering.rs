use serde_json::{Value, json};

pub(super) fn capture() -> Value {
    let mut data =
        json!({"backend":super::desktop_backend(),"session":super::desktop_environment()});
    for name in [
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "GTK_THEME",
        "XDG_CURRENT_DESKTOP",
        "QT_SCALE_FACTOR",
        "QT_FONT_DPI",
        "GDK_BACKEND",
        "GSK_RENDERER",
        "QT_QPA_PLATFORM",
        "XDG_SESSION_TYPE",
    ] {
        if let Ok(v) = std::env::var(name)
            && !v.is_empty()
            && v.len() <= 128
            && v.chars()
                .all(|c| c.is_alphanumeric() || "-_.: @".contains(c))
        {
            data[name] = json!(v)
        }
    }
    #[cfg(target_os = "linux")]
    linux(&mut data);
    #[cfg(windows)]
    windows(&mut data);
    data
}

#[cfg(target_os = "linux")]
fn linux(data: &mut Value) {
    use std::{
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    fn probe(bin: &str, args: &[&str]) -> Option<String> {
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let end = Instant::now() + Duration::from_millis(750);
        while child.try_wait().ok()?.is_none() {
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()
    }
    for family in ["sans-serif", "serif", "monospace"] {
        if let Some(v) = probe(
            "/usr/bin/fc-match",
            &[
                "--format",
                "%{family} %{fontversion} %{antialias} %{hintstyle} %{rgba}",
                family,
            ],
        ) {
            data["fontconfig"][family] = json!(v.trim());
        }
    }
    if super::desktop::linux::backend().ok() == Some("x11")
        && let Some(s) = probe("/usr/bin/xwininfo", &["-root"])
    {
        for line in s.lines().map(str::trim) {
            if let Some((name, val)) = line.split_once(':')
                && matches!(name, "Width" | "Height" | "Depth")
            {
                data[name] = json!(val.trim())
            }
        }
    }
}

#[cfg(windows)]
fn windows(data: &mut Value) {
    use ::windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let user = RegKey::predef(HKEY_CURRENT_USER);
    data["screen"] =
        unsafe { json!([GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)]) };
    if let Ok(d) = user.open_subkey(r"Control Panel\Desktop") {
        for name in [
            "LogPixels",
            "FontSmoothingType",
            "FontSmoothingGamma",
            "FontSmoothingOrientation",
        ] {
            data[name] = json!(d.get_value::<u32, _>(name).ok())
        }
        data["smoothing"] = json!(d.get_value::<String, _>("FontSmoothing").ok());
    }
    if let Ok(theme) =
        user.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
    {
        data["light"] = json!(theme.get_value::<u32, _>("AppsUseLightTheme").ok());
    }
    if let Ok(intl) = user.open_subkey(r"Control Panel\International") {
        data["locale"] = json!(intl.get_value::<String, _>("LocaleName").ok());
    }
    for name in ["segoeui.ttf", "consola.ttf", "arial.ttf"] {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let path = std::path::PathBuf::from(root).join("Fonts").join(name);
            data["fonts"][name] = json!(super::model::file_hash(&path).ok());
        }
    }
}
