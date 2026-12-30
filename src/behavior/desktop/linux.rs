use super::{Action, Case, Frame};
use crate::behavior::model::MAX;
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    io::{Read, Seek},
    os::unix::process::CommandExt,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const DRIVER: &str = concat!(include_str!("portal.py"), "\n", include_str!("atspi.py"));
const PYTHON: &str = "/usr/bin/python3";
const SESSION: [&str; 11] = [
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
    "AT_SPI_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP",
    "GDK_SCALE",
    "GDK_DPI_SCALE",
    "XDG_SESSION_DESKTOP",
];

pub fn backend() -> Result<&'static str> {
    let present = |key| env::var_os(key).is_some_and(|s| !s.is_empty());
    let mode = env::var("LA_DESKTOP_SESSION")
        .or_else(|_| env::var("XDG_SESSION_TYPE"))
        .unwrap_or_default();
    match mode.as_str() {
        "wayland" if present("WAYLAND_DISPLAY") && present("XDG_RUNTIME_DIR") => Ok("wayland"),
        "x11" if present("DISPLAY") => Ok("x11"),
        "" | "tty" if present("WAYLAND_DISPLAY") && present("XDG_RUNTIME_DIR") => Ok("wayland"),
        "" | "tty" if present("DISPLAY") => Ok("x11"),
        _ => bail!(
            "desktop capture unavailable: select a running X11 or Wayland session with LA_DESKTOP_SESSION"
        ),
    }
}

pub fn available(case: &Case) -> Result<()> {
    let session = backend()?;
    ensure!(
        env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || env::var_os("XDG_RUNTIME_DIR").is_some(),
        "Linux AT-SPI requires a D-Bus session"
    );
    ensure!(
        std::path::Path::new(PYTHON).is_file(),
        "Linux AT-SPI requires /usr/bin/python3 and PyGObject"
    );
    if session == "wayland" {
        for a in case.steps.iter().flat_map(|s| &s.actions) {
            ensure!(
                !matches!(
                    a,
                    Action::Resize { .. } | Action::Chord { .. } | Action::Pointer { .. }
                ),
                "extended pointer, resize and chord input requires X11"
            );
            if matches!(a, Action::Key { .. }) {
                ensure!(
                    matches!(
                        env::var("LA_WAYLAND_INPUT").as_deref(),
                        Ok("portal" | "wtype")
                    ),
                    "Wayland keyboard requires LA_WAYLAND_INPUT=portal or wtype"
                );
            }
            if a.region().is_some() {
                ensure!(
                    matches!(
                        env::var("LA_WAYLAND_CAPTURE").as_deref(),
                        Ok("portal" | "sway")
                    ),
                    "Wayland visual checks require LA_WAYLAND_CAPTURE=portal or sway"
                );
            }
        }
    }
    Ok(())
}

pub fn configure(cmd: &mut Command) -> Result<()> {
    let mode = backend()?;
    for key in SESSION {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if mode == "x11" {
        if env::var_os("XAUTHORITY").is_none()
            && let Some(home) = env::var_os("HOME")
        {
            cmd.env(
                "XAUTHORITY",
                std::path::PathBuf::from(home).join(".Xauthority"),
            );
        }
        cmd.env_remove("WAYLAND_DISPLAY");
    } else {
        cmd.env_remove("DISPLAY");
    }
    cmd.env("GDK_BACKEND", mode)
        .env("XDG_SESSION_TYPE", mode)
        .env(
            "QT_QPA_PLATFORM",
            if mode == "x11" { "xcb" } else { "wayland" },
        )
        .env("GTK_A11Y", "atspi")
        .env("QT_LINUX_ACCESSIBILITY_ALWAYS_ON", "1");
    Ok(())
}

pub fn drive(
    child: &mut Child,
    actions: &[Action],
    end: Instant,
    sample: &mut impl FnMut(&Child),
) -> Result<Vec<Frame>> {
    let mut input = tempfile::tempfile()?;
    serde_json::to_writer(&mut input, actions)?;
    input.rewind()?;
    let mut output = tempfile::tempfile()?;
    let mut errors = tempfile::tempfile()?;
    let mut helper = Command::new(PYTHON)
        .args(["-I", "-c", DRIVER, backend()?])
        .arg(child.id().to_string())
        .arg(
            end.saturating_duration_since(Instant::now())
                .as_millis()
                .to_string(),
        )
        .stdin(input)
        .stdout(output.try_clone()?)
        .stderr(errors.try_clone()?)
        .process_group(0)
        .spawn()
        .context("starting Linux AT-SPI driver")?;
    let _group = super::super::runner::Group::attach(&helper)?;
    let status = (|| -> Result<_> {
        loop {
            sample(child);
            ensure!(
                output.metadata()?.len() <= MAX && errors.metadata()?.len() <= 65536,
                "oversized AT-SPI response"
            );
            if let Some(status) = helper.try_wait()? {
                return Ok(status);
            }
            ensure!(
                Instant::now() < end,
                "desktop step timed out while waiting for AT-SPI"
            );
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if status.is_err() {
        let _ = helper.kill();
        let _ = helper.wait();
    }
    if !status?.success() {
        errors.rewind()?;
        let mut msg = String::new();
        errors.take(65536).read_to_string(&mut msg)?;
        bail!("Linux AT-SPI failed: {}", msg.trim());
    }
    output.rewind()?;
    serde_json::from_reader(output.take(MAX)).context("invalid AT-SPI response")
}
