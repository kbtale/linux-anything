use super::{metrics, model::*, service};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use walkdir::WalkDir;

fn snapshot(root: &Path) -> Result<Map> {
    let mut out = Map::new();
    let mut total = 0;
    for entry in WalkDir::new(root).min_depth(1).follow_root_links(false) {
        let e = entry?;
        ensure!(out.len() < 4096, "too many filesystem entries");
        let name = e
            .path()
            .strip_prefix(root)?
            .to_str()
            .context("non UTF-8 filename")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        safe_path(&name)?;
        let kind = e.file_type();
        let value = if kind.is_dir() {
            "directory".to_owned()
        } else {
            ensure!(kind.is_file(), "cannot observe link or special file {name}");
            total += e.metadata()?.len();
            ensure!(total <= MAX, "filesystem exceeds 32 MiB");
            file_hash(e.path())?
        };
        out.insert(name, value);
    }
    Ok(out)
}

struct Store {
    backend: String,
    path: PathBuf,
    key: String,
    #[cfg(windows)]
    registry: Option<winreg::RegKey>,
}
impl Store {
    fn new(p: &Profile, home: &Path) -> Result<Self> {
        let backend = p.backend()?;
        #[cfg(windows)]
        if backend == "registry" {
            use winreg::{RegKey, enums::*};
            let parent = RegKey::predef(HKEY_CURRENT_USER);
            let name = format!(
                r"Software\LinuxAnything-{}",
                home.parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
            );
            let (key, disp) = parent
                .create_subkey(&name)
                .context("create isolated Registry test key")?;
            ensure!(
                disp == REG_CREATED_NEW_KEY,
                "registry fixture already exists"
            );
            return Ok(Self {
                backend: backend.into(),
                path: name.into(),
                key: p.key.clone(),
                registry: Some(key),
            });
        }
        let path = if backend == "plist" {
            home.join("Library/Preferences/linux-anything.plist")
        } else {
            home.join(".config/linux-anything/preference")
        };
        fs::create_dir_all(path.parent().unwrap())?;
        Ok(Self {
            backend: backend.into(),
            path,
            key: p.key.clone(),
            #[cfg(windows)]
            registry: None,
        })
    }
    fn observe(&self) -> Result<Preference> {
        let mut result = Preference {
            backend: self.backend.clone(),
            key: self.key.clone(),
            raw: None,
            value: None,
        };
        #[cfg(windows)]
        if let Some(reg) = &self.registry {
            match reg.get_value::<String, _>(&self.key) {
                Ok(s) => {
                    result.raw = Some(encode(s.as_bytes()));
                    result.value = Some(s)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            return Ok(result);
        }
        if self.path.try_exists()? {
            ensure!(
                self.path.symlink_metadata()?.is_file(),
                "preference must be a regular file"
            );
            let bytes = read(&self.path, STREAM)?;
            result.raw = Some(encode(&bytes));
            result.value = preference_value(&result.backend, &result.key, &bytes)?;
        }
        Ok(result)
    }
    fn cleanup(&mut self) -> Result<()> {
        #[cfg(windows)]
        if self.registry.take().is_some() {
            winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey(&self.path)?;
        }
        Ok(())
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}
pub fn preference_value(backend: &str, key: &str, bytes: &[u8]) -> Result<Option<String>> {
    match backend {
        "text" | "registry" => Ok(Some(std::str::from_utf8(bytes)?.into())),
        "plist" => {
            let plist = plist::Value::from_reader(std::io::Cursor::new(bytes))?;
            let values = plist
                .as_dictionary()
                .context("expected a property list dictionary")?;
            values
                .get(key)
                .map(|v| {
                    v.as_string()
                        .map(String::from)
                        .context("expected a string preference")
                })
                .transpose()
        }
        _ => bail!("unknown preference backend"),
    }
}

#[cfg(windows)]
struct Group(std::os::windows::io::OwnedHandle);
#[cfg(windows)]
impl Group {
    pub(super) fn attach(child: &Child) -> Result<Self> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::JobObjects::*;
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let job = OwnedHandle::from_raw_handle(h);
            if AssignProcessToJobObject(h, child.as_raw_handle()) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Group(job))
        }
    }
}
#[cfg(windows)]
impl Drop for Group {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0.as_raw_handle(), 1);
        }
    }
}
#[cfg(unix)]
pub(super) struct Group(i32);
#[cfg(unix)]
impl Group {
    pub(super) fn attach(child: &Child) -> Result<Self> {
        Ok(Self(child.id() as i32))
    }
}
#[cfg(unix)]
impl Drop for Group {
    fn drop(&mut self) {
        unsafe {
            libc::kill(-self.0, libc::SIGKILL);
        }
    }
}

struct Capture {
    desktop: Vec<super::desktop::Frame>,
    exit: i32,
    stdout: String,
    stderr: String,
    responses: Vec<service::Response>,
    samples: Vec<metrics::Sample>,
}
fn launch(
    cmd: &mut Command,
    peers: &mut super::peers::Peers,
    step: &Step,
    timeout: u64,
    ready: &Path,
    tokens: &service::Tokens,
    measure: bool,
) -> Result<Capture> {
    let mut input = tempfile::tempfile()?;
    input.write_all(step.stdin.as_bytes())?;
    input.rewind()?;
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    cmd.stdin(input)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    if service::uses_pipe(step) {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    }
    if !step.requests.is_empty() {
        cmd.env("LA_READY_FILE", ready);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let start = Instant::now();
    let mut child = cmd.spawn().context("launch configured program")?;
    let mut responses = vec![];
    let mut peak = None;
    let mut sample = |child: &Child| {
        if measure {
            peak = peak.max(metrics::memory(child))
        }
    };
    let result = (|| -> Result<(i32, Vec<super::desktop::Frame>)> {
        let _group = Group::attach(&child)?;
        sample(&child);
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        let desktop = if step.actions.is_empty() {
            vec![]
        } else {
            super::desktop::drive(
                &mut child,
                &step.actions,
                start + Duration::from_millis(timeout),
                &mut sample,
            )?
        };
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        let desktop = vec![];
        if !step.requests.is_empty() {
            responses = service::drive(
                &mut child,
                step,
                ready,
                start + Duration::from_millis(timeout),
                tokens,
                &mut sample,
            )?;
        }
        loop {
            peers.poll(&child)?;
            sample(&child);
            ensure!(
                stdout.metadata()?.len() <= STREAM && stderr.metadata()?.len() <= STREAM,
                "stream exceeds 1 MiB"
            );
            if let Some(status) = child.try_wait()? {
                return status
                    .code()
                    .context("process terminated without exit code")
                    .map(|exit| (exit, desktop));
            }
            ensure!(
                start.elapsed() < Duration::from_millis(timeout),
                "step timed out after {timeout} ms"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (exit, desktop) = result?;
    let samples = if measure {
        vec![metrics::Sample {
            wall_us: start.elapsed().as_micros() as u64,
            resident_bytes: peak,
        }]
    } else {
        vec![]
    };
    let stream = |file: &mut fs::File| -> Result<String> {
        file.rewind()?;
        let mut bytes = vec![];
        file.take(STREAM + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= STREAM, "stream exceeds 1 MiB");
        tokens.check(&bytes)?;
        Ok(encode(&bytes))
    };
    Ok(Capture {
        desktop,
        exit,
        stdout: stream(&mut stdout)?,
        stderr: stream(&mut stderr)?,
        responses,
        samples,
    })
}
pub fn execute(profile: &Profile, case: &Case, budget: &mut u64) -> Result<Vec<Observation>> {
    run(profile, case, budget, false)
}
pub fn run(
    profile: &Profile,
    case: &Case,
    budget: &mut u64,
    measure: bool,
) -> Result<Vec<Observation>> {
    observed(profile, case, budget, measure, false)
}
pub(super) fn observed(
    profile: &Profile,
    case: &Case,
    budget: &mut u64,
    measure: bool,
    discover: bool,
) -> Result<Vec<Observation>> {
    execute_case(profile, case, budget, measure, discover, None)
}

pub(super) fn installed(
    profile: &Profile,
    case: &Case,
    budget: &mut u64,
    prefix: Option<(&Path, bool)>,
) -> Result<Vec<Observation>> {
    execute_case(profile, case, budget, false, false, prefix)
}

fn execute_case(
    profile: &Profile,
    case: &Case,
    budget: &mut u64,
    measure: bool,
    discover: bool,
    prefix: Option<(&Path, bool)>,
) -> Result<Vec<Observation>> {
    super::desktop::available(case)?;
    super::audio::preflight(profile, case)?;
    super::video::preflight(profile, case)?;
    let exe = profile.executable()?;
    let tokens = service::Tokens::new()?;
    let library = if case.observes("library") {
        let file = clean_path(
            profile
                .library
                .as_ref()
                .context("library case requires a local library path")?
                .canonicalize()?,
        );
        Some((file_hash(&file)?, file))
    } else {
        None
    };
    let tmp = tempfile::Builder::new()
        .prefix("la-")
        .rand_bytes(16)
        .tempdir()?;
    let work = tmp.path().join("work");
    let home = tmp.path().join("home");
    let scratch = tmp.path().join("tmp");
    for d in [&work, &home, &scratch] {
        fs::create_dir(d)?
    }
    for (name, content) in &case.files {
        let p = work.join(name);
        fs::create_dir_all(p.parent().unwrap())?;
        fs::File::create_new(p)?.write_all(content.as_bytes())?;
    }
    for (name, encoded) in &case.binary_files {
        let p = work.join(name);
        fs::create_dir_all(p.parent().unwrap())?;
        fs::File::create_new(p)?.write_all(&decode(encoded)?)?;
    }
    let mut store = case
        .observes("preferences")
        .then(|| Store::new(profile, &home))
        .transpose()?;
    let mut observations = vec![];
    for (i, step) in case.steps.iter().enumerate() {
        ensure!(
            step.run[0] == profile.tool,
            "step tool differs from local profile"
        );
        let takes = super::audio::prepare(profile, step, &work)
            .with_context(|| format!("{} step {} media input", case.id, i + 1))?;
        let video_device = super::video::prepare(profile, step, &work)
            .with_context(|| format!("{} step {} video input", case.id, i + 1))?;
        super::graphics::prepare(step, &work)
            .with_context(|| format!("{} step {} graphics output", case.id, i + 1))?;
        super::multimedia::prepare(step, &work)
            .with_context(|| format!("{} step {} multimedia output", case.id, i + 1))?;
        super::enterprise::prepare(step, &work)
            .with_context(|| format!("{} step {} enterprise output", case.id, i + 1))?;
        super::hw_obs::prepare(step, &work)
            .with_context(|| format!("{} step {} hardware output", case.id, i + 1))?;
        let observer = (discover || !step.effects.is_empty())
            .then(|| super::discovery::Session::new(profile, tmp.path(), i))
            .transpose()?;
        let mut cmd = if let Some((path, true)) = prefix {
            ensure!(
                observer.is_none(),
                "sandbox does not support external tracers"
            );
            super::release::sandbox::wrapped(&exe, path, tmp.path(), &work)?
        } else if let Some(session) = &observer {
            session.command(&exe, step)?
        } else {
            Command::new(&exe)
        };
        cmd.current_dir(&work).env_clear();
        if let Some((path, false)) = prefix {
            super::release::sandbox::restrict(&mut cmd, path, tmp.path())?;
        }
        for key in INHERITED {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd.envs(&profile.env);
        #[cfg(target_os = "linux")]
        if !step.actions.is_empty() {
            super::desktop::linux::configure(&mut cmd)?;
        }
        if let Some((_, path)) = &library {
            cmd.env("LA_LIBRARY", path);
        }
        let log = tmp.path().join(format!("fallback-{i}.log"));
        cmd.env("LA_FALLBACK_LOG", &log);
        for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            cmd.env(key, &home);
        }
        for key in ["TEMP", "TMP", "TMPDIR"] {
            cmd.env(key, &scratch);
        }
        cmd.env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"));
        if let Some(s) = &store {
            cmd.env("LA_BACKEND", &s.backend)
                .env("LA_PREFERENCE", &s.path);
        }
        if let Some(script) = &profile.script {
            cmd.arg(clean_path(script.canonicalize()?));
        }
        cmd.args(&profile.args).args(&step.run[1..]);
        if let Some(session) = &observer {
            session.configure(&mut cmd)?;
        }
        let mut peers = super::peers::Peers::start(&mut cmd, step, &tokens, &work)?;
        let Capture {
            desktop,
            exit,
            stdout,
            stderr,
            responses,
            samples,
        } = launch(
            &mut cmd,
            &mut peers,
            step,
            profile.timeout_ms,
            &tmp.path().join(format!("ready-{i}")),
            &tokens,
            measure,
        )
        .with_context(|| format!("{} step {}", case.id, i + 1))?;
        let (audio, midi) =
            super::audio::observe(step, &work, takes, &tokens).with_context(|| {
                let bytes = decode(&stderr).unwrap_or_default();
                let tail = String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(400)..]);
                format!(
                    "{} step {} media export (exit {exit}, stderr {tail:?})",
                    case.id,
                    i + 1
                )
            })?;
        let video =
            super::video::observe(step, &work, video_device, &tokens).with_context(|| {
                let bytes = decode(&stderr).unwrap_or_default();
                let tail = String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(500)..]);
                format!(
                    "{} step {} video (exit {exit}, stderr {tail:?})",
                    case.id,
                    i + 1
                )
            })?;
        let mut observer_errors = Map::new();
        let graphics = super::graphics::observe(step, &work, &tokens).unwrap_or_else(|e| {
            observer_errors.insert("graphics".into(), format!("{e:#}"));
            None
        });
        let multimedia = super::multimedia::observe(step, &work, &tokens).unwrap_or_else(|e| {
            observer_errors.insert("multimedia".into(), format!("{e:#}"));
            None
        });
        let hardware = peers
            .hardware()
            .map(|cap| super::hw_obs::observe(step, &work, &tokens, cap))
            .transpose()?;
        let enterprise = if let Some(mut cap) = peers.enterprise() {
            let spec = step.enterprise.as_ref().unwrap();
            let before = super::enterprise::sample(&work, spec, &tokens)?;
            if spec.require_restart_persisted || spec.require_locale_invariant {
                cmd.env("LA_ENTERPRISE_PHASE", "restart")
                    .env("LC_ALL", "de_DE.UTF-8");
                let second = launch(
                    &mut cmd,
                    &mut peers,
                    step,
                    profile.timeout_ms,
                    &tmp.path().join(format!("restart-{i}")),
                    &tokens,
                    false,
                )?;
                let after = super::enterprise::sample(&work, spec, &tokens)?;
                cap.restart_persisted = second.exit == 0
                    && !before.0.is_empty()
                    && before.0 == after.0
                    && after.2 == before.0;
                cap.locales_tested = vec!["C".into(), "de_DE.UTF-8".into()];
                cap.decimal_invariant =
                    second.exit == 0 && before.1 == "1234.50" && after.1 == before.1;
            }
            cap.serialized_decimal = before.1;
            cap.persisted_sha256 = digest(&before.0);
            Some(cap)
        } else {
            None
        };
        tokens.check(&serde_json::to_vec(&observer_errors)?)?;
        let trace = observer.map(|session| session.finish(exit)).transpose()?;
        if let Some(trace) = &trace {
            tokens.check(&serde_json::to_vec(trace)?)?;
        }
        let observation = Observation {
            observer_errors,
            trace,
            video,
            graphics,
            multimedia,
            enterprise,
            hardware,
            media_repeats: vec![],
            audio,
            midi,
            desktop,
            samples,
            responses,
            library_sha256: library.as_ref().map(|v| v.0.clone()),
            fallbacks: if log.try_exists()? {
                String::from_utf8(read(&log, STREAM)?)?
                    .lines()
                    .map(str::to_owned)
                    .collect()
            } else {
                vec![]
            },
            step: i + 1,
            exit,
            stdout,
            stderr,
            filesystem: case
                .observes("filesystem")
                .then(|| snapshot(&work))
                .transpose()?,
            preference: store.as_ref().map(Store::observe).transpose()?,
        };
        if case.observes("credentials") {
            tokens.check(&serde_json::to_vec(&observation)?)?;
            if let Some(raw) = observation.preference.as_ref().and_then(|p| p.raw.as_ref()) {
                tokens.check(&decode(raw)?)?;
            }
        }
        *budget = budget
            .checked_sub(serde_json::to_vec(&observation)?.len() as u64)
            .context("observation budget exceeds 32 MiB")?;
        observations.push(observation);
    }
    if let Some(s) = &mut store {
        s.cleanup()?
    }
    tmp.close().context("could not reset case workspace")?;
    Ok(observations)
}
