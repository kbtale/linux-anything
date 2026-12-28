use super::*;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Protocol {
    initialize: Vec<String>,
    migrate: Vec<String>,
    export: Vec<String>,
}

impl Protocol {
    pub(super) fn validate(&self) -> Result<()> {
        for args in [&self.initialize, &self.migrate, &self.export] {
            ensure!(
                !args.is_empty() && args.iter().all(|s| !s.contains('\0')),
                "missing or invalid state protocol arguments"
            );
        }
        Ok(())
    }
}

fn inventory_data(root: &Path) -> Result<Map> {
    let mut files = Map::new();
    let mut bytes = 0;
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry?;
        if entry.file_type().is_dir() {
            continue;
        }
        ensure!(entry.file_type().is_file(), "unsafe migration data");
        bytes += entry.metadata()?.len();
        ensure!(
            bytes <= MAX && files.len() < 4096,
            "migration data too large"
        );
        files.insert(
            entry
                .path()
                .strip_prefix(root)?
                .to_str()
                .context("invalid state path")?
                .into(),
            file_hash(entry.path())?,
        );
    }
    ensure!(!files.is_empty(), "application produced no user data");
    Ok(files)
}

fn launch(app: &Artifact, root: &Path, home: &Path, args: &[String]) -> Result<Command> {
    let exe = formats::executable(app, root)?;
    let prefix = app.verify_files(&exe)?;
    let profile = Profile::load(&app.info.profile)?;
    let mut cmd = if app.mode == "bwrap" {
        sandbox::wrapped(&exe, &prefix, home, home)?
    } else {
        Command::new(exe)
    };
    cmd.current_dir(home)
        .env_clear()
        .envs(profile.env)
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("TMPDIR", home)
        .args(profile.args)
        .args(args);
    if app.mode != "bwrap" {
        sandbox::restrict(&mut cmd, &prefix, home)?;
    }
    Ok(cmd)
}

fn export(app: &Artifact, root: &Path, home: &Path, protocol: &Protocol) -> Result<String> {
    let before = inventory_data(home)?;
    let output = checked(&mut launch(app, root, home, &protocol.export)?)?;
    ensure!(
        !output.trim().is_empty() && before == inventory_data(home)?,
        "export must be nonempty and read-only"
    );
    Ok(digest(output.as_bytes()))
}

pub(super) struct State {
    home: PathBuf,
    logical: String,
    original: Map,
}

fn kill_at_checkpoint(mut cmd: Command, marker: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .env("LA_MIGRATION_CHECKPOINT", marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    let result = loop {
        if marker.is_file() {
            break Ok(());
        }
        match child.try_wait() {
            Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Ok(None) => break Err(anyhow::anyhow!("migration failed to reach checkpoint")),
            Ok(Some(status)) => bail!("migration exited before checkpoint: {status}"),
            Err(e) => break Err(e.into()),
        }
    };
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let status = child.wait()?;
    result?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        ensure!(
            status.signal() == Some(libc::SIGKILL),
            "migration did not wait for interruption"
        );
    }
    ensure!(!status.success(), "migration completed before interruption");
    Ok(())
}

pub(super) fn interrupt(
    old: &Artifact,
    current: &Artifact,
    root: &Path,
    tmp: &Path,
    phases: &mut Vec<Value>,
) -> Result<Option<State>> {
    let (prior, next) = match (&old.info.package.migration, &current.info.package.migration) {
        (None, None) => return Ok(None),
        (Some(a), Some(b)) => (a, b),
        _ => bail!("configure user-data migration on both versions"),
    };
    let home = tmp.join("user");
    let backup = tmp.join("backup");
    fs::create_dir(&home)?;
    checked(&mut launch(old, root, &home, &prior.initialize)?)?;
    let original = inventory_data(&home)?;
    let logical = export(old, root, &home, prior)?;
    payload::snapshot(&home, &backup)?;
    ensure!(inventory_data(&backup)? == original, "backup mismatch");
    current.install(root, true)?;
    let marker = home.join(".la-checkpoint");
    ensure!(!marker.try_exists()?, "checkpoint already exists");
    kill_at_checkpoint(launch(current, root, &home, &next.migrate)?, &marker)?;
    fs::remove_file(marker)?;
    let interrupted = inventory_data(&home)?;
    ensure!(
        interrupted != original,
        "migration checkpoint preceded the data change"
    );
    phases.push(json!({"phase":"interrupted","status":"killed","before":hash(&original)?,"partial":hash(&interrupted)?}));
    current.remove(root)?;
    fs::rename(&home, tmp.join("interrupted"))?;
    fs::rename(&backup, &home)?;
    old.install_prior(root, current)?;
    ensure!(
        inventory_data(&home)? == original && export(old, root, &home, prior)? == logical,
        "rollback lost user data"
    );
    let mut rollback = old.gate(root, "rollback")?;
    rollback["restored"] = json!(hash(&original)?);
    rollback["export_sha256"] = json!(logical);
    phases.push(rollback);
    Ok(Some(State {
        home,
        logical,
        original,
    }))
}

impl State {
    pub(super) fn digest(&self) -> Result<String> {
        hash(&inventory_data(&self.home)?)
    }
    pub(super) fn finish(
        &self,
        current: &Artifact,
        root: &Path,
        phases: &mut Vec<Value>,
    ) -> Result<String> {
        let protocol = current
            .info
            .package
            .migration
            .as_ref()
            .context("missing migration protocol")?;
        checked(&mut launch(current, root, &self.home, &protocol.migrate)?)?;
        let migrated = inventory_data(&self.home)?;
        ensure!(
            migrated != self.original
                && export(current, root, &self.home, protocol)? == self.logical,
            "migration did not preserve user data"
        );
        phases.push(json!({"phase":"migrate","status":"preserved","after":hash(&migrated)?,"export_sha256":self.logical}));
        hash(&migrated)
    }
}
