use super::*;
mod formats;
mod migration;
mod payload;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    name: String,
    version: String,
    license: String,
    #[serde(default)]
    runtime_branch: String,
    #[serde(default)]
    files: Vec<payload::File>,
    #[serde(default)]
    dependencies: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    sandbox: bool,
    migration: Option<migration::Protocol>,
}

impl Spec {
    fn validate(&self) -> Result<Vec<u32>> {
        ensure!(
            (2..=64).contains(&self.name.len())
                && self.name.as_bytes()[0].is_ascii_lowercase()
                && self
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
            "expected a lowercase package name"
        );
        ensure!(
            !self.license.is_empty()
                && self.license.len() <= 100
                && self
                    .license
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-+ ()".contains(&b)),
            "invalid license"
        );
        ensure!(
            self.version.len() <= 48
                && self
                    .version
                    .bytes()
                    .all(|c| c.is_ascii_digit() || c == b'.'),
            "use numeric dot-separated package versions"
        );
        self.validate_payload()?;
        self.version
            .split('.')
            .map(|v| v.parse::<u32>().context("invalid version"))
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema_version: u32,
    runner: String,
    package: Spec,
    format: String,
    arch: String,
    run: String,
    replay_sha256: String,
    payload_sha256: String,
    files: Map,
    artifact_sha256: String,
    profile: String,
    audit: Value,
    builder: String,
}

pub fn prerequisites() -> Value {
    let paths = std::env::var_os("PATH").unwrap_or_default();
    let available = |tool: &str| {
        std::env::split_paths(&paths).any(|dir| {
            dir.join(format!("{tool}{}", std::env::consts::EXE_SUFFIX))
                .is_file()
        })
    };
    let mut formats = BTreeMap::new();
    for (name, tools) in [
        ("deb", &["dpkg-deb", "dpkg", "dpkg-query"][..]),
        ("rpm", &["rpmbuild", "rpm"]),
        ("appimage", &["mksquashfs"]),
        ("flatpak", &["flatpak", "ostree"]),
        ("pkgbuild", &["makepkg", "pacman", "fakeroot", "tar"]),
        ("nix", &["nix-store"]),
    ] {
        let mut missing = tools
            .iter()
            .copied()
            .filter(|tool| !available(tool))
            .collect::<Vec<_>>();
        if name == "appimage" && !formats::runtime().is_file() {
            missing.push("LA_APPIMAGE_RUNTIME")
        }
        if arch(name).is_err() {
            missing.push("Linux x86_64 or arm64")
        }
        formats.insert(name, missing);
    }
    json!({"missing":formats,"docker_cli":available("docker")})
}

fn directory() -> PathBuf {
    PathBuf::from(".linux-anything/packages")
}

fn binary(p: &Profile) -> Result<PathBuf> {
    ensure!(
        p.script.is_none() && p.library.is_none(),
        "built-in packaging requires a native executable profile"
    );
    ensure!(
        !p.env.keys().any(|s| s.starts_with("LD_")),
        "do not inject dynamic loader overrides into packaged profiles"
    );
    p.executable()
}

fn arch(format: &str) -> Result<&'static str> {
    ensure!(
        cfg!(target_os = "linux"),
        "run package and smoke on the native Linux target"
    );
    match (format, std::env::consts::ARCH) {
        ("deb", "x86_64") => Ok("amd64"),
        ("deb", "aarch64") => Ok("arm64"),
        ("rpm" | "flatpak" | "pkgbuild" | "appimage" | "nix", "x86_64" | "aarch64") => {
            Ok(std::env::consts::ARCH)
        }
        _ => bail!("no native builder for {format} on this host"),
    }
}

fn assemble(
    dir: &Path,
    spec: &Spec,
    format: &str,
    arch: &str,
    exe: &Path,
) -> Result<(PathBuf, String)> {
    if !matches!(format, "deb" | "rpm") {
        return formats::assemble(dir, spec, format, arch, exe);
    }
    let name = &spec.name;
    let version = &spec.version;
    let license = &spec.license;
    if format == "deb" {
        let staging = dir.join("stage");
        fs::create_dir_all(staging.join("usr/bin"))?;
        fs::create_dir_all(staging.join("DEBIAN"))?;
        spec.stage(&staging.join("usr"), exe)?;
        let deps = spec.requires("deb");
        let depends = if deps.is_empty() {
            String::new()
        } else {
            format!("Depends: {}\n", deps.join(", "))
        };
        fs::write(
            staging.join("DEBIAN/control"),
            format!(
                "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: Local Builder <builder@localhost>\nDescription: Verified native build of {name}\nLicense: {license}\n{depends}"
            ),
        )?;
        let output = dir.join("artifact.deb");
        let builder = checked(Command::new("dpkg-deb").arg("--version"))?;
        checked(
            Command::new("dpkg-deb")
                .env("SOURCE_DATE_EPOCH", "1")
                .args(["--build", "--root-owner-group"])
                .arg(staging)
                .arg(&output),
        )?;
        return Ok((output, builder));
    }
    let builder = checked(Command::new("rpmbuild").arg("--version"))?;
    for folder in ["BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"] {
        fs::create_dir_all(dir.join(folder))?;
    }
    spec.stage(&dir.join("SOURCES/payload"), exe)?;
    let requires = spec
        .requires("rpm")
        .iter()
        .map(|d| format!("Requires: {d}\n"))
        .collect::<String>();
    let files = spec
        .files
        .iter()
        .map(|f| format!("/usr/{}", f.target))
        .collect::<Vec<_>>()
        .join("\n");
    let recipe = dir.join("SPECS/build.spec");
    fs::write(
        &recipe,
        format!(
            r#"%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
Name: {name}
Version: {version}
Release: 1
License: {license}
Summary: Verified native build of {name}
Prefix: /usr
{requires}

%description
Native executable for {name}.

%install
mkdir -p "%{{buildroot}}/usr"
cp -a "%{{_sourcedir}}/payload/." "%{{buildroot}}/usr/"

%files
/usr/bin/{name}
{files}
"#
        ),
    )?;
    checked(
        Command::new("rpmbuild")
            .current_dir(dir)
            .arg("--define")
            .arg(format!("_topdir {}", dir.display()))
            .arg("--define")
            .arg("_build_id_links none")
            .arg("-bb")
            .arg(&recipe),
    )?;
    let output = dir
        .join("RPMS")
        .join(arch)
        .join(format!("{name}-{version}-1.{arch}.rpm"));
    ensure!(
        output.is_file(),
        "RPM builder did not emit expected artifact"
    );
    Ok((output, builder))
}

pub fn build(format: &str, run: Option<&str>, out: Option<&Path>) -> Result<(u8, Value)> {
    let arch = arch(format)?;
    let spec = config()?
        .package
        .context("configure [package] in distribution.toml")?;
    spec.validate()?;
    let run = run.map(String::from).map_or_else(storage::last, Ok)?;
    let (e, _) = proof(&run)?;
    let p = Profile::load(&e.profile)?;
    let exe = binary(&p)?;
    let (code, report) = audit::run(&exe, None, None, &[], None, &[])?;
    ensure!(
        code == 0,
        "unresolved native dependencies: {}",
        report["issues"]
    );
    let payload = file_hash(&exe)?;
    let files = spec.manifest(&p)?;
    let output = out.map(Path::to_owned).unwrap_or_else(|| {
        let ext = match format {
            "appimage" => "AppImage",
            "pkgbuild" => "pkg.tar.gz",
            "nix" => "nar",
            _ => format,
        };
        directory().join(format!("{}-{}-{arch}.{ext}", spec.name, spec.version))
    });
    ensure!(!output.try_exists()?, "output already exists");
    let tmp = tempfile::tempdir()?;
    let (artifact, builder) = assemble(tmp.path(), &spec, format, arch, &exe)?;
    let raw = read(&artifact, 256 * 1024 * 1024)?;
    let artifact_sha256 = digest(&raw);
    ensure!(
        p.identity(&e.cases)? == e.identity && file_hash(&exe)? == payload,
        "build changed during packaging"
    );
    proof(&run)?;
    let receipt = Receipt {
        schema_version: 1,
        runner: VERSION.into(),
        arch: arch.into(),
        package: spec,
        format: format.into(),
        run,
        replay_sha256: hash(&e)?,
        payload_sha256: payload,
        files,
        artifact_sha256: artifact_sha256.clone(),
        profile: e.profile,
        audit: report,
        builder: builder.trim().into(),
    };
    fs::create_dir_all(directory())?;
    let manifest = directory().join(format!("{artifact_sha256}.json"));
    let data = serde_json::to_vec_pretty(&receipt)?;
    if manifest.try_exists()? {
        ensure!(
            read(&manifest, MAX)? == data,
            "artifact already belongs to another release proof"
        )
    } else {
        storage::write(&manifest, &data, false)?;
    }
    storage::write(&output, &raw, false)?;
    if format == "appimage" {
        formats::permissions(&output)?;
    }
    Ok((
        0,
        json!({"status":"packaged","artifact":output,"receipt":manifest,"run":receipt.run,"format":format,"arch":arch,"version":receipt.package.version,"sha256":artifact_sha256,"payload_sha256":receipt.payload_sha256,"builder":receipt.builder}),
    ))
}

struct Artifact {
    mode: &'static str,
    info: Receipt,
    path: PathBuf,
    base: Evidence,
}

impl Artifact {
    fn load(path: &Path, work: &Path, label: &str, current: bool) -> Result<Self> {
        let raw = read(path, 256 * 1024 * 1024)?;
        let digest = digest(&raw);
        let record = directory().join(format!("{digest}.json"));
        let info: Receipt = serde_json::from_slice(
            &read(&record, MAX).context("no matching local package receipt")?,
        )?;
        info.package.validate()?;
        ensure!(
            info.schema_version == 1
                && info.runner == VERSION
                && info.artifact_sha256 == digest
                && arch(&info.format)? == info.arch,
            "invalid release receipt"
        );
        let e = storage::load(&info.run)?;
        ensure!(
            hash(&e)? == info.replay_sha256
                && info.profile == e.profile
                && e.os == "linux"
                && e.scope.is_none(),
            "release replay does not match receipt"
        );
        let base = storage::load(e.baseline.as_deref().context("missing source baseline")?)?;
        ensure!(
            super::super::verdict(&e, &base)?.0 == 0
                && e.observations
                    .values()
                    .flatten()
                    .all(|o| o.fallbacks.is_empty()),
            "failed package proof"
        );
        if current {
            proof(&info.run)?;
            ensure!(
                info.package == config()?.package.context("missing package configuration")?
                    && info.package.manifest(&Profile::load(&info.profile)?)? == info.files
                    && file_hash(&binary(&Profile::load(&info.profile)?)?)? == info.payload_sha256,
                "stale release inputs"
            );
        }
        let path = work.join(format!("{label}.{}", info.format));
        fs::write(&path, raw)?;
        Ok(Self {
            info,
            path,
            base,
            mode: "none",
        })
    }
    fn install_prior(&self, root: &Path, next: &Artifact) -> Result<()> {
        self.install_with(
            root,
            false,
            !next.info.package.requires(&next.info.format).is_empty(),
        )
    }
    fn install(&self, root: &Path, upgrade: bool) -> Result<()> {
        self.install_with(root, upgrade, false)
    }
    fn install_with(&self, root: &Path, upgrade: bool, seed: bool) -> Result<()> {
        let resolve = seed || !self.info.package.requires(&self.info.format).is_empty();
        if !matches!(self.info.format.as_str(), "deb" | "rpm") {
            return formats::activate(self, root, upgrade, resolve);
        }
        if self.info.format == "deb" {
            let db = root.join("var/lib/dpkg");
            fs::create_dir_all(db.join("updates"))?;
            fs::create_dir_all(db.join("info"))?;
            let mut status = if upgrade {
                fs::read_to_string(db.join("status"))?
            } else {
                String::new()
            };
            for dep in self.info.package.requires("deb") {
                if !status.lines().any(|line| line == format!("Package: {dep}")) {
                    let record = checked(Command::new("dpkg-query").args(["--status", dep]))?;
                    ensure!(
                        record
                            .lines()
                            .any(|line| line == "Status: install ok installed"),
                        "dependency is not installed: {dep}"
                    );
                    status.push_str(&record);
                    status.push('\n');
                }
            }
            fs::write(db.join("status"), status)?;
            checked(dpkg(root).arg("--install").arg(&self.path))?;
        } else {
            let db = root.join("rpmdb");
            if !upgrade {
                fs::create_dir_all(&db)?;
                if !resolve {
                    checked(rpm(root).arg("--initdb"))?;
                } else {
                    let host = checked(Command::new("rpm").args(["--eval", "%{_dbpath}"]))?;
                    payload::snapshot(Path::new(host.trim()), &db)?;
                    ensure!(
                        !command(rpm(root).args(["-q", &self.info.package.name]), 10)?.0,
                        "target RPM already installed on host"
                    );
                }
            }
            let mut installer = rpm(root);
            if !resolve {
                installer.arg("--nodeps");
            }
            checked(
                installer
                    .arg(if upgrade { "-U" } else { "-i" })
                    .args(["--noscripts", "--notriggers", "--prefix"])
                    .arg(root.join("usr"))
                    .arg(&self.path),
            )?;
        }
        Ok(())
    }
    fn gate(&self, root: &Path, stage: &str) -> Result<Value> {
        let exe = formats::executable(self, root)?;
        let installed = match self.info.format.as_str() {
            "deb" => checked(
                Command::new("dpkg-query")
                    .arg(format!(
                        "--admindir={}",
                        root.join("var/lib/dpkg").display()
                    ))
                    .args(["-W", "-f=${Version}", &self.info.package.name]),
            )?,
            "rpm" => {
                checked(rpm(root).args(["-q", "--qf", "%{VERSION}", &self.info.package.name]))?
            }
            _ => self.info.package.version.clone(),
        };
        ensure!(
            installed.trim() == self.info.package.version,
            "unexpected installed version"
        );
        ensure!(
            exe.symlink_metadata()?.is_file() && file_hash(&exe)? == self.info.payload_sha256,
            "installed payload differs from the verified executable"
        );
        let prefix = self.verify_files(&exe)?;
        let (code, report) = audit::run(&prefix, None, None, &[], None, &[])?;
        ensure!(code == 0, "installed dependencies: {}", report["issues"]);
        let mut profile = Profile::load(&self.info.profile)?;
        profile.program = exe.to_str().context("non-UTF8 install path")?.into();
        profile.track.clear();
        let sandbox = self.mode != "none";
        let mut remaining = MAX;
        let mut rows = vec![];
        for c in &self.base.cases {
            let obs = runner::installed(
                &profile,
                c,
                &mut remaining,
                sandbox.then_some((prefix.as_path(), self.mode == "bwrap")),
            )?;
            let diff = compare::diff(c, &self.base.observations[&c.id], &obs)?;
            ensure!(
                diff.is_empty() && obs.iter().all(|o| o.fallbacks.is_empty()),
                "installed gate failed for {}: {}",
                c.id,
                serde_json::to_string(&diff)?
            );
            rows.push(json!({"case":c.id,"observation_sha256":hash(&obs)?}));
        }
        ensure!(
            file_hash(&exe)? == self.info.payload_sha256,
            "installed program changed during smoke"
        );
        self.verify_files(&exe)?;
        Ok(
            json!({"phase":stage,"sandbox_mode":self.mode,"landlock":sandbox && self.mode!="bwrap","files":self.info.files,"requires":self.info.package.requires(&self.info.format),"status":"matched","version":self.info.package.version,"cases":rows,"baseline":self.base.id,"payload_sha256":self.info.payload_sha256,"dependencies":report["sha256"]}),
        )
    }
    fn remove(&self, root: &Path) -> Result<()> {
        if !matches!(self.info.format.as_str(), "deb" | "rpm") {
            return formats::remove(self, root);
        }
        let name = &self.info.package.name;
        if self.info.format == "deb" {
            checked(dpkg(root).arg("--purge").arg(name))?;
            let status = fs::read_to_string(root.join("var/lib/dpkg/status"))?;
            ensure!(
                !status.lines().any(|l| l == format!("Package: {name}")),
                "package remains in dpkg database"
            );
        } else {
            checked(rpm(root).args(["--nodeps", "--noscripts", "--notriggers", "-e", name]))?;
            ensure!(
                !checked(rpm(root).args(["-qa", "--qf", "%{NAME}\\n"]))?
                    .lines()
                    .any(|l| l == name),
                "package remains in RPM database"
            );
        }
        for entry in walkdir::WalkDir::new(root) {
            let entry = entry?;
            let rel = entry.path().strip_prefix(root)?;
            if rel.starts_with("var/lib/dpkg") || rel.starts_with("rpmdb") {
                continue;
            }
            ensure!(
                entry.file_type().is_dir(),
                "residual installed file {}",
                rel.display()
            );
        }
        Ok(())
    }
}

fn dpkg(root: &Path) -> Command {
    let mut cmd = Command::new("dpkg");
    cmd.arg(format!("--root={}", root.display()))
        .arg(format!("--log={}", root.join("var/lib/dpkg/log").display()))
        .args(["--force-not-root", "--force-bad-path"]);
    cmd
}
fn rpm(root: &Path) -> Command {
    let mut cmd = Command::new("rpm");
    cmd.arg("--dbpath").arg(root.join("rpmdb"));
    cmd
}

pub fn smoke(
    path: &Path,
    previous: Option<&Path>,
    strict: bool,
    allow_unpack: bool,
) -> Result<(u8, Value)> {
    ensure!(
        cfg!(target_os = "linux"),
        "smoke requires a native Linux host"
    );
    let tmp = tempfile::tempdir()?;
    let mut current = Artifact::load(path, tmp.path(), "current", true)?;
    current.mode = if current.info.format == "flatpak" {
        if sandbox::available()? {
            "bwrap"
        } else {
            ensure!(
                allow_unpack && !strict,
                "Flatpak sandbox unavailable. Use --allow-ostree-unpack to explicitly test checkout with Landlock only"
            );
            "ostree-unpack-only"
        }
    } else if strict || current.info.package.sandbox || !current.info.package.files.is_empty() {
        "landlock"
    } else {
        "none"
    };
    let mut phases = vec![];
    let mut old = previous
        .map(|p| Artifact::load(p, tmp.path(), "prior", false))
        .transpose()?;
    if let Some(prior) = &mut old {
        prior.mode = if current.mode == "none"
            && (prior.info.package.sandbox || !prior.info.package.files.is_empty())
        {
            "landlock"
        } else {
            current.mode
        };
        ensure!(
            prior.info.package.name == current.info.package.name
                && prior.info.format == current.info.format
                && prior.info.package.validate()? < current.info.package.validate()?,
            "expected an older version of the same package and format"
        );
    }
    let clean = tmp.path().join("clean");
    fs::create_dir(&clean)?;
    current.install(&clean, false)?;
    phases.push(current.gate(&clean, "install")?);
    current.remove(&clean)?;
    phases.push(json!({"phase":"remove","status":"clean"}));
    if let Some(old) = old {
        let upgrade = tmp.path().join("upgrade");
        fs::create_dir(&upgrade)?;
        old.install_prior(&upgrade, &current)?;
        phases.push(old.gate(&upgrade, "install-prior")?);
        let state = migration::interrupt(&old, &current, &upgrade, tmp.path(), &mut phases)?;
        current.install(&upgrade, true)?;
        let migrated = state
            .as_ref()
            .map(|s| s.finish(&current, &upgrade, &mut phases))
            .transpose()?;
        phases.push(current.gate(&upgrade, "upgrade")?);
        current.remove(&upgrade)?;
        if let (Some(state), Some(expected)) = (&state, &migrated) {
            ensure!(
                state.digest()? == *expected,
                "removal changed migrated user data"
            );
        }
        phases.push(json!({"phase":"remove-upgrade","status":"clean","user_data_sha256":migrated}));
    }
    tmp.close()?;
    proof(&current.info.run)?;
    let report = directory().join(format!("smoke-{}.json", fresh_run()));
    let result = json!({"schema_version":1,"status":"passed","artifact":path,"sha256":current.info.artifact_sha256,"format":current.info.format,"run":current.info.run,"sandbox_mode":current.mode,"upgrade_from":previous,"phases":phases,"report":report});
    storage::write(&report, &serde_json::to_vec_pretty(&result)?, false)?;
    Ok((0, result))
}
