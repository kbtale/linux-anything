use super::*;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
    pub source: String,
    pub target: String,
    role: String,
    mode: String,
}

impl Spec {
    pub(super) fn validate_payload(&self) -> Result<()> {
        let mut targets = BTreeSet::new();
        for file in &self.files {
            safe_path(&file.source)?;
            safe_path(&file.target)?;
            let path = &file.target;
            ensure!(
                path.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._+-/".contains(&c))
                    && targets.insert(path)
                    && matches!(file.mode.as_str(), "0644" | "0755"),
                "invalid or duplicate target or unsupported mode: {path}"
            );
            let valid = match file.role.as_str() {
                "library" | "plugin" => {
                    path.starts_with("lib/") && !path.starts_with("lib/systemd/")
                }
                "asset" => path.starts_with("share/"),
                "icon" => path.starts_with("share/icons/"),
                "service" => path.starts_with("lib/systemd/user/") && path.ends_with(".service"),
                "desktop" => path.starts_with("share/applications/") && path.ends_with(".desktop"),
                _ => false,
            };
            ensure!(valid, "invalid {} destination {path}", file.role);
        }
        for (format, deps) in &self.dependencies {
            ensure!(
                matches!(format.as_str(), "deb" | "rpm" | "pkgbuild"),
                "invalid dependency format"
            );
            for dep in deps {
                ensure!(
                    dep.as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                        && dep
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+.-_".contains(&b))
                        && dep != &self.name,
                    "invalid package dependency {dep}"
                );
            }
        }
        if let Some(state) = &self.migration {
            state.validate()?;
        }
        Ok(())
    }
    pub(super) fn requires(&self, format: &str) -> Vec<&str> {
        self.dependencies
            .get(format)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect()
    }
    pub(super) fn manifest(&self, p: &Profile) -> Result<Map> {
        let tracked = p
            .track
            .iter()
            .map(|s| s.canonicalize())
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        let mut manifest = Map::new();
        for file in &self.files {
            let src = Path::new(&file.source);
            ensure!(
                src.symlink_metadata()?.is_file()
                    && tracked.contains(&src.canonicalize()?)
                    && src
                        .canonicalize()?
                        .starts_with(std::env::current_dir()?.canonicalize()?),
                "package file must be local and tracked by the replay profile: {}",
                file.source
            );
            if matches!(file.role.as_str(), "plugin" | "library") {
                elf::parse(&read(src, 256 * 1024 * 1024)?)?;
            }
            manifest.insert(file.target.clone(), file_hash(src)?);
        }
        Ok(manifest)
    }
    pub(super) fn stage(&self, root: &Path, exe: &Path) -> Result<()> {
        fs::create_dir_all(root.join("bin"))?;
        let program = root.join("bin").join(&self.name);
        fs::copy(exe, &program)?;
        formats::permissions(&program)?;
        for file in &self.files {
            let dst = root.join(&file.target);
            fs::create_dir_all(dst.parent().unwrap())?;
            fs::copy(&file.source, &dst)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    dst,
                    fs::Permissions::from_mode(u32::from_str_radix(&file.mode, 8)?),
                )?;
            }
        }
        Ok(())
    }
}

impl Artifact {
    pub(super) fn verify_files(&self, exe: &Path) -> Result<PathBuf> {
        let prefix = exe
            .parent()
            .unwrap()
            .parent()
            .context("invalid install prefix")?;
        let spec = &self.info.package;
        ensure!(
            self.info.files.len() == spec.files.len(),
            "incomplete payload manifest"
        );
        let validate = |path: &Path, sha: &str, mode: u32| -> Result<()> {
            let meta = path
                .symlink_metadata()
                .with_context(|| format!("missing installed file {}", path.display()))?;
            ensure!(
                meta.is_file()
                    && path.canonicalize()?.starts_with(prefix.canonicalize()?)
                    && file_hash(path)? == sha,
                "invalid installed file {}",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let wanted = if self.info.format == "nix" {
                    mode & !0o222
                } else {
                    mode
                };
                ensure!(
                    meta.permissions().mode() & 0o7777 == wanted,
                    "wrong permissions on {}: expected {wanted:o}",
                    path.display()
                );
            }
            #[cfg(not(unix))]
            let _ = mode;
            Ok(())
        };
        validate(exe, &self.info.payload_sha256, 0o755)?;
        for file in &spec.files {
            validate(
                &prefix.join(&file.target),
                self.info
                    .files
                    .get(&file.target)
                    .context("missing payload digest")?,
                u32::from_str_radix(&file.mode, 8)?,
            )?;
        }
        Ok(prefix.into())
    }
}

pub(super) fn snapshot(from: &Path, to: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(from) {
        let entry = entry?;
        let path = to.join(entry.path().strip_prefix(from)?);
        if entry.file_type().is_dir() {
            fs::create_dir_all(path)?;
        } else {
            ensure!(
                entry.file_type().is_file(),
                "unexpected link in package database"
            );
            fs::copy(entry.path(), path)?;
        }
    }
    Ok(())
}
