use super::*;

fn app(spec: &Spec) -> String {
    format!("local.linuxanything.{}", spec.name.replace('-', "_"))
}

pub(super) fn runtime() -> PathBuf {
    std::env::var_os("LA_APPIMAGE_RUNTIME")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/usr/local/lib/appimage-runtime".into())
}

fn nix(dir: &Path) -> Command {
    let mut cmd = Command::new("nix-store");
    cmd.current_dir(dir)
        .env("NIX_STORE_DIR", dir.join("store"))
        .env("NIX_STATE_DIR", dir.join("state"))
        .env("NIX_LOG_DIR", dir.join("log"))
        .env("NIX_REMOTE", "local")
        .env("NIX_CONFIG", "substituters =");
    cmd
}

pub(super) fn permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    ensure!(path.is_file(), "missing executable");
    Ok(())
}

fn pacman(root: &Path) -> Result<Command> {
    let cfg = root.join("pacman.conf");
    fs::create_dir_all(root.join("db"))?;
    fs::create_dir_all(root.join("cache"))?;
    fs::write(&cfg, "[options]\nArchitecture = auto\nSigLevel = Never\n")?;
    #[cfg(unix)]
    let root_user = unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    let root_user = false;
    let mut cmd = if root_user {
        Command::new("pacman")
    } else {
        let mut wrapper = Command::new("fakeroot");
        wrapper.arg("pacman");
        wrapper
    };
    cmd.arg("--config")
        .arg(cfg)
        .arg("--root")
        .arg(root.join("installed"))
        .arg("--dbpath")
        .arg(root.join("db"))
        .arg("--cachedir")
        .arg(root.join("cache"))
        .arg("--logfile")
        .arg(root.join("pacman.log"))
        .arg("--noconfirm");
    Ok(cmd)
}

fn ostree(root: &Path) -> Command {
    let mut cmd = Command::new("ostree");
    cmd.current_dir(root).arg("--repo=repo");
    cmd
}

pub(super) fn assemble(
    dir: &Path,
    spec: &Spec,
    format: &str,
    arch: &str,
    exe: &Path,
) -> Result<(PathBuf, String)> {
    let name = &spec.name;
    let version = &spec.version;
    let stage = dir.join("stage");
    let out = dir.join(format!("payload.{format}"));
    fs::create_dir(&stage)?;
    let builder = match format {
        "flatpak" => {
            let id = app(spec);
            let branch = &spec.runtime_branch;
            ensure!(
                branch.len() <= 20
                    && !branch.is_empty()
                    && branch.bytes().all(|v| v.is_ascii_digit() || v == b'.'),
                "invalid Flatpak runtime branch"
            );
            fs::create_dir_all(stage.join("files/bin"))?;
            fs::create_dir(stage.join("export"))?;
            spec.stage(&stage.join("files"), exe)?;
            fs::write(
                stage.join("metadata"),
                format!(
                    "[Application]\nname={id}\nruntime=org.freedesktop.Platform/{arch}/{branch}\nsdk=org.freedesktop.Sdk/{arch}/{branch}\ncommand={name}\n[Context]\nshared=\nfilesystems=\n[Application Version]\nversion={version}\n"
                ),
            )?;
            checked(Command::new("flatpak").current_dir(dir).args([
                "build-export",
                "repo",
                "stage",
                "stable",
            ]))?;
            checked(
                Command::new("flatpak")
                    .current_dir(dir)
                    .args(["build-bundle", "repo"])
                    .arg(&out)
                    .args([&id, "stable"]),
            )?;
            checked(Command::new("flatpak").arg("--version"))?
        }
        "nix" => {
            spec.stage(&stage, exe)?;
            fs::write(stage.join("version"), version)?;
            let status = nix(dir)
                .arg("--dump")
                .arg(&stage)
                .stdout(fs::File::create_new(&out)?)
                .status()?;
            ensure!(status.success(), "Nix archive creation failed");
            checked(nix(dir).arg("--version"))?
        }
        "pkgbuild" => {
            spec.stage(&dir.join("payload"), exe)?;
            checked(
                Command::new("tar")
                    .current_dir(dir)
                    .args(["-cf", "payload.tar", "payload"]),
            )?;
            let source = file_hash(&dir.join("payload.tar"))?;
            let depends = spec.requires("pkgbuild").join(" ");
            fs::write(
                dir.join("PKGBUILD"),
                format!(
                    r#"pkgname={name}
pkgver={version}
pkgrel=1
arch=('{arch}')
license=('{}')
depends=({depends})
source=('payload.tar')
sha256sums=('{source}')
options=('!strip' '!debug')
package() {{
    mkdir -p "$pkgdir/usr"
    cp -a "$srcdir/payload/." "$pkgdir/usr/"
}}
"#,
                    spec.license
                ),
            )?;
            checked(
                Command::new("makepkg")
                    .current_dir(dir)
                    .env("HOME", dir)
                    .env("PKGEXT", ".pkg.tar.gz")
                    .args(["--nodeps", "--noconfirm"]),
            )?;
            let files: Vec<_> = fs::read_dir(dir)?
                .filter_map(Result::ok)
                .map(|v| v.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|f| f.to_string_lossy().contains(".pkg.tar."))
                })
                .collect();
            ensure!(files.len() == 1, "expected exactly one Arch package");
            fs::copy(&files[0], &out)?;
            checked(Command::new("makepkg").current_dir(dir).arg("--version"))?
        }
        "appimage" => {
            let loader = read(&runtime(), 16 * 1024 * 1024)
                .context("set LA_APPIMAGE_RUNTIME to the local type 2 runtime")?;
            ensure!(
                loader.get(8..11) == Some(b"AI\x02")
                    && elf::parse(&loader)?.arch
                        == if arch == "aarch64" { "arm64" } else { "x86_64" },
                "wrong AppImage runtime or architecture"
            );
            spec.stage(&stage.join("usr"), exe)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(format!("usr/bin/{name}"), stage.join("AppRun"))?;
            fs::write(
                stage.join(format!("{name}.desktop")),
                format!(
                    "[Desktop Entry]\nType=Application\nName={name}\nExec=AppRun\nIcon={name}\nCategories=Utility;\nTerminal=true\nX-AppImage-Version={version}\n"
                ),
            )?;
            fs::write(
                stage.join(format!("{name}.svg")),
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="10" fill="midnightblue"/><path d="m12 17 15 15-15 15m21 0h19" fill="none" stroke="white" stroke-width="5"/></svg>"#,
            )?;
            checked(Command::new("mksquashfs").current_dir(dir).args([
                "stage",
                "image",
                "-noappend",
                "-all-root",
                "-processors",
                "1",
                "-comp",
                "gzip",
                "-no-progress",
            ]))?;
            use std::io::Write;
            let mut file = fs::File::create_new(&out)?;
            file.write_all(&loader)?;
            std::io::copy(&mut fs::File::open(dir.join("image"))?, &mut file)?;
            format!("AppImage type 2 runtime {}", digest(&loader))
        }
        _ => bail!("unknown package format"),
    };
    Ok((out, builder))
}

pub(super) fn activate(item: &Artifact, root: &Path, upgrade: bool, resolve: bool) -> Result<()> {
    let stage = root.join("installed");
    let spec = &item.info.package;
    let format = item.info.format.as_str();
    if format == "pkgbuild" {
        fs::create_dir_all(&stage)?;
        if !upgrade && resolve {
            payload::snapshot(Path::new("/var/lib/pacman/local"), &root.join("db/local"))?;
            ensure!(
                !command(pacman(root)?.args(["-Q", &spec.name]), 10)?.0,
                "package already present on host"
            );
        }
        checked(pacman(root)?.args(["--noscriptlet", "-U"]).arg(&item.path))?;
        let found = checked(pacman(root)?.arg("-Q").arg(&spec.name))?;
        ensure!(
            found.contains(&format!("{} {}-1", spec.name, spec.version)),
            "wrong Arch package version"
        );
        return Ok(());
    }
    let next = root.join("next");
    match format {
        "appimage" => {
            let loader = read(&runtime(), 16 * 1024 * 1024)?;
            ensure!(
                !loader.is_empty()
                    && read(&item.path, 256 * 1024 * 1024)?.starts_with(&loader)
                    && item.info.builder == format!("AppImage type 2 runtime {}", digest(&loader)),
                "AppImage runtime mismatch"
            );
            permissions(&item.path)?;
            checked(
                Command::new(&item.path)
                    .current_dir(root)
                    .arg("--appimage-extract"),
            )?;
            fs::rename(root.join("squashfs-root"), &next)?;
            ensure!(
                fs::read_link(next.join("AppRun"))? == Path::new("usr/bin").join(&spec.name),
                "invalid AppRun target"
            );
        }
        "flatpak" => {
            if !upgrade {
                checked(ostree(root).args(["init", "--mode=archive-z2"]))?;
            }
            checked(
                Command::new("flatpak")
                    .current_dir(root)
                    .args(["build-import-bundle", "repo"])
                    .arg(&item.path),
            )?;
            checked(ostree(root).args([
                "checkout",
                "--user-mode",
                &format!("app/{}/{}/stable", app(spec), item.info.arch),
                "next",
            ]))?;
            ensure!(
                fs::read_to_string(next.join("metadata"))?
                    .lines()
                    .any(|s| s == format!("version={}", spec.version)),
                "wrong Flatpak version"
            );
        }
        "nix" => {
            let status = nix(root)
                .arg("--restore")
                .arg(&next)
                .stdin(fs::File::open(&item.path)?)
                .status()?;
            ensure!(
                status.success() && fs::read_to_string(next.join("version"))? == spec.version,
                "Nix restore failed"
            );
            let store = checked(nix(root).arg("--add").arg(&next))?;
            let store = PathBuf::from(store.lines().last().context("missing Nix store path")?);
            ensure!(
                store.starts_with(root.join("store")) && store.is_dir(),
                "Nix activation escaped private store"
            );
            fs::remove_dir_all(&next)?;
            fs::write(
                root.join("active"),
                store.to_str().context("invalid Nix path")?,
            )?;
            return Ok(());
        }
        _ => bail!("unsupported activation"),
    }
    if upgrade {
        fs::rename(&stage, root.join("previous"))?;
    }
    fs::rename(next, stage)?;
    Ok(())
}

pub(super) fn executable(item: &Artifact, root: &Path) -> Result<PathBuf> {
    let name = &item.info.package.name;
    Ok(match item.info.format.as_str() {
        "flatpak" => root.join("installed/files/bin").join(name),
        "pkgbuild" => root.join("installed/usr/bin").join(name),
        "appimage" => root.join("installed/usr/bin").join(name),
        "nix" => PathBuf::from(fs::read_to_string(root.join("active"))?)
            .join("bin")
            .join(name),
        _ => root.join("usr/bin").join(name),
    })
}

pub(super) fn remove(item: &Artifact, root: &Path) -> Result<()> {
    let spec = &item.info.package;
    match item.info.format.as_str() {
        "nix" => {
            let current = fs::read_to_string(root.join("active"))?;
            ensure!(
                Path::new(&current).starts_with(root.join("store")),
                "invalid Nix path"
            );
            fs::remove_file(root.join("active"))?;
            for entry in fs::read_dir(root.join("store"))? {
                let entry = entry?;
                if entry.file_type()?.is_dir()
                    && entry.file_name().to_string_lossy().ends_with("-next")
                {
                    checked(nix(root).arg("--delete").arg(entry.path()))?;
                }
            }
            ensure!(
                !Path::new(&current).try_exists()?,
                "Nix output remains active"
            );
            return Ok(());
        }
        "flatpak" => {
            checked(ostree(root).args([
                "refs",
                "--delete",
                &format!("app/{}/{}/stable", app(spec), item.info.arch),
            ]))?;
            ensure!(
                checked(ostree(root).arg("refs"))?.trim().is_empty(),
                "remaining Flatpak ref"
            );
        }
        "pkgbuild" => {
            checked(pacman(root)?.args(["--noscriptlet", "-R", &spec.name]))?;
            ensure!(
                !command(pacman(root)?.args(["-Q", &spec.name]), 10)?.0
                    && spec
                        .files
                        .iter()
                        .all(|f| !root.join("installed/usr").join(&f.target).exists())
                    && !executable(item, root)?.try_exists()?,
                "Arch package remains installed"
            );
            return Ok(());
        }
        "appimage" => {}
        _ => bail!("unsupported removal"),
    }
    for name in ["installed", "previous"] {
        let dir = root.join(name);
        if dir.try_exists()? {
            fs::remove_dir_all(dir)?
        }
    }
    ensure!(
        !executable(item, root)?.try_exists()?,
        "artifact still active"
    );
    Ok(())
}
