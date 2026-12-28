use super::*;

#[cfg(not(target_os = "linux"))]
pub(crate) fn restrict(_: &mut Command, _: &Path, _: &Path) -> Result<()> {
    bail!("installed sandbox requires Linux")
}

#[cfg(target_os = "linux")]
pub(crate) fn restrict(cmd: &mut Command, prefix: &Path, work: &Path) -> Result<()> {
    use std::io::Error;
    use std::os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::OpenOptionsExt, process::CommandExt},
    };
    #[repr(C, packed)]
    struct Rule {
        rights: u64,
        fd: i32,
    }
    const FILESYSTEM: u64 = (1 << 15) - 1;
    const READ: u64 = 1 | 4 | 8;
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) };
    ensure!(
        abi >= 4,
        "Landlock ABI 4 or later required for filesystem and TCP restrictions"
    );
    let attrs = [FILESYSTEM, 3u64];
    let raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            attrs.as_ptr(),
            size_of_val(&attrs),
            0,
        )
    };
    if raw < 0 {
        return Err(Error::last_os_error()).context("create Landlock ruleset");
    }
    let rules = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let allow = |path: &Path, rights: u64| -> Result<()> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let rule = Rule {
            rights,
            fd: file.as_raw_fd(),
        };
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, rules.as_raw_fd(), 1, &rule, 0) } < 0
        {
            return Err(Error::last_os_error())
                .with_context(|| format!("allow {}", path.display()));
        }
        Ok(())
    };
    for path in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/share/locale",
        "/usr/share/zoneinfo",
    ] {
        if Path::new(path).is_dir() {
            allow(Path::new(path), READ)?;
        }
    }
    if Path::new("/etc/ld.so.cache").is_file() {
        allow(Path::new("/etc/ld.so.cache"), 4)?;
    }
    allow(Path::new("/dev/null"), 6)?;
    allow(prefix, READ)?;
    allow(work, FILESYSTEM)?;
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                || libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0) < 0
            {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

fn namespace() -> Command {
    let mut cmd = Command::new("bwrap");
    cmd.args([
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    for name in ["bin", "lib", "lib64", "sbin"] {
        if Path::new("/usr").join(name).exists() {
            cmd.args(["--symlink", &format!("usr/{name}"), &format!("/{name}")]);
        }
    }
    cmd
}
pub(super) fn available() -> Result<bool> {
    match command(namespace().arg("/usr/bin/true"), 5) {
        Ok((true, _)) => Ok(true),
        Ok((false, reason)) => {
            ensure!(
                [
                    "namespace",
                    "Operation not permitted",
                    "Permission denied",
                    "No permissions"
                ]
                .iter()
                .any(|v| reason.contains(v)),
                "bwrap preflight failed: {reason}"
            );
            Ok(false)
        }
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn wrapped(exe: &Path, prefix: &Path, workspace: &Path, cwd: &Path) -> Result<Command> {
    let mut cmd = namespace();
    cmd.arg("--ro-bind")
        .arg(prefix)
        .arg("/app")
        .arg("--bind")
        .arg(workspace)
        .arg(workspace)
        .arg("--chdir")
        .arg(cwd)
        .arg("--")
        .arg(Path::new("/app").join(exe.strip_prefix(prefix)?));
    Ok(cmd)
}
