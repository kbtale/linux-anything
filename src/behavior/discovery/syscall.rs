use super::*;
use regex::Regex;

pub fn configure(cmd: &mut Command, log: &Path, exe: &Path) {
    cmd.args(["-ff","-q","-s","2048","-yy","-e","trace=open,openat,openat2,execve,execveat,clone,clone3,fork,vfork,connect,bind,pipe,pipe2,socketpair,unlink,unlinkat,rename,renameat,exit_group","-o"]).arg(log).arg("--").arg(exe);
}

fn resource(path: &str, root: &Path, work: &Path) -> Option<String> {
    let p = Path::new(path);
    if p.is_relative() {
        return Some(format!("work/{path}"));
    }
    for (base, label) in [
        (work, "work"),
        (root, "project"),
        (&work.parent()?.join("home"), "home"),
    ] {
        if let Ok(tail) = p.strip_prefix(base) {
            return Some(format!("{label}/{}", tail.display()));
        }
    }
    None
}

pub fn finish(log: &Path, root: &Path, exit: i32) -> Result<Trace> {
    let dir = log.parent().unwrap();
    let work = dir.join("work");
    let mut files = BTreeMap::new();
    let prefix = format!("{}.", log.file_name().unwrap().to_string_lossy());
    for item in fs::read_dir(dir)? {
        let item = item?;
        if let Some(id) = item.file_name().to_string_lossy().strip_prefix(&prefix) {
            files.insert(id.parse::<u32>()?, item.path());
        }
    }
    ensure!(
        !files.is_empty() && files.len() <= 256,
        "missing or excessive syscall logs, check strace and tracing permissions"
    );
    let mut events = vec![];
    let mut children = BTreeSet::new();
    let mut exited = BTreeMap::new();
    let mut remaining = 16 * STREAM;
    let quoted = Regex::new(r#""([^"]*)""#)?;
    let port = Regex::new(r"htons\((\d+)\)")?;
    for (&pid, path) in &files {
        let data = read(path, remaining)?;
        remaining -= data.len() as u64;
        let mut ended = false;
        for line in std::str::from_utf8(&data)?.lines() {
            if line.starts_with("--- ") {
                continue;
            }
            if line.starts_with("+++ ") {
                ended = true;
                continue;
            }
            let (name, args) = line.split_once('(').context("incomplete syscall record")?;
            let (args, result) = args
                .rsplit_once(") = ")
                .or_else(|| {
                    args.rsplit_once(')')
                        .and_then(|(a, b)| Some((a, b.trim().strip_prefix("= ")?)))
                })
                .context("truncated syscall record")?;
            if name == "exit_group" {
                exited.insert(pid, args.parse::<i32>()?);
                ended = true;
                continue;
            }
            let error = result
                .strip_prefix("-1 ")
                .and_then(|s| s.split_whitespace().next());
            let native_error = error.map(str::to_owned);
            let error = error.map(|s| match s {
                "ENOENT" => 2,
                "EACCES" => 13,
                "EPERM" => 1,
                "EEXIST" => 17,
                "ENOTDIR" => 20,
                "ETIMEDOUT" => 110,
                "ECONNREFUSED" => 111,
                _ => -1,
            });
            let first = quoted.captures(args).map(|v| v[1].to_owned());
            let mut child = None;
            let effect = match name {
                "clone" | "clone3" | "vfork" | "fork" => {
                    if error.is_none() {
                        let id = result
                            .split_whitespace()
                            .next()
                            .context("missing child PID")?
                            .parse::<u32>()?;
                        children.insert(id);
                        child = Some(id)
                    }
                    if args.contains("CLONE_THREAD") {
                        "thread:create".into()
                    } else {
                        "process:create".into()
                    }
                }
                "execve" | "execveat" => {
                    let exe = first.context("missing executable path")?;
                    format!(
                        "spawn:{}",
                        Path::new(&exe)
                            .file_name()
                            .context("bad executable")?
                            .to_string_lossy()
                    )
                }
                "pipe" | "pipe2" | "socketpair" => format!("ipc:{name}"),
                "connect" | "bind" => {
                    if args.contains("AF_UNIX") {
                        format!(
                            "ipc:{name}/{}",
                            if args.contains("/bus") {
                                "bus"
                            } else {
                                "local"
                            }
                        )
                    } else if let Some(p) = port.captures(args) {
                        let address = first.unwrap_or_default();
                        let host = if address.starts_with("127.") || address == "::1" {
                            "loopback".to_owned()
                        } else {
                            digest(address.as_bytes())[..12].to_owned()
                        };
                        format!("socket.{name}:{host}/{}", &p[1])
                    } else {
                        continue;
                    }
                }
                _ => {
                    let Some(path) = first else { continue };
                    let resolved = result
                        .split_once('<')
                        .and_then(|(_, s)| s.strip_suffix('>'))
                        .unwrap_or(&path);
                    let lib = resolved.ends_with(".so")
                        || resolved
                            .rsplit_once(".so.")
                            .is_some_and(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit()));
                    let Some(target) = resource(resolved, root, &work)
                        .or_else(|| lib.then(|| resolved.rsplit('/').next().unwrap().into()))
                    else {
                        continue;
                    };
                    let op = if name.starts_with("unlink") {
                        "delete"
                    } else if name.starts_with("rename") {
                        "rename"
                    } else if args.contains("O_WRONLY") || args.contains("O_RDWR") {
                        "write"
                    } else if lib {
                        "library-open"
                    } else {
                        "read"
                    };
                    format!("{op}:{target}")
                }
            };
            ensure!(events.len() < 4096, "lost events, syscall budget exceeded");
            events.push(Event {
                effect,
                source: name.into(),
                pid,
                child,
                error,
                native_error,
                category: None,
            });
        }
        ensure!(ended, "missing syscall termination for {pid}");
    }
    let roots: Vec<_> = files
        .keys()
        .filter(|pid| !children.contains(pid))
        .copied()
        .collect();
    ensure!(
        roots.len() == 1
            && children.iter().all(|id| files.contains_key(id))
            && exited.get(&roots[0]) == Some(&exit),
        "incomplete process tree or syscall exit mismatch"
    );
    let root_pid = roots[0];
    let mut initial = false;
    for event in &mut events {
        if event.pid == root_pid
            && !initial
            && event.effect.starts_with("spawn:")
            && event.error.is_none()
        {
            event.effect = "process:start".into();
            initial = true;
        }
    }
    ensure!(initial, "missing initial exec");
    let count = events.len();
    Trace::new("syscall".into(), events, count, 0, root_pid)
}
