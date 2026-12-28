use super::*;
use drift::{changes, original, pinned, stamp};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    profile: String,
    sources: BTreeMap<String, Source>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    path: String,
    kind: String,
    capabilities: BTreeSet<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct Monitor {
    settings: String,
    baseline: String,
    files: Map,
    identity: String,
    pub revisions: Map,
    pub pending: BTreeSet<String>,
    proposal: Option<Proposal>,
}

#[derive(Serialize, Deserialize)]
struct Proposal {
    input: String,
    recording: String,
    review: String,
}

impl Settings {
    fn scan(&self) -> Result<Map> {
        let mut files = Map::new();
        ensure!(!self.sources.is_empty(), "no upstream sources");
        for (name, source) in &self.sources {
            id(name)?;
            safe_path(&source.path)?;
            let root = Path::new(&source.path);
            ensure!(
                root.canonicalize()?
                    .starts_with(std::env::current_dir()?.canonicalize()?)
                    && root.symlink_metadata()?.is_dir()
                    && !root.starts_with(".linux-anything"),
                "expected a local upstream directory"
            );
            if source.kind == "git" {
                ensure!(root.join(".git").exists(), "expected a local Git worktree");
                let revision = checked(
                    Command::new("git")
                        .env("GIT_NO_LAZY_FETCH", "1")
                        .env("GIT_OPTIONAL_LOCKS", "0")
                        .arg("-C")
                        .arg(root)
                        .args(["rev-parse", "--verify", "HEAD"]),
                )?;
                files.insert(format!("{name}/.git/HEAD"), revision.trim().into());
            } else {
                ensure!(source.kind == "release", "use git or release");
            }
            for entry in walkdir::WalkDir::new(root)
                .into_iter()
                .filter_entry(|e| e.file_name() != ".git" && e.file_name() != ".linux-anything")
            {
                let entry = entry?;
                if entry.file_type().is_dir() {
                    continue;
                }
                ensure!(
                    entry.file_type().is_file() && files.len() < 50000,
                    "upstream contains special files, links or too many files"
                );
                let path = entry
                    .path()
                    .strip_prefix(root)?
                    .to_str()
                    .context("non-UTF8 upstream path")?
                    .replace(std::path::MAIN_SEPARATOR, "/");
                safe_path(&path)?;
                files.insert(format!("{name}/{path}"), file_hash(entry.path())?);
            }
        }
        Ok(files)
    }
}

fn scan(init: Option<&str>, accept: Option<&str>) -> Result<(u8, Value)> {
    let settings = config()?
        .upstream
        .context("configure [upstream] in distribution.toml")?;
    let mut state = StateFile::load()?;
    let plan = graph::build(&state)?;
    let cases = inventory()?;
    let profile = Profile::load(&settings.profile)?;
    let policy = hash(&(&settings, &profile, &cases, VERSION))?;
    for source in settings.sources.values() {
        ensure!(
            !source.capabilities.is_empty()
                && source
                    .capabilities
                    .iter()
                    .all(|name| plan.tasks.iter().any(|t| t.id == *name)),
            "unknown or empty upstream capability mapping"
        );
    }
    let inputs = (|| -> Result<_> { Ok((settings.scan()?, profile.identity(&cases)?)) })();
    let (files, identity) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            if let Some(monitor) = &mut state.monitor {
                monitor.pending = settings
                    .sources
                    .values()
                    .flat_map(|s| s.capabilities.iter().cloned())
                    .collect();
                monitor.proposal = None;
                state.save()?;
            }
            return Err(error.context("cannot verify monitored inputs"));
        }
    };
    if let Some(name) = init {
        ensure!(state.monitor.is_none(), "monitor already initialized");
        let base = original(name)?;
        ensure!(
            base.cases == cases
                && base.identity == identity
                && base.profile == settings.profile
                && base.os == std::env::consts::OS
                && base.arch == std::env::consts::ARCH,
            "record the configured source on this host first"
        );
        state.monitor = Some(Monitor {
            settings: policy,
            baseline: stamp(&base)?,
            files,
            identity,
            ..Monitor::default()
        });
        state.save()?;
        return Ok((0, json!({"status":"initialized","baseline":name})));
    }
    let monitor = state
        .monitor
        .as_mut()
        .context("initialize with sync --init BASELINE")?;
    ensure!(
        monitor.settings == policy,
        "monitor configuration, source profile or contracts changed"
    );
    let previous = pinned(&monitor.baseline)?;
    let changed = changes(&monitor.files, &files);
    if changed.is_empty() && identity == monitor.identity {
        ensure!(accept.is_none(), "no current change to accept");
        if !monitor.pending.is_empty() {
            monitor.pending.clear();
            monitor.proposal = None;
            state.save()?;
        }
        return Ok((0, json!({"status":"unchanged","baseline":previous.id})));
    }
    let input = hash(&(&monitor.baseline, &policy, &files, &identity))?;
    let mut affected = BTreeSet::new();
    for path in &changed {
        affected.extend(
            settings.sources[path.split_once('/').unwrap().0]
                .capabilities
                .iter()
                .cloned(),
        );
    }
    if affected.is_empty() {
        affected.extend(cases.iter().map(|c| c.capability.clone()));
    }
    let cached = monitor.proposal.as_ref().is_some_and(|p| p.input == input);
    let next = if cached {
        pinned(&monitor.proposal.as_ref().unwrap().recording)?
    } else {
        monitor.pending = affected.clone();
        monitor.proposal = None;
        state.save()?;
        ensure!(accept.is_none(), "inputs changed since review, scan again");
        let before = hash(&state)?;
        let e = super::super::capture(
            &fresh_run(),
            &settings.profile,
            None,
            cases.clone(),
            None,
            false,
        )?;
        ensure!(
            hash(&StateFile::load()?)? == before,
            "migration state changed during recording"
        );
        e
    };
    ensure!(
        next.identity == identity
            && next.cases == cases
            && settings.scan()? == files
            && Profile::load(&settings.profile)?.identity(&cases)? == identity,
        "upstream changed during review"
    );
    let mut conflicts = vec![];
    for c in &cases {
        let differences =
            compare::diff(c, &previous.observations[&c.id], &next.observations[&c.id])?;
        if !differences.is_empty() {
            affected.insert(c.capability.clone());
            conflicts.extend(differences);
        }
    }
    loop {
        let n = affected.len();
        for task in &plan.tasks {
            if !task.depends.is_disjoint(&affected) {
                affected.insert(task.id.clone());
            }
        }
        if n == affected.len() {
            break;
        }
    }
    let tests: Vec<_> = cases
        .iter()
        .filter(|c| affected.contains(&c.capability))
        .map(|c| &c.id)
        .collect();
    let invalidated: Map = state
        .proofs
        .iter()
        .filter(|(t, _)| affected.contains(*t))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let preserved: Map = plan
        .tasks
        .iter()
        .filter(|t| !affected.contains(&t.id))
        .filter_map(|t| t.evidence.as_ref().map(|e| (t.id.clone(), e.clone())))
        .collect();
    let recording = stamp(&next)?;
    let review = hash(&(&input, &recording, &affected))?;
    let result = json!({"status":if accept.is_some() {"accepted"} else {"review"},"review":review,
        "baseline":previous.id,"candidate":next.id,"changed_files":changed,"affected_tasks":affected,
        "affected_cases":tests,"conflicts":conflicts,"invalidated":invalidated,"preserved":preserved,"cached":cached});
    let monitor = state.monitor.as_mut().unwrap();
    if let Some(key) = accept {
        ensure!(
            cached && key == review && monitor.proposal.as_ref().unwrap().review == review,
            "review ID mismatch"
        );
        for test in tests {
            state.upstream.insert(test.clone(), recording.clone());
        }
        for name in affected {
            monitor.revisions.insert(name, review.clone());
        }
        monitor.pending.clear();
        monitor.proposal = None;
        monitor.files = files;
        monitor.identity = identity;
        monitor.baseline = recording;
    } else if !cached {
        storage::save(next, None)?;
        monitor.pending = affected;
        monitor.proposal = Some(Proposal {
            input,
            recording,
            review,
        });
    } else {
        return Ok((1, result));
    }
    state.save()?;
    Ok((u8::from(accept.is_none()), result))
}

pub(super) fn run(
    init: Option<&str>,
    accept: Option<&str>,
    interval: Option<u64>,
) -> Result<(u8, Value)> {
    fs::create_dir_all(".linux-anything")?;
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(".linux-anything/sync.lock")?;
    loop {
        lock.try_lock().context("another sync scan is running")?;
        let result = scan(init, accept)?;
        lock.unlock()?;
        match interval {
            Some(seconds) if result.0 == 0 => std::thread::sleep(Duration::from_secs(seconds)),
            _ => return Ok(result),
        }
    }
}
