use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    profile: String,
    image: Option<String>,
    runner: Option<PathBuf>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    env: Map,
}

fn host() -> Value {
    let distro = fs::read_to_string("/etc/os-release").unwrap_or_default();
    json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"distro":distro.lines().find_map(|s|s.strip_prefix("PRETTY_NAME=")),"target":audit::host()})
}

fn execute(
    env: &Environment,
    base: &Evidence,
    cases: &[Case],
    scope: Option<&str>,
) -> Result<(Evidence, Value)> {
    id(&env.profile)?;
    let mut p = Profile::load(&env.profile)?;
    let Some(image) = &env.image else {
        ensure!(
            cfg!(target_os = "linux")
                && env.env.is_empty()
                && env.files.is_empty()
                && env.runner.is_none(),
            "local matrix rows require a native Linux host and a local profile only"
        );
        let mut e = super::super::capture(
            "candidate",
            &env.profile,
            scope.map(String::from),
            cases.to_vec(),
            Some(base),
            false,
        )?;
        e.task_inputs = graph::snapshot()?;
        return Ok((e, host()));
    };
    ensure!(
        !image.is_empty() && !image.starts_with('-') && !image.contains(char::is_whitespace),
        "invalid local image"
    );
    let runner = env
        .runner
        .as_ref()
        .context("supply the Linux runner path")?
        .canonicalize()?;
    let runner_sha = file_hash(&runner)?;
    let digest =
        checked(Command::new("docker").args(["image", "inspect", "--format", "{{.Id}}", image]))?;
    let digest = digest.trim();
    ensure!(
        digest.starts_with("sha256:") && digest.len() == 71,
        "invalid image identity"
    );
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir(root.join("scenarios"))?;
    fs::create_dir(root.join(".linux-anything"))?;
    for c in cases {
        fs::write(
            root.join("scenarios").join(format!("{}.toml", c.id)),
            toml::to_string(c)?,
        )?;
    }
    let source = Path::new(".linux-anything").join(format!("run-{}.json", base.id));
    fs::copy(&source, root.join(&source))?;
    let cwd = Path::new(".").canonicalize()?;
    for file in &env.files {
        safe_path(file)?;
        ensure!(
            !file.starts_with(".linux-anything/")
                && !file.starts_with("scenarios/")
                && file != "linux-anything.toml",
            "reserved matrix path"
        );
        let source = Path::new(file).canonicalize()?;
        ensure!(
            source.starts_with(&cwd) && source.is_file(),
            "matrix files must be local project files"
        );
        let dest = root.join(file);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::copy(source, dest)?;
    }
    p.env.extend(env.env.clone());
    let profiles = BTreeMap::from([(&env.profile, p)]);
    fs::write(
        root.join("linux-anything.toml"),
        toml::to_string(&BTreeMap::from([("profiles", profiles)]))?,
    )?;
    let id = fresh_run();
    let mut cmd = Command::new("docker");
    let docker_path = |p: &Path| -> Result<String> {
        let path = p.to_str().context("non-UTF8 mount")?;
        ensure!(
            !path.contains(','),
            "commas are not supported in mount paths"
        );
        Ok(path.strip_prefix(r"\\?\").unwrap_or(path).to_owned())
    };
    cmd.arg("run");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = root.metadata()?;
        cmd.arg("--user")
            .arg(format!("{}:{}", owner.uid(), owner.gid()));
    }
    cmd.args(["--rm","--pull","never","--network","none","--cap-drop","ALL","--security-opt","no-new-privileges","--workdir","/job",
        "--mount",&format!("type=bind,src={},dst=/job",docker_path(root)?),
        "--mount",&format!("type=bind,src={},dst=/la,readonly",docker_path(&runner)?),
        "--entrypoint","/bin/sh",digest,"-ec",r#"
cp /etc/os-release .linux-anything/os
if getconf GNU_LIBC_VERSION 2>/dev/null; then :; elif ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then echo musl; else echo unknown; fi > .linux-anything/libc
base="$1"
profile="$2"
run="$3"
shift 3
/la replay --json --baseline "$base" --build "$profile" --id "$run" "$@"
if [ "$#" = 2 ]; then /la gate --json --run "$run" --scope "$2"; else /la gate --json --run "$run"; fi
"#,"matrix",&base.id,&env.profile,&id]);
    if let Some(scope) = scope {
        cmd.args(["--case", scope]);
    }
    let (ok, log) = command(&mut cmd, 300)?;
    let output = |name: &str| -> Result<Vec<u8>> {
        let folder = root.join(".linux-anything");
        let path = folder.join(name);
        ensure!(
            folder.symlink_metadata()?.is_dir() && path.symlink_metadata()?.is_file(),
            "invalid matrix output"
        );
        read(&path, MAX)
    };
    let file = root.join(".linux-anything").join(format!("run-{id}.json"));
    let evidence = (|| -> Result<Evidence> {
        output(&format!("run-{id}.json"))?;
        storage::read_bundle(&file)
    })()
    .with_context(|| {
        format!(
            "matrix worker failed: {}",
            log.chars().take(900).collect::<String>()
        )
    })?;
    ensure!(
        evidence.id == id
            && evidence.baseline.as_deref() == Some(base.id.as_str())
            && evidence.runner == VERSION
            && evidence.profile == env.profile
            && evidence.os == "linux"
            && evidence.cases == cases
            && evidence.scope.as_deref() == scope,
        "matrix returned wrong cases, profile, runner or platform"
    );
    let distro = String::from_utf8(output("os")?)?;
    let libc = String::from_utf8(output("libc")?)?;
    ensure!(
        ok || super::super::verdict(&evidence, base)?.0 != 0
            || evidence
                .observations
                .values()
                .flatten()
                .any(|o| !o.fallbacks.is_empty()),
        "worker gate failed: {}",
        log.chars()
            .rev()
            .take(400)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>()
    );
    let info = json!({"image":image,"image_id":digest,"runner_sha256":runner_sha,"os":evidence.os,"arch":evidence.arch,"libc":libc.trim(),"distro":distro.lines().find_map(|s|s.strip_prefix("PRETTY_NAME="))});
    Ok((evidence, info))
}

pub fn run(scope: Option<&str>, baseline: Option<&str>, name: Option<&str>) -> Result<(u8, Value)> {
    let cfg = config()?;
    ensure!(!cfg.matrix.is_empty(), "empty distribution matrix");
    let baseline = baseline
        .or(cfg.baseline.as_deref())
        .context("provide --baseline or configure baseline")?;
    let base = storage::load(baseline)?;
    let scope = scope.or(base.scope.as_deref());
    let cases = super::super::approved(&base, scope)?;
    let id_value = name.map(String::from).unwrap_or_else(fresh_run);
    id(&id_value)?;
    for key in cfg.matrix.keys() {
        id(key)?
    }
    let parent = Path::new(".linux-anything/matrix");
    fs::create_dir_all(parent)?;
    let dir = parent.join(&id_value);
    fs::create_dir(&dir).context("matrix ID already exists or cannot be created")?;
    let mut rows = vec![];
    let mut code = 0;
    let inputs = graph::snapshot()?;
    for (label, env) in cfg.matrix {
        let result = (|| -> Result<(u8, Value)> {
            let (e, host) = execute(&env, &base, &cases, scope)?;
            let (mut status, mut details) = super::super::verdict(&e, &base)?;
            if details["fallback_count"] != 0 {
                status = 1;
                details["status"] = json!("fallback")
            }
            if status == 0 {
                ensure!(
                    inputs == graph::snapshot()?,
                    "project changed during matrix execution"
                );
                let mut check: Evidence = serde_json::from_slice(&serde_json::to_vec(&e)?)?;
                check.task_inputs = inputs.clone();
                graph::check_gate(&check, false)?;
            }
            let path = dir.join(format!("row-{label}.json"));
            storage::save(e, Some(&path))?;
            Ok((
                status,
                json!({"name":label,"environment":host,"profile":env.profile,"evidence":path,"comparison":details,"status":details["status"]}),
            ))
        })();
        match result {
            Ok((status, row)) => {
                code = code.max(status);
                rows.push(row)
            }
            Err(err) => {
                code = 3;
                rows.push(json!({"name":label,"profile":env.profile,"status":"incomplete","reason":format!("{err:#}")}))
            }
        }
    }
    let result = json!({"schema_version":1,"status":match code{0=>"matched",1=>"failed",_=>"incomplete"},"id":id_value,"baseline":base.id,"scope":scope,"cases":cases.len(),"rows":rows});
    storage::write(
        &dir.join("report.json"),
        &serde_json::to_vec_pretty(&result)?,
        false,
    )?;
    Ok((code, result))
}
