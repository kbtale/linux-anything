use super::{compare, model::*, runner};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{fs, process::Command};

fn variant(case: &mut Case, seed: u64, index: usize) -> Result<&'static str> {
    let tag = digest(format!("{seed}:{}:{index}", case.id).as_bytes());
    let sample = &tag[..12];
    let values = [
        format!("é-東京-{sample}"),
        format!("two words {sample}"),
        format!("MiXeD-{sample}"),
        format!(".{sample}.end"),
        format!("{}-{sample}", "a".repeat(128)),
    ];
    let value = &values[(index + seed as usize % values.len()) % values.len()];
    if case.observes("video") {
        return super::video::vary(case, u8::from_str_radix(&tag[..2], 16)?);
    }
    if case.observes("audio") || case.observes("midi") {
        return super::audio::vary(case, u32::from_str_radix(&tag[..8], 16)?);
    }
    if case.observes("desktop") {
        super::desktop::vary(case, value)?;
        return Ok("desktop");
    }
    if case.observes("service") {
        use super::service::Protocol;
        for protocol in [Protocol::Http, Protocol::Ipc] {
            let requests = case.steps.iter_mut().flat_map(|s| &mut s.requests);
            for request in requests.filter(|r| r.protocol == protocol) {
                let kind = match protocol {
                    Protocol::Http if !request.body.is_empty() => "http",
                    Protocol::Ipc if request.body.contains(' ') => "ipc",
                    _ => continue,
                };
                request.body.push_str(value);
                return Ok(kind);
            }
        }
        anyhow::bail!("service fuzzing requires an HTTP body or an IPC command with an argument")
    }
    if case.observes("preferences")
        && let Some(set) = case
            .steps
            .iter_mut()
            .find(|s| s.run.len() == 3 && s.run[1] == "set")
    {
        set.run[2] = value.clone();
        return Ok("preferences");
    }
    if !case.files.is_empty() {
        let data = case.files.values_mut().next().unwrap();
        data.push_str(&format!("\r\n{value}\u{1a}"));
        return Ok("filesystem");
    }
    let s = case.steps.first_mut().context("missing step")?;
    s.stdin.push_str(&format!("\r\n{value}\n"));
    Ok("stdin")
}
pub fn fuzz(
    scope: Option<&str>,
    source: &str,
    candidate: &str,
    seed: u64,
    count: usize,
) -> Result<(u8, Value)> {
    ensure!((1..=128).contains(&count), "count must be in 1..128");
    let original = Profile::load(source)?;
    let linux = Profile::load(candidate)?;
    let local = cases(scope)?;
    let mut runs = vec![];
    let mut failed = 0;
    for i in 0..count {
        let mut c = local[i % local.len()].clone();
        let kind = variant(&mut c, seed, i)?;
        c.check()?;
        let mut budget = MAX;
        let a = runner::execute(&original, &c, &mut budget)?;
        let repeat = runner::execute(&original, &c, &mut budget)?;
        ensure!(
            compare::diff(&c, &a, &repeat)?.is_empty(),
            "unstable source for {} iteration {i}",
            c.id
        );
        let b = runner::execute(&linux, &c, &mut budget)?;
        let changes = compare::diff(&c, &a, &b)?;
        if !changes.is_empty() {
            failed += 1
        }
        runs.push(json!({"iteration":i,"case":c.id,"input":kind,"input_digest":hash(&c)?,"differences":changes}));
    }
    Ok((
        u8::from(failed > 0),
        json!({"seed":seed,"source":source,"candidate":candidate,"count":count,"failed":failed,"runs":runs}),
    ))
}

pub fn selftest() -> Result<(u8, Value)> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let mutations = [
        ("exit", "exit"),
        ("output", "stdout"),
        ("error", "stderr"),
        ("lost", "preference"),
        ("corrupt", "filesystem/result"),
        ("extra", "filesystem/extra"),
        ("delete", "filesystem/seed"),
        ("fallback", "fallback"),
    ];
    let mut config = String::new();
    for profile in ["original", "good"]
        .into_iter()
        .chain(mutations.iter().map(|m| m.0))
    {
        config.push_str(&format!("[profiles.{profile}]\ntool='probe'\nprogram='python'\nscript='probe.py'\nargs=['{profile}']\npreference='text'\n"));
    }
    fs::write(root.join("linux-anything.toml"), config)?;
    fs::create_dir(root.join("scenarios"))?;
    fs::write(
        root.join("scenarios/io.toml"),
        r#"id="write"
capability="io"
observers=["process","filesystem","preferences"]
files={seed="data"}
[[steps]]
run=["probe"]
stdin="hello"
expect_exit=0
expect_preference="saved"
expect_stdout="hello"
"#,
    )?;
    fs::write(
        root.join("probe.py"),
        r#"import sys,os
from pathlib import Path
mode=sys.argv[1]
data=sys.stdin.read()
if mode!="lost": Path(os.environ["LA_PREFERENCE"]).write_text("saved")
Path("result").write_text("broken" if mode=="corrupt" else data)
if mode=="extra": Path("extra").touch()
if mode=="delete": Path("seed").unlink()
if mode=="error": sys.stderr.write("unexpected")
if mode=="fallback": Path(os.environ["LA_FALLBACK_LOG"]).write_text("legacy")
sys.stdout.write("wrong" if mode=="output" else data)
sys.exit(7 if mode=="exit" else 0)
"#,
    )?;
    let exe = std::env::current_exe()?;
    let run = |args: &[&str], code: i32| -> Result<Value> {
        let out = Command::new(&exe)
            .args(args)
            .arg("--json")
            .current_dir(root)
            .output()?;
        ensure!(
            out.status.code() == Some(code),
            "selftest failed for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    run(&["record", "--id", "base"], 0)?;
    let check = |name: &str, code| {
        run(
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                name,
                "--id",
                name,
            ],
            code,
        )
    };
    check("good", 0)?;
    run(&["gate"], 0)?;
    let mut detected = vec![];
    for (name, field) in mutations {
        let code = if name == "fallback" { 0 } else { 1 };
        let result = check(name, code)?;
        let gate = run(&["gate"], if code == 0 { 3 } else { 1 })?;
        if code == 0 {
            ensure!(
                result["fallback_count"] == 1
                    && gate["reason"]
                        .as_str()
                        .is_some_and(|s| s.contains("fallback")),
                "missed fallback"
            );
        } else {
            ensure!(
                gate["differences"]
                    .as_array()
                    .context("missing diff")?
                    .iter()
                    .any(|d| d["field"] == field),
                "wrong failure for {name}"
            );
        }
        detected.push(name);
    }
    temp.close()?;
    Ok((
        0,
        json!({"control":"matched","detected":detected,"count":detected.len()}),
    ))
}
