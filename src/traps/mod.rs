use crate::{
    Site, State,
    behavior::{
        model::{MAX, VERSION, hash, id, read},
        release, storage,
    },
    syntax,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    sync::LazyLock,
};

const INPUTS: &[(&str, &str)] = &[
    ("worker.py", include_str!("worker.py")),
    ("windows.py", include_str!("windows.py")),
    ("linux.py", include_str!("linux.py")),
    ("core.cpp", include_str!("core.cpp")),
    ("boundary.cpp", include_str!("boundary.cpp")),
    ("device20.c", include_str!("device20.c")),
    ("device22.c", include_str!("device22.c")),
    ("device23.c", include_str!("device23.c")),
    ("device24.c", include_str!("device24.c")),
    ("apple.swift", include_str!("apple.swift")),
];
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trap {
    id: String,
    name: String,
    apis: Vec<String>,
    applies: String,
    runtime: String,
    remedy: String,
    windows: Option<String>,
    native_signal: Option<String>,
    broken: Option<String>,
    correct: String,
}
static CATALOG: LazyLock<Vec<Trap>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("catalog.json")).expect("embedded trap catalog")
});

#[derive(Serialize)]
pub struct Signal {
    pub trap: String,
    api: String,
    site: Site,
    ambiguous: bool,
}
pub(crate) fn signals(index: &syntax::Index) -> Vec<Signal> {
    let mut out = vec![];
    for reference in &index.references {
        if reference.site.state == State::Disabled {
            continue;
        }
        for trap in CATALOG.iter().filter(|t| t.apis.contains(&reference.name)) {
            out.push(Signal {
                trap: trap.id.clone(),
                api: reference.name.clone(),
                site: reference.site.clone(),
                ambiguous: index.definitions.iter().any(|s| s.symbol == reference.name),
            });
        }
    }
    out
}

fn detection(trap: &Trap) -> Result<()> {
    let apple = trap.id.starts_with("MAC-");
    let (language, file, os) = if apple {
        ("Swift", "probe.swift", "macos")
    } else {
        ("C++", "probe.cpp", "windows")
    };
    let mut parser = syntax::parser(language)?;
    for name in &trap.apis {
        let call = if name == "sizeof(long)" {
            name.clone()
        } else {
            format!("{name}()")
        };
        for positive in [true, false] {
            let body = if positive {
                call.clone()
            } else {
                format!("\"{call}\"")
            };
            let source = if apple {
                format!("func probe() {{\n_ = {body}\n}}")
            } else {
                format!("void probe(){{\n(void){body};\n}}")
            };
            let mut index = syntax::Index::default();
            index.add(&mut parser, file, &source, os, &mut vec![])?;
            ensure!(
                signals(&index)
                    .iter()
                    .any(|s| s.trap == trap.id && s.site.line == 2)
                    == positive,
                "{} detector failed for {name} positive={positive}",
                trap.id
            );
        }
    }
    Ok(())
}

#[derive(clap::Subcommand)]
pub enum Action {
    #[command(about = "List semantic traps, execute native probes or verify offline reports")]
    Traps {
        #[arg(long)]
        only: Option<String>,
        #[arg(long, value_name = "ID", conflicts_with = "verify")]
        run: Option<String>,
        #[arg(long, value_name = "REPORT")]
        verify: Vec<PathBuf>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema_version: u32,
    version: String,
    suite: String,
    id: String,
    os: String,
    arch: String,
    host: String,
    python: String,
    results: BTreeMap<String, Measurement>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurement {
    broken: Option<String>,
    correct: Option<String>,
    native: Option<String>,
    reason: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    sha256: String,
    evidence: Evidence,
}

fn applicable(t: &Trap, os: &str) -> bool {
    match os {
        "linux" | "windows" => t.windows.is_some(),
        "macos" => t.id.starts_with("MAC-"),
        _ => false,
    }
}

fn suite() -> Result<String> {
    let sources: Vec<_> = INPUTS
        .iter()
        .map(|(name, body)| (name, body.replace("\r\n", "\n")))
        .collect();
    hash(&(sources, &*CATALOG))
}

fn execute(name: &str, selection: &[&Trap]) -> Result<Evidence> {
    id(name)?;
    let tmp = tempfile::tempdir()?;
    for (name, body) in INPUTS {
        fs::write(tmp.path().join(name), body)?;
    }
    let os = std::env::consts::OS;
    let keys: Vec<_> = selection
        .iter()
        .filter(|t| applicable(t, os))
        .map(|t| &t.id)
        .collect();
    ensure!(!keys.is_empty(), "selected traps require another native OS");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let mut cmd = Command::new(python);
    cmd.current_dir(tmp.path())
        .args(["-E", "-s", "-B", "worker.py"])
        .args(&keys);
    let capture = (|| -> Result<Value> {
        let (ok, log) = release::command(&mut cmd, 180)?;
        ensure!(
            ok,
            "worker failed: {}",
            log.chars().take(500).collect::<String>()
        );
        serde_json::from_str(&log).context("invalid trap worker output")
    })();
    let mut results = BTreeMap::new();
    for key in keys {
        let data = match &capture {
            Ok(v) => {
                serde_json::from_value(v["results"][key].clone()).unwrap_or_else(|_| Measurement {
                    reason: Some("missing or invalid measurement".into()),
                    ..Default::default()
                })
            }
            Err(e) => Measurement {
                reason: Some(format!("{e:#}")),
                ..Default::default()
            },
        };
        results.insert(key.clone(), data);
    }
    let host = capture.unwrap_or(Value::Null);
    Ok(Evidence {
        schema_version: 1,
        version: VERSION.into(),
        suite: suite()?,
        id: name.into(),
        os: os.into(),
        arch: std::env::consts::ARCH.into(),
        host: host["host"].as_str().unwrap_or_default().into(),
        python: host["python"].as_str().unwrap_or_default().into(),
        results,
    })
}

fn load(path: &Path) -> Result<Evidence> {
    let bundle: Bundle = serde_json::from_slice(&read(path, MAX)?)?;
    let e = bundle.evidence;
    ensure!(
        hash(&e)? == bundle.sha256
            && e.schema_version == 1
            && e.suite == suite()?
            && e.version == VERSION,
        "invalid or stale trap evidence"
    );
    ensure!(
        !e.results.is_empty()
            && e.results
                .keys()
                .all(|id| CATALOG.iter().any(|t| &t.id == id && applicable(t, &e.os))),
        "invalid trap selection"
    );
    Ok(e)
}

fn judge(t: &Trap, os: &str, row: &Measurement) -> &'static str {
    if row.reason.is_some() {
        return "blocked";
    }
    let matched = match os {
        "linux" => {
            row.broken.is_some()
                && row.broken == t.broken
                && row.correct.as_ref() == Some(&t.correct)
                && row.broken != row.correct
        }
        "windows" => row.native.is_some() && row.native == t.windows,
        "macos" => row.native.as_ref() == Some(&t.correct),
        _ => false,
    };
    if matched { "passed" } else { "failed" }
}

fn evaluate(selection: &[&Trap], sources: &[Evidence], combined: bool) -> Result<(u8, Value)> {
    let mut rows = vec![];
    let mut failed = 0;
    let mut blocked = 0;
    let mut passed = 0;
    let mut excluded = vec![];
    for t in selection {
        detection(t)?;
        let mut checks = vec![];
        let hosts = if combined {
            vec!["windows", "linux", "macos"]
        } else {
            vec![std::env::consts::OS]
        };
        for host in hosts.into_iter().filter(|h| applicable(t, h)) {
            let mut found = false;
            for e in sources.iter().filter(|e| e.os == host) {
                if let Some(measurement) = e.results.get(&t.id) {
                    found = true;
                    checks.push(json!({"os":host,"arch":e.arch,"host":e.host,"id":e.id,"status":judge(t,host,measurement),"observed":measurement}));
                }
            }
            if !found {
                checks
                    .push(json!({"os":host,"status":"blocked","reason":"missing native evidence"}))
            }
        }
        if checks.is_empty() {
            excluded.push(json!({"id":t.id,"reason":if t.windows.is_some(){"Windows source and Linux port pair"}else{"Apple framework requires native macOS"}}));
            continue;
        }
        let status = if checks.iter().any(|v| v["status"] == "failed") {
            failed += 1;
            "failed"
        } else if checks.iter().any(|v| v["status"] == "blocked") {
            blocked += 1;
            "blocked"
        } else {
            passed += 1;
            "passed"
        };
        rows.push(json!({"id":t.id,"name":t.name,"status":status,"detection":"passed","checks":checks,"runtime":t.runtime,"remedy":t.remedy,"expected":{"windows":t.windows,"broken":t.broken,"correct":t.correct}}));
    }
    let code = if blocked > 0 {
        3
    } else if failed > 0 {
        1
    } else {
        0
    };
    Ok((
        code,
        json!({"schema_version":1,"scope":if combined{"combined"}else{"host"},"passed":passed,"failed":failed,"blocked":blocked,"rows":rows,"inapplicable":excluded}),
    ))
}

impl Action {
    pub fn run(&self, machine: bool) -> Result<ExitCode> {
        let Self::Traps { only, run, verify } = self;
        let selected: Vec<_> = CATALOG
            .iter()
            .filter(|t| only.as_ref().is_none_or(|v| v == &t.id))
            .collect();
        ensure!(!selected.is_empty(), "unknown trap ID");
        let (code, result) = if let Some(name) = run {
            id(name)?;
            let dir = Path::new(".linux-anything/traps");
            let file = dir.join(format!("{name}.json"));
            ensure!(!file.try_exists()?, "trap run ID exists");
            let evidence = execute(name, &selected)?;
            let (code, mut result) = evaluate(&selected, std::slice::from_ref(&evidence), false)?;
            fs::create_dir_all(dir)?;
            storage::write(
                &file,
                &serde_json::to_vec_pretty(&Bundle {
                    sha256: hash(&evidence)?,
                    evidence,
                })?,
                false,
            )?;
            result["report"] = json!(file);
            (code, result)
        } else if !verify.is_empty() {
            let loaded = verify.iter().map(|p| load(p)).collect::<Result<Vec<_>>>()?;
            evaluate(&selected, &loaded, true)?
        } else {
            (0, json!({"schema_version":1,"traps":selected}))
        };
        if machine {
            println!("{result}")
        } else {
            println!("{}", serde_json::to_string_pretty(&result)?)
        }
        Ok(ExitCode::from(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_contracts_and_detection() {
        let ids: std::collections::BTreeSet<_> = CATALOG.iter().map(|t| t.id.clone()).collect();
        assert_eq!(
            ids,
            (1..=30)
                .map(|i| format!("{i:02}"))
                .chain((1..=8).map(|i| format!("MAC-{i:02}")))
                .collect()
        );
        assert_eq!(ids.len(), CATALOG.len());
        for t in CATALOG.iter() {
            assert!(
                !t.apis.is_empty()
                    && !t.applies.is_empty()
                    && !t.remedy.is_empty()
                    && !t.runtime.is_empty()
            );
            detection(t).unwrap();
            if let Some(bad) = &t.broken {
                let mut row = Measurement {
                    broken: Some(bad.clone()),
                    correct: Some(t.correct.clone()),
                    ..Default::default()
                };
                assert_eq!(judge(t, "linux", &row), "passed");
                row.broken = Some("wrong failure".into());
                assert_eq!(judge(t, "linux", &row), "failed");
                row.reason = Some("missing compiler".into());
                assert_eq!(judge(t, "linux", &row), "blocked");
            }
        }
    }
}
