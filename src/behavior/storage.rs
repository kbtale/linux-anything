use super::{compare::validate, model::*};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const STATE: &str = ".linux-anything";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    sha256: String,
    evidence: Evidence,
}

fn path(name: &str) -> Result<PathBuf> {
    id(name)?;
    Ok(Path::new(STATE).join(format!("run-{name}.json")))
}
pub fn reserve(name: &str) -> Result<()> {
    ensure!(
        !path(name)?.try_exists()?,
        "run {name} already exists; use another ID"
    );
    Ok(())
}
pub(crate) fn write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path)?
    } else {
        tmp.persist_noclobber(path)?
    };
    Ok(())
}
pub fn last() -> Result<String> {
    let name = String::from_utf8(read(&Path::new(STATE).join("last"), 100)?)?;
    ensure!(!name.is_empty(), "last replay did not finish");
    id(&name)?;
    Ok(name)
}
pub fn point_to(name: &str) -> Result<()> {
    fs::create_dir_all(STATE)?;
    write(&Path::new(STATE).join("last"), name.as_bytes(), true)
}
pub fn load(name: &str) -> Result<Evidence> {
    let e = read_bundle(&path(name)?)?;
    ensure!(e.id == name, "run ID mismatch");
    Ok(e)
}
pub fn read_bundle(path: &Path) -> Result<Evidence> {
    let bytes = read(path, MAX)?;
    let b: Bundle = serde_json::from_slice(&bytes).context("invalid bundle JSON")?;
    ensure!(hash(&b.evidence)? == b.sha256, "bundle digest mismatch");
    ensure!(
        serde_json::to_vec(&b)? == bytes,
        "unexpected bundle encoding or duplicate keys"
    );
    validate(&b.evidence)?;
    Ok(b.evidence)
}
pub fn save(e: Evidence, out: Option<&Path>) -> Result<()> {
    validate(&e)?;
    let path = if let Some(p) = out {
        p.to_owned()
    } else {
        fs::create_dir_all(STATE)?;
        path(&e.id)?
    };
    let bundle = Bundle {
        sha256: hash(&e)?,
        evidence: e,
    };
    let data = serde_json::to_vec(&bundle)?;
    ensure!(data.len() as u64 <= MAX, "evidence exceeds 32 MiB");
    write(&path, &data, false).with_context(|| format!("write new evidence {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn desktop_bundle_requires_ordered_evidence_even_with_a_valid_digest() {
        use crate::behavior::desktop::{Frame, Role};
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("desktop.labundle");
        let c: Case = toml::from_str(
            r#"
id="check"
capability="desktop"
observers=["process","desktop"]
[[steps]]
run=["editor"]
[[steps.actions]]
action="observe"
target={role="edit",id="doc"}
expect_value="dark"
[[steps.actions]]
action="close"
target={role="window",name="Notes"}
"#,
        )
        .unwrap();
        let steps = vec![Observation {
            observer_errors: Default::default(),
            trace: None,
            video: vec![],
            graphics: None,
            multimedia: None,
            enterprise: None,
            hardware: None,
            media_repeats: vec![],
            audio: None,
            midi: None,
            desktop: vec![
                Frame {
                    action: 1,
                    role: Role::Edit,
                    name: "Document".into(),
                    id: Some("doc".into()),
                    enabled: true,
                    value: Some("dark".into()),
                    read_only: Some(false),
                    buttons: None,
                    rgb: None,
                },
                Frame {
                    action: 2,
                    role: Role::Window,
                    name: "Notes".into(),
                    id: None,
                    enabled: true,
                    value: None,
                    read_only: None,
                    buttons: None,
                    rgb: None,
                },
            ],
            responses: vec![],
            samples: vec![],
            library_sha256: None,
            fallbacks: vec![],
            step: 1,
            exit: 0,
            stdout: String::new(),
            stderr: String::new(),
            filesystem: None,
            preference: None,
        }];
        let mut bundle = Bundle {
            sha256: String::new(),
            evidence: Evidence {
                rendering: None,
                parity: None,
                desktop_contract: None,
                task_inputs: Map::new(),
                schema_version: 1,
                runner: VERSION.into(),
                os: "windows".into(),
                arch: "x86_64".into(),
                binary_arch: None,
                id: "desk".into(),
                profile: "original".into(),
                identity: digest(b"editor"),
                baseline: None,
                baseline_digest: None,
                scope: None,
                cases: vec![c],
                observations: std::collections::BTreeMap::from([("check".into(), steps)]),
                repetitions: 2,
            },
        };
        let check = |b: &mut Bundle| {
            b.sha256 = hash(&b.evidence).unwrap();
            fs::write(&file, serde_json::to_vec(b).unwrap()).unwrap();
            read_bundle(&file).is_ok()
        };
        assert!(check(&mut bundle));
        fn frames(e: &mut Evidence) -> &mut Vec<Frame> {
            &mut e.observations.get_mut("check").unwrap()[0].desktop
        }
        frames(&mut bundle.evidence)[0].rgb = Some("AQID".into());
        assert!(!check(&mut bundle));
        frames(&mut bundle.evidence)[0].rgb = None;
        frames(&mut bundle.evidence).swap(0, 1);
        assert!(!check(&mut bundle));
        frames(&mut bundle.evidence).swap(0, 1);
        frames(&mut bundle.evidence)[0].value = None;
        assert!(!check(&mut bundle));
        frames(&mut bundle.evidence)[0].value = Some("dark".into());
        frames(&mut bundle.evidence).pop();
        assert!(!check(&mut bundle));
    }

    #[test]
    fn missing_evidence_fails_even_in_an_intact_envelope() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("baseline.labundle");
        let c: Case = toml::from_str(
            r#"
id="read"
capability="settings"
observers=["process","preferences","filesystem"]
[[steps]]
run=["settings","get"]
"#,
        )
        .unwrap();
        let o = Observation {
            observer_errors: Default::default(),
            trace: None,
            video: vec![],
            graphics: None,
            multimedia: None,
            enterprise: None,
            hardware: None,
            media_repeats: vec![],
            audio: None,
            midi: None,
            desktop: vec![],
            responses: vec![],
            samples: vec![],
            library_sha256: None,
            fallbacks: vec![],
            step: 1,
            exit: 0,
            stdout: String::new(),
            stderr: String::new(),
            filesystem: Some(Map::new()),
            preference: Some(Preference {
                backend: "text".into(),
                key: "theme".into(),
                raw: None,
                value: None,
            }),
        };
        let evidence = Evidence {
            rendering: None,
            parity: None,
            desktop_contract: None,
            task_inputs: Map::new(),
            schema_version: 1,
            runner: VERSION.into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            binary_arch: None,
            id: "base".into(),
            profile: "original".into(),
            identity: digest(b"build"),
            scope: None,
            baseline: None,
            baseline_digest: None,
            cases: vec![c],
            observations: std::collections::BTreeMap::from([("read".into(), vec![o])]),
            repetitions: 2,
        };
        let mut b = Bundle {
            sha256: hash(&evidence).unwrap(),
            evidence,
        };
        let check = |bundle: &mut Bundle| {
            bundle.sha256 = hash(&bundle.evidence).unwrap();
            fs::write(&file, serde_json::to_vec(bundle).unwrap()).unwrap();
            read_bundle(&file).is_ok()
        };
        assert!(check(&mut b));
        b.evidence.identity = "z".repeat(64);
        assert!(!check(&mut b));
        b.evidence.identity = digest(b"build");
        b.evidence.runner.clear();
        assert!(!check(&mut b));
        b.evidence.runner = VERSION.into();
        b.evidence.observations.get_mut("read").unwrap()[0].preference = None;
        assert!(!check(&mut b));
        b.evidence.observations.get_mut("read").unwrap().clear();
        assert!(!check(&mut b));
        b.evidence.observations.clear();
        assert!(!check(&mut b));
    }
}
