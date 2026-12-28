use super::graph::Task;
use crate::behavior::{
    model::{Map, safe_path},
    storage,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs, path::Path};

pub fn generate(task: &Task, domain: Option<&str>, apply: bool) -> Result<Value> {
    let name = &task.id;
    safe_path(name)?;
    let resolved = super::subsystem::resolve_domain(name, domain, &task.rules)?;
    let directory = format!("linux/{name}");
    let mut files = Map::new();
    let driver = format!(
        r#"import argparse
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("baseline")
parser.add_argument("--build", default="linux")
parser.add_argument("--cli", default="linux-anything")
args = parser.parse_args()
project = Path(__file__).resolve().parents[2]
common = dict(cwd=project, check=True)
subprocess.run([args.cli, "replay", "--baseline", args.baseline, "--build", args.build, "--case", "{name}"], **common)
subprocess.run([args.cli, "gate", "--scope", "{name}"], **common)
"#
    );
    files.insert(format!("{directory}/verify.py"), driver);
    let mut contract = json!({
        "task": name,
        "prerequisites": task.depends,
        "rules": task.rules,
        "cases": task.scenarios,
        "locations": task.locations,
    });
    if let Some(d) = resolved {
        contract["boundary_domain"] = json!(d.as_str());
        contract["interface"] = super::subsystem::domain_contract(d);
        for (path, content) in super::subsystem::domain_files(name, d) {
            files.insert(path, content);
        }
    }
    files.insert(
        format!("{directory}/contract.json"),
        serde_json::to_string_pretty(&contract)?,
    );
    if matches!(name.as_str(), "settings" | "preferences") && domain.is_none() {
        files.insert(format!("{directory}/Cargo.toml"),"[package]\nname = \"la-preferences\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n".into());
        files.insert(
            format!("{directory}/src/main.rs"),
            include_str!("../../templates/preferences.rs").into(),
        );
    }
    let mut new = vec![];
    for (file, text) in &files {
        let path = Path::new(file);
        for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(m) = fs::symlink_metadata(p) {
                ensure!(!m.is_symlink(), "refusing symbolic link {}", p.display());
            }
        }
        if path.try_exists()? {
            ensure!(
                fs::read(path)? == text.as_bytes(),
                "refusing to overwrite {file}"
            )
        } else {
            new.push(file)
        }
    }
    if apply {
        for file in &new {
            let path = Path::new(file);
            fs::create_dir_all(path.parent().unwrap())?;
            storage::write(path, files[*file].as_bytes(), false)?;
        }
    }
    Ok(json!({"task":name,"apply":apply,"new_files":new,"files":files}))
}
