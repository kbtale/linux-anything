mod decision;
mod stability;
use super::{current, model::*, storage, verdict};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Repeat scenarios without approving unstable output")]
    Stability(stability::Stability),
    #[command(about = "Verify an owner's signed, evidence-bound divergence decision")]
    Review(decision::Review),
    #[command(about = "Test both sides of a replay against known answers")]
    Check {
        #[arg(long)]
        run: String,
        #[arg(long)]
        rules: PathBuf,
    },
}

impl Action {
    pub fn run(&self, machine: bool) -> Result<ExitCode> {
        let (code, report) = match self {
            Self::Stability(args) => stability::run(args)?,
            Self::Review(args) => decision::verify(args)?,
            Self::Check { run, rules } => check(run, rules)?,
        };
        let mut result = report;
        result["schema_version"] = json!(1);
        if machine {
            println!("{}", serde_json::to_string(&result)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Ok(code.into())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    case: String,
    step: usize,
    field: String,
    expected_sha256: String,
    requirement: String,
}

impl Rule {
    fn observed(&self, e: &Evidence) -> Result<String> {
        let o = e
            .observations
            .get(&self.case)
            .and_then(|rows| rows.iter().find(|o| o.step == self.step))
            .context("unobserved case or step")?;
        ensure!(
            o.observer_errors.is_empty(),
            "observer error in {}",
            self.case
        );
        match self.field.as_str() {
            "stdout" => Ok(digest(&decode(&o.stdout)?)),
            "stderr" => Ok(digest(&decode(&o.stderr)?)),
            field if field.starts_with("filesystem/") => o
                .filesystem
                .as_ref()
                .and_then(|files| files.get(&field[11..]))
                .cloned()
                .context("missing file observation"),
            _ => bail!("expected stdout, stderr or filesystem/<path>"),
        }
    }
}

fn check(run: &str, path: &Path) -> Result<(u8, Value)> {
    let candidate = storage::load(run)?;
    let original = storage::load(candidate.baseline.as_deref().context("expected a replay")?)?;
    let (comparison, details) = verdict(&candidate, &original)?;
    current(&candidate, &original)?;
    let bytes = read(path, STREAM)?;
    let rules: Vec<Rule> = serde_json::from_slice(&bytes)?;
    ensure!(
        !rules.is_empty() && rules.len() <= 4096,
        "expected 1 to 4096 rules"
    );
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    let mut failed = false;
    for rule in &rules {
        let expected = &rule.expected_sha256;
        ensure!(
            expected.len() == 64
                && expected
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "invalid SHA-256"
        );
        ensure!(
            !rule.requirement.trim().is_empty()
                && seen.insert((&rule.case, rule.step, &rule.field)),
            "empty requirement or duplicate check"
        );
        let a = rule.observed(&original)?;
        let b = rule.observed(&candidate)?;
        let outcome = match (&a == expected, &b == expected) {
            (true, true) => "both_satisfy",
            (false, false) => "neither_satisfies",
            (true, false) => "candidate_only_violation",
            (false, true) => "original_only_violation",
        };
        failed |= &b != expected || a != b;
        rows.push(json!({"case":rule.case,"step":rule.step,"field":rule.field,
            "requirement":rule.requirement,"expected":expected,"original":a,"candidate":b,"result":outcome}));
    }
    let fallbacks = details["fallback_count"]
        .as_u64()
        .context("missing fallback count")?;
    let code = u8::from(failed || comparison != 0 || fallbacks > 0);
    Ok((
        code,
        json!({"status":if code==0 {"satisfied"} else {"discrepancy"},
        "run":run,"baseline":original.id,"original_digest":hash(&original)?,"candidate_digest":hash(&candidate)?,
        "rules_digest":digest(&bytes),"comparison":details["status"],"differences":details["differences"],
        "fallback_count":fallbacks,"checks":rows}),
    ))
}
