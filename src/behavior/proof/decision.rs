use super::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[derive(clap::Args)]
pub struct Review {
    #[arg(long)]
    run: String,
    #[arg(long)]
    repeat: String,
    #[arg(long)]
    rules: PathBuf,
    #[arg(long)]
    decision: PathBuf,
    #[arg(long)]
    signature: PathBuf,
    #[arg(
        long,
        help = "Owner-controlled OpenSSH allowed_signers file, provisioned outside the project"
    )]
    trusted: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    original_digest: String,
    candidate_digest: String,
    repeat_digest: String,
    rules_digest: String,
    compatibility: String,
    rationale: String,
    disposition: String,
}

fn authenticated(args: &Review) -> Result<Decision> {
    let bytes = read(&args.decision, 65536)?;
    let choice: Decision = serde_json::from_slice(&bytes)?;
    let trusted = args.trusted.canonicalize()?;
    ensure!(
        !trusted.starts_with(std::env::current_dir()?.canonicalize()?) && trusted.is_file(),
        "trust policy must be outside the project"
    );
    let mut cmd = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-I",
            "owner",
            "-n",
            "linux-anything-review",
            "-f",
        ])
        .arg(trusted)
        .arg("-s")
        .arg(args.signature.canonicalize()?)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    let written = cmd
        .stdin
        .take()
        .context("signature input unavailable")?
        .write_all(&bytes);
    let status = cmd.wait()?;
    written?;
    ensure!(status.success(), "untrusted owner decision");
    Ok(choice)
}

pub(super) fn verify(args: &Review) -> Result<(u8, Value)> {
    let decision = authenticated(args)?;
    ensure!(
        args.run != args.repeat,
        "a distinct repeat replay is required"
    );
    let (_, first) = check(&args.run, &args.rules)?;
    let (_, second) = check(&args.repeat, &args.rules)?;
    ensure!(
        decision.original_digest == first["original_digest"]
            && decision.candidate_digest == first["candidate_digest"]
            && decision.repeat_digest == second["candidate_digest"]
            && decision.rules_digest == first["rules_digest"],
        "stale decision"
    );
    for key in ["original_digest", "rules_digest", "checks", "differences"] {
        ensure!(first[key] == second[key], "inconsistent replay evidence");
    }
    let a = storage::load(&args.run)?;
    let b = storage::load(&args.repeat)?;
    ensure!(
        hash(&a)? == decision.candidate_digest
            && hash(&b)? == decision.repeat_digest
            && a.profile == b.profile
            && a.identity == b.identity
            && a.scope.is_none()
            && b.scope.is_none()
            && hash(&a.cases)? == hash(&b.cases)?,
        "different or scoped builds"
    );
    ensure!(
        first["comparison"] == "failed"
            && second["comparison"] == "failed"
            && first["fallback_count"] == 0
            && second["fallback_count"] == 0,
        "requires a native divergence"
    );
    ensure!(
        !decision.compatibility.trim().is_empty() && !decision.rationale.trim().is_empty(),
        "document rationale and compatibility"
    );
    let checks = first["checks"].as_array().context("missing requirements")?;
    let disposition = decision.disposition;
    match disposition.as_str() {
        "preserve" => {}
        "accept_change" => {
            ensure!(
                checks
                    .iter()
                    .all(|r| r["result"] == "both_satisfy"
                        || r["result"] == "original_only_violation"),
                "candidate fails a requirement"
            );
            for diff in first["differences"]
                .as_array()
                .context("missing differences")?
            {
                ensure!(
                    checks
                        .iter()
                        .any(|r| r["result"] == "original_only_violation"
                            && ["case", "step", "field"].iter().all(|k| r[*k] == diff[*k])),
                    "difference without a supporting requirement"
                );
            }
        }
        _ => bail!("unknown disposition"),
    }
    Ok((
        1,
        json!({"status":"divergent","comparison":"failed","review":"verified","disposition":disposition,
        "run":args.run,"repeat":args.repeat,"rules_digest":decision.rules_digest,"rationale":decision.rationale,
        "compatibility":decision.compatibility}),
    ))
}
