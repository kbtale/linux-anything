use super::{
    super::{audio, compare, desktop, runner, video},
    *,
};
#[derive(clap::Args)]
pub struct Stability {
    #[arg(long, default_value = "original")]
    profile: String,
    #[arg(long)]
    case: Option<String>,
    #[arg(long,default_value_t=3,value_parser=clap::value_parser!(u8).range(2..=32))]
    trials: u8,
}

pub(super) fn run(args: &Stability) -> Result<(u8, Value)> {
    let cases = cases(args.case.as_deref())?;
    let p = Profile::load(&args.profile)?;
    let identity = p.identity(&cases)?;
    for c in &cases {
        desktop::available(c)?;
        audio::preflight(&p, c)?;
        video::preflight(&p, c)?;
        if c.observes("preferences") {
            p.backend()?;
        }
        ensure!(
            c.steps.iter().all(|s| s.run[0] == p.tool),
            "unexpected tool for {}",
            c.id
        );
    }
    let mut results = Vec::new();
    let mut unstable = 0;
    let mut invalid = 0;
    for c in &cases {
        let mut base: Option<Vec<Observation>> = None;
        let mut attempts = Vec::new();
        let mut changed = BTreeSet::new();
        for trial in 1..=args.trials {
            let mut budget = MAX;
            let sample = runner::execute(&p, c, &mut budget)?;
            let meets = compare::assertions(c, &sample).is_ok();
            if !meets {
                invalid += 1;
            }
            let mut fields = BTreeSet::new();
            if let Some(first) = &base {
                for d in compare::diff(c, first, &sample)? {
                    fields.insert((d.step, d.field));
                }
                for (a, b) in first.iter().zip(&sample) {
                    if a.fallbacks != b.fallbacks {
                        fields.insert((a.step, "fallbacks".to_string()));
                    }
                }
            }
            changed.extend(fields.clone());
            let steps = sample
                .iter()
                .map(|o| -> Result<Value> {
                    Ok(
                        json!({"step":o.step,"exit":o.exit,"filesystem":o.filesystem,
                "stdout":digest(&decode(&o.stdout)?),"stderr":digest(&decode(&o.stderr)?) } ),
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            attempts.push(json!({"trial":trial,"digest":hash(&sample)?,"assertions":meets,"steps":steps,"changes":fields}));
            base.get_or_insert(sample);
        }
        if !changed.is_empty() {
            unstable += 1;
        }
        results.push(json!({"case":c.id,"attempts":attempts,"changed_fields":changed}));
    }
    ensure!(
        Profile::load(&args.profile)?.identity(&cases)? == identity,
        "build changed during stability check"
    );
    Ok((
        u8::from(unstable + invalid > 0),
        json!({"status":if unstable>0{"unstable"}else if invalid>0{"failed"}else{"stable"},
        "profile":args.profile,"build":identity,"trials":args.trials,"unstable_cases":unstable,"failed_assertions":invalid,"cases":results}),
    ))
}
