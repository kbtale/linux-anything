use super::{
    desktop::{self, Role, Target},
    graphics::{Contract as GraphicsContract, RenderSpec},
    model::{Case, Compare, STREAM, Step},
    storage,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

fn clean_label(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    trimmed.chars().take(120).collect()
}

fn slug_part(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 56 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn unique_id(prefix: &str, raw: &str, used: &mut BTreeSet<String>) -> String {
    let part = slug_part(raw);
    let base = if part.is_empty() {
        prefix.to_string()
    } else if prefix.is_empty() {
        part
    } else {
        format!("{prefix}-{part}")
    };
    let base: String = base.chars().take(80).collect();
    let base = base.trim_matches(['-', '.']).to_string();
    let base = if base.is_empty() {
        "scenario".to_string()
    } else {
        base
    };
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}-{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn process_case(id: String, capability: &str, run: Vec<String>) -> Case {
    Case {
        id,
        capability: capability.to_string(),
        fixture: "fresh-profile".to_string(),
        required: true,
        observers: vec!["process".to_string()],
        binary_files: Default::default(),
        files: Default::default(),
        steps: vec![Step {
            effects: Vec::new(),
            video: None,
            graphics: None,
            multimedia: None,
            enterprise: None,
            hardware: None,
            audio: None,
            midi: None,
            actions: Vec::new(),
            requests: Vec::new(),
            run,
            stdin: String::new(),
            expect_exit: Some(0),
            expect_stdout: None,
            expect_stderr: None,
            expect_preference: None,
            compare: Compare::Exact,
        }],
    }
}

fn has_finding(findings: &[Value], rule: Option<&str>, capability: Option<&str>) -> bool {
    findings.iter().any(|f| {
        let r_ok = rule.is_some_and(|r| f["rule"].as_str() == Some(r));
        let c_ok = capability.is_some_and(|c| f["capability"].as_str() == Some(c));
        r_ok || c_ok
    })
}

fn window_stem(source: &str) -> String {
    let base = source
        .rsplit(['/', '\\', '!'])
        .next()
        .unwrap_or(source);
    let stem = Path::new(base)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(base);
    clean_label(stem, "Main Window")
}

pub fn from_ingest(
    from_ingest: &Path,
    tool: &str,
    out: &Path,
    overwrite: bool,
) -> Result<Value> {
    ensure!(
        !tool.trim().is_empty() && !tool.contains('\0'),
        "tool name must be non-empty"
    );
    let raw = fs::read(from_ingest)
        .with_context(|| format!("read ingest report {}", from_ingest.display()))?;
    let report: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("parse ingest report {}", from_ingest.display()))?;
    ensure!(
        report["schema_version"] == 1,
        "ingest report must have schema_version 1"
    );

    let findings = report["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let closure = report.get("dotnet_closure").filter(|v| !v.is_null());

    let mut cases: Vec<Case> = Vec::new();
    let mut used = BTreeSet::new();

    if let Some(cl) = closure {
        let tier1 = cl["tier_counts"]["tier1-portable-coreclr"]
            .as_u64()
            .unwrap_or(0);
        let tier2 = cl["tier_counts"]["tier2-pinvoke-shimmable"]
            .as_u64()
            .unwrap_or(0);
        if tier1 > 0 || tier2 > 0 {
            cases.push(process_case(
                unique_id("core-engine", "", &mut used),
                "core-engine",
                vec![tool.to_string(), "--version".to_string()],
            ));
        }
        let has_shims = cl["native_shims"]
            .as_array()
            .is_some_and(|a| !a.is_empty());
        if has_shims {
            cases.push(process_case(
                unique_id("native-shims", "", &mut used),
                "native-shims",
                vec![tool.to_string(), "--self-check-shims".to_string()],
            ));
        }
    }

    let has_graphics = closure
        .and_then(|cl| cl["graphics_frameworks"].as_array())
        .is_some_and(|a| !a.is_empty())
        || has_finding(findings, Some("win.graphics_managed"), Some("graphics"));
    if has_graphics {
        cases.push(Case {
            id: unique_id("graphics-render", "", &mut used),
            capability: "graphics".to_string(),
            fixture: "fresh-profile".to_string(),
            required: true,
            observers: vec!["process".to_string(), "graphics".to_string()],
            binary_files: Default::default(),
            files: Default::default(),
            steps: vec![Step {
                effects: Vec::new(),
                video: None,
                graphics: Some(GraphicsContract {
                    render: Some(RenderSpec {
                        output: "frame.rgba".to_string(),
                        width: 128,
                        height: 128,
                        color_space: "srgb".to_string(),
                        max_pixel_delta: 4,
                        max_mean_delta: 2,
                        reason: "Scaffolded from ingest graphics findings; compare rendered frame against Windows baseline".to_string(),
                        expect_top_rgba: None,
                        expect_bottom_rgba: None,
                    }),
                    compute: None,
                    typography: None,
                }),
                multimedia: None,
                enterprise: None,
                hardware: None,
                audio: None,
                midi: None,
                actions: Vec::new(),
                requests: Vec::new(),
                run: vec![
                    tool.to_string(),
                    "--render-frame".to_string(),
                    "frame.rgba".to_string(),
                ],
                stdin: String::new(),
                expect_exit: Some(0),
                expect_stdout: None,
                expect_stderr: None,
                expect_preference: None,
                compare: Compare::Exact,
            }],
        });
    }

    let has_plugin_host = closure
        .and_then(|cl| cl["plugin_host_detected"].as_bool())
        .unwrap_or(false)
        || has_finding(findings, Some("win.plugin_host"), None);
    if has_plugin_host {
        cases.push(process_case(
            unique_id("plugin-host", "", &mut used),
            "plugin-host",
            vec![tool.to_string(), "--verify-plugins".to_string()],
        ));
    }

    let has_webview = closure
        .and_then(|cl| cl["webview_frameworks"].as_array())
        .is_some_and(|a| !a.is_empty())
        || has_finding(findings, Some("win.webview"), None);
    if has_webview {
        cases.push(process_case(
            unique_id("webview", "", &mut used),
            "webview",
            vec![tool.to_string(), "--verify-webview".to_string()],
        ));
    }

    let mut desktop_count = 0usize;
    let mut seen_ui = BTreeSet::new();
    if let Some(traces) = report["ui_traces"].as_array() {
        for tr in traces {
            if desktop_count >= 16 {
                break;
            }
            let ui_element = tr["ui_element"].as_str().unwrap_or("Button");
            let ui_name = tr["ui_name"].as_str().unwrap_or("");
            let event = clean_label(tr["event"].as_str().unwrap_or("action"), "action");
            let control_name = if !ui_name.trim().is_empty() {
                clean_label(ui_name, "PrimaryAction")
            } else {
                clean_label(ui_element, "PrimaryAction")
            };
            let dedup_key = (control_name.to_ascii_lowercase(), event.to_ascii_lowercase());
            if !seen_ui.insert(dedup_key) {
                continue;
            }
            let window_name = window_stem(tr["source"].as_str().unwrap_or("Main Window"));
            let win_target = Target {
                window: None,
                role: Role::Window,
                name: Some(window_name.clone()),
                id: None,
            };
            let elem_low = ui_element.to_ascii_lowercase();
            let actions = if elem_low.contains("textbox")
                || elem_low.contains("textedit")
                || elem_low.contains("edit")
                || elem_low.contains("input")
            {
                let ctrl = Target {
                    window: Some(window_name),
                    role: Role::Edit,
                    name: Some(control_name.clone()),
                    id: None,
                };
                vec![
                    desktop::Action::Type {
                        target: ctrl.clone(),
                        text: "sample".to_string(),
                    },
                    desktop::Action::Observe {
                        target: ctrl,
                        expect_value: None,
                        expect_enabled: Some(true),
                        expect_read_only: None,
                        visual: None,
                    },
                    desktop::Action::Close { target: win_target },
                ]
            } else if elem_low.contains("label")
                || elem_low.contains("textblock")
                || elem_low.contains("static")
            {
                let ctrl = Target {
                    window: Some(window_name),
                    role: Role::Text,
                    name: Some(control_name.clone()),
                    id: None,
                };
                vec![
                    desktop::Action::Observe {
                        target: ctrl,
                        expect_value: None,
                        expect_enabled: Some(true),
                        expect_read_only: None,
                        visual: None,
                    },
                    desktop::Action::Close { target: win_target },
                ]
            } else {
                let ctrl = Target {
                    window: Some(window_name),
                    role: Role::Button,
                    name: Some(control_name.clone()),
                    id: None,
                };
                vec![
                    desktop::Action::Observe {
                        target: ctrl.clone(),
                        expect_value: None,
                        expect_enabled: Some(true),
                        expect_read_only: None,
                        visual: None,
                    },
                    desktop::Action::Invoke { target: ctrl },
                    desktop::Action::Close { target: win_target },
                ]
            };

            let cid = unique_id("desktop", &format!("{control_name}-{event}"), &mut used);
            cases.push(Case {
                id: cid,
                capability: "desktop".to_string(),
                fixture: "fresh-profile".to_string(),
                required: true,
                observers: vec!["process".to_string(), "desktop".to_string()],
                binary_files: Default::default(),
                files: Default::default(),
                steps: vec![Step {
                    effects: Vec::new(),
                    video: None,
                    graphics: None,
                    multimedia: None,
                    enterprise: None,
                    hardware: None,
                    audio: None,
                    midi: None,
                    actions,
                    requests: Vec::new(),
                    run: vec![tool.to_string()],
                    stdin: String::new(),
                    expect_exit: Some(0),
                    expect_stdout: None,
                    expect_stderr: None,
                    expect_preference: None,
                    compare: Compare::Exact,
                }],
            });
            desktop_count += 1;
        }
    }

    let has_ui_fw = closure
        .and_then(|cl| cl["ui_frameworks"].as_array())
        .is_some_and(|a| !a.is_empty())
        || has_finding(findings, Some("win.winforms_suite"), None)
        || has_finding(findings, Some("win.window"), None);
    if desktop_count == 0 && has_ui_fw {
        let win_target = Target {
            window: None,
            role: Role::Window,
            name: Some("Main Window".to_string()),
            id: None,
        };
        cases.push(Case {
            id: unique_id("desktop-main-window", "", &mut used),
            capability: "desktop".to_string(),
            fixture: "fresh-profile".to_string(),
            required: true,
            observers: vec!["process".to_string(), "desktop".to_string()],
            binary_files: Default::default(),
            files: Default::default(),
            steps: vec![Step {
                effects: Vec::new(),
                video: None,
                graphics: None,
                multimedia: None,
                enterprise: None,
                hardware: None,
                audio: None,
                midi: None,
                actions: vec![
                    desktop::Action::Observe {
                        target: win_target.clone(),
                        expect_value: None,
                        expect_enabled: Some(true),
                        expect_read_only: None,
                        visual: None,
                    },
                    desktop::Action::Close { target: win_target },
                ],
                requests: Vec::new(),
                run: vec![tool.to_string()],
                stdin: String::new(),
                expect_exit: Some(0),
                expect_stdout: None,
                expect_stderr: None,
                expect_preference: None,
                compare: Compare::Exact,
            }],
        });
    }

    if cases.is_empty() {
        cases.push(process_case(
            unique_id("smoke", "", &mut used),
            "core",
            vec![tool.to_string(), "--version".to_string()],
        ));
    }

    let mut prepared: Vec<(PathBuf, String, String)> = Vec::with_capacity(cases.len());
    for case in &cases {
        case.check()
            .with_context(|| format!("validate scaffolded scenario '{}'", case.id))?;
        let body = toml::to_string_pretty(case)
            .with_context(|| format!("serialize scaffolded scenario '{}'", case.id))?;
        ensure!(
            body.len() <= STREAM as usize,
            "scenario '{}' exceeds 1 MiB",
            case.id
        );
        let path = out.join(format!("{}.toml", case.id));
        if !overwrite && path.exists() {
            bail!(
                "scenario file already exists: {} (pass --overwrite to replace)",
                path.display()
            );
        }
        prepared.push((path, case.id.clone(), body));
    }

    fs::create_dir_all(out)
        .with_context(|| format!("create scenario output directory {}", out.display()))?;
    let mut case_ids = Vec::with_capacity(prepared.len());
    let mut paths = Vec::with_capacity(prepared.len());
    for (path, cid, body) in prepared {
        storage::write(&path, body.as_bytes(), overwrite)?;
        case_ids.push(cid);
        paths.push(path);
    }

    Ok(json!({
        "status": "scaffolded",
        "cases": case_ids.len(),
        "out": out,
        "case_ids": case_ids,
        "paths": paths,
    }))
}
