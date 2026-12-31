use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value, json};
use std::{
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process::Command,
};

struct Policy {
    workspace_root: Option<PathBuf>,
    authorize: Option<PathBuf>,
}

struct Tool {
    name: &'static str,
    description: &'static str,
    argument: Option<&'static str>,
    flags: &'static [&'static str],
    required: &'static [&'static str],
}
fn tools(execute: bool) -> Vec<Tool> {
    let mut list = vec![
        Tool {
            name: "qualify-scan",
            description: "Scan a project for misleading instructions, hidden Unicode and symlink escapes",
            argument: None,
            flags: &["project", "fail-on-findings"],
            required: &[],
        },
        Tool {
            name: "qualify-stubs",
            description: "Scan production source files for stub types, NotImplemented throws and silent no-op classes",
            argument: None,
            flags: &["project", "fail-on-findings"],
            required: &[],
        },
        Tool {
            name: "qualify-report",
            description: "Summarize qualification metrics across an external evaluation vault",
            argument: None,
            flags: &["vault"],
            required: &["vault"],
        },
        Tool {
            name: "recompile",
            description: "Statically lift and audit an x86 or x86-64 PE binary through IR (emission and compilation require --allow-execution)",
            argument: Some("pe"),
            flags: if execute {
                &["out", "compile", "cc", "allow-unsupported"]
            } else {
                &["allow-unsupported"]
            },
            required: &["pe"],
        },
        Tool {
            name: "cleanroom-audit",
            description: "Audit a clean-room Two-Context Legal Firewall workspace, access log chain and optional native ELF binary",
            argument: None,
            flags: &["dir", "binary"],
            required: &["dir"],
        },
        Tool {
            name: "hardware",
            description: "Inventory local host peripherals and project driver dependencies",
            argument: None,
            flags: &["path"],
            required: &[],
        },
        Tool {
            name: "abi",
            description: "Compare C/C++ and external caller struct layouts across target ABIs",
            argument: Some("library"),
            flags: &["caller", "source-target", "target", "define", "undef"],
            required: &["library"],
        },
        Tool {
            name: "ingest",
            description: "Inspect packaged bundles, managed assemblies and native binaries without executing them",
            argument: Some("path"),
            flags: if execute {
                &["unpack", "verify", "max-files", "max-bytes"]
            } else {
                &["verify", "max-files", "max-bytes"]
            },
            required: &[],
        },
        Tool {
            name: "plugins-audit",
            description: "Classify packaged .NET plugins and extract the minimal host SDK ABI surface",
            argument: Some("path"),
            flags: if execute {
                &["sdk", "verify-host", "min-loaded", "save-proof", "max-files", "max-bytes"]
            } else {
                &["sdk", "max-files", "max-bytes"]
            },
            required: &[],
        },
        Tool {
            name: "dotnet-probe",
            description: "Probe .NET closure assemblies against a live CoreCLR host and save SHA-256 verification receipts",
            argument: Some("path"),
            flags: if execute {
                &[
                    "tiers",
                    "verify-host",
                    "min-loaded",
                    "save-proof",
                    "emit-host",
                    "tfm",
                    "max-files",
                    "max-bytes",
                ]
            } else {
                &["tiers", "max-files", "max-bytes"]
            },
            required: &[],
        },
        Tool {
            name: "traps",
            description: "Inspect semantic trap applicability, signals, checks and remediation",
            argument: None,
            flags: if execute {
                &["only", "run", "verify"]
            } else {
                &["only"]
            },
            required: &[],
        },
        Tool {
            name: "deps",
            description: "Inspect ELF dependencies against a target sysroot",
            argument: Some("path"),
            flags: &["target", "sysroot", "library-path", "source", "plugin"],
            required: &[],
        },
        Tool {
            name: "coverage",
            description: "Count scenario contracts and verified capabilities",
            argument: None,
            flags: &["unverified"],
            required: &[],
        },
        Tool {
            name: "report",
            description: "Review a local replay without updating progress",
            argument: None,
            flags: &["run"],
            required: &[],
        },
        Tool {
            name: "status",
            description: "Inspect task dependencies, decisions and current verification",
            argument: None,
            flags: &[],
            required: &[],
        },
        Tool {
            name: "next",
            description: "Resume the next eligible task",
            argument: None,
            flags: &[],
            required: &[],
        },
        Tool {
            name: "rules",
            description: "Filter portability rules",
            argument: Some("query"),
            flags: &[],
            required: &[],
        },
        Tool {
            name: "explain",
            description: "Explain a rule or platform API",
            argument: Some("name"),
            flags: &[],
            required: &["name"],
        },
        Tool {
            name: "ledger",
            description: "Inspect per-capability fallback counts, active changes and remaining compatibility components",
            argument: None,
            flags: &["run"],
            required: &[],
        },
        Tool {
            name: "bridge",
            description: "Preview generated files without applying changes",
            argument: Some("task"),
            flags: &["domain"],
            required: &["task"],
        },
        Tool {
            name: "diff",
            description: "Compare saved evidence",
            argument: None,
            flags: &["run"],
            required: &[],
        },
        Tool {
            name: "analyze",
            description: "Discover platform dependencies in this project",
            argument: None,
            flags: if execute {
                &[
                    "target",
                    "platform",
                    "define",
                    "undef",
                    "compile-commands",
                    "compiler",
                ]
            } else {
                &["target", "platform", "define", "undef", "compile-commands"]
            },
            required: &[],
        },
        Tool {
            name: "assess",
            description: "Assess migration risks",
            argument: None,
            flags: &["target", "platform", "define", "undef", "compile-commands"],
            required: &[],
        },
        Tool {
            name: "graph",
            description: "Trace calls to an API",
            argument: None,
            flags: &[
                "target",
                "to",
                "platform",
                "define",
                "undef",
                "compile-commands",
            ],
            required: &[],
        },
    ];
    if execute {
        list.extend([
            Tool {
                name: "qualify-verify",
                description: "Verify a candidate against a sealed external evaluation vault",
                argument: None,
                flags: &["vault", "project", "build", "agent", "note"],
                required: &["vault", "project"],
            },
            Tool {
                name: "replace",
                description: "Apply or preview a reviewed subsystem replacement preserving non-conflicting local edits",
                argument: Some("task"),
                flags: &["file", "from", "id", "note", "preview"],
                required: &["task", "file", "from"],
            },
            Tool {
                name: "rollback",
                description: "Roll back a recorded subsystem replacement change",
                argument: Some("id"),
                flags: &["task", "force"],
                required: &[],
            },
            Tool {
                name: "retire",
                description: "Retire and optionally remove a declared compatibility component",
                argument: Some("name"),
                flags: &["remove"],
                required: &["name"],
            },
            Tool {
                name: "discover",
                description: "Observe local runtime dependencies and propose scenario checks for review",
                argument: None,
                flags: &["profile","id","case","against"],
                required: &["id"],
            },
            Tool {
                name: "sync",
                description: "Scan configured upstream inputs once and record changes for human review",
                argument: None,
                flags: &[],
                required: &[],
            },
            Tool {
                name: "drift",
                description: "Compare or save an upstream revision and its source baseline",
                argument: None,
                flags: &["from", "save", "baseline"],
                required: &[],
            },
            Tool {
                name: "minimize",
                description: "Reduce a reproducible local failure",
                argument: Some("run"),
                flags: &["case", "profile", "out"],
                required: &["run"],
            },
            Tool {
                name: "matrix",
                description: "Run the configured Linux matrix",
                argument: Some("scope"),
                flags: &["id", "baseline"],
                required: &[],
            },
            Tool {
                name: "package",
                description: "Build a package of the verified Linux program",
                argument: None,
                flags: &["run", "format", "out"],
                required: &["format"],
            },
            Tool {
                name: "smoke",
                description: "Test installation and upgrade in disposable roots",
                argument: Some("artifact"),
                flags: &["upgrade-from","require-sandbox","allow-ostree-unpack"],
                required: &["artifact"],
            },
            Tool {
                name: "probe",
                description: "Run a configured observer case without saving a baseline",
                argument: Some("observer"),
                flags: &["profile", "case"],
                required: &["observer"],
            },
            Tool {
                name: "inspect",
                description: "Read local raw observations including application output",
                argument: Some("run"),
                flags: &["case"],
                required: &["run"],
            },
            Tool {
                name: "plan",
                description: "Refresh local migration state and reports",
                argument: None,
                flags: &["from-ingest"],
                required: &[],
            },
            Tool {
                name: "scenario-scaffold",
                description: "Scaffold validated starter scenario contracts from an ingest JSON report",
                argument: None,
                flags: &["from-ingest", "tool", "out", "overwrite"],
                required: &["from-ingest"],
            },
            Tool {
                name: "handoff",
                description: "Write a local handoff",
                argument: None,
                flags: &["task", "note"],
                required: &[],
            },
            Tool {
                name: "record",
                description: "Record a local original profile with optional resource measurements",
                argument: None,
                flags: &["profile", "case", "id", "measure"],
                required: &["id"],
            },
            Tool {
                name: "replay",
                description: "Execute a local candidate profile",
                argument: None,
                flags: &["baseline", "case", "build", "id", "measure"],
                required: &["baseline"],
            },
            Tool {
                name: "gate",
                description: "Validate evidence and update the local plan",
                argument: None,
                flags: &["run", "scope"],
                required: &[],
            },
        ]);
    }
    list
}
impl Tool {
    fn schema(&self) -> Value {
        let fields: Map<String, Value> = self
            .argument
            .into_iter()
            .chain(self.flags.iter().copied())
            .map(|k| {
                (
                    k.into(),
                    json!({"type":if matches!(k,"measure"|"unverified"|"preview"|"force"|"remove"|"allow-unsupported"|"require-sandbox"|"allow-ostree-unpack"|"fail-on-findings"|"overwrite") {"boolean"} else {"string"}}),
                )
            })
            .collect();
        json!({"name":self.name,"description":self.description,"inputSchema":{"type":"object","properties":fields,"required":self.required,"additionalProperties":false}})
    }
    fn call(&self, args: &Value, policy: &Policy) -> Result<Value> {
        let mut cmd = Command::new(std::env::current_exe()?);
        if self.name == "cleanroom-audit" {
            cmd.args(["cleanroom", "audit", "--json"]);
        } else if self.name == "qualify-scan" {
            cmd.args(["qualify", "scan", "--json"]);
        } else if self.name == "qualify-stubs" {
            cmd.args(["qualify", "stubs", "--json"]);
        } else if self.name == "qualify-report" {
            cmd.args(["qualify", "report", "--json"]);
        } else if self.name == "qualify-verify" {
            cmd.args(["qualify", "verify", "--json"]);
        } else if self.name == "scenario-scaffold" {
            cmd.args(["scenario", "scaffold", "--json"]);
        } else {
            cmd.arg(self.name).arg("--json");
        }
        if let Some(grant) = &policy.authorize {
            cmd.env("LA_AUTH_GRANT", grant);
        }
        ensure!(
            self.required.iter().all(|k| args[*k].is_string()),
            "missing required argument"
        );
        for (key, v) in args.as_object().context("expected an arguments object")? {
            ensure!(
                self.flags.contains(&key.as_str()) || self.argument == Some(key.as_str()),
                "unsupported argument"
            );
            if matches!(
                key.as_str(),
                "measure"
                    | "unverified"
                    | "preview"
                    | "force"
                    | "remove"
                    | "allow-unsupported"
                    | "require-sandbox"
                    | "allow-ostree-unpack"
                    | "fail-on-findings"
                    | "overwrite"
            ) {
                if v.as_bool().context("expected a boolean")? {
                    cmd.arg(format!("--{key}"));
                }
                continue;
            }
            let owned_s;
            let s = if matches!(key.as_str(), "min-loaded" | "max-files" | "max-bytes")
                && v.is_u64()
            {
                owned_s = v.as_u64().unwrap().to_string();
                owned_s.as_str()
            } else {
                v.as_str().context("expected a string")?
            };
            ensure!(!s.starts_with('-') && !s.contains('\0'), "invalid argument");
            if let Some(root) = &policy.workspace_root
                && matches!(
                    key.as_str(),
                    "path" | "project" | "file" | "from" | "from-ingest" | "out" | "compile" | "pe" | "dir" | "binary" | "library" | "caller" | "source" | "sysroot" | "sdk" | "save-proof" | "emit-host"
                )
            {
                let p = Path::new(s);
                ensure!(
                    !p.components().any(|c| matches!(c, std::path::Component::ParentDir)),
                    "path traversal outside workspace root rejected"
                );
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    root.join(p)
                };
                if let Ok(canon_res) = resolved.canonicalize() {
                    ensure!(
                        canon_res.starts_with(root),
                        "path escapes configured workspace root"
                    );
                }
            }
            if self.argument != Some(key.as_str()) {
                cmd.arg(format!("--{key}"));
            }
            cmd.arg(s);
        }
        let out = cmd.output()?;
        let payload: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| json!({"reason":String::from_utf8_lossy(&out.stderr)}));
        Ok(
            json!({"isError":!out.status.success(),"content":[{"type":"text","text":payload.to_string()}],"structuredContent":payload}),
        )
    }
}
fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn handle(req: Value, tools: &[Tool], initialized: &mut bool, policy: &Policy) -> Option<Value> {
    let id = &req["id"];
    let method = req["method"].as_str();
    if req["jsonrpc"] != "2.0" || method.is_none() {
        return Some(error(id, -32600, "Invalid request"));
    }
    req.get("id")?;
    let params = &req["params"];
    let result = match method? {
        "initialize" => {
            *initialized = true;
            let versions = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
            let version = params["protocolVersion"]
                .as_str()
                .filter(|v| versions.contains(v))
                .unwrap_or("2025-11-25");
            json!({"protocolVersion":version,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"linux-anything","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        _ if !*initialized => return Some(error(id, -32002, "Initialize first")),
        "tools/list" => json!({"tools":tools.iter().map(Tool::schema).collect::<Vec<_>>()}),
        "tools/call" => {
            let Some(tool) = tools.iter().find(|t| params["name"] == t.name) else {
                return Some(error(id, -32602, "Unknown tool"));
            };
            match tool.call(params.get("arguments").unwrap_or(&json!({})), policy) {
                Ok(value) => value,
                Err(err) => return Some(error(id, -32602, &err.to_string())),
            }
        }
        _ => return Some(error(id, -32601, "Unknown method")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}
pub fn serve(execute: bool) -> Result<()> {
    serve_with_policy(execute, None, None)
}
pub fn serve_with_policy(
    execute: bool,
    workspace_root: Option<&Path>,
    authorize: Option<&Path>,
) -> Result<()> {
    let root = workspace_root
        .map(|p| p.canonicalize().context("canonicalize workspace root"))
        .transpose()?;
    if let (Some(grant_path), Some(r)) = (authorize, root.as_deref()) {
        crate::qualify::guard::verify_grant(grant_path, r)?;
    }
    let policy = Policy {
        workspace_root: root,
        authorize: authorize.map(Path::to_path_buf),
    };
    let tools = tools(execute);
    let mut initialized = false;
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let response = match serde_json::from_str(&line?) {
            Ok(req) => handle(req, &tools, &mut initialized, &policy),
            Err(_) => Some(error(&Value::Null, -32700, "Invalid JSON")),
        };
        if let Some(msg) = response {
            writeln!(out, "{msg}")?;
            out.flush()?
        }
    }
    Ok(())
}
