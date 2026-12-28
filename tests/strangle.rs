use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");

fn cli(root: &Path, args: &[&str], expected: i32) -> Value {
    let out = Command::new(EXE)
        .current_dir(root)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(expected),
        "args={args:?} stdout={stdout} stderr={stderr}"
    );
    serde_json::from_str(&stdout).unwrap()
}

fn task_state(v: &Value, name: &str) -> String {
    v["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == name)
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn bridge_generates_all_six_strategy3_domains_and_preserves_edits() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("migration.toml"),
        r#"[tasks.configuration]
[tasks.services]
[tasks.ipc]
[tasks.networking]
[tasks.desktop]
[tasks.media]
"#,
    )
    .unwrap();
    cli(p, &["plan"], 0);
    for domain in [
        "configuration",
        "services",
        "ipc",
        "networking",
        "desktop",
        "media",
    ] {
        let prev = cli(p, &["bridge", domain, "--domain", domain, "--preview"], 0);
        assert_eq!(prev["apply"], false);
        assert!(!p.join("linux").join(domain).exists());
        let applied = cli(p, &["bridge", domain, "--domain", domain, "--apply"], 0);
        assert_eq!(applied["apply"], true);
        let contract: Value = serde_json::from_str(
            &fs::read_to_string(p.join("linux").join(domain).join("contract.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(contract["boundary_domain"], domain);
        assert!(p.join("linux").join(domain).join("adapter.h").is_file());
        assert!(p.join("linux").join(domain).join("adapter.c").is_file());
        let again = cli(p, &["bridge", domain, "--domain", domain, "--apply"], 0);
        assert_eq!(again["new_files"], json!([]));
    }
    let adapter_c = p.join("linux/ipc/adapter.c");
    fs::write(&adapter_c, "local user edit\n").unwrap();
    cli(p, &["bridge", "ipc", "--domain", "ipc", "--apply"], 2);
    assert_eq!(fs::read_to_string(&adapter_c).unwrap(), "local user edit\n");
}

#[test]
fn replace_three_way_merge_preserves_local_edits_and_supports_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    fs::write(
        p.join("migration.toml"),
        r#"[tasks.ipc]
files = ["src/ipc.txt"]

[tasks.services]
depends = ["ipc"]
"#,
    )
    .unwrap();
    fs::write(
        p.join("scenarios/ipc.toml"),
        r#"id = "ipc.echo"
capability = "ipc"
observers = ["process"]

[[steps]]
run = ["app"]
expect_exit = 0
"#,
    )
    .unwrap();
    fs::write(
        p.join("scenarios/services.toml"),
        r#"id = "svc.run"
capability = "services"
observers = ["process"]

[[steps]]
run = ["app"]
expect_exit = 0
"#,
    )
    .unwrap();
    fs::create_dir_all(p.join("src")).unwrap();
    fs::write(p.join("src/ipc.txt"), "line1\nold\nline3\nline4\n").unwrap();
    fs::write(p.join("v1.txt"), "line1\nnew\nline3\nline4\n").unwrap();
    fs::write(p.join("v2.txt"), "line1_v2\nnew\nline3\nline4\n").unwrap();
    fs::write(p.join("conflict.txt"), "line1_v2\nnew\nline3\nCONFLICT\n").unwrap();
    cli(p, &["plan"], 0);
    let c1 = cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.txt",
            "--from",
            "v1.txt",
            "--id",
            "chg-1",
            "--note",
            "initial replacement",
        ],
        0,
    );
    assert_eq!(c1["status"], "applied");
    assert_eq!(c1["affected_tasks"], json!(["ipc", "services"]));
    assert_eq!(c1["affected_cases"], json!(["ipc.echo", "svc.run"]));
    fs::write(p.join("src/ipc.txt"), "line1\nnew\nline3\nline4_local\n").unwrap();
    cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.txt",
            "--from",
            "conflict.txt",
            "--id",
            "chg-conflict",
        ],
        2,
    );
    assert_eq!(
        fs::read_to_string(p.join("src/ipc.txt")).unwrap(),
        "line1\nnew\nline3\nline4_local\n"
    );
    let preview = cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.txt",
            "--from",
            "v2.txt",
            "--id",
            "chg-2",
            "--preview",
        ],
        0,
    );
    assert_eq!(preview["preserved_local_edits"], true);
    assert_eq!(
        preview["merged_preview"],
        "line1_v2\nnew\nline3\nline4_local\n"
    );
    assert_eq!(
        fs::read_to_string(p.join("src/ipc.txt")).unwrap(),
        "line1\nnew\nline3\nline4_local\n"
    );
    let c2 = cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.txt",
            "--from",
            "v2.txt",
            "--id",
            "chg-2",
        ],
        0,
    );
    assert_eq!(c2["preserved_local_edits"], true);
    assert_eq!(
        fs::read_to_string(p.join("src/ipc.txt")).unwrap(),
        "line1_v2\nnew\nline3\nline4_local\n"
    );
    fs::write(
        p.join("src/ipc.txt"),
        "line1_v2\nnew\nline3_after_c2\nline4_local\n",
    )
    .unwrap();
    let rb = cli(p, &["rollback", "chg-2"], 0);
    assert_eq!(rb["status"], "rolled_back");
    assert_eq!(rb["preserved_local_edits"], true);
    assert_eq!(
        fs::read_to_string(p.join("src/ipc.txt")).unwrap(),
        "line1\nnew\nline3_after_c2\nline4_local\n"
    );
}

#[test]
fn incremental_strangulation_midport_handoff_rollback_and_compat_removal() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir_all(p.join("scenarios")).unwrap();
    fs::create_dir_all(p.join("src")).unwrap();
    fs::create_dir_all(p.join("adapters")).unwrap();
    fs::create_dir_all(p.join("compat/win_runtime")).unwrap();
    fs::write(p.join("compat/win_runtime/shim.bin"), "compat").unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    fs::write(
        p.join("migration.toml"),
        r#"[tasks.configuration]
files = ["src/cfg.py"]

[tasks.ipc]
files = ["src/ipc.py"]

[tasks.networking]
files = ["src/net.py"]

[compat]
runtime = "compat/win_runtime"

[compat.components]
shim = "compat/win_runtime/shim.bin"
"#,
    )
    .unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!(
            "[profiles.original]\ntool = \"ws\"\nprogram = \"{py}\"\nscript = \"app.py\"\nargs = [\"--original\"]\npreference = \"text\"\n\n[profiles.linux]\ntool = \"ws\"\nprogram = \"{py}\"\nscript = \"app.py\"\npreference = \"text\"\n"
        ),
    )
    .unwrap();
    fs::write(
        p.join("app.py"),
        r#"import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
import cfg, ipc, net
args = [a for a in sys.argv[1:] if a != "--original"]
orig = "--original" in sys.argv[1:]
if args[0] == "cfg":
    print(cfg.run(orig))
elif args[0] == "ipc":
    print(ipc.run(orig))
elif args[0] == "net":
    print(net.run(orig))
"#,
    )
    .unwrap();
    let shim_py = |cap: &str, out: &str| {
        format!(
            "import os\ndef run(orig):\n    if not orig:\n        p = os.environ.get('LA_FALLBACK_LOG')\n        if p:\n            open(p, 'ab').write(b'{cap}:shim\\n')\n    if '{cap}' == 'configuration':\n        open(os.environ['LA_PREFERENCE'], 'w').write('dark')\n    return '{out}'\n"
        )
    };
    fs::write(p.join("src/cfg.py"), shim_py("configuration", "cfg:dark")).unwrap();
    fs::write(p.join("src/ipc.py"), shim_py("ipc", "ipc:ok")).unwrap();
    fs::write(p.join("src/net.py"), shim_py("networking", "net:ok")).unwrap();
    fs::write(
        p.join("adapters/cfg_native.py"),
        "import os\ndef run(orig):\n    open(os.environ['LA_PREFERENCE'], 'w').write('dark')\n    return 'cfg:dark'\n",
    )
    .unwrap();
    fs::write(
        p.join("adapters/ipc_faulty.py"),
        "def run(orig):\n    return 'ipc:broken'\n",
    )
    .unwrap();
    fs::write(
        p.join("adapters/ipc_native.py"),
        "def run(orig):\n    return 'ipc:ok'\n",
    )
    .unwrap();
    fs::write(
        p.join("adapters/net_native.py"),
        "def run(orig):\n    return 'net:ok'\n",
    )
    .unwrap();
    fs::write(
        p.join("scenarios/configuration.toml"),
        "id = \"cfg.check\"\ncapability = \"configuration\"\nobservers = [\"process\", \"preferences\"]\n[[steps]]\nrun = [\"ws\", \"cfg\"]\nexpect_exit = 0\nexpect_stdout = \"cfg:dark\"\nexpect_preference = \"dark\"\ncompare = \"text-with-optional-final-newline\"\n",
    )
    .unwrap();
    fs::write(
        p.join("scenarios/ipc.toml"),
        "id = \"ipc.check\"\ncapability = \"ipc\"\nobservers = [\"process\"]\n[[steps]]\nrun = [\"ws\", \"ipc\"]\nexpect_exit = 0\nexpect_stdout = \"ipc:ok\"\ncompare = \"text-with-optional-final-newline\"\n",
    )
    .unwrap();
    fs::write(
        p.join("scenarios/networking.toml"),
        "id = \"net.check\"\ncapability = \"networking\"\nobservers = [\"process\"]\n[[steps]]\nrun = [\"ws\", \"net\"]\nexpect_exit = 0\nexpect_stdout = \"net:ok\"\ncompare = \"text-with-optional-final-newline\"\n",
    )
    .unwrap();

    cli(p, &["plan"], 0);
    cli(p, &["record", "--id", "orig"], 0);
    let initial = cli(p, &["replay", "--baseline", "orig", "--id", "r0"], 0);
    assert_eq!(initial["fallback_count"], 3);
    let led0 = cli(p, &["ledger"], 0);
    assert_eq!(led0["total_fallbacks"], 3);
    assert_eq!(led0["release_ready"], false);
    cli(p, &["gate", "--run", "r0"], 3);

    cli(
        p,
        &[
            "replace",
            "configuration",
            "--file",
            "src/cfg.py",
            "--from",
            "adapters/cfg_native.py",
            "--id",
            "chg-cfg",
        ],
        0,
    );
    let r_cfg = cli(
        p,
        &[
            "replay",
            "--baseline",
            "orig",
            "--case",
            "configuration",
            "--id",
            "r-cfg",
        ],
        0,
    );
    assert_eq!(r_cfg["fallback_count"], 0);
    cli(
        p,
        &["gate", "--run", "r-cfg", "--scope", "configuration"],
        0,
    );
    let led1 = cli(p, &["ledger"], 0);
    assert_eq!(led1["total_fallbacks"], 2);

    cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.py",
            "--from",
            "adapters/ipc_faulty.py",
            "--id",
            "bad-ipc",
        ],
        0,
    );
    let r_bad = cli(
        p,
        &[
            "replay",
            "--baseline",
            "orig",
            "--case",
            "ipc",
            "--id",
            "r-bad",
        ],
        1,
    );
    assert_eq!(r_bad["failed"], 1);
    cli(
        p,
        &["handoff", "--task", "ipc", "--note", "rollback bad-ipc"],
        0,
    );
    let resumed = cli(p, &["status"], 0);
    assert_eq!(task_state(&resumed, "configuration"), "verified");
    assert!(
        fs::read_to_string(p.join(".linux-anything/HANDOFF.md"))
            .unwrap()
            .contains("rollback bad-ipc")
    );
    cli(p, &["rollback", "bad-ipc"], 0);
    cli(
        p,
        &[
            "replace",
            "ipc",
            "--file",
            "src/ipc.py",
            "--from",
            "adapters/ipc_native.py",
            "--id",
            "good-ipc",
        ],
        0,
    );
    let r_ipc = cli(
        p,
        &[
            "replay",
            "--baseline",
            "orig",
            "--case",
            "ipc",
            "--id",
            "r-ipc",
        ],
        0,
    );
    assert_eq!(r_ipc["fallback_count"], 0);
    cli(p, &["gate", "--run", "r-ipc", "--scope", "ipc"], 0);

    cli(
        p,
        &[
            "replace",
            "networking",
            "--file",
            "src/net.py",
            "--from",
            "adapters/net_native.py",
            "--id",
            "good-net",
        ],
        0,
    );
    let r_net = cli(
        p,
        &[
            "replay",
            "--baseline",
            "orig",
            "--case",
            "networking",
            "--id",
            "r-net",
        ],
        0,
    );
    assert_eq!(r_net["fallback_count"], 0);
    cli(p, &["gate", "--run", "r-net", "--scope", "networking"], 0);

    let r_full = cli(p, &["replay", "--baseline", "orig", "--id", "r-full"], 0);
    assert_eq!(r_full["fallback_count"], 0);
    let blocked = cli(p, &["gate", "--run", "r-full"], 3);
    assert!(
        blocked["reason"]
            .as_str()
            .unwrap()
            .contains("compatibility components still present")
    );
    cli(p, &["retire", "shim", "--remove"], 0);
    cli(p, &["retire", "runtime", "--remove"], 0);
    assert!(!p.join("compat/win_runtime").exists());
    cli(p, &["gate", "--run", "r-full"], 0);
    let final_led = cli(p, &["ledger"], 0);
    assert_eq!(final_led["total_fallbacks"], 0);
    assert_eq!(final_led["remaining_compat"], json!([]));
    assert_eq!(final_led["release_ready"], true);
}

#[test]
fn mcp_exposes_ledger_read_only_and_gates_replace_rollback_retire() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::write(p.join("migration.toml"), "[tasks.ipc]\n").unwrap();

    let run_mcp = |allow_exec: bool, reqs: Vec<Value>| -> Vec<Value> {
        let mut cmd = Command::new(EXE);
        cmd.arg("mcp").current_dir(p);
        if allow_exec {
            cmd.arg("--allow-execution");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for r in reqs {
            writeln!(stdin, "{r}").unwrap();
        }
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };

    let ro = run_mcp(
        false,
        vec![
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ledger"}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"replace","arguments":{"task":"ipc","file":"a","from":"b"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rollback"}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"retire","arguments":{"name":"runtime"}}}),
        ],
    );
    assert_eq!(ro[1]["result"]["isError"], false);
    assert!(ro[1]["result"]["structuredContent"]["capabilities"].is_array());
    for row in &ro[2..] {
        assert_eq!(row["error"]["code"], -32602);
    }

    fs::write(p.join("incoming.txt"), "hello\n").unwrap();
    let rw = run_mcp(
        true,
        vec![
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"replace","arguments":{"task":"ipc","file":"out.txt","from":"incoming.txt","id":"m1"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rollback","arguments":{"id":"m1"}}}),
        ],
    );
    assert_eq!(rw[1]["result"]["isError"], false);
    assert_eq!(rw[1]["result"]["structuredContent"]["status"], "applied");
    assert_eq!(rw[2]["result"]["isError"], false);
    assert_eq!(
        rw[2]["result"]["structuredContent"]["status"],
        "rolled_back"
    );
}
