use linux_anything::{LANGUAGES, Options, State, analyze};
use std::{collections::BTreeSet, fs, path::Path, process::Command};
use tempfile::TempDir;

fn project(inputs: &[(&str, &str)]) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    for (file, body) in inputs {
        let p = d.path().join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    d
}
fn from(target: &str) -> Options {
    Options {
        target: Some(target.into()),
        ..Default::default()
    }
}

#[test]
fn matrix() {
    let cases = [
        (
            "C",
            "main.c",
            "int main(void) { return GetCurrentDirectoryW(0,0); }",
            "win.cwd",
            "//",
        ),
        (
            "C++",
            "probe.cpp",
            "void read(){ RegOpenKeyExW(0,0,0,0,0); }",
            "win.registry",
            "//",
        ),
        (
            "C#",
            "Desk.cs",
            "class Desk { object Read() => Registry.CurrentUser; }",
            "win.registry",
            "//",
        ),
        (
            "Objective-C",
            "Desk.m",
            "void readPrefs(void) { [NSUserDefaults standardUserDefaults]; }",
            "mac.defaults",
            "//",
        ),
        (
            "Objective-C++",
            "Desk.mm",
            "void readPrefs() { [NSUserDefaults standardUserDefaults]; }",
            "mac.defaults",
            "//",
        ),
        (
            "Swift",
            "App.swift",
            "func run() { UserDefaults.standard.set(1, forKey: \"on\") }",
            "mac.defaults",
            "//",
        ),
        (
            "Rust",
            "lib.rs",
            "fn open() { unsafe { windows_sys::Win32::Foundation::CloseHandle(0); GetCurrentDirectoryW(0, ptr); } }",
            "win.cwd",
            "//",
        ),
        (
            "Go",
            "main_windows.go",
            "package main\nfunc main() { syscall.NewLazyDLL(\"user32.dll\") }",
            "win.dll",
            "//",
        ),
        ("Python", "prefs.py", "import winreg", "win.registry", "#"),
        (
            "JavaScript",
            "app.js",
            "function run(){ require('node:child_process').execFile('reg.exe', ['query']); }",
            "win.registry",
            "//",
        ),
        (
            "TypeScript",
            "app.ts",
            "function run(): void { child.spawnSync('reg.exe', ['query']); }",
            "win.registry",
            "//",
        ),
        (
            "Java",
            "App.java",
            "import com.sun.jna.platform.win32.Kernel32;",
            "win.dll",
            "//",
        ),
        (
            "Kotlin",
            "App.kt",
            "fun run() { System.loadLibrary(\"user32\") }",
            "win.window",
            "//",
        ),
        (
            "Scala",
            "App.scala",
            "object App { System.loadLibrary(\"kernel32\") }",
            "win.dll",
            "//",
        ),
        (
            "F#",
            "App.fs",
            "let key = Microsoft.Win32.Registry.CurrentUser",
            "win.registry",
            "//",
        ),
        (
            "VB.NET",
            "App.vb",
            "Declare Function Beep Lib \"kernel32.dll\" (ByVal freq As Integer, ByVal ms As Integer) As Integer",
            "win.dll",
            "'",
        ),
        (
            "Ruby",
            "app.rb",
            "require 'win32/registry'",
            "win.registry",
            "#",
        ),
        (
            "PHP",
            "app.php",
            "<?php win32_start_service('worker');",
            "win.process",
            "//",
        ),
        (
            "Dart",
            "app.dart",
            "import 'package:win32/win32.dart';",
            "win.dll",
            "//",
        ),
        (
            "PowerShell",
            "app.ps1",
            r#"Get-ItemProperty -Path 'HKCU:\Software\Example'"#,
            "win.registry",
            "#",
        ),
        (
            "Lua",
            "app.lua",
            "local lib = ffi.load('user32')",
            "win.window",
            "--",
        ),
        (
            "Zig",
            "app.zig",
            "const win = std.os.windows;",
            "win.dll",
            "//",
        ),
        ("Delphi", "demo.dpr", "program Demo; begin end.", "", ""),
        (
            "Free Pascal",
            "demo.lpr",
            "program Demo; begin end.",
            "",
            "",
        ),
        ("Visual Basic 6", "App.bas", "Sub Main()\nEnd Sub", "", ""),
        ("Batch", "run.cmd", "@echo hello", "", ""),
        ("Bash", "run.sh", "#!/bin/bash\necho hello", "", ""),
        ("Perl", "run.pl", "package main;\nprint 1;", "", ""),
        (
            "Tcl",
            "run.tcl",
            "if {$argv0 eq [info script]} { puts 1 }",
            "",
            "",
        ),
        ("D", "main.d", "void main() {}", "", ""),
        ("Nim", "app.nim", "when isMainModule:\n  echo 1", "", ""),
        (
            "Julia",
            "app.jl",
            "if abspath(PROGRAM_FILE) == @__FILE__\n println(1)\nend",
            "",
            "",
        ),
    ];
    let mut names = BTreeSet::new();
    let mut rows = String::from(
        "# Local language fixture results\n\nGenerated by the matrix test from the source snippets in [tests/languages.rs](../tests/languages.rs). Each syntax or binding case must produce an active finding at the expected line, a migration recommendation and zero findings for the comment and string controls. Inventory cases must retain an entry point, identify a build hint and emit a coverage warning. These checks analyze source without compiling the snippets or verifying Linux execution.\n\n| Language | Mode | Source profile | Fixture | Parsing | Symbol resolution | Build integration | Runtime verification | Verified result |\n|---|---|---|---|---|---|---|---|---|\n",
    );
    for (name, file, body, rule, comment) in cases {
        assert!(names.insert(name));
        let lang = LANGUAGES.iter().find(|l| l.name == name).unwrap();
        assert!(
            !lang.parsing.is_empty()
                && !lang.symbol_resolution.is_empty()
                && !lang.build_integration.is_empty()
                && !lang.runtime_verification.is_empty(),
            "{name} missing depth metadata"
        );
        let dir = project(&[(file, body)]);
        let r = analyze(dir.path(), &Options::default()).unwrap();
        let src = &r.sources[0];
        assert_eq!(src.language, name);
        assert!(!src.build_hint.is_empty());
        let result = if rule.is_empty() {
            assert_eq!(src.analysis, "inventory");
            assert_eq!(src.entry_line, Some(1), "{name}");
            assert!(
                r.findings.is_empty() && r.warnings.iter().any(|s| s.contains("inventory only"))
            );
            format!("entry and {} hint", src.build_hint)
        } else {
            assert_ne!(src.analysis, "inventory");
            assert!(
                r.groups
                    .iter()
                    .any(|g| g.rule == rule && !g.recommendation.is_empty()),
                "{name}: {}",
                serde_json::to_string(&r).unwrap()
            );
            let f = r.findings.iter().find(|f| f.rule == rule).unwrap();
            assert_eq!(f.site.line, body.lines().count(), "{name}");
            assert!(f.site.column > 0 && f.site.end_column > f.site.column);
            let quoted = body.replace('\\', "\\\\").replace('"', "\\\"");
            let control = format!(
                "{comment} {}\n\"{}\"\n",
                body.replace('\n', &format!("\n{comment} ")),
                quoted
            );
            fs::write(dir.path().join(file), control).unwrap();
            let negative = analyze(dir.path(), &Options::default()).unwrap();
            assert!(
                negative.findings.is_empty(),
                "{name}: {}",
                serde_json::to_string(&negative).unwrap()
            );
            format!(
                "\x60{rule}\x60 at {}:{} and clean controls",
                f.site.line, f.site.column
            )
        };
        rows.push_str(&format!(
            "| {name} | {} | {} | \x60{file}\x60 | {} | {} | {} | {} | {result} |\n",
            src.analysis,
            src.platform,
            lang.parsing,
            lang.symbol_resolution,
            lang.build_integration,
            lang.runtime_verification,
        ))
    }
    assert_eq!(names, LANGUAGES.iter().map(|l| l.name).collect());
    let path = Path::new("docs/language-results.md");
    if std::env::var_os("LA_UPDATE_LANGUAGE_RESULTS").is_some() {
        fs::write(path, &rows).unwrap()
    }
    assert_eq!(
        fs::read_to_string(path).unwrap().replace("\r\n", "\n"),
        rows
    )
}

#[test]
fn mixed_paths_and_target_scoping() {
    let root = Path::new("examples/mixed");
    for (target, bridge, caller) in [
        ("desktop-suite", "Node addon", "showLocation"),
        ("desktop-shell", "Node addon", "showLocation"),
        ("Monitor", "P/Invoke", "Main"),
    ] {
        let r = analyze(root, &from(target)).unwrap();
        assert_eq!(
            r.warnings
                .iter()
                .any(|w| w.contains("binding.gyp: dynamic include")),
            target != "Monitor"
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.api == "GetCurrentDirectoryW")
            .unwrap();
        assert_eq!(f.site.linux_state, State::Disabled);
        assert_eq!(f.traces.len(), 1);
        let t = &f.traces[0];
        assert_eq!(t.mechanism, bridge);
        assert_eq!(t.path[0].symbol, caller);
        assert_eq!(t.path.last().unwrap().symbol, "CurrentLocation");
        assert!(
            t.path
                .iter()
                .all(|s| s.line > 0 && !Path::new(&s.file).is_absolute())
        );
        assert!(r.sources.iter().all(|s| s.file != "probe.py"))
    }
    let r = analyze(root, &Options::default()).unwrap();
    assert_eq!(
        r.findings
            .iter()
            .find(|f| f.api == "GetCurrentDirectoryW")
            .unwrap()
            .traces
            .len(),
        3
    );
    for fw in ["Electron", ".NET", "Native addon"] {
        assert!(r.targets.iter().any(|t| t.frameworks.contains(&fw)))
    }
    let r = analyze(
        root,
        &Options {
            unavailable: vec!["desktop".into()],
            ..from("desktop-suite")
        },
    )
    .unwrap();
    assert_eq!(
        r.blockers[0].path,
        ["desktop-suite", "desktop-shell", "desktop"]
    );
}

#[test]
fn ambiguous_exports_never_invent_a_call_path() {
    let d = project(&[
        (
            "package.json",
            r#"{"name":"ui","dependencies":{"electron":"1"}}"#,
        ),
        (
            "binding.gyp",
            r#"{'targets':[{'target_name':'power','sources':['api.cpp']}],}"#,
        ),
        (
            "screen.ts",
            r#"import power from './power.node'; const check = () => power.read();"#,
        ),
        (
            "api.cpp",
            r#"void Load(){GetSystemPowerStatus(0);} void Init(){NODE_SET_METHOD(exports,"read",Load); NODE_SET_METHOD(exports,"read",Other);}"#,
        ),
    ]);
    let r = analyze(d.path(), &from("ui")).unwrap();
    assert!(r.findings[0].traces.is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("ambiguous addon")));
    fs::write(d.path().join("api.cpp"),r#"void Load(){GetSystemPowerStatus(0);} void Init(){NODE_SET_METHOD(exports,"read",Load);}"#).unwrap();
    let r = analyze(d.path(), &from("ui")).unwrap();
    assert_eq!(r.findings[0].traces[0].path[0].symbol, "check");
}

#[test]
fn platform_guards() {
    let d = project(&[
        (
            "src/lib.rs",
            "#[cfg(target_os = \"windows\")]\nfn run() { CreateFileW(); }\n#[cfg(target_os = \"linux\")]\nfn run() { epoll_create1(0); }",
        ),
        (
            "app_windows.go",
            "package main\nfunc run() { syscall.NewLazyDLL(\"user32.dll\") }",
        ),
        (
            "app.cs",
            "#if WINDOWS\nclass View { object get() => Registry.CurrentUser; }\n#endif",
        ),
        (
            "app.js",
            "if (process.platform === 'win32') {\n  child.spawn('reg.exe');\n}",
        ),
        ("app.py", "if sys.platform == 'win32':\n    import winreg"),
    ]);
    let r = analyze(d.path(), &Options::default()).unwrap();
    assert_eq!(
        r.findings.len(),
        6,
        "{}",
        serde_json::to_string(&r).unwrap()
    );
    for f in &r.findings {
        let states = if f.platform == "linux" {
            (State::Disabled, State::Active)
        } else {
            (State::Active, State::Disabled)
        };
        assert_eq!(
            (f.site.state, f.site.linux_state),
            states,
            "{}",
            f.site.file
        )
    }
}

#[test]
fn ecosystems_are_scoped_and_read_only() {
    let d = project(&[
        (
            "rust/Cargo.toml",
            "[package]\nname='tool'\nversion='1.0.0'\n[dependencies]\nwinreg='1'",
        ),
        ("rust/src/main.rs", "fn main() {}"),
        ("go/go.mod", "module acme/worker\n"),
        ("go/main.go", "package main\nfunc main(){}"),
        (
            "py/pyproject.toml",
            "[project]\nname='deskpy'\nversion='1.0'",
        ),
        ("py/desk.py", "import winreg"),
        ("py/desk.spec", "raise RuntimeError()"),
        (
            "dart/pubspec.yaml",
            "name: notes\ndependencies:\n  flutter:\n    sdk: flutter",
        ),
        ("dart/lib/app.dart", "void main(){}"),
        (
            "qt/CMakeLists.txt",
            "add_executable(gui gui.cpp)\ntarget_link_libraries(gui PRIVATE Qt6::Widgets)",
        ),
        ("qt/gui.cpp", "int main(){}"),
        (
            "jvm/build.gradle.kts",
            "implementation(\"net.java.dev.jna:jna:5.0\")",
        ),
        ("jvm/Main.kt", "fun main() {}"),
        (
            "java/pom.xml",
            "<project><artifactId>desk</artifactId></project>",
        ),
        ("java/App.java", "class App {}"),
        (
            "ms/App.csproj",
            r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><UseWPF>true</UseWPF></PropertyGroup><ItemGroup><Compile Remove="Other.cs"/></ItemGroup></Project>"#,
        ),
        ("ms/Main.cs", "class Program {}"),
        ("ms/Other.cs", "class Other {}"),
        ("c/meson.build", "executable('test','main.c')"),
        ("c/main.c", "int main(){}"),
        ("make/Makefile", "all: main.c"),
        ("make/main.c", "int main(){}"),
        ("node_modules/ignored/package.json", "{}"),
        ("node_modules/ignored/index.js", "CreateFileW()"),
    ]);
    let r = analyze(d.path(), &Options::default()).unwrap();
    for system in [
        "Cargo",
        "Go modules",
        "Python",
        "PyInstaller",
        "Dart pub",
        "CMake",
        "Gradle",
        "Maven",
        "MSBuild",
        "Meson",
        "Make",
    ] {
        let t = r.targets.iter().find(|t| t.system == system).unwrap();
        assert_eq!(t.sources.len(), 1, "{t:?}");
    }
    for fw in ["Qt", "Flutter", "PyInstaller", "WPF"] {
        assert!(r.targets.iter().any(|t| t.frameworks.contains(&fw)))
    }
    assert_eq!(
        analyze(d.path(), &from("App")).unwrap().sources[0].file,
        "ms/Main.cs"
    );
    assert!(
        r.sources
            .iter()
            .all(|s| !s.file.starts_with("node_modules"))
    );
    assert!(!d.path().join(".linux-anything").exists());
}

#[test]
fn agent_plan_tracks_the_caller_and_binding_manifest() {
    let d = project(&[
        (
            "binding.gyp",
            "{'targets':[{'target_name':'power','sources':['power.cpp']}]}",
        ),
        (
            "app.js",
            r#"const native=require('./power.node'); function run(){native.get()}"#,
        ),
        (
            "power.cpp",
            r#"void Read(){GetSystemPowerStatus(0);} void Init(){NODE_SET_METHOD(exports,"get",Read);}"#,
        ),
    ]);
    let output = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .args(["plan", "--json"])
        .current_dir(d.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for file in ["app.js", "power.cpp", "binding.gyp"] {
        assert!(
            v["tasks"][0]["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == file),
            "{v}"
        )
    }
}

#[test]
fn package_inputs_are_read_without_running_build_code() {
    let root = project(&[
        ("gui/gui.pro", "TARGET = Notes\nQT += core widgets"),
        ("gui/ui.cpp", "int main() { return 0; }"),
        (
            "mobile/pubspec.yaml",
            "name: mobile\ndependencies:\n  flutter:\n    sdk: flutter\n  win32: any",
        ),
        ("mobile/lib/main.dart", "void main() {}"),
        (
            "bundle/demo.spec",
            "a = Analysis(['run.py'], hiddenimports=['winreg'])\nraise Exception('do not execute')",
        ),
        ("bundle/run.py", "import winreg"),
        ("bad/package.json", "{"),
        (
            "bad/binding.gyp",
            "{'targets':[{'target_name':'dynamic','sources':['<!(generate)']}]}",
        ),
    ]);
    let r = analyze(root.path(), &Options::default()).unwrap();
    let target = |name: &str| r.targets.iter().find(|t| t.name == name).unwrap();
    assert!(target("Notes").links.contains(&"Qt::widgets".to_string()));
    assert_eq!(target("mobile").entries, ["mobile/lib/main.dart"]);
    assert_eq!(target("mobile").links, ["flutter", "win32"]);
    assert_eq!(target("demo").entries, ["bundle/run.py"]);
    assert_eq!(target("demo").links, ["winreg"]);
    assert!(r.warnings.iter().any(|w| w.contains("bad/package.json")));
    assert!(r.warnings.iter().any(|w| w.contains("dynamic gyp")));
}

#[test]
fn inventory_projects_and_compatible_extensions() {
    let d = project(&[
        ("lazarus/unit.pas", "unit Demo;"),
        ("lazarus/demo.lpi", "<CONFIG/>"),
        ("delphi/unit.pas", "unit Demo;"),
        ("delphi/demo.dproj", "<Project/>"),
        ("legacy/main.bas", "Sub Main()\nEnd Sub"),
        ("legacy/app.vbp", "Type=Exe"),
        ("legacy/ignored.txt", "MessageBoxW();"),
    ]);
    let r = analyze(d.path(), &Options::default()).unwrap();
    assert_eq!(r.sources.len(), 3);
    for (file, lang) in [
        ("lazarus/unit.pas", "Free Pascal"),
        ("delphi/unit.pas", "Delphi"),
        ("legacy/main.bas", "Visual Basic 6"),
    ] {
        let s = r.sources.iter().find(|s| s.file == file).unwrap();
        assert_eq!(s.language, lang);
        assert_eq!(s.targets.len(), 1)
    }
    assert!(r.findings.is_empty())
}

#[test]
fn one_line_guards_and_adjacent_comments() {
    let root = project(&[
        (
            "source.ts",
            "if (process.platform === 'win32') { child.spawn('reg.exe'); } else { epoll_create1(0); }",
        ),
        (
            "module.vb",
            "' Lib \"user32.dll\"\nDeclare Function Beep Lib \"kernel32.dll\" () As Integer\n' suppressed",
        ),
        (
            "app.ps1",
            "<# Get-Item HKLM:\\Hidden #>\nGet-Item HKCU:\\Software",
        ),
        (
            "lib.rs",
            "#[cfg(feature=\"legacy\")] fn check(){ CreateFileW(); }",
        ),
        (
            "entry.py",
            "if sys.platform == 'darwin':\n    import AppKit",
        ),
    ]);
    let r = analyze(root.path(), &Options::default()).unwrap();
    let state = |api: &str| r.findings.iter().find(|f| f.api == api).unwrap().site.state;
    assert_eq!(state("reg.exe"), State::Active);
    assert_eq!(state("epoll_create1"), State::Disabled);
    assert_eq!(state("CreateFileW"), State::Conditional);
    assert_eq!(state("HKCU:"), State::Active);
    assert_eq!(state("kernel32.dll"), State::Active);
    assert_eq!(state("AppKit"), State::Disabled);
    assert_eq!(r.findings.len(), 6);
    let mac = analyze(
        root.path(),
        &Options {
            platform: Some("macos".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(mac.groups.iter().any(|g| g.rule == "mac.window"));
}

#[test]
fn napi_descriptors_and_unknown_loads() {
    let d = project(&[
        (
            "binding.gyp",
            r#"{'targets':[{'target_name':'desk','sources':['entry.c']}]}"#,
        ),
        (
            "entry.c",
            r#"void Fetch(){CreateFileW();} void Init(){napi_property_descriptor items[]={{"fetch", 0, Fetch, 0, 0, 0, napi_default, 0}};}"#,
        ),
        (
            "app.js",
            "const api = require('./desk.node'); function start(){ api.fetch(); }\nconst maybe = require(dynamic);",
        ),
    ]);
    let r = analyze(d.path(), &Options::default()).unwrap();
    assert_eq!(r.findings[0].traces[0].path[0].symbol, "start");
    assert!(r.warnings.iter().any(|w| w.contains("dynamic loader")));
}
