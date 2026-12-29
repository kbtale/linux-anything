use linux_anything::{Options, Report, State, analyze, rules::RULES};
use std::{collections::BTreeSet, fs, process::Command};
use tempfile::TempDir;

fn project(files: &[(&str, &str)]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (file, data) in files {
        let p = dir.path().join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    dir
}
fn scan(d: &TempDir) -> Report {
    analyze(d.path(), &Options::default()).unwrap()
}
fn target(name: &str) -> Options {
    Options {
        target: Some(name.into()),
        ..Default::default()
    }
}
fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn real_cli_exit_codes_and_streams() {
    for args in [
        vec!["doctor", "--json"],
        vec!["explain", "win.registry", "--json"],
    ] {
        let result = cli(&args);
        assert!(result.status.success());
        let v: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(v["schema_version"], 1);
    }
    let d = project(&[]);
    let path = d.path().to_str().unwrap();
    for (args, code) in [
        (vec!["explain", "bad-api", path], 2),
        (vec!["analyze", "absent"], 2),
        (vec!["graph", path, "--target", "bad"], 2),
        (vec!["analyze", path, "--json"], 3),
    ] {
        let result = cli(&args);
        assert_eq!(result.status.code(), Some(code), "{args:?}");
        if code == 2 {
            assert!(!result.stderr.is_empty())
        } else {
            assert!(serde_json::from_slice::<serde_json::Value>(&result.stdout).is_ok())
        }
    }
    fs::write(d.path().join("bad.cpp"), [255, 254, 253]).unwrap();
    let result = cli(&["analyze", path, "--json"]);
    assert!(!result.stderr.is_empty());
    assert!(serde_json::from_slice::<serde_json::Value>(&result.stdout).is_ok());
}

#[test]
fn real_graph_filter_returns_direct_callers() {
    let graph = cli(&["graph", "--to", "RegSetKeyValueW", "examples/preferences"]);
    let text = String::from_utf8(graph.stdout).unwrap();
    assert!(graph.status.success() && text.contains("wmain") && !text.contains("RegGetValueW"));
}

#[test]
fn rule_ids_and_api_lookups_are_unambiguous() {
    let mut ids = BTreeSet::new();
    let mut apis = BTreeSet::new();
    for r in RULES {
        assert!(ids.insert(r.id));
        for name in r.apis {
            assert!(apis.insert(name));
        }
    }
}

#[test]
fn swift_guards_and_multiline_comments() {
    let d = project(&[(
        "main.swift",
        r#"/* #if false
#if os(Linux)
UserDefaults.standard
*/
#if os(macOS)
func save() { UserDefaults.standard.set(1, forKey:"test") }
#else
func save() { print("UserDefaults") }
#endif"#,
    )]);
    let r = scan(&d);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].site.state, State::Active);
    assert_eq!(r.findings[0].site.symbol, "save");
}

#[test]
fn link_blockers_are_scoped_and_cycles_terminate() {
    let d = project(&[
        (
            "CMakeLists.txt",
            "add_executable(viewer main.cpp)\nadd_library(plugin EXCLUDE_FROM_ALL plugin.cpp)\ntarget_link_libraries(plugin PRIVATE VendorSDK viewer)\nadd_executable(editor editor.cpp)\ntarget_link_libraries(editor PRIVATE plugin)\ntarget_link_libraries(plugin PRIVATE editor)",
        ),
        ("main.cpp", "int main(){return 0;}"),
        ("plugin.cpp", "void go(){LoadLibraryW(lib);}"),
        ("editor.cpp", "int main(){go();}"),
    ]);
    let mut opts = Options {
        unavailable: vec!["VendorSDK".into()],
        ..Default::default()
    };
    let a = analyze(d.path(), &opts).unwrap();
    assert!(
        a.blockers
            .iter()
            .any(|b| b.optional && b.path == ["plugin", "VendorSDK"])
    );
    assert!(
        a.blockers
            .iter()
            .any(|b| !b.optional && b.path == ["editor", "plugin", "VendorSDK"])
    );
    opts.target = Some("viewer".into());
    let viewer = analyze(d.path(), &opts).unwrap();
    assert!(viewer.blockers.is_empty() && viewer.findings.is_empty());
    assert!(analyze(d.path(), &target("unknown")).is_err());
}

#[test]
fn xcode_resolves_source_phases_and_swift_callers() {
    let d = project(&[
        (
            "Battery.xcodeproj/project.pbxproj",
            r#"
 000000000000000000000001 = { isa = PBXNativeTarget; name = Battery; buildPhases = (000000000000000000000002,); };
 000000000000000000000002 = { isa = PBXSourcesBuildPhase; files = (000000000000000000000003,000000000000000000000004,); };
 000000000000000000000003 = { isa = PBXBuildFile; fileRef = 000000000000000000000005; };
 000000000000000000000004 = { isa = PBXBuildFile; fileRef = 000000000000000000000006; };
 000000000000000000000005 = { isa = PBXFileReference; path = Power.swift; };
 000000000000000000000006 = { isa = PBXFileReference; path = View.swift; };
 "#,
        ),
        (
            "Src/Power.swift",
            "func charge() { IOPSCopyPowerSourcesInfo() }",
        ),
        ("Src/View.swift", "func open() { battery.charge() }"),
        ("Tests/Unused.swift", "func extra() { charge() }"),
    ]);
    let r = analyze(d.path(), &target("Battery")).unwrap();
    assert_eq!(r.sources.len(), 2);
    assert_eq!(r.findings[0].callers.len(), 1);
    assert_eq!(r.findings[0].callers[0].symbol, "open");
}

#[test]
fn local_names_are_not_promoted_to_os_dependencies() {
    let d = project(&[(
        "main.cpp",
        "int CreateFileW() {return 2;}\nint main(){ return CreateFileW(); }",
    )]);
    let r = scan(&d);
    assert!(r.groups.is_empty());
}

#[test]
fn guard_and_parent_scope_are_not_extra_dependencies() {
    let d = project(&[
        (
            "CMakeLists.txt",
            "set(SDK vendor)\nset(SDK ignored PARENT_SCOPE)\nadd_library(api api.h)\ntarget_link_libraries(api PRIVATE ${SDK} )",
        ),
        (
            "api.h",
            "// header\n#ifndef API_H\n#define API_H\n#include <windows.h>\n#endif",
        ),
    ]);
    let r = scan(&d);
    assert_eq!(r.targets[0].links, ["vendor"]);
    assert_eq!(r.findings[0].site.state, State::Active);
}

#[test]
fn all_rules_have_a_positive_example_and_ignore_comments() {
    let cpp = r#"MFStartup(); v4l2_open(); waveOutOpen(); midiOutShortMsg(); pw_stream_connect();
 FreeLibrary(); VirtualAlloc(); AddVectoredExceptionHandler(); _setmode(); CommandLineToArgvW();
 _controlfp(); ReplaceFileW(); SetHandleInformation(); CreateIoCompletionPort(); GetLastError();
 SendInput(); SendMessageW(); QueryPerformanceCounter(); RegOpenKeyExW(); CreateFileW(); CreateProcessW();
 GetSystemPowerStatus(); MessageBoxW(); WSAStartup(); LoadLibraryW(); epoll_create1(0);
 auto bytes = sizeof(long); SetCurrentDirectoryW(); setlocale(); auto name="C:\\Data";
 D3D11CreateDevice(); CreateComputeShader(); DWriteCreateFactory(); ISpVoice(); GetPluginFactory(); vkCreateInstance();
 CoInitializeEx(); Shell_NotifyIconW(); ImmGetContext(); WinHttpOpen(); DeviceIoControl(); WinUsb_Initialize(); OpenPrinterW(); sd_bus_open_user(); libusb_init();"#;
    let swift = r#"NSXPCConnection()
 let key = NSFileExtendedAttributes
 mach_absolute_time()
 UserDefaults.standard.set(1, forKey:"test")
 IOPSCopyPowerSourcesInfo()
 NSWindow()
 SecItemAdd()
 AVAudioEngine()
 MIDIClientCreate()
 MTLCreateSystemDefaultDevice()
 MTLComputePipelineState()
 CTFontCreateWithName()
 AVSpeechSynthesizer()
 IOServiceMatching()"#;
    let cs = r#"class Probe { [DllImport("desk")] static extern int Read(); [DllImport("rlm.dll")] static extern int InitLicense(); void Init() { Cef.Initialize(); Assembly.LoadFrom("p.dll"); var a = DevExpress.XtraEditors.BaseEdit; var b = SharpDX.Direct3D11.Device; } }"#;
    let d = project(&[
        (
            "example.cpp",
            &format!("#include <Windows.h>\nvoid example(){{\n{cpp}\n}}"),
        ),
        ("Example.swift", &format!("func example(){{\n{swift}\n}}")),
        ("Native.cs", cs),
    ]);
    let r = scan(&d);
    for rule in RULES {
        assert!(r.findings.iter().any(|f| f.rule == rule.id), "{}", rule.id);
    }
    let negative = project(&[
        (
            "example.cpp",
            &format!("// #include <Windows.h>\n/* {cpp} */"),
        ),
        ("Example.swift", &format!("/* {swift} */")),
        ("Native.cs", &format!("/* {cs} */")),
    ]);
    assert!(scan(&negative).findings.is_empty());
}

#[test]
fn msbuild_separates_targets_and_resolves_relative_paths() {
    let d = project(&[
        (
            "win/tool.vcxproj",
            r#"<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><ItemGroup><ClCompile Include="..\source\main.cpp" /></ItemGroup><ItemDefinitionGroup><Link><AdditionalDependencies>Vendor.lib;%(AdditionalDependencies)</AdditionalDependencies></Link></ItemDefinitionGroup></Project>"#,
        ),
        ("source/main.cpp", "int main(){return CreateProcessW(0);}"),
        ("other.cpp", "void x(){ReadFile();}"),
    ]);
    let r = analyze(d.path(), &target("tool")).unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].site.file, "source/main.cpp");
    assert_eq!(r.targets[0].links, ["Vendor.lib"]);
}

#[test]
fn ids_survive_line_insertions_and_no_absolute_paths_leak() {
    let code = "void open(){CreateFileW();CreateFileW();}";
    let d = project(&[("file.cpp", code)]);
    let first = scan(&d);
    assert_eq!(first.findings.len(), 2);
    assert_ne!(first.findings[0].id, first.findings[1].id);
    fs::write(d.path().join("file.cpp"), format!("\n{code}")).unwrap();
    let after = scan(&d);
    for (a, b) in first.findings.iter().zip(&after.findings) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.site.line + 1, b.site.line);
    }
    assert!(
        !serde_json::to_string(&after)
            .unwrap()
            .contains(d.path().file_name().unwrap().to_str().unwrap())
    );
}

#[test]
fn unsupported_conditions_do_not_create_definite_blockers() {
    let d = project(&[(
        "input.c",
        "#if defined(_WIN32) && ENABLE_X\nvoid a(){ CreateFileW(); }\n#else\nvoid b(){ WriteFile(); }\n#endif\n",
    )]);
    let r = scan(&d);
    assert_eq!(r.findings.len(), 2);
    assert!(
        r.findings
            .iter()
            .all(|f| f.site.state == State::Conditional)
    );
}

#[test]
fn targeted_scan_follows_quoted_includes_and_stops_at_cycles() {
    let d = project(&[
        (
            "CMakeLists.txt",
            "add_executable(tool \"source files/main.cpp\")",
        ),
        (
            "source files/main.cpp",
            "#include \"../inc/a.h\"\nint main(){ return charge(); }",
        ),
        ("inc/a.h", "#include \"b.h\""),
        (
            "inc/b.h",
            "#include \"a.h\"\nint charge(){ return GetSystemPowerStatus(0); }",
        ),
        ("unrelated.h", "#include <windows.h>"),
    ]);
    let r = analyze(d.path(), &target("tool")).unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].callers[0].symbol, "main");
    assert_eq!(r.findings[0].site.file, "inc/b.h");
}

#[test]
fn file_sharing_guidance_is_scoped_to_literal_zero_share_mode() {
    let d = project(&[(
        "file.cpp",
        r#"
void read(){
    CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    CreateFileW(path, GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    CreateFileW(path, GENERIC_READ, flags, 0, OPEN_EXISTING, 0, 0);
}"#,
    )]);
    let r = scan(&d);
    let specific: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.recommendation.contains("concurrent open"))
        .collect();
    assert_eq!(specific.len(), 1);
    assert_eq!(specific[0].site.line, 4);
}
