use serde::Serialize;

#[derive(Serialize)]
pub struct Language {
    pub name: &'static str,
    pub extensions: &'static [&'static str],
    pub analysis: &'static str,
    pub build_hint: &'static str,
    pub parsing: &'static str,
    pub symbol_resolution: &'static str,
    pub build_integration: &'static str,
    pub runtime_verification: &'static str,
}

macro_rules! languages {
    ($($mode:literal, $parse:literal, $sym:literal, $bld:literal, $rt:literal => [$($name:literal, $hint:literal, [$($ext:literal),+]);+];)+) => {
        pub static LANGUAGES: &[Language] = &[
            $($(Language {
                name: $name,
                extensions: &[$($ext),+],
                analysis: $mode,
                build_hint: $hint,
                parsing: $parse,
                symbol_resolution: $sym,
                build_integration: $bld,
                runtime_verification: $rt,
            },)+)+
        ];
    }
}

languages! {
"syntax", "tree-sitter AST", "definitions, calls, preprocessor macros, FFI bridges", "manifest, flags, compile_commands.json, generated sources", "CLI, library, desktop, audio, video replay" => [
"C","CMake, Make, Meson or MSBuild",["c"];
"C++","CMake, Make, Meson or MSBuild",["cc","cpp","cxx","c++","ixx"];
"C#","MSBuild (.csproj/.sln) and ECMA-335",["cs","csx"];
"Objective-C","Xcode or SwiftPM",["m"];
"Objective-C++","Xcode or SwiftPM",["mm"];
"Swift","SwiftPM or Xcode",["swift"];
"Rust","Cargo",["rs"];
"Go","Go modules",["go"];
"Python","Python packaging, PyInstaller",["py","pyw"];
"JavaScript","npm, node-gyp, ASAR, SEA",["js","jsx","cjs","mjs"];
"TypeScript","npm, node-gyp",["ts","tsx","mts","cts"]
];
"bindings", "lexical pattern scanner", "targeted OS API and FFI bindings", "manifest and literal dependencies", "external process replay only" => [
"Java","Gradle, Maven or JAR",["java"];
"Kotlin","Gradle",["kt","kts"];
"Scala","sbt or Maven",["scala","sc"];
"F#","MSBuild",["fs","fsx","fsi"];
"VB.NET","MSBuild",["vb"];
"Ruby","Bundler",["rb","rake"];
"PHP","Composer",["php","phtml"];
"Dart","Dart pub or Flutter",["dart"];
"PowerShell","PowerShell",["ps1","psm1","psd1"];
"Lua","LuaRocks",["lua"];
"Zig","Zig build",["zig"]
];
"inventory", "source inventory", "entry points only", "build hint only", "external process replay only" => [
"Delphi","Delphi project",["dpr","dpk","pas"];
"Free Pascal","FPC or Lazarus",["pp","lpr"];
"Visual Basic 6","VB6 project",["bas","frm","cls","ctl"];
"Batch","cmd.exe",["bat","cmd"];
"Bash","bash",["bash","sh"];
"Perl","Perl",["pl","pm"];
"Tcl","Tcl",["tcl","tk"];
"D","DUB",["d","di"];
"Nim","Nimble",["nim","nims"];
"Julia","Julia project",["jl"]
];
}

pub static HEADER: Language = Language {
    name: "C/C++ header",
    extensions: &["h", "hpp", "hh", "hxx", "inl"],
    analysis: "syntax",
    build_hint: "Including translation unit",
    parsing: "tree-sitter AST",
    symbol_resolution: "definitions, calls, preprocessor macros, ABI structs",
    build_integration: "included by translation unit",
    runtime_verification: "verified via owning binary",
};

pub fn lookup(path: &str) -> Option<&'static Language> {
    let ext = path.rsplit_once('.')?.1.to_ascii_lowercase();
    LANGUAGES
        .iter()
        .chain([&HEADER])
        .find(|l| l.extensions.contains(&ext.as_str()))
}

pub fn entry(file: &str, language: &str, text: &str) -> Option<usize> {
    let lower = file.to_ascii_lowercase();
    let ext = lower.rsplit('.').next()?;
    if matches!(ext, "dpr" | "lpr" | "bat" | "cmd" | "ps1") || text.starts_with("#!") {
        return Some(1);
    }
    text.lines()
        .position(|line| {
            let line = line.trim_start();
            match language {
                "Delphi" | "Free Pascal" => line.to_ascii_lowercase().starts_with("program "),
                "Visual Basic 6" => line.to_ascii_lowercase().starts_with("sub main("),
                "Perl" => line.starts_with("package main;"),
                "D" => line.starts_with("void main(") || line.starts_with("int main("),
                "Nim" => line.starts_with("when isMainModule:"),
                "Julia" => line.starts_with("if abspath(PROGRAM_FILE)"),
                "Tcl" => line.starts_with("if {$argv0"),
                "Python" => line.starts_with("if __name__ =="),
                "Dart" => line.starts_with("void main("),
                "Java" => line.contains("public static void main("),
                "Kotlin" | "Go" | "Swift" => {
                    line.starts_with("fun main(")
                        || line.starts_with("func main(")
                        || line.starts_with("@main")
                }
                "Rust" => line.starts_with("fn main("),
                "C" | "C++" | "Objective-C" | "Objective-C++" => {
                    line.starts_with("int main(") || line.starts_with("int wmain(")
                }
                _ => false,
            }
        })
        .map(|i| i + 1)
}
