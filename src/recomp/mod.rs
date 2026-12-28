pub mod codegen;
pub mod decode;
pub mod ir;
pub mod pe;

use crate::behavior::{model::digest, release::elf};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(Subcommand)]
pub enum Action {
    #[command(
        about = "Statically recompile a self-contained x86 or x86-64 PE binary through IR into native Linux code"
    )]
    Recompile {
        pe: PathBuf,
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
        #[arg(long, value_name = "BIN")]
        compile: Option<PathBuf>,
        #[arg(long, default_value = "cc")]
        cc: String,
        #[arg(long)]
        allow_unsupported: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecompReport {
    pub schema_version: u8,
    pub strategy: String,
    pub status: String,
    pub source_path: String,
    pub source_sha256: String,
    pub arch: String,
    pub calling_convention: String,
    pub image_base: String,
    pub entry_va: String,
    pub function_count: usize,
    pub block_count: usize,
    pub import_count: usize,
    pub supported_import_count: usize,
    pub unsupported_instructions: Vec<ir::UnsupportedInstruction>,
    pub unsupported_imports: Vec<ir::UnsupportedImport>,
    pub unresolved_indirects: Vec<String>,
    pub runtime_dependencies: Vec<String>,
    pub out_dir: Option<String>,
    pub ir_json_sha256: Option<String>,
    pub c_source_sha256: Option<String>,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
    pub elf_arch: Option<String>,
    pub elf_needed: Vec<String>,
    pub native_linux_verified: bool,
    pub windows_runtime_detected: bool,
}

fn is_windows_runtime_dep(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("wine")
        || lower.contains("ntdll")
        || lower.contains("kernel32")
        || lower.contains("msvcrt")
        || lower.contains("advapi32")
        || lower.contains("user32")
        || lower.ends_with(".dll")
}

pub fn analyze_pe(path: &Path) -> Result<(pe::LoadedPe, ir::IrModule, RecompReport)> {
    let loaded = pe::LoadedPe::from_file(path)?;
    let module = ir::lift(&loaded);
    let block_count = module.functions.iter().map(|f| f.blocks.len()).sum();
    let supported_import_count = module.imports.iter().filter(|i| i.supported).count();
    let has_blockers = module.has_blockers();
    let report = RecompReport {
        schema_version: 1,
        strategy: "strategy-4-static-recompilation".to_string(),
        status: if has_blockers {
            "unsupported".to_string()
        } else {
            "ready".to_string()
        },
        source_path: loaded.source_path.clone(),
        source_sha256: loaded.source_sha256.clone(),
        arch: loaded.arch.clone(),
        calling_convention: module.calling_convention.clone(),
        image_base: format!("0x{:x}", loaded.image_base),
        entry_va: format!("0x{:x}", loaded.entry_va),
        function_count: module.functions.len(),
        block_count,
        import_count: module.imports.len(),
        supported_import_count,
        unsupported_instructions: module.unsupported_instructions.clone(),
        unsupported_imports: module.unsupported_imports.clone(),
        unresolved_indirects: module
            .unresolved_indirects
            .iter()
            .map(|v| format!("0x{v:x}"))
            .collect(),
        runtime_dependencies: module.runtime_dependencies.clone(),
        out_dir: None,
        ir_json_sha256: None,
        c_source_sha256: None,
        binary_path: None,
        binary_sha256: None,
        elf_arch: None,
        elf_needed: Vec::new(),
        native_linux_verified: false,
        windows_runtime_detected: false,
    };
    Ok((loaded, module, report))
}

pub fn verify_native_elf(bin: &Path) -> Result<(String, Vec<String>, bool)> {
    let data = fs::read(bin).with_context(|| format!("read compiled binary {}", bin.display()))?;
    let parsed = elf::parse(&data)?;
    let has_win = parsed.needed.iter().any(|n| is_windows_runtime_dep(n));
    Ok((parsed.arch, parsed.needed, has_win))
}

impl Action {
    pub fn run(&self, json_out: bool) -> Result<ExitCode> {
        let Action::Recompile {
            pe,
            out,
            compile,
            cc,
            allow_unsupported,
        } = self;
        let (loaded, module, mut report) = analyze_pe(pe)?;
        let has_blockers = module.has_blockers();

        if compile.is_some() && *allow_unsupported {
            bail!("cannot combine --compile with --allow-unsupported");
        }
        if compile.is_some() && out.is_none() {
            bail!("--compile requires --out <DIR>");
        }

        if let Some(out_dir) = out {
            if has_blockers && !*allow_unsupported {
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print_human(&report);
                }
                return Ok(ExitCode::from(1));
            }
            fs::create_dir_all(out_dir)
                .with_context(|| format!("create output dir {}", out_dir.display()))?;
            let ir_json = serde_json::to_vec_pretty(&module)?;
            let ir_text = ir::format_ir_text(&module);
            let c_src = codegen::emit_c(&loaded, &module);
            fs::write(out_dir.join("ir.json"), &ir_json)?;
            fs::write(out_dir.join("recompiled.ir"), ir_text.as_bytes())?;
            fs::write(out_dir.join("recompiled.c"), c_src.as_bytes())?;
            report.out_dir = Some(out_dir.to_string_lossy().into_owned());
            report.ir_json_sha256 = Some(digest(&ir_json));
            report.c_source_sha256 = Some(digest(c_src.as_bytes()));
            if has_blockers {
                report.status = "diagnostic_only".to_string();
            } else {
                report.status = "emitted".to_string();
            }

            if let Some(bin_path) = compile {
                if let Some(parent) = bin_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                let status = Command::new(cc)
                    .args(["-O2", "-std=c11", "-Wall"])
                    .arg(out_dir.join("recompiled.c"))
                    .arg("-o")
                    .arg(bin_path)
                    .output()
                    .with_context(|| format!("run compiler {cc}"))?;
                ensure!(
                    status.status.success(),
                    "compiler {cc} failed: {}",
                    String::from_utf8_lossy(&status.stderr)
                );
                let bin_bytes = fs::read(bin_path)?;
                let (elf_arch, needed, has_win) = verify_native_elf(bin_path)?;
                ensure!(
                    !has_win,
                    "recompiled binary unexpectedly depends on Windows/Wine libraries: {:?}",
                    needed
                );
                report.binary_path = Some(bin_path.to_string_lossy().into_owned());
                report.binary_sha256 = Some(digest(&bin_bytes));
                report.elf_arch = Some(elf_arch);
                report.elf_needed = needed;
                report.native_linux_verified = true;
                report.windows_runtime_detected = has_win;
                report.status = "compiled".to_string();
            }

            fs::write(
                out_dir.join("report.json"),
                serde_json::to_vec_pretty(&report)?,
            )?;
        }

        if json_out {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_human(&report);
        }

        if has_blockers {
            Ok(ExitCode::from(1))
        } else {
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_human(r: &RecompReport) {
    println!(
        "recompile {} [{}] {} ({} -> {})",
        r.status, r.arch, r.source_path, r.image_base, r.entry_va
    );
    println!(
        "  {} functions | {} blocks | {}/{} imports bridged | runtime {:?}",
        r.function_count, r.block_count, r.supported_import_count, r.import_count, r.runtime_dependencies
    );
    for u in &r.unsupported_instructions {
        println!(
            "  unsupported instruction 0x{:x} [{}] {}: {}",
            u.va, u.hex_bytes, u.hint, u.reason
        );
    }
    for u in &r.unsupported_imports {
        println!(
            "  unsupported import 0x{:x} {}!{}: {}",
            u.iat_va, u.dll, u.function, u.reason
        );
    }
    for va in &r.unresolved_indirects {
        println!("  unresolved indirect branch at {va}");
    }
    if let Some(bin) = &r.binary_path {
        println!(
            "  compiled native ELF {} [{}] needed={:?}",
            bin,
            r.elf_arch.as_deref().unwrap_or("unknown"),
            r.elf_needed
        );
    }
    let _ = json!({});
}
