use linux_anything::recomp::{
    codegen,
    decode::{self, Cond, Mnemonic, Operand, Size},
    ir,
    pe::LoadedPe,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

fn build_synthetic_pe(is_64: bool, code: &[u8]) -> Vec<u8> {
    let image_base: u64 = if is_64 { 0x1_4000_0000 } else { 0x0040_0000 };
    let opt_size: usize = if is_64 { 240 } else { 224 };
    let lfanew: usize = 0x40;
    let headers_size = 0x200usize;
    let raw_size = code.len().div_ceil(0x200) * 0x200;
    let mut buf = vec![0u8; headers_size + raw_size.max(0x200)];
    buf[0..2].copy_from_slice(b"MZ");
    buf[60..64].copy_from_slice(&(lfanew as u32).to_le_bytes());
    buf[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    let coff = lfanew + 4;
    let machine: u16 = if is_64 { 0x8664 } else { 0x014C };
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes());

    let opt = coff + 20;
    let magic: u16 = if is_64 { 0x20B } else { 0x10B };
    buf[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    if is_64 {
        buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    } else {
        buf[opt + 28..opt + 32].copy_from_slice(&(image_base as u32).to_le_bytes());
        buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    }
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());

    let sec = opt + opt_size;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&(code.len().max(1) as u32).to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&(raw_size.max(0x200) as u32).to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&(headers_size as u32).to_le_bytes());
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    buf[headers_size..headers_size + code.len()].copy_from_slice(code);
    buf
}

#[test]
fn decodes_x86_64_core_and_rip_relative() {
    let i1 = decode::decode_one(0x1000, &[0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00], true).unwrap();
    assert_eq!(i1.mnemonic, Mnemonic::Mov);
    assert_eq!(i1.len, 7);
    match i1.ops[1] {
        Operand::Mem(m) => {
            assert!(m.rip_relative);
            assert_eq!(m.rip_target, Some(0x1017));
        }
        other => panic!("expected rip-relative mem, got {other:?}"),
    }

    let i2 = decode::decode_one(0x2000, &[0x48, 0x89, 0x5C, 0x24, 0x08], true).unwrap();
    assert_eq!(i2.mnemonic, Mnemonic::Mov);
    assert_eq!(i2.len, 5);
    match i2.ops[0] {
        Operand::Mem(m) => {
            assert_eq!(m.base, Some(4));
            assert_eq!(m.index, None);
            assert_eq!(m.disp, 8);
            assert_eq!(m.size, Size::B64);
        }
        other => panic!("expected rsp+8 mem, got {other:?}"),
    }

    let i3 = decode::decode_one(0x3000, &[0x0F, 0x84, 0x05, 0x00, 0x00, 0x00], true).unwrap();
    assert_eq!(i3.mnemonic, Mnemonic::Jcc(Cond::E));
    assert_eq!(i3.ops[0], Operand::Imm(0x300B, Size::B64));
}

#[test]
fn decodes_x86_32_core_instructions() {
    let push_ebp = decode::decode_one(0x401000, &[0x55], false).unwrap();
    assert_eq!(push_ebp.mnemonic, Mnemonic::Push);
    let mov_ebp = decode::decode_one(0x401001, &[0x8B, 0xEC], false).unwrap();
    assert_eq!(mov_ebp.mnemonic, Mnemonic::Mov);
    let inc_eax = decode::decode_one(0x401003, &[0x40], false).unwrap();
    assert_eq!(inc_eax.mnemonic, Mnemonic::Inc);
    let ret_imm = decode::decode_one(0x401004, &[0xC2, 0x08, 0x00], false).unwrap();
    assert_eq!(ret_imm.mnemonic, Mnemonic::Ret);
    assert_eq!(ret_imm.ops[0], Operand::Imm(8, Size::B16));
    let mov_moffs_ld = decode::decode_one(0x401231, &[0xA1, 0x0D, 0x38, 0x40, 0x00], false).unwrap();
    assert_eq!(mov_moffs_ld.mnemonic, Mnemonic::Mov);
    assert_eq!(mov_moffs_ld.len, 5);
    match mov_moffs_ld.ops[1] {
        Operand::Mem(m) => {
            assert_eq!(m.disp, 0x0040_380D);
            assert_eq!(m.size, Size::B32);
        }
        other => panic!("expected moffs mem, got {other:?}"),
    }
    let mov_moffs_st = decode::decode_one(0x401721, &[0xA3, 0x04, 0x38, 0x40, 0x00], false).unwrap();
    assert_eq!(mov_moffs_st.mnemonic, Mnemonic::Mov);
    assert_eq!(mov_moffs_st.len, 5);
}

#[test]
fn rejects_unsupported_and_system_instructions() {
    let cpuid = decode::decode_one(0x1000, &[0x0F, 0xA2], true).unwrap_err();
    assert_eq!(cpuid.hint, "cpuid");
    assert_eq!(cpuid.va, 0x1000);

    let rdtsc = decode::decode_one(0x1002, &[0x0F, 0x31], true).unwrap_err();
    assert_eq!(rdtsc.hint, "rdtsc");

    let syscall = decode::decode_one(0x1004, &[0x0F, 0x05], true).unwrap_err();
    assert_eq!(syscall.hint, "syscall");

    let fs_pref = decode::decode_one(0x1006, &[0x64, 0xA1, 0x00, 0x00, 0x00, 0x00], false).unwrap_err();
    assert_eq!(fs_pref.hint, "fs_segment");

    let short_rex = decode::decode_one(0x1008, &[0x48], true).unwrap_err();
    assert_eq!(short_rex.hint, "truncated");
}

#[test]
fn lifts_and_emits_deterministic_c_for_x64_and_x86() {
    let code_x64 = [
        0xB8, 0x2A, 0x00, 0x00, 0x00,
        0x83, 0xC0, 0x03,
        0xC3,
    ];
    let pe64 = LoadedPe::from_bytes("mem64.exe".into(), &build_synthetic_pe(true, &code_x64)).unwrap();
    let ir64 = ir::lift(&pe64);
    assert!(!ir64.has_blockers());
    assert_eq!(ir64.arch, "x86_64");
    assert_eq!(ir64.functions.len(), 1);
    let c1 = codegen::emit_c(&pe64, &ir64);
    let c2 = codegen::emit_c(&pe64, &ir64);
    assert_eq!(c1, c2);
    assert!(c1.contains("la_k32_CreateFileA"));
    assert!(c1.contains("la_adv_RegSetValueExA"));
    assert!(!c1.contains("/*"));
    assert!(!c1.contains("//"));

    let code_x86 = [
        0x55,
        0x89, 0xE5,
        0xB8, 0x07, 0x00, 0x00, 0x00,
        0x5D,
        0xC3,
    ];
    let pe32 = LoadedPe::from_bytes("mem32.exe".into(), &build_synthetic_pe(false, &code_x86)).unwrap();
    let ir32 = ir::lift(&pe32);
    assert!(!ir32.has_blockers());
    assert_eq!(ir32.arch, "x86");
    let ir_txt = ir::format_ir_text(&ir32);
    assert!(ir_txt.contains("abi=win32-stdcall-cdecl"));
}

#[test]
fn reports_unsupported_instruction_in_pe_cli_and_mcp() {
    let dir = tempfile::tempdir().unwrap();
    let bad_pe = dir.path().join("bad.exe");
    let good_pe = dir.path().join("good.exe");
    fs::write(&bad_pe, build_synthetic_pe(true, &[0x0F, 0xA2, 0xC3])).unwrap();
    fs::write(&good_pe, build_synthetic_pe(true, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3])).unwrap();

    let bin = env!("CARGO_BIN_EXE_linux-anything");
    let out = Command::new(bin)
        .args(["recompile"])
        .arg(&bad_pe)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "unsupported");
    assert_eq!(report["unsupported_instructions"][0]["hint"], "cpuid");

    let out_dir = dir.path().join("emitted");
    let ok = Command::new(bin)
        .args(["recompile"])
        .arg(&good_pe)
        .arg("--out")
        .arg(&out_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    assert!(out_dir.join("ir.json").is_file());
    assert!(out_dir.join("recompiled.ir").is_file());
    assert!(out_dir.join("recompiled.c").is_file());

    let mut mcp = Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
    let mut send = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}));
    let list = send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let rc_tool = tools.iter().find(|t| t["name"] == "recompile").unwrap();
    assert!(rc_tool["inputSchema"]["properties"].get("out").is_none());
    let blocked = send(json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"recompile","arguments":{"pe":good_pe.to_string_lossy(),"out":out_dir.to_string_lossy()}}
    }));
    assert!(blocked.get("error").is_some());
    let ro = send(json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"recompile","arguments":{"pe":good_pe.to_string_lossy()}}
    }));
    assert_eq!(ro["result"]["isError"], false);
    drop(stdin);
    assert!(mcp.wait().unwrap().success());
}
