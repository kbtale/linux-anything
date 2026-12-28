use super::{
    decode::{self, Inst, Mnemonic, Operand, Size},
    pe::LoadedPe,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write as _,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrSegment {
    pub name: String,
    pub va: u64,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub writable: bool,
    pub executable: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrImport {
    pub iat_va: u64,
    pub dll: String,
    pub function: String,
    pub linux_bridge: Option<String>,
    pub stdcall_slots_x86: u8,
    pub supported: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsupportedInstruction {
    pub va: u64,
    pub hex_bytes: String,
    pub hint: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsupportedImport {
    pub iat_va: u64,
    pub dll: String,
    pub function: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrOp {
    pub va: u64,
    pub kind: IrOpKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IrOpKind {
    Inst(Inst),
    CallDirect { target: u64, next_va: u64 },
    CallImport {
        iat_va: u64,
        dll: String,
        function: String,
        bridge: String,
        stdcall_slots_x86: u8,
        next_va: u64,
    },
    CallIndirect { op: Operand, next_va: u64 },
    JumpDirect { target: u64 },
    JumpImport {
        iat_va: u64,
        dll: String,
        function: String,
        bridge: String,
        stdcall_slots_x86: u8,
    },
    JumpIndirect { op: Operand },
    BranchCond {
        cond: decode::Cond,
        target: u64,
        fallthrough: u64,
    },
    Return { imm_pop: u16 },
    Trap { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrBlock {
    pub va: u64,
    pub ops: Vec<IrOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrFunction {
    pub va: u64,
    pub name: String,
    pub blocks: Vec<IrBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrModule {
    pub schema_version: u8,
    pub source_path: String,
    pub source_sha256: String,
    pub arch: String,
    pub is_64: bool,
    pub calling_convention: String,
    pub image_base: u64,
    pub entry_va: u64,
    pub segments: Vec<IrSegment>,
    pub imports: Vec<IrImport>,
    pub functions: Vec<IrFunction>,
    pub unsupported_instructions: Vec<UnsupportedInstruction>,
    pub unsupported_imports: Vec<UnsupportedImport>,
    pub unresolved_indirects: Vec<u64>,
    pub runtime_dependencies: Vec<String>,
}

impl IrModule {
    pub fn has_blockers(&self) -> bool {
        !self.unsupported_instructions.is_empty()
            || !self.unsupported_imports.is_empty()
            || !self.unresolved_indirects.is_empty()
    }
}

pub struct BridgeSpec {
    pub symbol: &'static str,
    pub stdcall_slots_x86: u8,
}

pub fn lookup_bridge(dll: &str, func: &str) -> Option<BridgeSpec> {
    let d = dll.to_ascii_lowercase();
    let d_stem = d.trim_end_matches(".dll");
    match d_stem {
        "kernel32" => match func {
            "GetCommandLineA" => Some(BridgeSpec { symbol: "la_k32_GetCommandLineA", stdcall_slots_x86: 0 }),
            "GetEnvironmentVariableA" => Some(BridgeSpec { symbol: "la_k32_GetEnvironmentVariableA", stdcall_slots_x86: 3 }),
            "SetEnvironmentVariableA" => Some(BridgeSpec { symbol: "la_k32_SetEnvironmentVariableA", stdcall_slots_x86: 2 }),
            "GetCurrentDirectoryA" => Some(BridgeSpec { symbol: "la_k32_GetCurrentDirectoryA", stdcall_slots_x86: 2 }),
            "ExitProcess" => Some(BridgeSpec { symbol: "la_k32_ExitProcess", stdcall_slots_x86: 1 }),
            "GetLastError" => Some(BridgeSpec { symbol: "la_k32_GetLastError", stdcall_slots_x86: 0 }),
            "SetLastError" => Some(BridgeSpec { symbol: "la_k32_SetLastError", stdcall_slots_x86: 1 }),
            "GetTickCount" => Some(BridgeSpec { symbol: "la_k32_GetTickCount", stdcall_slots_x86: 0 }),
            "GetTickCount64" => Some(BridgeSpec { symbol: "la_k32_GetTickCount64", stdcall_slots_x86: 0 }),
            "Sleep" => Some(BridgeSpec { symbol: "la_k32_Sleep", stdcall_slots_x86: 1 }),
            "GetStdHandle" => Some(BridgeSpec { symbol: "la_k32_GetStdHandle", stdcall_slots_x86: 1 }),
            "WriteFile" => Some(BridgeSpec { symbol: "la_k32_WriteFile", stdcall_slots_x86: 5 }),
            "ReadFile" => Some(BridgeSpec { symbol: "la_k32_ReadFile", stdcall_slots_x86: 5 }),
            "WriteConsoleA" => Some(BridgeSpec { symbol: "la_k32_WriteConsoleA", stdcall_slots_x86: 5 }),
            "FlushFileBuffers" => Some(BridgeSpec { symbol: "la_k32_FlushFileBuffers", stdcall_slots_x86: 1 }),
            "CreateFileA" => Some(BridgeSpec { symbol: "la_k32_CreateFileA", stdcall_slots_x86: 7 }),
            "CloseHandle" => Some(BridgeSpec { symbol: "la_k32_CloseHandle", stdcall_slots_x86: 1 }),
            "SetFilePointer" => Some(BridgeSpec { symbol: "la_k32_SetFilePointer", stdcall_slots_x86: 4 }),
            "SetFilePointerEx" => Some(BridgeSpec { symbol: "la_k32_SetFilePointerEx", stdcall_slots_x86: 5 }),
            "GetFileSize" => Some(BridgeSpec { symbol: "la_k32_GetFileSize", stdcall_slots_x86: 2 }),
            "GetFileSizeEx" => Some(BridgeSpec { symbol: "la_k32_GetFileSizeEx", stdcall_slots_x86: 2 }),
            "DeleteFileA" => Some(BridgeSpec { symbol: "la_k32_DeleteFileA", stdcall_slots_x86: 1 }),
            "MoveFileExA" => Some(BridgeSpec { symbol: "la_k32_MoveFileExA", stdcall_slots_x86: 3 }),
            "CreateDirectoryA" => Some(BridgeSpec { symbol: "la_k32_CreateDirectoryA", stdcall_slots_x86: 2 }),
            "GetFileAttributesA" => Some(BridgeSpec { symbol: "la_k32_GetFileAttributesA", stdcall_slots_x86: 1 }),
            "GetProcessHeap" => Some(BridgeSpec { symbol: "la_k32_GetProcessHeap", stdcall_slots_x86: 0 }),
            "HeapAlloc" => Some(BridgeSpec { symbol: "la_k32_HeapAlloc", stdcall_slots_x86: 3 }),
            "HeapReAlloc" => Some(BridgeSpec { symbol: "la_k32_HeapReAlloc", stdcall_slots_x86: 4 }),
            "HeapFree" => Some(BridgeSpec { symbol: "la_k32_HeapFree", stdcall_slots_x86: 3 }),
            "VirtualAlloc" => Some(BridgeSpec { symbol: "la_k32_VirtualAlloc", stdcall_slots_x86: 4 }),
            "VirtualFree" => Some(BridgeSpec { symbol: "la_k32_VirtualFree", stdcall_slots_x86: 3 }),
            "LocalAlloc" => Some(BridgeSpec { symbol: "la_k32_LocalAlloc", stdcall_slots_x86: 2 }),
            "LocalFree" => Some(BridgeSpec { symbol: "la_k32_LocalFree", stdcall_slots_x86: 1 }),
            "lstrlenA" => Some(BridgeSpec { symbol: "la_k32_lstrlenA", stdcall_slots_x86: 1 }),
            "lstrcpyA" => Some(BridgeSpec { symbol: "la_k32_lstrcpyA", stdcall_slots_x86: 2 }),
            "lstrcatA" => Some(BridgeSpec { symbol: "la_k32_lstrcatA", stdcall_slots_x86: 2 }),
            "lstrcmpA" => Some(BridgeSpec { symbol: "la_k32_lstrcmpA", stdcall_slots_x86: 2 }),
            _ => None,
        },
        "advapi32" => match func {
            "RegCreateKeyExA" => Some(BridgeSpec { symbol: "la_adv_RegCreateKeyExA", stdcall_slots_x86: 9 }),
            "RegOpenKeyExA" => Some(BridgeSpec { symbol: "la_adv_RegOpenKeyExA", stdcall_slots_x86: 5 }),
            "RegSetValueExA" => Some(BridgeSpec { symbol: "la_adv_RegSetValueExA", stdcall_slots_x86: 6 }),
            "RegQueryValueExA" => Some(BridgeSpec { symbol: "la_adv_RegQueryValueExA", stdcall_slots_x86: 6 }),
            "RegDeleteValueA" => Some(BridgeSpec { symbol: "la_adv_RegDeleteValueA", stdcall_slots_x86: 2 }),
            "RegCloseKey" => Some(BridgeSpec { symbol: "la_adv_RegCloseKey", stdcall_slots_x86: 1 }),
            _ => None,
        },
        _ => None,
    }
}

fn direct_mem_target(op: &Operand, is_64: bool) -> Option<u64> {
    let Operand::Mem(m) = op else {
        return None;
    };
    if m.rip_relative {
        return m.rip_target;
    }
    if !is_64 && m.base.is_none() && m.index.is_none() {
        return Some(m.disp as u32 as u64);
    }
    if is_64 && m.base.is_none() && m.index.is_none() {
        return Some(m.disp as u64);
    }
    None
}

pub fn lift(pe: &LoadedPe) -> IrModule {
    let mut segments = Vec::with_capacity(pe.sections.len());
    for s in &pe.sections {
        segments.push(IrSegment {
            name: s.name.clone(),
            va: s.va,
            virtual_size: s.virtual_size,
            raw_size: s.raw_size,
            writable: s.writable,
            executable: s.executable,
            sha256: s.sha256.clone(),
        });
    }

    let mut imports = Vec::new();
    let mut unsupported_imports = Vec::new();
    for (&iat_va, (dll, func)) in &pe.iat_map {
        if let Some(spec) = lookup_bridge(dll, func) {
            imports.push(IrImport {
                iat_va,
                dll: dll.clone(),
                function: func.clone(),
                linux_bridge: Some(spec.symbol.to_string()),
                stdcall_slots_x86: spec.stdcall_slots_x86,
                supported: true,
                reason: None,
            });
        } else {
            let reason = format!("no native Linux POSIX bridge implemented for {dll}!{func}");
            imports.push(IrImport {
                iat_va,
                dll: dll.clone(),
                function: func.clone(),
                linux_bridge: None,
                stdcall_slots_x86: 0,
                supported: false,
                reason: Some(reason.clone()),
            });
            unsupported_imports.push(UnsupportedImport {
                iat_va,
                dll: dll.clone(),
                function: func.clone(),
                reason,
            });
        }
    }

    let mut unsupported_instructions = Vec::new();
    let mut unresolved_indirects = BTreeSet::new();
    let mut func_queue = VecDeque::new();
    let mut func_seen = BTreeSet::new();
    let mut func_names = BTreeMap::new();
    let mut inst_cache: BTreeMap<u64, Inst> = BTreeMap::new();
    let mut bad_va: BTreeSet<u64> = BTreeSet::new();

    if pe.va_in_code(pe.entry_va) {
        func_seen.insert(pe.entry_va);
        func_names.insert(pe.entry_va, "entry".to_string());
        func_queue.push_back(pe.entry_va);
    }

    let mut functions = Vec::new();
    while let Some(fn_va) = func_queue.pop_front() {
        let mut block_queue = VecDeque::new();
        let mut block_starts = BTreeSet::new();
        block_starts.insert(fn_va);
        block_queue.push_back(fn_va);
        let mut raw_blocks: BTreeMap<u64, Vec<IrOp>> = BTreeMap::new();

        while let Some(bb_va) = block_queue.pop_front() {
            if raw_blocks.contains_key(&bb_va) {
                continue;
            }
            let mut pc = bb_va;
            let mut ops = Vec::new();
            let mut steps = 0usize;
            while steps < 4096 {
                steps += 1;
                if pc != bb_va && block_starts.contains(&pc) {
                    ops.push(IrOp {
                        va: pc,
                        kind: IrOpKind::JumpDirect { target: pc },
                    });
                    break;
                }
                if bad_va.contains(&pc) {
                    ops.push(IrOp {
                        va: pc,
                        kind: IrOpKind::Trap {
                            reason: "previously decoded unsupported instruction".into(),
                        },
                    });
                    break;
                }
                let inst = if let Some(cached) = inst_cache.get(&pc) {
                    cached.clone()
                } else {
                    let Some(slice) = pe.code_slice(pc, 15) else {
                        ops.push(IrOp {
                            va: pc,
                            kind: IrOpKind::Trap {
                                reason: format!("address 0x{pc:x} outside executable code section"),
                            },
                        });
                        break;
                    };
                    match decode::decode_one(pc, &slice, pe.is_64) {
                        Ok(i) => {
                            inst_cache.insert(pc, i.clone());
                            i
                        }
                        Err(err) => {
                            bad_va.insert(pc);
                            unsupported_instructions.push(UnsupportedInstruction {
                                va: err.va,
                                hex_bytes: err.hex_bytes(),
                                hint: err.hint,
                                reason: err.reason.clone(),
                            });
                            ops.push(IrOp {
                                va: pc,
                                kind: IrOpKind::Trap {
                                    reason: format!("unsupported instruction at 0x{pc:x}: {}", err.reason),
                                },
                            });
                            break;
                        }
                    }
                };
                let next_va = pc.wrapping_add(u64::from(inst.len));
                match &inst.mnemonic {
                    Mnemonic::Ret => {
                        let imm_pop = match inst.ops.first() {
                            Some(Operand::Imm(v, _)) => (*v).max(0) as u16,
                            _ => 0,
                        };
                        ops.push(IrOp {
                            va: pc,
                            kind: IrOpKind::Return { imm_pop },
                        });
                        break;
                    }
                    Mnemonic::Int3 | Mnemonic::Ud2 => {
                        ops.push(IrOp {
                            va: pc,
                            kind: IrOpKind::Trap {
                                reason: format!("{} trap at 0x{pc:x}", inst.mnemonic),
                            },
                        });
                        break;
                    }
                    Mnemonic::Jmp => {
                        if let Some(Operand::Imm(t, _)) = inst.ops.first() {
                            let target = *t as u64;
                            ops.push(IrOp {
                                va: pc,
                                kind: IrOpKind::JumpDirect { target },
                            });
                            if pe.va_in_code(target) && block_starts.insert(target) {
                                block_queue.push_back(target);
                            }
                        } else if let Some(op) = inst.ops.first() {
                            if let Some(iat_va) = direct_mem_target(op, pe.is_64)
                                && let Some((dll, func)) = pe.iat_map.get(&iat_va)
                            {
                                if let Some(spec) = lookup_bridge(dll, func) {
                                    ops.push(IrOp {
                                        va: pc,
                                        kind: IrOpKind::JumpImport {
                                            iat_va,
                                            dll: dll.clone(),
                                            function: func.clone(),
                                            bridge: spec.symbol.to_string(),
                                            stdcall_slots_x86: spec.stdcall_slots_x86,
                                        },
                                    });
                                } else {
                                    ops.push(IrOp {
                                        va: pc,
                                        kind: IrOpKind::Trap {
                                            reason: format!("unsupported import {dll}!{func}"),
                                        },
                                    });
                                }
                            } else {
                                unresolved_indirects.insert(pc);
                                ops.push(IrOp {
                                    va: pc,
                                    kind: IrOpKind::JumpIndirect { op: *op },
                                });
                            }
                        }
                        break;
                    }
                    Mnemonic::Jcc(cond) => {
                        if let Some(Operand::Imm(t, _)) = inst.ops.first() {
                            let target = *t as u64;
                            ops.push(IrOp {
                                va: pc,
                                kind: IrOpKind::BranchCond {
                                    cond: *cond,
                                    target,
                                    fallthrough: next_va,
                                },
                            });
                            if pe.va_in_code(target) && block_starts.insert(target) {
                                block_queue.push_back(target);
                            }
                            if pe.va_in_code(next_va) && block_starts.insert(next_va) {
                                block_queue.push_back(next_va);
                            }
                        }
                        break;
                    }
                    Mnemonic::Call => {
                        if let Some(Operand::Imm(t, _)) = inst.ops.first() {
                            let target = *t as u64;
                            ops.push(IrOp {
                                va: pc,
                                kind: IrOpKind::CallDirect { target, next_va },
                            });
                            if pe.va_in_code(target) && func_seen.insert(target) {
                                func_names.insert(target, format!("sub_{target:x}"));
                                func_queue.push_back(target);
                            }
                        } else if let Some(op) = inst.ops.first() {
                            if let Some(iat_va) = direct_mem_target(op, pe.is_64)
                                && let Some((dll, func)) = pe.iat_map.get(&iat_va)
                            {
                                if let Some(spec) = lookup_bridge(dll, func) {
                                    ops.push(IrOp {
                                        va: pc,
                                        kind: IrOpKind::CallImport {
                                            iat_va,
                                            dll: dll.clone(),
                                            function: func.clone(),
                                            bridge: spec.symbol.to_string(),
                                            stdcall_slots_x86: spec.stdcall_slots_x86,
                                            next_va,
                                        },
                                    });
                                } else {
                                    ops.push(IrOp {
                                        va: pc,
                                        kind: IrOpKind::Trap {
                                            reason: format!("unsupported import {dll}!{func}"),
                                        },
                                    });
                                    break;
                                }
                            } else {
                                unresolved_indirects.insert(pc);
                                ops.push(IrOp {
                                    va: pc,
                                    kind: IrOpKind::CallIndirect { op: *op, next_va },
                                });
                            }
                        }
                        pc = next_va;
                    }
                    Mnemonic::Nop => {
                        pc = next_va;
                    }
                    _ => {
                        ops.push(IrOp {
                            va: pc,
                            kind: IrOpKind::Inst(inst),
                        });
                        pc = next_va;
                    }
                }
            }
            raw_blocks.insert(bb_va, ops);
        }

        let mut split_blocks: BTreeMap<u64, Vec<IrOp>> = BTreeMap::new();
        for (start, ops) in raw_blocks {
            let mut cur_va = start;
            let mut cur_ops = Vec::new();
            for op in ops {
                if !cur_ops.is_empty() && block_starts.contains(&op.va) {
                    cur_ops.push(IrOp {
                        va: op.va,
                        kind: IrOpKind::JumpDirect { target: op.va },
                    });
                    split_blocks.insert(cur_va, cur_ops);
                    cur_va = op.va;
                    cur_ops = Vec::new();
                }
                cur_ops.push(op);
            }
            split_blocks.insert(cur_va, cur_ops);
        }

        let blocks = split_blocks
            .into_iter()
            .map(|(va, ops)| IrBlock { va, ops })
            .collect();
        let name = func_names
            .get(&fn_va)
            .cloned()
            .unwrap_or_else(|| format!("sub_{fn_va:x}"));
        functions.push(IrFunction {
            va: fn_va,
            name,
            blocks,
        });
    }

    functions.sort_by_key(|f| f.va);
    let _ = Size::B8;
    IrModule {
        schema_version: 1,
        source_path: pe.source_path.clone(),
        source_sha256: pe.source_sha256.clone(),
        arch: pe.arch.clone(),
        is_64: pe.is_64,
        calling_convention: if pe.is_64 {
            "win64".to_string()
        } else {
            "win32-stdcall-cdecl".to_string()
        },
        image_base: pe.image_base,
        entry_va: pe.entry_va,
        segments,
        imports,
        functions,
        unsupported_instructions,
        unsupported_imports,
        unresolved_indirects: unresolved_indirects.into_iter().collect(),
        runtime_dependencies: vec!["libc".to_string()],
    }
}

pub fn format_ir_text(m: &IrModule) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "module {} arch={} abi={} base=0x{:x} entry=0x{:x}",
        m.source_sha256, m.arch, m.calling_convention, m.image_base, m.entry_va
    );
    for s in &m.segments {
        let _ = writeln!(
            out,
            "segment {} va=0x{:x} vsize=0x{:x} raw=0x{:x} r=true w={} x={}",
            s.name, s.va, s.virtual_size, s.raw_size, s.writable, s.executable
        );
    }
    for imp in &m.imports {
        let status = if imp.supported {
            imp.linux_bridge.as_deref().unwrap_or("ok")
        } else {
            "UNSUPPORTED"
        };
        let _ = writeln!(
            out,
            "import 0x{:x} {}!{} -> {}",
            imp.iat_va, imp.dll, imp.function, status
        );
    }
    for f in &m.functions {
        let _ = writeln!(out, "fn {} @0x{:x}:", f.name, f.va);
        for bb in &f.blocks {
            let _ = writeln!(out, "  bb_0x{:x}:", bb.va);
            for op in &bb.ops {
                match &op.kind {
                    IrOpKind::Inst(inst) => {
                        let _ = writeln!(out, "    0x{:x}: {}", op.va, inst.mnemonic);
                    }
                    IrOpKind::CallDirect { target, .. } => {
                        let _ = writeln!(out, "    0x{:x}: call_direct 0x{target:x}", op.va);
                    }
                    IrOpKind::CallImport {
                        dll,
                        function,
                        bridge,
                        ..
                    } => {
                        let _ = writeln!(
                            out,
                            "    0x{:x}: call_import {dll}!{function} via {bridge}",
                            op.va
                        );
                    }
                    IrOpKind::CallIndirect { .. } => {
                        let _ = writeln!(out, "    0x{:x}: call_indirect", op.va);
                    }
                    IrOpKind::JumpDirect { target } => {
                        let _ = writeln!(out, "    0x{:x}: jmp 0x{target:x}", op.va);
                    }
                    IrOpKind::JumpImport {
                        dll,
                        function,
                        bridge,
                        ..
                    } => {
                        let _ = writeln!(
                            out,
                            "    0x{:x}: jmp_import {dll}!{function} via {bridge}",
                            op.va
                        );
                    }
                    IrOpKind::JumpIndirect { .. } => {
                        let _ = writeln!(out, "    0x{:x}: jmp_indirect", op.va);
                    }
                    IrOpKind::BranchCond {
                        cond,
                        target,
                        fallthrough,
                    } => {
                        let _ = writeln!(
                            out,
                            "    0x{:x}: br_{} 0x{target:x} else 0x{fallthrough:x}",
                            op.va,
                            cond.mnemonic()
                        );
                    }
                    IrOpKind::Return { imm_pop } => {
                        let _ = writeln!(out, "    0x{:x}: ret {imm_pop}", op.va);
                    }
                    IrOpKind::Trap { reason } => {
                        let _ = writeln!(out, "    0x{:x}: trap {reason}", op.va);
                    }
                }
            }
        }
    }
    for u in &m.unsupported_instructions {
        let _ = writeln!(
            out,
            "unsupported_inst 0x{:x} [{}] {}: {}",
            u.va, u.hex_bytes, u.hint, u.reason
        );
    }
    for u in &m.unsupported_imports {
        let _ = writeln!(
            out,
            "unsupported_import 0x{:x} {}!{}: {}",
            u.iat_va, u.dll, u.function, u.reason
        );
    }
    out
}
