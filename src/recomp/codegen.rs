use super::{
    decode::{Cond, Inst, Mnemonic, Operand, RegOp, RepKind, Size},
    ir::{IrModule, IrOpKind},
    pe::LoadedPe,
};
use std::fmt::Write as _;

fn reg_read_expr(r: RegOp) -> String {
    if r.high_byte {
        return format!("((c->r[{}] >> 8) & 0xFFULL)", r.idx);
    }
    match r.size {
        Size::B8 => format!("(c->r[{}] & 0xFFULL)", r.idx),
        Size::B16 => format!("(c->r[{}] & 0xFFFFULL)", r.idx),
        Size::B32 => format!("(c->r[{}] & 0xFFFFFFFFULL)", r.idx),
        Size::B64 => format!("c->r[{}]", r.idx),
    }
}

fn reg_write_stmt(r: RegOp, val: &str, is_64: bool) -> String {
    if r.high_byte {
        return format!(
            "c->r[{}] = (c->r[{}] & ~0xFF00ULL) | ((({val}) & 0xFFULL) << 8);",
            r.idx, r.idx
        );
    }
    match r.size {
        Size::B8 => format!(
            "c->r[{}] = (c->r[{}] & ~0xFFULL) | (({val}) & 0xFFULL);",
            r.idx, r.idx
        ),
        Size::B16 => format!(
            "c->r[{}] = (c->r[{}] & ~0xFFFFULL) | (({val}) & 0xFFFFULL);",
            r.idx, r.idx
        ),
        Size::B32 => {
            let _ = is_64;
            format!("c->r[{}] = ({val}) & 0xFFFFFFFFULL;", r.idx)
        }
        Size::B64 => format!("c->r[{}] = ({val});", r.idx),
    }
}

fn mem_addr_expr(m: &super::decode::MemOp, is_64: bool) -> String {
    if m.rip_relative
        && let Some(t) = m.rip_target
    {
        return format!("0x{t:x}ULL");
    }
    let mut parts = Vec::new();
    if let Some(b) = m.base {
        parts.push(if is_64 {
            format!("c->r[{b}]")
        } else {
            format!("(c->r[{b}] & 0xFFFFFFFFULL)")
        });
    }
    if let Some(i) = m.index {
        let ix = if is_64 {
            format!("c->r[{i}]")
        } else {
            format!("(c->r[{i}] & 0xFFFFFFFFULL)")
        };
        if m.scale > 1 {
            parts.push(format!("({ix} * {}ULL)", m.scale));
        } else {
            parts.push(ix);
        }
    }
    if m.disp != 0 || parts.is_empty() {
        parts.push(format!("(uint64_t)({}LL)", m.disp));
    }
    let sum = parts.join(" + ");
    if is_64 {
        format!("({sum})")
    } else {
        format!("(({sum}) & 0xFFFFFFFFULL)")
    }
}

fn op_size(op: &Operand) -> Size {
    match op {
        Operand::Reg(r) => r.size,
        Operand::Mem(m) => m.size,
        Operand::Imm(_, s) => *s,
    }
}

fn read_op_expr(op: &Operand, is_64: bool) -> String {
    match op {
        Operand::Reg(r) => reg_read_expr(*r),
        Operand::Mem(m) => {
            let addr = mem_addr_expr(m, is_64);
            format!("la_mem_r{}(c, {addr})", m.size.bits())
        }
        Operand::Imm(v, s) => {
            let u = (*v as u64) & s.mask();
            format!("0x{u:x}ULL")
        }
    }
}

fn write_op_stmt(op: &Operand, val: &str, is_64: bool) -> String {
    match op {
        Operand::Reg(r) => reg_write_stmt(*r, val, is_64),
        Operand::Mem(m) => {
            let addr = mem_addr_expr(m, is_64);
            format!("la_mem_w{}(c, {addr}, ({val}));", m.size.bits())
        }
        Operand::Imm(_, _) => String::new(),
    }
}

fn sign_ext_expr(expr: &str, src: Size) -> String {
    match src {
        Size::B8 => format!("(uint64_t)(int64_t)(int8_t)(({expr}) & 0xFFULL)"),
        Size::B16 => format!("(uint64_t)(int64_t)(int16_t)(({expr}) & 0xFFFFULL)"),
        Size::B32 => format!("(uint64_t)(int64_t)(int32_t)(({expr}) & 0xFFFFFFFFULL)"),
        Size::B64 => format!("({expr})"),
    }
}

fn cond_expr(cond: Cond) -> &'static str {
    match cond {
        Cond::O => "(c->of)",
        Cond::No => "(!c->of)",
        Cond::B => "(c->cf)",
        Cond::Ae => "(!c->cf)",
        Cond::E => "(c->zf)",
        Cond::Ne => "(!c->zf)",
        Cond::Be => "(c->cf || c->zf)",
        Cond::A => "(!c->cf && !c->zf)",
        Cond::S => "(c->sf)",
        Cond::Ns => "(!c->sf)",
        Cond::P => "(c->pf)",
        Cond::Np => "(!c->pf)",
        Cond::L => "(c->sf != c->of)",
        Cond::Ge => "(c->sf == c->of)",
        Cond::Le => "(c->zf || (c->sf != c->of))",
        Cond::G => "(!c->zf && (c->sf == c->of))",
    }
}

fn ptr_size(is_64: bool) -> Size {
    if is_64 { Size::B64 } else { Size::B32 }
}

fn emit_push(out: &mut String, val: &str, sz: Size, is_64: bool) {
    let bytes = sz.bytes();
    let sp = if is_64 {
        format!("c->r[4] -= {bytes}ULL;")
    } else {
        format!("c->r[4] = (c->r[4] - {bytes}ULL) & 0xFFFFFFFFULL;")
    };
    let _ = writeln!(out, "  {{ uint64_t pv = ({val}); {sp} la_mem_w{}(c, c->r[4], pv); }}", sz.bits());
}

fn emit_pop(out: &mut String, dst: &Operand, sz: Size, is_64: bool) {
    let bytes = sz.bytes();
    let _ = writeln!(out, "  {{ uint64_t pv = la_mem_r{}(c, c->r[4]);", sz.bits());
    if is_64 {
        let _ = writeln!(out, "    c->r[4] += {bytes}ULL;");
    } else {
        let _ = writeln!(out, "    c->r[4] = (c->r[4] + {bytes}ULL) & 0xFFFFFFFFULL;");
    }
    let _ = writeln!(out, "    {} }}", write_op_stmt(dst, "pv", is_64));
}

fn emit_inst(out: &mut String, inst: &Inst, is_64: bool) {
    let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL;", inst.va);
    match &inst.mnemonic {
        Mnemonic::Nop => {}
        Mnemonic::Cld => { let _ = writeln!(out, "  c->df = 0;"); }
        Mnemonic::Std => { let _ = writeln!(out, "  c->df = 1;"); }
        Mnemonic::Int3 | Mnemonic::Ud2 => {
            let _ = writeln!(out, "  la_trap(c, \"trap instruction\");");
        }
        Mnemonic::Mov => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            let sz = op_size(dst);
            let s_expr = match src {
                Operand::Imm(v, _) if sz == Size::B64 => format!("0x{:x}ULL", *v as u64),
                Operand::Imm(v, _) => format!("0x{:x}ULL", (*v as u64) & sz.mask()),
                _ => read_op_expr(src, is_64),
            };
            let _ = writeln!(out, "  {{ uint64_t v = {s_expr}; {} }}", write_op_stmt(dst, "v", is_64));
        }
        Mnemonic::Movzx => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            let s_expr = read_op_expr(src, is_64);
            let _ = writeln!(out, "  {{ uint64_t v = {s_expr}; {} }}", write_op_stmt(dst, "v", is_64));
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            let s_sz = op_size(src);
            let s_expr = sign_ext_expr(&read_op_expr(src, is_64), s_sz);
            let _ = writeln!(out, "  {{ uint64_t v = {s_expr}; {} }}", write_op_stmt(dst, "v", is_64));
        }
        Mnemonic::Lea => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            if let Operand::Mem(m) = src {
                let addr = mem_addr_expr(m, is_64);
                let _ = writeln!(out, "  {{ uint64_t v = {addr}; {} }}", write_op_stmt(dst, "v", is_64));
            }
        }
        Mnemonic::Push => {
            let op = &inst.ops[0];
            let sz = ptr_size(is_64);
            let val = match op {
                Operand::Imm(v, s) if *s == Size::B8 => format!("(uint64_t)(int64_t)(int8_t)0x{:x}U", (*v as u8)),
                Operand::Imm(v, _) => format!("0x{:x}ULL", (*v as u64) & sz.mask()),
                _ => read_op_expr(op, is_64),
            };
            let actual_sz = match op {
                Operand::Reg(r) if r.size == Size::B16 => Size::B16,
                Operand::Mem(m) if m.size == Size::B16 => Size::B16,
                _ => sz,
            };
            emit_push(out, &val, actual_sz, is_64);
        }
        Mnemonic::Pop => {
            let dst = &inst.ops[0];
            let sz = match dst {
                Operand::Reg(r) => r.size,
                Operand::Mem(m) => m.size,
                _ => ptr_size(is_64),
            };
            emit_pop(out, dst, sz, is_64);
        }
        Mnemonic::Xchg => {
            let (a, b) = (&inst.ops[0], &inst.ops[1]);
            let ea = read_op_expr(a, is_64);
            let eb = read_op_expr(b, is_64);
            let _ = writeln!(
                out,
                "  {{ uint64_t ta = {ea}; uint64_t tb = {eb}; {} {} }}",
                write_op_stmt(a, "tb", is_64),
                write_op_stmt(b, "ta", is_64)
            );
        }
        Mnemonic::Cbw => {
            let sz_bytes = match inst.ops.first() {
                Some(Operand::Imm(v, _)) => *v,
                _ => 4,
            };
            match sz_bytes {
                2 => { let _ = writeln!(out, "  c->r[0] = (c->r[0] & ~0xFFFFULL) | ((uint64_t)(int64_t)(int8_t)(c->r[0] & 0xFFULL) & 0xFFFFULL);"); }
                4 => { let _ = writeln!(out, "  c->r[0] = (uint64_t)(int64_t)(int16_t)(c->r[0] & 0xFFFFULL) & 0xFFFFFFFFULL;"); }
                _ => { let _ = writeln!(out, "  c->r[0] = (uint64_t)(int64_t)(int32_t)(c->r[0] & 0xFFFFFFFFULL);"); }
            }
        }
        Mnemonic::Cwd => {
            let sz_bytes = match inst.ops.first() {
                Some(Operand::Imm(v, _)) => *v,
                _ => 4,
            };
            match sz_bytes {
                2 => { let _ = writeln!(out, "  c->r[2] = (c->r[2] & ~0xFFFFULL) | (((c->r[0] & 0x8000ULL) ? 0xFFFFULL : 0ULL));"); }
                4 => { let _ = writeln!(out, "  c->r[2] = (c->r[0] & 0x80000000ULL) ? 0xFFFFFFFFULL : 0ULL;"); }
                _ => { let _ = writeln!(out, "  c->r[2] = (c->r[0] & 0x8000000000000000ULL) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;"); }
            }
        }
        Mnemonic::Cmov(cond) => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            let _ = writeln!(
                out,
                "  if {} {{ uint64_t v = {}; {} }}",
                cond_expr(*cond),
                read_op_expr(src, is_64),
                write_op_stmt(dst, "v", is_64)
            );
        }
        Mnemonic::Set(cond) => {
            let dst = &inst.ops[0];
            let _ = writeln!(
                out,
                "  {{ uint64_t v = {} ? 1ULL : 0ULL; {} }}",
                cond_expr(*cond),
                write_op_stmt(dst, "v", is_64)
            );
        }
        Mnemonic::Add | Mnemonic::Or | Mnemonic::Adc | Mnemonic::Sbb | Mnemonic::And | Mnemonic::Sub | Mnemonic::Xor | Mnemonic::Cmp | Mnemonic::Test => {
            let (dst, src) = (&inst.ops[0], &inst.ops[1]);
            let sz = op_size(dst);
            let bits = sz.bits();
            let a = read_op_expr(dst, is_64);
            let b = read_op_expr(src, is_64);
            match inst.mnemonic {
                Mnemonic::Add => { let _ = writeln!(out, "  {{ uint64_t r = la_add(c, {a}, {b}, 0, {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Adc => { let _ = writeln!(out, "  {{ uint64_t r = la_add(c, {a}, {b}, c->cf, {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Sub => { let _ = writeln!(out, "  {{ uint64_t r = la_sub(c, {a}, {b}, 0, {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Sbb => { let _ = writeln!(out, "  {{ uint64_t r = la_sub(c, {a}, {b}, c->cf, {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Cmp => { let _ = writeln!(out, "  (void)la_sub(c, {a}, {b}, 0, {bits});"); }
                Mnemonic::Or => { let _ = writeln!(out, "  {{ uint64_t r = la_logic(c, ({a}) | ({b}), {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::And => { let _ = writeln!(out, "  {{ uint64_t r = la_logic(c, ({a}) & ({b}), {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Xor => { let _ = writeln!(out, "  {{ uint64_t r = la_logic(c, ({a}) ^ ({b}), {bits}); {} }}", write_op_stmt(dst, "r", is_64)); }
                Mnemonic::Test => { let _ = writeln!(out, "  (void)la_logic(c, ({a}) & ({b}), {bits});"); }
                _ => {}
            }
        }
        Mnemonic::Inc => {
            let dst = &inst.ops[0];
            let bits = op_size(dst).bits();
            let a = read_op_expr(dst, is_64);
            let _ = writeln!(out, "  {{ int ocf = c->cf; uint64_t r = la_add(c, {a}, 1ULL, 0, {bits}); c->cf = ocf; {} }}", write_op_stmt(dst, "r", is_64));
        }
        Mnemonic::Dec => {
            let dst = &inst.ops[0];
            let bits = op_size(dst).bits();
            let a = read_op_expr(dst, is_64);
            let _ = writeln!(out, "  {{ int ocf = c->cf; uint64_t r = la_sub(c, {a}, 1ULL, 0, {bits}); c->cf = ocf; {} }}", write_op_stmt(dst, "r", is_64));
        }
        Mnemonic::Neg => {
            let dst = &inst.ops[0];
            let bits = op_size(dst).bits();
            let a = read_op_expr(dst, is_64);
            let _ = writeln!(out, "  {{ uint64_t av = {a}; uint64_t r = la_sub(c, 0ULL, av, 0, {bits}); c->cf = (av != 0); {} }}", write_op_stmt(dst, "r", is_64));
        }
        Mnemonic::Not => {
            let dst = &inst.ops[0];
            let mask = op_size(dst).mask();
            let a = read_op_expr(dst, is_64);
            let _ = writeln!(out, "  {{ uint64_t r = (~({a})) & 0x{mask:x}ULL; {} }}", write_op_stmt(dst, "r", is_64));
        }
        Mnemonic::Mul => {
            let src = &inst.ops[0];
            let bits = op_size(src).bits();
            let v = read_op_expr(src, is_64);
            let _ = writeln!(out, "  la_mul(c, {v}, {bits});");
        }
        Mnemonic::Imul => {
            match inst.ops.len() {
                1 => {
                    let bits = op_size(&inst.ops[0]).bits();
                    let v = read_op_expr(&inst.ops[0], is_64);
                    let _ = writeln!(out, "  la_imul1(c, {v}, {bits});");
                }
                2 => {
                    let (dst, src) = (&inst.ops[0], &inst.ops[1]);
                    let bits = op_size(dst).bits();
                    let _ = writeln!(
                        out,
                        "  {{ uint64_t r = la_imul2(c, {}, {}, {bits}); {} }}",
                        read_op_expr(dst, is_64),
                        read_op_expr(src, is_64),
                        write_op_stmt(dst, "r", is_64)
                    );
                }
                _ => {
                    let (dst, src, imm) = (&inst.ops[0], &inst.ops[1], &inst.ops[2]);
                    let bits = op_size(dst).bits();
                    let _ = writeln!(
                        out,
                        "  {{ uint64_t r = la_imul2(c, {}, {}, {bits}); {} }}",
                        read_op_expr(src, is_64),
                        read_op_expr(imm, is_64),
                        write_op_stmt(dst, "r", is_64)
                    );
                }
            }
        }
        Mnemonic::Div => {
            let src = &inst.ops[0];
            let bits = op_size(src).bits();
            let v = read_op_expr(src, is_64);
            let _ = writeln!(out, "  la_div(c, {v}, {bits});");
        }
        Mnemonic::Idiv => {
            let src = &inst.ops[0];
            let bits = op_size(src).bits();
            let v = read_op_expr(src, is_64);
            let _ = writeln!(out, "  la_idiv(c, {v}, {bits});");
        }
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
            let (dst, cnt) = (&inst.ops[0], &inst.ops[1]);
            let bits = op_size(dst).bits();
            let helper = match inst.mnemonic {
                Mnemonic::Shl => "la_shl",
                Mnemonic::Shr => "la_shr",
                Mnemonic::Sar => "la_sar",
                Mnemonic::Rol => "la_rol",
                _ => "la_ror",
            };
            let _ = writeln!(
                out,
                "  {{ uint64_t r = {helper}(c, {}, {}, {bits}); {} }}",
                read_op_expr(dst, is_64),
                read_op_expr(cnt, is_64),
                write_op_stmt(dst, "r", is_64)
            );
        }
        Mnemonic::Movs(sz, rep) => {
            let rep_code = match rep { RepKind::None => 0, _ => 1 };
            let _ = writeln!(out, "  la_movs(c, {}, {rep_code});", sz.bits());
        }
        Mnemonic::Stos(sz, rep) => {
            let rep_code = match rep { RepKind::None => 0, _ => 1 };
            let _ = writeln!(out, "  la_stos(c, {}, {rep_code});", sz.bits());
        }
        Mnemonic::Scas(sz, rep) => {
            let rep_code = match rep { RepKind::None => 0, RepKind::Rep => 1, RepKind::RepNe => 2 };
            let _ = writeln!(out, "  la_scas(c, {}, {rep_code});", sz.bits());
        }
        Mnemonic::Cmps(sz, rep) => {
            let rep_code = match rep { RepKind::None => 0, RepKind::Rep => 1, RepKind::RepNe => 2 };
            let _ = writeln!(out, "  la_cmps(c, {}, {rep_code});", sz.bits());
        }
        Mnemonic::Leave => {
            let ps = ptr_size(is_64);
            let sp = if is_64 { "c->r[4] = c->r[5];" } else { "c->r[4] = c->r[5] & 0xFFFFFFFFULL;" };
            let _ = writeln!(out, "  {sp}");
            let bp = Operand::Reg(RegOp { idx: 5, size: ps, high_byte: false });
            emit_pop(out, &bp, ps, is_64);
        }
        Mnemonic::Jmp | Mnemonic::Jcc(_) | Mnemonic::Call | Mnemonic::Ret => {}
    }
}

fn emit_bridge_runtime(out: &mut String, is_64: bool) {
    let ptr_bits = if is_64 { 64 } else { 32 };
    let _ = write!(
        out,
        r#"#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LA_PTR_BITS {ptr_bits}
#define LA_STACK_BASE 0x70000000ULL
#define LA_STACK_SIZE 0x00100000ULL
#define LA_HEAP_BASE  0x80000000ULL
#define LA_HEAP_SIZE  0x00800000ULL
#define LA_CMD_BASE   0x60000000ULL
#define LA_CMD_SIZE   0x00010000ULL
#define LA_MAX_REG    64
#define LA_MAX_FD     128
#define LA_MAX_HANDLES 256

typedef struct {{
  uint64_t va;
  uint64_t size;
  uint8_t *host;
  int writable;
}} Region;

typedef struct {{
  int active;
  char path[512];
}} RegKey;

typedef struct {{
  int active;
  int fd;
  int is_std;
}} FileHandle;

typedef struct {{
  uint64_t r[16];
  int cf, zf, sf, of, pf, df;
  uint64_t diag_va;
  uint32_t last_error;
  uint64_t heap_cursor;
  Region regions[64];
  size_t num_regions;
  RegKey reg_keys[LA_MAX_REG];
  FileHandle handles[LA_MAX_HANDLES];
}} Cpu;

static void la_trap(Cpu *c, const char *msg) {{
  fprintf(stderr, "recomp trap at PE VA 0x%llx: %s\n", (unsigned long long)c->diag_va, msg);
  exit(125);
}}

static void la_add_region(Cpu *c, uint64_t va, uint64_t size, uint8_t *host, int writable) {{
  if (c->num_regions >= 64) la_trap(c, "region table overflow");
  c->regions[c->num_regions].va = va;
  c->regions[c->num_regions].size = size;
  c->regions[c->num_regions].host = host;
  c->regions[c->num_regions].writable = writable;
  c->num_regions++;
}}

static uint8_t *la_mem_ptr(Cpu *c, uint64_t va, uint64_t len, int write) {{
  if (LA_PTR_BITS == 32) va &= 0xFFFFFFFFULL;
  for (size_t i = 0; i < c->num_regions; i++) {{
    Region *rg = &c->regions[i];
    if (va >= rg->va && va - rg->va <= rg->size && len <= rg->size - (va - rg->va)) {{
      if (write && !rg->writable) {{
        fprintf(stderr, "recomp trap at PE VA 0x%llx: write to read-only address 0x%llx\n",
                (unsigned long long)c->diag_va, (unsigned long long)va);
        exit(125);
      }}
      return rg->host + (va - rg->va);
    }}
  }}
  fprintf(stderr, "recomp trap at PE VA 0x%llx: unmapped memory access at 0x%llx (%llu bytes)\n",
          (unsigned long long)c->diag_va, (unsigned long long)va, (unsigned long long)len);
  exit(125);
}}

static uint64_t la_mem_r8(Cpu *c, uint64_t va) {{ return *la_mem_ptr(c, va, 1, 0); }}
static uint64_t la_mem_r16(Cpu *c, uint64_t va) {{
  uint16_t v; memcpy(&v, la_mem_ptr(c, va, 2, 0), 2); return v;
}}
static uint64_t la_mem_r32(Cpu *c, uint64_t va) {{
  uint32_t v; memcpy(&v, la_mem_ptr(c, va, 4, 0), 4); return v;
}}
static uint64_t la_mem_r64(Cpu *c, uint64_t va) {{
  uint64_t v; memcpy(&v, la_mem_ptr(c, va, 8, 0), 8); return v;
}}
static void la_mem_w8(Cpu *c, uint64_t va, uint64_t v) {{ *la_mem_ptr(c, va, 1, 1) = (uint8_t)v; }}
static void la_mem_w16(Cpu *c, uint64_t va, uint64_t v) {{
  uint16_t t = (uint16_t)v; memcpy(la_mem_ptr(c, va, 2, 1), &t, 2);
}}
static void la_mem_w32(Cpu *c, uint64_t va, uint64_t v) {{
  uint32_t t = (uint32_t)v; memcpy(la_mem_ptr(c, va, 4, 1), &t, 4);
}}
static void la_mem_w64(Cpu *c, uint64_t va, uint64_t v) {{
  memcpy(la_mem_ptr(c, va, 8, 1), &v, 8);
}}

static uint64_t la_mask(unsigned bits) {{
  return bits == 64 ? ~0ULL : ((1ULL << bits) - 1ULL);
}}

static int la_parity(uint8_t b) {{
  b ^= b >> 4; b ^= b >> 2; b ^= b >> 1; return !(b & 1);
}}

static void la_set_zsp(Cpu *c, uint64_t res, unsigned bits) {{
  uint64_t m = la_mask(bits);
  uint64_t s = 1ULL << (bits - 1);
  res &= m;
  c->zf = (res == 0);
  c->sf = ((res & s) != 0);
  c->pf = la_parity((uint8_t)res);
}}

static uint64_t la_add(Cpu *c, uint64_t a, uint64_t b, int cin, unsigned bits) {{
  uint64_t m = la_mask(bits);
  uint64_t s = 1ULL << (bits - 1);
  a &= m; b &= m;
  __uint128_t full = (__uint128_t)a + (__uint128_t)b + (unsigned)cin;
  uint64_t r = (uint64_t)full & m;
  c->cf = (full > m);
  c->of = (((~(a ^ b)) & (a ^ r) & s) != 0);
  la_set_zsp(c, r, bits);
  return r;
}}

static uint64_t la_sub(Cpu *c, uint64_t a, uint64_t b, int bin, unsigned bits) {{
  uint64_t m = la_mask(bits);
  uint64_t s = 1ULL << (bits - 1);
  a &= m; b &= m;
  __uint128_t rhs = (__uint128_t)b + (unsigned)bin;
  uint64_t r = (uint64_t)((__uint128_t)a - rhs) & m;
  c->cf = ((__uint128_t)a < rhs);
  c->of = ((((a ^ b)) & (a ^ r) & s) != 0);
  la_set_zsp(c, r, bits);
  return r;
}}

static uint64_t la_logic(Cpu *c, uint64_t r, unsigned bits) {{
  c->cf = 0; c->of = 0;
  la_set_zsp(c, r, bits);
  return r & la_mask(bits);
}}

static uint64_t la_shl(Cpu *c, uint64_t a, uint64_t cnt, unsigned bits) {{
  uint64_t m = la_mask(bits);
  unsigned sh = (unsigned)(cnt & (bits == 64 ? 63U : 31U));
  a &= m;
  if (sh == 0) return a;
  uint64_t r = (a << sh) & m;
  c->cf = (int)((a >> (bits - sh)) & 1ULL);
  if (sh == 1) c->of = ((int)((r >> (bits - 1)) & 1ULL) ^ c->cf);
  la_set_zsp(c, r, bits);
  return r;
}}

static uint64_t la_shr(Cpu *c, uint64_t a, uint64_t cnt, unsigned bits) {{
  uint64_t m = la_mask(bits);
  unsigned sh = (unsigned)(cnt & (bits == 64 ? 63U : 31U));
  a &= m;
  if (sh == 0) return a;
  uint64_t r = (a >> sh) & m;
  c->cf = (int)((a >> (sh - 1)) & 1ULL);
  if (sh == 1) c->of = (int)((a >> (bits - 1)) & 1ULL);
  la_set_zsp(c, r, bits);
  return r;
}}

static int64_t la_sext(uint64_t v, unsigned bits) {{
  if (bits == 8) return (int64_t)(int8_t)v;
  if (bits == 16) return (int64_t)(int16_t)v;
  if (bits == 32) return (int64_t)(int32_t)v;
  return (int64_t)v;
}}

static uint64_t la_sar(Cpu *c, uint64_t a, uint64_t cnt, unsigned bits) {{
  uint64_t m = la_mask(bits);
  unsigned sh = (unsigned)(cnt & (bits == 64 ? 63U : 31U));
  if (sh == 0) return a & m;
  int64_t sa = la_sext(a, bits);
  uint64_t r = (uint64_t)(sa >> (sh >= 64 ? 63 : sh)) & m;
  c->cf = (int)((sa >> ((sh - 1) >= 64 ? 63 : (sh - 1))) & 1LL);
  if (sh == 1) c->of = 0;
  la_set_zsp(c, r, bits);
  return r;
}}

static uint64_t la_rol(Cpu *c, uint64_t a, uint64_t cnt, unsigned bits) {{
  uint64_t m = la_mask(bits);
  unsigned sh = (unsigned)(cnt & (bits == 64 ? 63U : 31U)) % bits;
  a &= m;
  if (sh == 0) return a;
  uint64_t r = ((a << sh) | (a >> (bits - sh))) & m;
  c->cf = (int)(r & 1ULL);
  if (sh == 1) c->of = (int)((r >> (bits - 1)) & 1ULL) ^ c->cf;
  return r;
}}

static uint64_t la_ror(Cpu *c, uint64_t a, uint64_t cnt, unsigned bits) {{
  uint64_t m = la_mask(bits);
  unsigned sh = (unsigned)(cnt & (bits == 64 ? 63U : 31U)) % bits;
  a &= m;
  if (sh == 0) return a;
  uint64_t r = ((a >> sh) | (a << (bits - sh))) & m;
  c->cf = (int)((r >> (bits - 1)) & 1ULL);
  if (sh == 1) c->of = (int)(((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1ULL);
  return r;
}}

static void la_mul(Cpu *c, uint64_t v, unsigned bits) {{
  uint64_t m = la_mask(bits);
  __uint128_t p = (__uint128_t)(c->r[0] & m) * (__uint128_t)(v & m);
  uint64_t lo = (uint64_t)p & m;
  uint64_t hi = (uint64_t)(p >> bits) & m;
  if (bits == 8) {{
    c->r[0] = (c->r[0] & ~0xFFFFULL) | (uint64_t)(p & 0xFFFFULL);
  }} else if (bits == 16) {{
    c->r[0] = (c->r[0] & ~0xFFFFULL) | lo;
    c->r[2] = (c->r[2] & ~0xFFFFULL) | hi;
  }} else if (bits == 32) {{
    c->r[0] = lo; c->r[2] = hi;
  }} else {{
    c->r[0] = lo; c->r[2] = hi;
  }}
  c->cf = c->of = (hi != 0);
}}

static void la_imul1(Cpu *c, uint64_t v, unsigned bits) {{
  uint64_t m = la_mask(bits);
  __int128 p = (__int128)la_sext(c->r[0], bits) * (__int128)la_sext(v, bits);
  uint64_t lo = (uint64_t)p & m;
  uint64_t hi = (uint64_t)((__uint128_t)p >> bits) & m;
  if (bits == 8) {{
    c->r[0] = (c->r[0] & ~0xFFFFULL) | (uint64_t)(p & 0xFFFFULL);
  }} else if (bits == 16) {{
    c->r[0] = (c->r[0] & ~0xFFFFULL) | lo;
    c->r[2] = (c->r[2] & ~0xFFFFULL) | hi;
  }} else {{
    c->r[0] = lo; c->r[2] = hi;
  }}
  __int128 check = (__int128)la_sext(lo, bits);
  c->cf = c->of = (p != check);
}}

static uint64_t la_imul2(Cpu *c, uint64_t a, uint64_t b, unsigned bits) {{
  uint64_t m = la_mask(bits);
  __int128 p = (__int128)la_sext(a, bits) * (__int128)la_sext(b, bits);
  uint64_t r = (uint64_t)p & m;
  c->cf = c->of = (p != (__int128)la_sext(r, bits));
  return r;
}}

static void la_div(Cpu *c, uint64_t d, unsigned bits) {{
  uint64_t m = la_mask(bits);
  d &= m;
  if (d == 0) la_trap(c, "integer divide by zero");
  if (bits == 8) {{
    uint64_t num = c->r[0] & 0xFFFFULL;
    uint64_t q = num / d; uint64_t rem = num % d;
    if (q > 0xFFULL) la_trap(c, "divide overflow");
    c->r[0] = (c->r[0] & ~0xFFFFULL) | ((rem & 0xFFULL) << 8) | (q & 0xFFULL);
  }} else {{
    __uint128_t num = ((__uint128_t)(c->r[2] & m) << bits) | (c->r[0] & m);
    __uint128_t q = num / d; __uint128_t rem = num % d;
    if (q > m) la_trap(c, "divide overflow");
    if (bits == 16) {{
      c->r[0] = (c->r[0] & ~0xFFFFULL) | (uint64_t)q;
      c->r[2] = (c->r[2] & ~0xFFFFULL) | (uint64_t)rem;
    }} else {{
      c->r[0] = (uint64_t)q; c->r[2] = (uint64_t)rem;
    }}
  }}
}}

static void la_idiv(Cpu *c, uint64_t d, unsigned bits) {{
  uint64_t m = la_mask(bits);
  int64_t sd = la_sext(d, bits);
  if (sd == 0) la_trap(c, "signed integer divide by zero");
  if (bits == 8) {{
    int64_t num = (int64_t)(int16_t)(c->r[0] & 0xFFFFULL);
    int64_t q = num / sd; int64_t rem = num % sd;
    if (q < -128 || q > 127) la_trap(c, "signed divide overflow");
    c->r[0] = (c->r[0] & ~0xFFFFULL) | (((uint64_t)rem & 0xFFULL) << 8) | ((uint64_t)q & 0xFFULL);
  }} else {{
    __uint128_t raw = ((__uint128_t)(c->r[2] & m) << bits) | (c->r[0] & m);
    __int128 snum = (bits == 64) ? (__int128)raw : (bits == 32 ? (__int128)(int64_t)raw : (__int128)(int32_t)raw);
    __int128 q = snum / (__int128)sd;
    __int128 rem = snum % (__int128)sd;
    if (bits == 16) {{
      c->r[0] = (c->r[0] & ~0xFFFFULL) | ((uint64_t)q & 0xFFFFULL);
      c->r[2] = (c->r[2] & ~0xFFFFULL) | ((uint64_t)rem & 0xFFFFULL);
    }} else {{
      c->r[0] = (uint64_t)q & m;
      c->r[2] = (uint64_t)rem & m;
    }}
  }}
}}

static void la_movs(Cpu *c, unsigned bits, int rep) {{
  uint64_t step = bits / 8;
  uint64_t cnt = rep ? (LA_PTR_BITS == 64 ? c->r[1] : (c->r[1] & 0xFFFFFFFFULL)) : 1ULL;
  while (cnt > 0) {{
    uint64_t s = LA_PTR_BITS == 64 ? c->r[6] : (c->r[6] & 0xFFFFFFFFULL);
    uint64_t d = LA_PTR_BITS == 64 ? c->r[7] : (c->r[7] & 0xFFFFFFFFULL);
    memcpy(la_mem_ptr(c, d, step, 1), la_mem_ptr(c, s, step, 0), step);
    if (c->df) {{ s -= step; d -= step; }} else {{ s += step; d += step; }}
    c->r[6] = LA_PTR_BITS == 64 ? s : (s & 0xFFFFFFFFULL);
    c->r[7] = LA_PTR_BITS == 64 ? d : (d & 0xFFFFFFFFULL);
    cnt--;
  }}
  if (rep) c->r[1] = 0;
}}

static void la_stos(Cpu *c, unsigned bits, int rep) {{
  uint64_t step = bits / 8;
  uint64_t cnt = rep ? (LA_PTR_BITS == 64 ? c->r[1] : (c->r[1] & 0xFFFFFFFFULL)) : 1ULL;
  uint64_t val = c->r[0] & la_mask(bits);
  while (cnt > 0) {{
    uint64_t d = LA_PTR_BITS == 64 ? c->r[7] : (c->r[7] & 0xFFFFFFFFULL);
    memcpy(la_mem_ptr(c, d, step, 1), &val, step);
    if (c->df) d -= step; else d += step;
    c->r[7] = LA_PTR_BITS == 64 ? d : (d & 0xFFFFFFFFULL);
    cnt--;
  }}
  if (rep) c->r[1] = 0;
}}

static void la_scas(Cpu *c, unsigned bits, int rep) {{
  uint64_t step = bits / 8;
  uint64_t cnt = rep ? (LA_PTR_BITS == 64 ? c->r[1] : (c->r[1] & 0xFFFFFFFFULL)) : 1ULL;
  while (cnt > 0) {{
    uint64_t d = LA_PTR_BITS == 64 ? c->r[7] : (c->r[7] & 0xFFFFFFFFULL);
    uint64_t v = 0;
    memcpy(&v, la_mem_ptr(c, d, step, 0), step);
    (void)la_sub(c, c->r[0], v, 0, bits);
    if (c->df) d -= step; else d += step;
    c->r[7] = LA_PTR_BITS == 64 ? d : (d & 0xFFFFFFFFULL);
    cnt--;
    if (rep == 1 && !c->zf) break;
    if (rep == 2 && c->zf) break;
  }}
  if (rep) c->r[1] = cnt;
}}

static void la_cmps(Cpu *c, unsigned bits, int rep) {{
  uint64_t step = bits / 8;
  uint64_t cnt = rep ? (LA_PTR_BITS == 64 ? c->r[1] : (c->r[1] & 0xFFFFFFFFULL)) : 1ULL;
  while (cnt > 0) {{
    uint64_t s = LA_PTR_BITS == 64 ? c->r[6] : (c->r[6] & 0xFFFFFFFFULL);
    uint64_t d = LA_PTR_BITS == 64 ? c->r[7] : (c->r[7] & 0xFFFFFFFFULL);
    uint64_t vs = 0, vd = 0;
    memcpy(&vs, la_mem_ptr(c, s, step, 0), step);
    memcpy(&vd, la_mem_ptr(c, d, step, 0), step);
    (void)la_sub(c, vs, vd, 0, bits);
    if (c->df) {{ s -= step; d -= step; }} else {{ s += step; d += step; }}
    c->r[6] = LA_PTR_BITS == 64 ? s : (s & 0xFFFFFFFFULL);
    c->r[7] = LA_PTR_BITS == 64 ? d : (d & 0xFFFFFFFFULL);
    cnt--;
    if (rep == 1 && !c->zf) break;
    if (rep == 2 && c->zf) break;
  }}
  if (rep) c->r[1] = cnt;
}}

static char *la_guest_cstr(Cpu *c, uint64_t va, char *buf, size_t cap) {{
  if (va == 0) {{ buf[0] = '\0'; return buf; }}
  size_t i = 0;
  while (i + 1 < cap) {{
    uint8_t ch = (uint8_t)la_mem_r8(c, va + i);
    buf[i] = (char)ch;
    if (ch == 0) return buf;
    i++;
  }}
  buf[cap - 1] = '\0';
  return buf;
}}

static void la_norm_path(const char *src, char *dst, size_t cap) {{
  size_t i = 0;
  while (src[i] && i + 1 < cap) {{
    dst[i] = (src[i] == '\\') ? '/' : src[i];
    i++;
  }}
  dst[i] = '\0';
}}

static int la_alloc_handle(Cpu *c, int fd, int is_std) {{
  for (int i = 10; i < LA_MAX_HANDLES; i++) {{
    if (!c->handles[i].active) {{
      c->handles[i].active = 1;
      c->handles[i].fd = fd;
      c->handles[i].is_std = is_std;
      return 0x100 + i;
    }}
  }}
  return -1;
}}

static int la_handle_fd(Cpu *c, uint64_t h) {{
  if (LA_PTR_BITS == 32) h &= 0xFFFFFFFFULL;
  if (h == 0xFFFFFFFFULL || h == 0xFFFFFFFFFFFFFFFFULL || h == 0) return -1;
  int idx = (int)h - 0x100;
  if (idx >= 0 && idx < LA_MAX_HANDLES && c->handles[idx].active) {{
    return c->handles[idx].fd;
  }}
  return -1;
}}

static uint64_t la_heap_alloc(Cpu *c, uint64_t size, int zero) {{
  uint64_t aligned = (size + 15ULL) & ~15ULL;
  uint64_t need = aligned + 16ULL;
  if (c->heap_cursor + need > LA_HEAP_BASE + LA_HEAP_SIZE) return 0;
  uint64_t hdr = c->heap_cursor;
  c->heap_cursor += need;
  la_mem_w64(c, hdr, aligned);
  uint64_t ptr = hdr + 16ULL;
  if (zero) memset(la_mem_ptr(c, ptr, aligned, 1), 0, aligned);
  return ptr;
}}

static void la_reg_base(char *out, size_t cap) {{
  const char *xdg = getenv("XDG_CONFIG_HOME");
  if (xdg && xdg[0]) {{
    snprintf(out, cap, "%s/linux-anything/recomp-reg", xdg);
  }} else {{
    const char *home = getenv("HOME");
    snprintf(out, cap, "%s/.config/linux-anything/recomp-reg", (home && home[0]) ? home : "/tmp");
  }}
}}

static void la_encode_hex(const char *s, char *out, size_t cap) {{
  static const char hx[] = "0123456789abcdef";
  size_t pos = 0;
  for (size_t i = 0; s[i] && pos + 3 < cap; i++) {{
    unsigned char ch = (unsigned char)s[i];
    out[pos++] = hx[(ch >> 4) & 0xF];
    out[pos++] = hx[ch & 0xF];
  }}
  out[pos] = '\0';
}}

static void la_mkdir_p(const char *path) {{
  char tmp[512];
  snprintf(tmp, sizeof(tmp), "%s", path);
  for (char *p = tmp + 1; *p; p++) {{
    if (*p == '/') {{
      *p = '\0';
      (void)mkdir(tmp, 0755);
      *p = '/';
    }}
  }}
  (void)mkdir(tmp, 0755);
}}

static uint64_t la_arg(Cpu *c, int idx, int is_tail) {{
  if (LA_PTR_BITS == 64) {{
    if (idx == 0) return c->r[1];
    if (idx == 1) return c->r[2];
    if (idx == 2) return c->r[8];
    if (idx == 3) return c->r[9];
    uint64_t off = (is_tail ? 0x28ULL : 0x20ULL) + (uint64_t)(idx - 4) * 8ULL;
    return la_mem_r64(c, c->r[4] + off);
  }}
  uint64_t off = (is_tail ? 4ULL : 0ULL) + (uint64_t)idx * 4ULL;
  return la_mem_r32(c, (c->r[4] + off) & 0xFFFFFFFFULL);
}}

static void la_k32_GetCommandLineA(Cpu *c, int t) {{ (void)t; c->r[0] = LA_CMD_BASE; }}
static void la_k32_GetLastError(Cpu *c, int t) {{ (void)t; c->r[0] = c->last_error; }}
static void la_k32_SetLastError(Cpu *c, int t) {{ c->last_error = (uint32_t)la_arg(c, 0, t); c->r[0] = 0; }}
static void la_k32_GetProcessHeap(Cpu *c, int t) {{ (void)t; c->r[0] = 0x50000001ULL; }}
static void la_k32_ExitProcess(Cpu *c, int t) {{ exit((int)(la_arg(c, 0, t) & 0xFFU)); }}
static void la_k32_GetTickCount(Cpu *c, int t) {{
  (void)t; struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  c->r[0] = (uint32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL);
}}
static void la_k32_GetTickCount64(Cpu *c, int t) {{
  (void)t; struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  c->r[0] = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}}
static void la_k32_Sleep(Cpu *c, int t) {{
  uint32_t ms = (uint32_t)la_arg(c, 0, t);
  struct timespec ts; ts.tv_sec = ms / 1000; ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  (void)nanosleep(&ts, NULL); c->r[0] = 0;
}}
static void la_k32_GetEnvironmentVariableA(Cpu *c, int t) {{
  char name[256]; la_guest_cstr(c, la_arg(c, 0, t), name, sizeof(name));
  uint64_t buf = la_arg(c, 1, t); uint32_t cap = (uint32_t)la_arg(c, 2, t);
  const char *v = getenv(name);
  if (!v) {{ c->last_error = 203; c->r[0] = 0; return; }}
  size_t len = strlen(v);
  if (len + 1 > cap) {{ c->r[0] = (uint64_t)(len + 1); return; }}
  memcpy(la_mem_ptr(c, buf, len + 1, 1), v, len + 1);
  c->r[0] = (uint64_t)len;
}}
static void la_k32_SetEnvironmentVariableA(Cpu *c, int t) {{
  char name[256]; la_guest_cstr(c, la_arg(c, 0, t), name, sizeof(name));
  uint64_t vptr = la_arg(c, 1, t);
  if (vptr == 0) {{ c->r[0] = (unsetenv(name) == 0) ? 1 : 0; return; }}
  char val[1024]; la_guest_cstr(c, vptr, val, sizeof(val));
  c->r[0] = (setenv(name, val, 1) == 0) ? 1 : 0;
}}
static void la_k32_GetCurrentDirectoryA(Cpu *c, int t) {{
  uint32_t cap = (uint32_t)la_arg(c, 0, t);
  uint64_t buf = la_arg(c, 1, t);
  char tmp[1024];
  if (!getcwd(tmp, sizeof(tmp))) {{ c->r[0] = 0; return; }}
  size_t len = strlen(tmp);
  if (len + 1 > cap) {{ c->r[0] = (uint64_t)(len + 1); return; }}
  memcpy(la_mem_ptr(c, buf, len + 1, 1), tmp, len + 1);
  c->r[0] = (uint64_t)len;
}}
static void la_k32_GetStdHandle(Cpu *c, int t) {{
  int32_t n = (int32_t)la_arg(c, 0, t);
  if (n == -10) {{ c->handles[0].active = 1; c->handles[0].fd = 0; c->handles[0].is_std = 1; c->r[0] = 0x100; }}
  else if (n == -11) {{ c->handles[1].active = 1; c->handles[1].fd = 1; c->handles[1].is_std = 1; c->r[0] = 0x101; }}
  else if (n == -12) {{ c->handles[2].active = 1; c->handles[2].fd = 2; c->handles[2].is_std = 1; c->r[0] = 0x102; }}
  else {{ c->r[0] = (LA_PTR_BITS == 64) ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL; }}
}}
static void la_k32_WriteFile(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  uint64_t buf = la_arg(c, 1, t);
  uint32_t len = (uint32_t)la_arg(c, 2, t);
  uint64_t outp = la_arg(c, 3, t);
  if (fd < 0) {{ c->last_error = 6; c->r[0] = 0; return; }}
  ssize_t n = 0;
  if (len > 0) n = write(fd, la_mem_ptr(c, buf, len, 0), len);
  if (n < 0) {{ c->last_error = (uint32_t)errno; c->r[0] = 0; return; }}
  if (outp) la_mem_w32(c, outp, (uint32_t)n);
  c->r[0] = 1;
}}
static void la_k32_WriteConsoleA(Cpu *c, int t) {{ la_k32_WriteFile(c, t); }}
static void la_k32_ReadFile(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  uint64_t buf = la_arg(c, 1, t);
  uint32_t len = (uint32_t)la_arg(c, 2, t);
  uint64_t outp = la_arg(c, 3, t);
  if (fd < 0) {{ c->last_error = 6; c->r[0] = 0; return; }}
  ssize_t n = 0;
  if (len > 0) n = read(fd, la_mem_ptr(c, buf, len, 1), len);
  if (n < 0) {{ c->last_error = (uint32_t)errno; c->r[0] = 0; return; }}
  if (outp) la_mem_w32(c, outp, (uint32_t)n);
  c->r[0] = 1;
}}
static void la_k32_FlushFileBuffers(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  if (fd < 0) {{ c->r[0] = 0; return; }}
  c->r[0] = (fsync(fd) == 0 || errno == EINVAL) ? 1 : 0;
}}
static void la_k32_CreateFileA(Cpu *c, int t) {{
  char raw[512], path[512];
  la_guest_cstr(c, la_arg(c, 0, t), raw, sizeof(raw));
  la_norm_path(raw, path, sizeof(path));
  uint32_t access = (uint32_t)la_arg(c, 1, t);
  uint32_t disp = (uint32_t)la_arg(c, 4, t);
  int flags = 0;
  int r = (access & 0x80000000U) != 0;
  int w = (access & 0x40000000U) != 0;
  if (r && w) flags = O_RDWR;
  else if (w) flags = O_WRONLY;
  else flags = O_RDONLY;
  if (disp == 1) flags |= O_CREAT | O_EXCL;
  else if (disp == 2) flags |= O_CREAT | O_TRUNC;
  else if (disp == 4) flags |= O_CREAT;
  else if (disp == 5) flags |= O_TRUNC;
  int fd = open(path, flags, 0644);
  if (fd < 0) {{
    c->last_error = (errno == ENOENT) ? 2 : (errno == EEXIST ? 80 : 5);
    c->r[0] = (LA_PTR_BITS == 64) ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    return;
  }}
  int h = la_alloc_handle(c, fd, 0);
  if (h < 0) {{ close(fd); c->r[0] = (LA_PTR_BITS == 64) ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL; return; }}
  c->r[0] = (uint64_t)h;
}}
static void la_k32_CloseHandle(Cpu *c, int t) {{
  uint64_t h = la_arg(c, 0, t);
  if (LA_PTR_BITS == 32) h &= 0xFFFFFFFFULL;
  int idx = (int)h - 0x100;
  if (idx >= 0 && idx < LA_MAX_HANDLES && c->handles[idx].active) {{
    if (!c->handles[idx].is_std) close(c->handles[idx].fd);
    c->handles[idx].active = 0;
    c->r[0] = 1;
    return;
  }}
  c->r[0] = 0;
}}
static void la_k32_SetFilePointer(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  int32_t dist = (int32_t)la_arg(c, 1, t);
  uint32_t method = (uint32_t)la_arg(c, 3, t);
  int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
  off_t pos = (fd >= 0) ? lseek(fd, dist, whence) : -1;
  c->r[0] = (pos < 0) ? 0xFFFFFFFFULL : (uint32_t)pos;
}}
static void la_k32_SetFilePointerEx(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  int64_t dist;
  uint64_t outp;
  uint32_t method;
  if (LA_PTR_BITS == 64) {{
    dist = (int64_t)la_arg(c, 1, t);
    outp = la_arg(c, 2, t);
    method = (uint32_t)la_arg(c, 3, t);
  }} else {{
    uint64_t lo = la_arg(c, 1, t) & 0xFFFFFFFFULL;
    uint64_t hi = la_arg(c, 2, t) & 0xFFFFFFFFULL;
    dist = (int64_t)(lo | (hi << 32));
    outp = la_arg(c, 3, t);
    method = (uint32_t)la_arg(c, 4, t);
  }}
  int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
  off_t pos = (fd >= 0) ? lseek(fd, dist, whence) : -1;
  if (pos < 0) {{ c->r[0] = 0; return; }}
  if (outp) la_mem_w64(c, outp, (uint64_t)pos);
  c->r[0] = 1;
}}
static void la_k32_GetFileSize(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  uint64_t hip = la_arg(c, 1, t);
  struct stat st;
  if (fd < 0 || fstat(fd, &st) != 0) {{ c->r[0] = 0xFFFFFFFFULL; return; }}
  if (hip) la_mem_w32(c, hip, (uint32_t)((uint64_t)st.st_size >> 32));
  c->r[0] = (uint32_t)st.st_size;
}}
static void la_k32_GetFileSizeEx(Cpu *c, int t) {{
  int fd = la_handle_fd(c, la_arg(c, 0, t));
  uint64_t outp = la_arg(c, 1, t);
  struct stat st;
  if (fd < 0 || fstat(fd, &st) != 0) {{ c->r[0] = 0; return; }}
  if (outp) la_mem_w64(c, outp, (uint64_t)st.st_size);
  c->r[0] = 1;
}}
static void la_k32_DeleteFileA(Cpu *c, int t) {{
  char raw[512], path[512];
  la_guest_cstr(c, la_arg(c, 0, t), raw, sizeof(raw));
  la_norm_path(raw, path, sizeof(path));
  c->r[0] = (unlink(path) == 0) ? 1 : 0;
}}
static void la_k32_MoveFileExA(Cpu *c, int t) {{
  char r1[512], p1[512], r2[512], p2[512];
  la_guest_cstr(c, la_arg(c, 0, t), r1, sizeof(r1));
  la_guest_cstr(c, la_arg(c, 1, t), r2, sizeof(r2));
  la_norm_path(r1, p1, sizeof(p1));
  la_norm_path(r2, p2, sizeof(p2));
  uint32_t flags = (uint32_t)la_arg(c, 2, t);
  if (!(flags & 1U) && access(p2, F_OK) == 0) {{ c->last_error = 183; c->r[0] = 0; return; }}
  c->r[0] = (rename(p1, p2) == 0) ? 1 : 0;
}}
static void la_k32_CreateDirectoryA(Cpu *c, int t) {{
  char raw[512], path[512];
  la_guest_cstr(c, la_arg(c, 0, t), raw, sizeof(raw));
  la_norm_path(raw, path, sizeof(path));
  c->r[0] = (mkdir(path, 0755) == 0) ? 1 : 0;
}}
static void la_k32_GetFileAttributesA(Cpu *c, int t) {{
  char raw[512], path[512]; struct stat st;
  la_guest_cstr(c, la_arg(c, 0, t), raw, sizeof(raw));
  la_norm_path(raw, path, sizeof(path));
  if (stat(path, &st) != 0) {{ c->r[0] = 0xFFFFFFFFULL; return; }}
  c->r[0] = S_ISDIR(st.st_mode) ? 0x10U : 0x80U;
}}
static void la_k32_HeapAlloc(Cpu *c, int t) {{
  uint32_t flags = (uint32_t)la_arg(c, 1, t);
  uint64_t sz = la_arg(c, 2, t);
  c->r[0] = la_heap_alloc(c, sz, (flags & 0x08U) != 0);
}}
static void la_k32_HeapReAlloc(Cpu *c, int t) {{
  uint32_t flags = (uint32_t)la_arg(c, 1, t);
  uint64_t old = la_arg(c, 2, t);
  uint64_t sz = la_arg(c, 3, t);
  if (old == 0) {{ c->r[0] = la_heap_alloc(c, sz, (flags & 0x08U) != 0); return; }}
  uint64_t old_sz = la_mem_r64(c, old - 16ULL);
  uint64_t np = la_heap_alloc(c, sz, (flags & 0x08U) != 0);
  if (np) {{
    uint64_t cp = old_sz < sz ? old_sz : sz;
    memcpy(la_mem_ptr(c, np, cp, 1), la_mem_ptr(c, old, cp, 0), cp);
  }}
  c->r[0] = np;
}}
static void la_k32_HeapFree(Cpu *c, int t) {{ (void)c; (void)t; c->r[0] = 1; }}
static void la_k32_VirtualAlloc(Cpu *c, int t) {{
  uint64_t sz = la_arg(c, 1, t);
  c->r[0] = la_heap_alloc(c, sz, 1);
}}
static void la_k32_VirtualFree(Cpu *c, int t) {{ (void)c; (void)t; c->r[0] = 1; }}
static void la_k32_LocalAlloc(Cpu *c, int t) {{
  uint32_t flags = (uint32_t)la_arg(c, 0, t);
  uint64_t sz = la_arg(c, 1, t);
  c->r[0] = la_heap_alloc(c, sz, (flags & 0x40U) != 0);
}}
static void la_k32_LocalFree(Cpu *c, int t) {{ (void)c; (void)t; c->r[0] = 0; }}
static void la_k32_lstrlenA(Cpu *c, int t) {{
  char tmp[4096]; la_guest_cstr(c, la_arg(c, 0, t), tmp, sizeof(tmp));
  c->r[0] = (uint64_t)strlen(tmp);
}}
static void la_k32_lstrcpyA(Cpu *c, int t) {{
  uint64_t dst = la_arg(c, 0, t);
  char tmp[4096]; la_guest_cstr(c, la_arg(c, 1, t), tmp, sizeof(tmp));
  size_t len = strlen(tmp) + 1;
  memcpy(la_mem_ptr(c, dst, len, 1), tmp, len);
  c->r[0] = dst;
}}
static void la_k32_lstrcatA(Cpu *c, int t) {{
  uint64_t dst = la_arg(c, 0, t);
  char a[4096], b[4096];
  la_guest_cstr(c, dst, a, sizeof(a));
  la_guest_cstr(c, la_arg(c, 1, t), b, sizeof(b));
  size_t la = strlen(a), lb = strlen(b);
  if (la + lb + 1 < sizeof(a)) memcpy(la_mem_ptr(c, dst + la, lb + 1, 1), b, lb + 1);
  c->r[0] = dst;
}}
static void la_k32_lstrcmpA(Cpu *c, int t) {{
  char a[4096], b[4096];
  la_guest_cstr(c, la_arg(c, 0, t), a, sizeof(a));
  la_guest_cstr(c, la_arg(c, 1, t), b, sizeof(b));
  c->r[0] = (uint64_t)(int64_t)strcmp(a, b);
}}

static int la_reg_alloc(Cpu *c, const char *subkey, int create) {{
  char base[256], enc[256], dir[512];
  la_reg_base(base, sizeof(base));
  la_encode_hex(subkey, enc, sizeof(enc));
  snprintf(dir, sizeof(dir), "%s/%s", base, enc);
  if (create) {{
    la_mkdir_p(dir);
  }} else {{
    struct stat st;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
  }}
  for (int i = 1; i < LA_MAX_REG; i++) {{
    if (!c->reg_keys[i].active) {{
      c->reg_keys[i].active = 1;
      snprintf(c->reg_keys[i].path, sizeof(c->reg_keys[i].path), "%s", dir);
      return 0x200 + i;
    }}
  }}
  return -1;
}}

static const char *la_reg_dir(Cpu *c, uint64_t h) {{
  if (LA_PTR_BITS == 32) h &= 0xFFFFFFFFULL;
  int idx = (int)h - 0x200;
  if (idx >= 1 && idx < LA_MAX_REG && c->reg_keys[idx].active) return c->reg_keys[idx].path;
  return NULL;
}}

static void la_adv_RegCreateKeyExA(Cpu *c, int t) {{
  char sub[256]; la_guest_cstr(c, la_arg(c, 1, t), sub, sizeof(sub));
  uint64_t outk = la_arg(c, 7, t);
  uint64_t disp = la_arg(c, 8, t);
  int h = la_reg_alloc(c, sub, 1);
  if (h < 0) {{ c->r[0] = 5; return; }}
  if (LA_PTR_BITS == 64) la_mem_w64(c, outk, (uint64_t)h);
  else la_mem_w32(c, outk, (uint32_t)h);
  if (disp) la_mem_w32(c, disp, 1);
  c->r[0] = 0;
}}
static void la_adv_RegOpenKeyExA(Cpu *c, int t) {{
  char sub[256]; la_guest_cstr(c, la_arg(c, 1, t), sub, sizeof(sub));
  uint64_t outk = la_arg(c, 4, t);
  int h = la_reg_alloc(c, sub, 0);
  if (h < 0) {{ c->r[0] = 2; return; }}
  if (LA_PTR_BITS == 64) la_mem_w64(c, outk, (uint64_t)h);
  else la_mem_w32(c, outk, (uint32_t)h);
  c->r[0] = 0;
}}
static void la_adv_RegSetValueExA(Cpu *c, int t) {{
  const char *dir = la_reg_dir(c, la_arg(c, 0, t));
  if (!dir) {{ c->r[0] = 6; return; }}
  char name[256], enc[256], path[768];
  la_guest_cstr(c, la_arg(c, 1, t), name, sizeof(name));
  la_encode_hex(name, enc, sizeof(enc));
  snprintf(path, sizeof(path), "%s/%s", dir, enc);
  uint64_t data = la_arg(c, 4, t);
  uint32_t sz = (uint32_t)la_arg(c, 5, t);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {{ c->r[0] = 5; return; }}
  ssize_t w = (sz > 0) ? write(fd, la_mem_ptr(c, data, sz, 0), sz) : 0;
  close(fd);
  c->r[0] = (w == (ssize_t)sz) ? 0 : 5;
}}
static void la_adv_RegQueryValueExA(Cpu *c, int t) {{
  const char *dir = la_reg_dir(c, la_arg(c, 0, t));
  if (!dir) {{ c->r[0] = 6; return; }}
  char name[256], enc[256], path[768];
  la_guest_cstr(c, la_arg(c, 1, t), name, sizeof(name));
  la_encode_hex(name, enc, sizeof(enc));
  snprintf(path, sizeof(path), "%s/%s", dir, enc);
  uint64_t tp = la_arg(c, 3, t);
  uint64_t data = la_arg(c, 4, t);
  uint64_t szp = la_arg(c, 5, t);
  struct stat st;
  if (stat(path, &st) != 0) {{ c->r[0] = 2; return; }}
  if (tp) la_mem_w32(c, tp, 1);
  uint32_t need = (uint32_t)st.st_size;
  if (szp == 0) {{ c->r[0] = 0; return; }}
  uint32_t cap = (uint32_t)la_mem_r32(c, szp);
  if (data == 0) {{ la_mem_w32(c, szp, need); c->r[0] = 0; return; }}
  if (cap < need) {{ la_mem_w32(c, szp, need); c->r[0] = 234; return; }}
  int fd = open(path, O_RDONLY);
  if (fd < 0) {{ c->r[0] = 2; return; }}
  ssize_t rd = (need > 0) ? read(fd, la_mem_ptr(c, data, need, 1), need) : 0;
  close(fd);
  la_mem_w32(c, szp, (uint32_t)(rd < 0 ? 0 : rd));
  c->r[0] = (rd >= 0) ? 0 : 2;
}}
static void la_adv_RegDeleteValueA(Cpu *c, int t) {{
  const char *dir = la_reg_dir(c, la_arg(c, 0, t));
  if (!dir) {{ c->r[0] = 6; return; }}
  char name[256], enc[256], path[768];
  la_guest_cstr(c, la_arg(c, 1, t), name, sizeof(name));
  la_encode_hex(name, enc, sizeof(enc));
  snprintf(path, sizeof(path), "%s/%s", dir, enc);
  c->r[0] = (unlink(path) == 0) ? 0 : 2;
}}
static void la_adv_RegCloseKey(Cpu *c, int t) {{
  uint64_t h = la_arg(c, 0, t);
  if (LA_PTR_BITS == 32) h &= 0xFFFFFFFFULL;
  int idx = (int)h - 0x200;
  if (idx >= 1 && idx < LA_MAX_REG && c->reg_keys[idx].active) {{
    c->reg_keys[idx].active = 0;
    c->r[0] = 0;
    return;
  }}
  c->r[0] = 6;
}}
"#
    );
}

pub fn emit_c(pe: &LoadedPe, ir: &IrModule) -> String {
    let mut out = String::new();
    emit_bridge_runtime(&mut out, pe.is_64);
    let _ = writeln!(out);
    for (idx, sec) in pe.sections.iter().enumerate() {
        if !sec.data.is_empty() {
            let _ = write!(out, "static const uint8_t la_sec_{idx}[] = {{");
            for (i, b) in sec.data.iter().enumerate() {
                if i % 16 == 0 {
                    out.push('\n');
                    out.push_str("  ");
                }
                let _ = write!(out, "0x{b:02x},");
            }
            let _ = writeln!(out, "\n}};");
        }
    }
    let _ = writeln!(out);
    for f in &ir.functions {
        let _ = writeln!(out, "static void fn_{:x}(Cpu *c);", f.va);
    }
    let _ = writeln!(out);
    for f in &ir.functions {
        let _ = writeln!(out, "static void fn_{:x}(Cpu *c) {{", f.va);
        let _ = writeln!(out, "  goto bb_{:x};", f.va);
        for bb in &f.blocks {
            let _ = writeln!(out, "bb_{:x}:", bb.va);
            for op in &bb.ops {
                match &op.kind {
                    IrOpKind::Inst(inst) => emit_inst(&mut out, inst, pe.is_64),
                    IrOpKind::CallDirect { target, next_va } => {
                        let ps = ptr_size(pe.is_64);
                        emit_push(&mut out, &format!("0x{next_va:x}ULL"), ps, pe.is_64);
                        if ir.functions.iter().any(|x| x.va == *target) {
                            let _ = writeln!(out, "  fn_{target:x}(c);");
                        } else {
                            let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"missing direct call target\");", op.va);
                        }
                    }
                    IrOpKind::CallImport {
                        bridge,
                        stdcall_slots_x86,
                        ..
                    } => {
                        let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL;", op.va);
                        let _ = writeln!(out, "  {bridge}(c, 0);");
                        if !pe.is_64 && *stdcall_slots_x86 > 0 {
                            let clean = u64::from(*stdcall_slots_x86) * 4;
                            let _ = writeln!(out, "  c->r[4] = (c->r[4] + {clean}ULL) & 0xFFFFFFFFULL;");
                        }
                    }
                    IrOpKind::CallIndirect { .. } => {
                        let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"unresolved indirect call\");", op.va);
                    }
                    IrOpKind::JumpDirect { target } => {
                        if f.blocks.iter().any(|b| b.va == *target) {
                            let _ = writeln!(out, "  goto bb_{target:x};");
                        } else {
                            let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"missing direct jump target\");", op.va);
                        }
                    }
                    IrOpKind::JumpImport {
                        bridge,
                        stdcall_slots_x86,
                        ..
                    } => {
                        let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL;", op.va);
                        let _ = writeln!(out, "  {bridge}(c, 1);");
                        let pop = if pe.is_64 { 8u64 } else { 4u64 + u64::from(*stdcall_slots_x86) * 4 };
                        if pe.is_64 {
                            let _ = writeln!(out, "  c->r[4] += {pop}ULL;");
                        } else {
                            let _ = writeln!(out, "  c->r[4] = (c->r[4] + {pop}ULL) & 0xFFFFFFFFULL;");
                        }
                        let _ = writeln!(out, "  return;");
                    }
                    IrOpKind::JumpIndirect { .. } => {
                        let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"unresolved indirect jump\");", op.va);
                    }
                    IrOpKind::BranchCond {
                        cond,
                        target,
                        fallthrough,
                    } => {
                        let has_t = f.blocks.iter().any(|b| b.va == *target);
                        let has_f = f.blocks.iter().any(|b| b.va == *fallthrough);
                        if has_t {
                            let _ = writeln!(out, "  if {} goto bb_{target:x};", cond_expr(*cond));
                        } else {
                            let _ = writeln!(out, "  if {} {{ c->diag_va = 0x{:x}ULL; la_trap(c, \"missing branch target\"); }}", cond_expr(*cond), op.va);
                        }
                        if has_f {
                            let _ = writeln!(out, "  goto bb_{fallthrough:x};");
                        } else {
                            let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"missing fallthrough\");", op.va);
                        }
                    }
                    IrOpKind::Return { imm_pop } => {
                        let pop = (if pe.is_64 { 8u64 } else { 4u64 }) + u64::from(*imm_pop);
                        if pe.is_64 {
                            let _ = writeln!(out, "  c->r[4] += {pop}ULL;");
                        } else {
                            let _ = writeln!(out, "  c->r[4] = (c->r[4] + {pop}ULL) & 0xFFFFFFFFULL;");
                        }
                        let _ = writeln!(out, "  return;");
                    }
                    IrOpKind::Trap { reason } => {
                        let esc = reason.replace('\\', "\\\\").replace('"', "\\\"");
                        let _ = writeln!(out, "  c->diag_va = 0x{:x}ULL; la_trap(c, \"{esc}\");", op.va);
                    }
                }
            }
        }
        let _ = writeln!(out, "}}");
    }

    let _ = write!(
        out,
        r#"
static void la_build_cmdline(uint8_t *dst, size_t cap, int argc, char **argv) {{
  size_t pos = 0;
  for (int i = 0; i < argc && pos + 2 < cap; i++) {{
    if (i > 0 && pos + 1 < cap) dst[pos++] = ' ';
    const char *a = argv[i] ? argv[i] : "";
    int quote = (strchr(a, ' ') != NULL || strchr(a, '\t') != NULL || a[0] == '\0');
    if (quote && pos + 1 < cap) dst[pos++] = '"';
    for (size_t j = 0; a[j] && pos + 2 < cap; j++) {{
      dst[pos++] = (uint8_t)a[j];
    }}
    if (quote && pos + 1 < cap) dst[pos++] = '"';
  }}
  dst[pos] = '\0';
}}

int main(int argc, char **argv) {{
  static Cpu cpu;
  Cpu *c = &cpu;
  memset(c, 0, sizeof(*c));
  c->heap_cursor = LA_HEAP_BASE;
  uint8_t *stack = (uint8_t *)calloc(1, LA_STACK_SIZE);
  uint8_t *heap = (uint8_t *)calloc(1, LA_HEAP_SIZE);
  uint8_t *cmd = (uint8_t *)calloc(1, LA_CMD_SIZE);
  if (!stack || !heap || !cmd) return 125;
  la_build_cmdline(cmd, LA_CMD_SIZE, argc, argv);
  la_add_region(c, LA_STACK_BASE, LA_STACK_SIZE, stack, 1);
  la_add_region(c, LA_HEAP_BASE, LA_HEAP_SIZE, heap, 1);
  la_add_region(c, LA_CMD_BASE, LA_CMD_SIZE, cmd, 0);
"#
    );
    for (idx, sec) in pe.sections.iter().enumerate() {
        let alloc_sz = sec.virtual_size.max(sec.raw_size).max(1);
        let _ = writeln!(out, "  {{ uint8_t *s = (uint8_t *)calloc(1, 0x{alloc_sz:x}ULL); if (!s) return 125;");
        if !sec.data.is_empty() {
            let _ = writeln!(out, "    memcpy(s, la_sec_{idx}, sizeof(la_sec_{idx}));");
        }
        let _ = writeln!(
            out,
            "    la_add_region(c, 0x{:x}ULL, 0x{alloc_sz:x}ULL, s, {}); }}",
            sec.va,
            if sec.writable { 1 } else { 0 }
        );
    }
    let init_sp = if pe.is_64 {
        "LA_STACK_BASE + LA_STACK_SIZE - 0x48ULL"
    } else {
        "LA_STACK_BASE + LA_STACK_SIZE - 0x44ULL"
    };
    let _ = writeln!(out, "  c->r[4] = {init_sp};");
    if pe.is_64 {
        let _ = writeln!(out, "  la_mem_w64(c, c->r[4], 0xDEADBEEF00ULL);");
    } else {
        let _ = writeln!(out, "  la_mem_w32(c, c->r[4], 0xDEADBEEFU);");
    }
    let _ = writeln!(out, "  fn_{:x}(c);", pe.entry_va);
    let _ = writeln!(out, "  return (int)(c->r[0] & 0xFFU);");
    let _ = writeln!(out, "}}");
    out
}
