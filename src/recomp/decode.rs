use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Size {
    B8,
    B16,
    B32,
    B64,
}

impl Size {
    pub fn bytes(self) -> u64 {
        match self {
            Size::B8 => 1,
            Size::B16 => 2,
            Size::B32 => 4,
            Size::B64 => 8,
        }
    }

    pub fn bits(self) -> u32 {
        (self.bytes() * 8) as u32
    }

    pub fn mask(self) -> u64 {
        match self {
            Size::B8 => 0xFF,
            Size::B16 => 0xFFFF,
            Size::B32 => 0xFFFF_FFFF,
            Size::B64 => u64::MAX,
        }
    }

    pub fn sign_bit(self) -> u64 {
        1u64 << (self.bits() - 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegOp {
    pub idx: u8,
    pub size: Size,
    pub high_byte: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemOp {
    pub size: Size,
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i64,
    pub rip_relative: bool,
    pub rip_target: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operand {
    Reg(RegOp),
    Mem(MemOp),
    Imm(i64, Size),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cond {
    O,
    No,
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    L,
    Ge,
    Le,
    G,
}

impl Cond {
    pub fn from_code(cc: u8) -> Self {
        match cc & 0x0F {
            0x0 => Cond::O,
            0x1 => Cond::No,
            0x2 => Cond::B,
            0x3 => Cond::Ae,
            0x4 => Cond::E,
            0x5 => Cond::Ne,
            0x6 => Cond::Be,
            0x7 => Cond::A,
            0x8 => Cond::S,
            0x9 => Cond::Ns,
            0xA => Cond::P,
            0xB => Cond::Np,
            0xC => Cond::L,
            0xD => Cond::Ge,
            0xE => Cond::Le,
            _ => Cond::G,
        }
    }

    pub fn mnemonic(self) -> &'static str {
        match self {
            Cond::O => "o",
            Cond::No => "no",
            Cond::B => "b",
            Cond::Ae => "ae",
            Cond::E => "e",
            Cond::Ne => "ne",
            Cond::Be => "be",
            Cond::A => "a",
            Cond::S => "s",
            Cond::Ns => "ns",
            Cond::P => "p",
            Cond::Np => "np",
            Cond::L => "l",
            Cond::Ge => "ge",
            Cond::Le => "le",
            Cond::G => "g",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepKind {
    None,
    Rep,
    RepNe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mnemonic {
    Nop,
    Int3,
    Ud2,
    Mov,
    Movzx,
    Movsx,
    Movsxd,
    Lea,
    Push,
    Pop,
    Xchg,
    Cbw,
    Cwd,
    Cmov(Cond),
    Set(Cond),
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Test,
    Inc,
    Dec,
    Neg,
    Not,
    Mul,
    Imul,
    Div,
    Idiv,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Movs(Size, RepKind),
    Stos(Size, RepKind),
    Scas(Size, RepKind),
    Cmps(Size, RepKind),
    Jmp,
    Jcc(Cond),
    Call,
    Ret,
    Leave,
    Cld,
    Std,
}

impl fmt::Display for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mnemonic::Nop => write!(f, "nop"),
            Mnemonic::Int3 => write!(f, "int3"),
            Mnemonic::Ud2 => write!(f, "ud2"),
            Mnemonic::Mov => write!(f, "mov"),
            Mnemonic::Movzx => write!(f, "movzx"),
            Mnemonic::Movsx => write!(f, "movsx"),
            Mnemonic::Movsxd => write!(f, "movsxd"),
            Mnemonic::Lea => write!(f, "lea"),
            Mnemonic::Push => write!(f, "push"),
            Mnemonic::Pop => write!(f, "pop"),
            Mnemonic::Xchg => write!(f, "xchg"),
            Mnemonic::Cbw => write!(f, "cbw_ext"),
            Mnemonic::Cwd => write!(f, "cwd_ext"),
            Mnemonic::Cmov(c) => write!(f, "cmov{}", c.mnemonic()),
            Mnemonic::Set(c) => write!(f, "set{}", c.mnemonic()),
            Mnemonic::Add => write!(f, "add"),
            Mnemonic::Or => write!(f, "or"),
            Mnemonic::Adc => write!(f, "adc"),
            Mnemonic::Sbb => write!(f, "sbb"),
            Mnemonic::And => write!(f, "and"),
            Mnemonic::Sub => write!(f, "sub"),
            Mnemonic::Xor => write!(f, "xor"),
            Mnemonic::Cmp => write!(f, "cmp"),
            Mnemonic::Test => write!(f, "test"),
            Mnemonic::Inc => write!(f, "inc"),
            Mnemonic::Dec => write!(f, "dec"),
            Mnemonic::Neg => write!(f, "neg"),
            Mnemonic::Not => write!(f, "not"),
            Mnemonic::Mul => write!(f, "mul"),
            Mnemonic::Imul => write!(f, "imul"),
            Mnemonic::Div => write!(f, "div"),
            Mnemonic::Idiv => write!(f, "idiv"),
            Mnemonic::Shl => write!(f, "shl"),
            Mnemonic::Shr => write!(f, "shr"),
            Mnemonic::Sar => write!(f, "sar"),
            Mnemonic::Rol => write!(f, "rol"),
            Mnemonic::Ror => write!(f, "ror"),
            Mnemonic::Movs(s, r) => write!(f, "{:?}_movs_{}", r, s.bits()),
            Mnemonic::Stos(s, r) => write!(f, "{:?}_stos_{}", r, s.bits()),
            Mnemonic::Scas(s, r) => write!(f, "{:?}_scas_{}", r, s.bits()),
            Mnemonic::Cmps(s, r) => write!(f, "{:?}_cmps_{}", r, s.bits()),
            Mnemonic::Jmp => write!(f, "jmp"),
            Mnemonic::Jcc(c) => write!(f, "j{}", c.mnemonic()),
            Mnemonic::Call => write!(f, "call"),
            Mnemonic::Ret => write!(f, "ret"),
            Mnemonic::Leave => write!(f, "leave"),
            Mnemonic::Cld => write!(f, "cld"),
            Mnemonic::Std => write!(f, "std"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inst {
    pub va: u64,
    pub len: u8,
    pub bytes: Vec<u8>,
    pub mnemonic: Mnemonic,
    pub ops: Vec<Operand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeError {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub hint: String,
    pub reason: String,
}

impl DecodeError {
    fn unsupported(va: u64, slice: &[u8], hint: &str, reason: &str) -> Self {
        let take = slice.len().min(8);
        Self {
            va,
            bytes: slice[..take].to_vec(),
            hint: hint.to_string(),
            reason: reason.to_string(),
        }
    }

    pub fn hex_bytes(&self) -> String {
        self.bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    va: u64,
    pos: usize,
    is_64: bool,
    rex: u8,
    has_rex: bool,
    p66: bool,
    rep: RepKind,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, DecodeError> {
        let b = *self.data.get(self.pos).ok_or_else(|| {
            DecodeError::unsupported(self.va, self.data, "truncated", "truncated instruction bytes")
        })?;
        self.pos += 1;
        Ok(b)
    }

    fn i8(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from(self.u8()? as i8))
    }

    fn i16(&mut self) -> Result<i64, DecodeError> {
        let b0 = self.u8()?;
        let b1 = self.u8()?;
        Ok(i64::from(i16::from_le_bytes([b0, b1])))
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b0 = self.u8()?;
        let b1 = self.u8()?;
        Ok(u16::from_le_bytes([b0, b1]))
    }

    fn i32(&mut self) -> Result<i64, DecodeError> {
        let mut buf = [0u8; 4];
        for slot in &mut buf {
            *slot = self.u8()?;
        }
        Ok(i64::from(i32::from_le_bytes(buf)))
    }

    fn i64(&mut self) -> Result<i64, DecodeError> {
        let mut buf = [0u8; 8];
        for slot in &mut buf {
            *slot = self.u8()?;
        }
        Ok(i64::from_le_bytes(buf))
    }

    fn rex_w(&self) -> bool {
        self.is_64 && (self.rex & 0x08) != 0
    }

    fn rex_r(&self) -> u8 {
        if self.is_64 && (self.rex & 0x04) != 0 {
            8
        } else {
            0
        }
    }

    fn rex_x(&self) -> u8 {
        if self.is_64 && (self.rex & 0x02) != 0 {
            8
        } else {
            0
        }
    }

    fn rex_b(&self) -> u8 {
        if self.is_64 && (self.rex & 0x01) != 0 {
            8
        } else {
            0
        }
    }

    fn op_size(&self, byte_op: bool) -> Size {
        if byte_op {
            Size::B8
        } else if self.rex_w() {
            Size::B64
        } else if self.p66 {
            Size::B16
        } else {
            Size::B32
        }
    }

    fn stack_size(&self) -> Size {
        if self.is_64 {
            if self.p66 { Size::B16 } else { Size::B64 }
        } else if self.p66 {
            Size::B16
        } else {
            Size::B32
        }
    }

    fn reg_op(&self, raw: u8, size: Size) -> RegOp {
        if size == Size::B8 && !self.has_rex && (4..=7).contains(&raw) {
            RegOp {
                idx: raw - 4,
                size,
                high_byte: true,
            }
        } else {
            RegOp {
                idx: raw,
                size,
                high_byte: false,
            }
        }
    }

    fn decode_imm(&mut self, size: Size) -> Result<Operand, DecodeError> {
        let v = match size {
            Size::B8 => self.i8()?,
            Size::B16 => self.i16()?,
            Size::B32 => self.i32()?,
            Size::B64 => self.i32()?,
        };
        Ok(Operand::Imm(v, size))
    }

    fn decode_modrm(&mut self, size: Size) -> Result<(u8, Operand), DecodeError> {
        let modrm = self.u8()?;
        let md = (modrm >> 6) & 3;
        let reg = ((modrm >> 3) & 7) | self.rex_r();
        let rm_low = modrm & 7;
        let rm = rm_low | self.rex_b();
        if md == 3 {
            return Ok((reg, Operand::Reg(self.reg_op(rm, size))));
        }
        let mut base = None;
        let mut index = None;
        let mut scale = 1u8;
        let mut rip_relative = false;
        let disp: i64;
        if rm_low == 4 {
            let sib = self.u8()?;
            let s = 1u8 << ((sib >> 6) & 3);
            let idx_raw = (sib >> 3) & 7;
            let idx_full = idx_raw | self.rex_x();
            let base_raw = sib & 7;
            let base_full = base_raw | self.rex_b();
            if idx_full != 4 {
                index = Some(idx_full);
                scale = s;
            }
            if md == 0 && base_raw == 5 {
                disp = self.i32()?;
            } else {
                base = Some(base_full);
                disp = match md {
                    1 => self.i8()?,
                    2 => self.i32()?,
                    _ => 0,
                };
            }
        } else if md == 0 && rm_low == 5 {
            disp = self.i32()?;
            if self.is_64 {
                rip_relative = true;
            }
        } else {
            base = Some(rm);
            disp = match md {
                1 => self.i8()?,
                2 => self.i32()?,
                _ => 0,
            };
        }
        Ok((
            reg,
            Operand::Mem(MemOp {
                size,
                base,
                index,
                scale,
                disp,
                rip_relative,
                rip_target: None,
            }),
        ))
    }

    fn finish(
        &self,
        mnemonic: Mnemonic,
        mut ops: Vec<Operand>,
    ) -> Inst {
        let len = self.pos as u8;
        let next_va = self.va.wrapping_add(u64::from(len));
        for op in &mut ops {
            if let Operand::Mem(m) = op
                && m.rip_relative
            {
                m.rip_target = Some((next_va as i64).wrapping_add(m.disp) as u64);
            }
        }
        Inst {
            va: self.va,
            len,
            bytes: self.data[..self.pos].to_vec(),
            mnemonic,
            ops,
        }
    }
}

fn alu_from_group(g: u8) -> Mnemonic {
    match g & 7 {
        0 => Mnemonic::Add,
        1 => Mnemonic::Or,
        2 => Mnemonic::Adc,
        3 => Mnemonic::Sbb,
        4 => Mnemonic::And,
        5 => Mnemonic::Sub,
        6 => Mnemonic::Xor,
        _ => Mnemonic::Cmp,
    }
}

fn shift_from_group(g: u8) -> Option<Mnemonic> {
    match g & 7 {
        0 => Some(Mnemonic::Rol),
        1 => Some(Mnemonic::Ror),
        4 => Some(Mnemonic::Shl),
        5 => Some(Mnemonic::Shr),
        7 => Some(Mnemonic::Sar),
        _ => None,
    }
}

pub fn decode_one(va: u64, data: &[u8], is_64: bool) -> Result<Inst, DecodeError> {
    if data.is_empty() {
        return Err(DecodeError::unsupported(
            va,
            data,
            "empty",
            "no instruction bytes available",
        ));
    }
    let mut c = Cursor {
        data,
        va,
        pos: 0,
        is_64,
        rex: 0,
        has_rex: false,
        p66: false,
        rep: RepKind::None,
    };
    loop {
        if c.pos >= data.len() || c.pos >= 15 {
            return Err(DecodeError::unsupported(
                va,
                data,
                "prefix_overflow",
                "instruction exceeds 15-byte x86 encoding limit",
            ));
        }
        let b = data[c.pos];
        match b {
            0x66 => {
                c.p66 = true;
                c.pos += 1;
            }
            0xF2 => {
                c.rep = RepKind::RepNe;
                c.pos += 1;
            }
            0xF3 => {
                c.rep = RepKind::Rep;
                c.pos += 1;
            }
            0x64 => {
                return Err(DecodeError::unsupported(
                    va,
                    data,
                    "fs_segment",
                    "FS segment prefix (TEB/TLS/SEH) requires Windows runtime emulation",
                ));
            }
            0x65 => {
                return Err(DecodeError::unsupported(
                    va,
                    data,
                    "gs_segment",
                    "GS segment prefix (TEB/PEB/TLS) requires Windows runtime emulation",
                ));
            }
            0x26 | 0x2E | 0x36 | 0x3E | 0x67 | 0xF0 => {
                return Err(DecodeError::unsupported(
                    va,
                    data,
                    "unsupported_prefix",
                    "segment, lock or address-size override prefix is not supported",
                ));
            }
            0x40..=0x4F if is_64 => {
                c.rex = b;
                c.has_rex = true;
                c.pos += 1;
            }
            _ => break,
        }
        if c.has_rex && c.pos < data.len() && (0x40..=0x4F).contains(&data[c.pos]) && is_64 {
            c.rex = data[c.pos];
            c.pos += 1;
        } else if c.has_rex {
            break;
        }
    }
    let op = c.u8()?;
    match op {
        0x90 if !c.has_rex || (c.rex & 0x01) == 0 => Ok(c.finish(Mnemonic::Nop, vec![])),
        0xCC => Ok(c.finish(Mnemonic::Int3, vec![])),
        0xFC => Ok(c.finish(Mnemonic::Cld, vec![])),
        0xFD => Ok(c.finish(Mnemonic::Std, vec![])),
        0xC3 => Ok(c.finish(Mnemonic::Ret, vec![])),
        0xC2 => {
            let imm = c.u16()?;
            Ok(c.finish(Mnemonic::Ret, vec![Operand::Imm(i64::from(imm), Size::B16)]))
        }
        0xC9 => Ok(c.finish(Mnemonic::Leave, vec![])),
        0x98 => Ok(c.finish(Mnemonic::Cbw, vec![Operand::Imm(c.op_size(false).bytes() as i64, Size::B8)])),
        0x99 => Ok(c.finish(Mnemonic::Cwd, vec![Operand::Imm(c.op_size(false).bytes() as i64, Size::B8)])),
        0x50..=0x57 => {
            let reg = (op - 0x50) | c.rex_b();
            let sz = c.stack_size();
            let r = c.reg_op(reg, sz);
            Ok(c.finish(Mnemonic::Push, vec![Operand::Reg(r)]))
        }
        0x58..=0x5F => {
            let reg = (op - 0x58) | c.rex_b();
            let sz = c.stack_size();
            let r = c.reg_op(reg, sz);
            Ok(c.finish(Mnemonic::Pop, vec![Operand::Reg(r)]))
        }
        0x68 => {
            let sz = if c.p66 { Size::B16 } else { Size::B32 };
            let imm = if c.p66 { c.i16()? } else { c.i32()? };
            Ok(c.finish(Mnemonic::Push, vec![Operand::Imm(imm, sz)]))
        }
        0x6A => {
            let imm = c.i8()?;
            Ok(c.finish(Mnemonic::Push, vec![Operand::Imm(imm, Size::B8)]))
        }
        0x40..=0x47 if !is_64 => {
            let sz = c.op_size(false);
            Ok(c.finish(Mnemonic::Inc, vec![Operand::Reg(c.reg_op(op - 0x40, sz))]))
        }
        0x48..=0x4F if !is_64 => {
            let sz = c.op_size(false);
            Ok(c.finish(Mnemonic::Dec, vec![Operand::Reg(c.reg_op(op - 0x48, sz))]))
        }
        0x91..=0x97 => {
            let sz = c.op_size(false);
            let r1 = c.reg_op(0, sz);
            let r2 = c.reg_op((op - 0x90) | c.rex_b(), sz);
            Ok(c.finish(Mnemonic::Xchg, vec![Operand::Reg(r1), Operand::Reg(r2)]))
        }
        0x00..=0x3D if (op & 0x07) <= 0x05 => {
            let group = op >> 3;
            let low = op & 0x07;
            let mnem = alu_from_group(group);
            let byte_op = (low & 1) == 0;
            let sz = c.op_size(byte_op);
            match low {
                0 | 1 => {
                    let (reg, rm) = c.decode_modrm(sz)?;
                    let r = Operand::Reg(c.reg_op(reg, sz));
                    Ok(c.finish(mnem, vec![rm, r]))
                }
                2 | 3 => {
                    let (reg, rm) = c.decode_modrm(sz)?;
                    let r = Operand::Reg(c.reg_op(reg, sz));
                    Ok(c.finish(mnem, vec![r, rm]))
                }
                4 => {
                    let imm = c.i8()?;
                    let r = Operand::Reg(c.reg_op(0, Size::B8));
                    Ok(c.finish(mnem, vec![r, Operand::Imm(imm, Size::B8)]))
                }
                _ => {
                    let imm = c.decode_imm(sz)?;
                    let r = Operand::Reg(c.reg_op(0, sz));
                    Ok(c.finish(mnem, vec![r, imm]))
                }
            }
        }
        0x63 if is_64 => {
            let dst_sz = c.op_size(false);
            let src_sz = if dst_sz == Size::B64 { Size::B32 } else { dst_sz };
            let (reg, rm) = c.decode_modrm(src_sz)?;
            let r = Operand::Reg(c.reg_op(reg, dst_sz));
            Ok(c.finish(Mnemonic::Movsxd, vec![r, rm]))
        }
        0x69 => {
            let sz = c.op_size(false);
            let (reg, rm) = c.decode_modrm(sz)?;
            let imm = c.decode_imm(sz)?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Imul, vec![r, rm, imm]))
        }
        0x6B => {
            let sz = c.op_size(false);
            let (reg, rm) = c.decode_modrm(sz)?;
            let imm = c.i8()?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Imul, vec![r, rm, Operand::Imm(imm, sz)]))
        }
        0x70..=0x7F => {
            let rel = c.i8()?;
            let target = (va as i64).wrapping_add(c.pos as i64).wrapping_add(rel) as u64;
            Ok(c.finish(Mnemonic::Jcc(Cond::from_code(op - 0x70)), vec![Operand::Imm(target as i64, Size::B64)]))
        }
        0x80..=0x83 => {
            let byte_op = op == 0x80 || op == 0x82;
            let sz = c.op_size(byte_op);
            let (group, rm) = c.decode_modrm(sz)?;
            let imm = if byte_op || op == 0x83 {
                Operand::Imm(c.i8()?, sz)
            } else {
                c.decode_imm(sz)?
            };
            Ok(c.finish(alu_from_group(group), vec![rm, imm]))
        }
        0x84 | 0x85 => {
            let sz = c.op_size(op == 0x84);
            let (reg, rm) = c.decode_modrm(sz)?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Test, vec![rm, r]))
        }
        0x86 | 0x87 => {
            let sz = c.op_size(op == 0x86);
            let (reg, rm) = c.decode_modrm(sz)?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Xchg, vec![rm, r]))
        }
        0x88 | 0x89 => {
            let sz = c.op_size(op == 0x88);
            let (reg, rm) = c.decode_modrm(sz)?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Mov, vec![rm, r]))
        }
        0x8A | 0x8B => {
            let sz = c.op_size(op == 0x8A);
            let (reg, rm) = c.decode_modrm(sz)?;
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Mov, vec![r, rm]))
        }
        0x8D => {
            let sz = c.op_size(false);
            let (reg, rm) = c.decode_modrm(sz)?;
            if !matches!(rm, Operand::Mem(_)) {
                return Err(DecodeError::unsupported(va, data, "lea_nonmem", "LEA with register operand is invalid"));
            }
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Lea, vec![r, rm]))
        }
        0x8F => {
            let sz = c.stack_size();
            let (group, rm) = c.decode_modrm(sz)?;
            if group & 7 != 0 {
                return Err(DecodeError::unsupported(va, data, "xop", "unsupported 0x8F opcode extension"));
            }
            Ok(c.finish(Mnemonic::Pop, vec![rm]))
        }
        0xA0 | 0xA1 => {
            let sz = if op == 0xA0 { Size::B8 } else { c.op_size(false) };
            let disp = if is_64 { c.i64()? } else { i64::from(c.i32()? as u32) };
            let mem = Operand::Mem(MemOp {
                size: sz,
                base: None,
                index: None,
                scale: 1,
                disp,
                rip_relative: false,
                rip_target: None,
            });
            let r = Operand::Reg(c.reg_op(0, sz));
            Ok(c.finish(Mnemonic::Mov, vec![r, mem]))
        }
        0xA2 | 0xA3 => {
            let sz = if op == 0xA2 { Size::B8 } else { c.op_size(false) };
            let disp = if is_64 { c.i64()? } else { i64::from(c.i32()? as u32) };
            let mem = Operand::Mem(MemOp {
                size: sz,
                base: None,
                index: None,
                scale: 1,
                disp,
                rip_relative: false,
                rip_target: None,
            });
            let r = Operand::Reg(c.reg_op(0, sz));
            Ok(c.finish(Mnemonic::Mov, vec![mem, r]))
        }
        0xA4 | 0xA5 => {
            let sz = if op == 0xA4 { Size::B8 } else { c.op_size(false) };
            Ok(c.finish(Mnemonic::Movs(sz, c.rep), vec![]))
        }
        0xA6 | 0xA7 => {
            let sz = if op == 0xA6 { Size::B8 } else { c.op_size(false) };
            Ok(c.finish(Mnemonic::Cmps(sz, c.rep), vec![]))
        }
        0xAA | 0xAB => {
            let sz = if op == 0xAA { Size::B8 } else { c.op_size(false) };
            Ok(c.finish(Mnemonic::Stos(sz, c.rep), vec![]))
        }
        0xAE | 0xAF => {
            let sz = if op == 0xAE { Size::B8 } else { c.op_size(false) };
            Ok(c.finish(Mnemonic::Scas(sz, c.rep), vec![]))
        }
        0xA8 => {
            let imm = c.i8()?;
            let r = Operand::Reg(c.reg_op(0, Size::B8));
            Ok(c.finish(Mnemonic::Test, vec![r, Operand::Imm(imm, Size::B8)]))
        }
        0xA9 => {
            let sz = c.op_size(false);
            let imm = c.decode_imm(sz)?;
            let r = Operand::Reg(c.reg_op(0, sz));
            Ok(c.finish(Mnemonic::Test, vec![r, imm]))
        }
        0xB0..=0xB7 => {
            let reg = (op - 0xB0) | c.rex_b();
            let imm = c.i8()?;
            let r = Operand::Reg(c.reg_op(reg, Size::B8));
            Ok(c.finish(Mnemonic::Mov, vec![r, Operand::Imm(imm, Size::B8)]))
        }
        0xB8..=0xBF => {
            let reg = (op - 0xB8) | c.rex_b();
            let sz = c.op_size(false);
            let imm = match sz {
                Size::B16 => c.i16()?,
                Size::B32 => c.i32()?,
                Size::B64 => c.i64()?,
                Size::B8 => c.i8()?,
            };
            let r = Operand::Reg(c.reg_op(reg, sz));
            Ok(c.finish(Mnemonic::Mov, vec![r, Operand::Imm(imm, sz)]))
        }
        0xC0 | 0xC1 => {
            let sz = c.op_size(op == 0xC0);
            let (group, rm) = c.decode_modrm(sz)?;
            let Some(mnem) = shift_from_group(group) else {
                return Err(DecodeError::unsupported(va, data, "rotate_carry", "RCL/RCR rotate-through-carry is not supported"));
            };
            let imm = c.u8()?;
            Ok(c.finish(mnem, vec![rm, Operand::Imm(i64::from(imm), Size::B8)]))
        }
        0xC6 | 0xC7 => {
            let sz = c.op_size(op == 0xC6);
            let (group, rm) = c.decode_modrm(sz)?;
            if (group & 7) != 0 {
                return Err(DecodeError::unsupported(va, data, "mov_imm_ext", "unsupported C6/C7 opcode extension"));
            }
            let imm = c.decode_imm(sz)?;
            Ok(c.finish(Mnemonic::Mov, vec![rm, imm]))
        }
        0xD0 | 0xD1 => {
            let sz = c.op_size(op == 0xD0);
            let (group, rm) = c.decode_modrm(sz)?;
            let Some(mnem) = shift_from_group(group) else {
                return Err(DecodeError::unsupported(va, data, "rotate_carry", "RCL/RCR rotate-through-carry is not supported"));
            };
            Ok(c.finish(mnem, vec![rm, Operand::Imm(1, Size::B8)]))
        }
        0xD2 | 0xD3 => {
            let sz = c.op_size(op == 0xD2);
            let (group, rm) = c.decode_modrm(sz)?;
            let Some(mnem) = shift_from_group(group) else {
                return Err(DecodeError::unsupported(va, data, "rotate_carry", "RCL/RCR rotate-through-carry is not supported"));
            };
            let cl = Operand::Reg(RegOp { idx: 1, size: Size::B8, high_byte: false });
            Ok(c.finish(mnem, vec![rm, cl]))
        }
        0xE8 => {
            let rel = c.i32()?;
            let target = (va as i64).wrapping_add(c.pos as i64).wrapping_add(rel) as u64;
            Ok(c.finish(Mnemonic::Call, vec![Operand::Imm(target as i64, Size::B64)]))
        }
        0xE9 => {
            let rel = c.i32()?;
            let target = (va as i64).wrapping_add(c.pos as i64).wrapping_add(rel) as u64;
            Ok(c.finish(Mnemonic::Jmp, vec![Operand::Imm(target as i64, Size::B64)]))
        }
        0xEB => {
            let rel = c.i8()?;
            let target = (va as i64).wrapping_add(c.pos as i64).wrapping_add(rel) as u64;
            Ok(c.finish(Mnemonic::Jmp, vec![Operand::Imm(target as i64, Size::B64)]))
        }
        0xF6 | 0xF7 => {
            let sz = c.op_size(op == 0xF6);
            let (group, rm) = c.decode_modrm(sz)?;
            match group & 7 {
                0 | 1 => {
                    let imm = c.decode_imm(sz)?;
                    Ok(c.finish(Mnemonic::Test, vec![rm, imm]))
                }
                2 => Ok(c.finish(Mnemonic::Not, vec![rm])),
                3 => Ok(c.finish(Mnemonic::Neg, vec![rm])),
                4 => Ok(c.finish(Mnemonic::Mul, vec![rm])),
                5 => Ok(c.finish(Mnemonic::Imul, vec![rm])),
                6 => Ok(c.finish(Mnemonic::Div, vec![rm])),
                _ => Ok(c.finish(Mnemonic::Idiv, vec![rm])),
            }
        }
        0xFE => {
            let (group, rm) = c.decode_modrm(Size::B8)?;
            match group & 7 {
                0 => Ok(c.finish(Mnemonic::Inc, vec![rm])),
                1 => Ok(c.finish(Mnemonic::Dec, vec![rm])),
                _ => Err(DecodeError::unsupported(va, data, "fe_ext", "unsupported FE opcode extension")),
            }
        }
        0xFF => {
            let (group, rm_default) = c.decode_modrm(c.op_size(false))?;
            match group & 7 {
                0 => Ok(c.finish(Mnemonic::Inc, vec![rm_default])),
                1 => Ok(c.finish(Mnemonic::Dec, vec![rm_default])),
                2 => {
                    let ptr = match rm_default {
                        Operand::Reg(mut r) => {
                            r.size = if is_64 { Size::B64 } else { Size::B32 };
                            Operand::Reg(r)
                        }
                        Operand::Mem(mut m) => {
                            m.size = if is_64 { Size::B64 } else { Size::B32 };
                            Operand::Mem(m)
                        }
                        other => other,
                    };
                    Ok(c.finish(Mnemonic::Call, vec![ptr]))
                }
                4 => {
                    let ptr = match rm_default {
                        Operand::Reg(mut r) => {
                            r.size = if is_64 { Size::B64 } else { Size::B32 };
                            Operand::Reg(r)
                        }
                        Operand::Mem(mut m) => {
                            m.size = if is_64 { Size::B64 } else { Size::B32 };
                            Operand::Mem(m)
                        }
                        other => other,
                    };
                    Ok(c.finish(Mnemonic::Jmp, vec![ptr]))
                }
                6 => {
                    let ptr = match rm_default {
                        Operand::Reg(mut r) => {
                            r.size = c.stack_size();
                            Operand::Reg(r)
                        }
                        Operand::Mem(mut m) => {
                            m.size = c.stack_size();
                            Operand::Mem(m)
                        }
                        other => other,
                    };
                    Ok(c.finish(Mnemonic::Push, vec![ptr]))
                }
                _ => Err(DecodeError::unsupported(va, data, "ff_ext", "unsupported FF opcode extension")),
            }
        }
        0x0F => {
            let op2 = c.u8()?;
            match op2 {
                0x0B => Ok(c.finish(Mnemonic::Ud2, vec![])),
                0x05 => Err(DecodeError::unsupported(
                    va,
                    data,
                    "syscall",
                    "SYSCALL instruction requires kernel ABI translation and is unsupported",
                )),
                0x31 => Err(DecodeError::unsupported(
                    va,
                    data,
                    "rdtsc",
                    "RDTSC hardware timestamp instruction is unsupported in static recompilation",
                )),
                0x34 => Err(DecodeError::unsupported(
                    va,
                    data,
                    "sysenter",
                    "SYSENTER instruction requires kernel ABI translation and is unsupported",
                )),
                0xA2 => Err(DecodeError::unsupported(
                    va,
                    data,
                    "cpuid",
                    "CPUID instruction is unsupported in static recompilation",
                )),
                0x1E if c.rep == RepKind::Rep => {
                    let b3 = c.u8()?;
                    if b3 == 0xFA || b3 == 0xFB {
                        Ok(c.finish(Mnemonic::Nop, vec![]))
                    } else {
                        Err(DecodeError::unsupported(va, data, "0f_1e", "unsupported CET instruction"))
                    }
                }
                0x1F => {
                    let _ = c.decode_modrm(c.op_size(false))?;
                    Ok(c.finish(Mnemonic::Nop, vec![]))
                }
                0x40..=0x4F => {
                    let sz = c.op_size(false);
                    let (reg, rm) = c.decode_modrm(sz)?;
                    let r = Operand::Reg(c.reg_op(reg, sz));
                    Ok(c.finish(Mnemonic::Cmov(Cond::from_code(op2 - 0x40)), vec![r, rm]))
                }
                0x80..=0x8F => {
                    let rel = c.i32()?;
                    let target = (va as i64).wrapping_add(c.pos as i64).wrapping_add(rel) as u64;
                    Ok(c.finish(
                        Mnemonic::Jcc(Cond::from_code(op2 - 0x80)),
                        vec![Operand::Imm(target as i64, Size::B64)],
                    ))
                }
                0x90..=0x9F => {
                    let (_, rm) = c.decode_modrm(Size::B8)?;
                    Ok(c.finish(Mnemonic::Set(Cond::from_code(op2 - 0x90)), vec![rm]))
                }
                0xAF => {
                    let sz = c.op_size(false);
                    let (reg, rm) = c.decode_modrm(sz)?;
                    let r = Operand::Reg(c.reg_op(reg, sz));
                    Ok(c.finish(Mnemonic::Imul, vec![r, rm]))
                }
                0xB6 | 0xB7 => {
                    let dst_sz = c.op_size(false);
                    let src_sz = if op2 == 0xB6 { Size::B8 } else { Size::B16 };
                    let (reg, rm) = c.decode_modrm(src_sz)?;
                    let r = Operand::Reg(c.reg_op(reg, dst_sz));
                    Ok(c.finish(Mnemonic::Movzx, vec![r, rm]))
                }
                0xBE | 0xBF => {
                    let dst_sz = c.op_size(false);
                    let src_sz = if op2 == 0xBE { Size::B8 } else { Size::B16 };
                    let (reg, rm) = c.decode_modrm(src_sz)?;
                    let r = Operand::Reg(c.reg_op(reg, dst_sz));
                    Ok(c.finish(Mnemonic::Movsx, vec![r, rm]))
                }
                _ => Err(DecodeError::unsupported(
                    va,
                    data,
                    &format!("0f_{op2:02x}"),
                    "unrecognized or unsupported two-byte x86/x86-64 opcode",
                )),
            }
        }
        0xCD => Err(DecodeError::unsupported(
            va,
            data,
            "int_imm",
            "software interrupt (INT imm8) is unsupported",
        )),
        0xC4 | 0xC5 => Err(DecodeError::unsupported(
            va,
            data,
            "avx_vex",
            "AVX/VEX vector instructions are unsupported",
        )),
        0xD8..=0xDF => Err(DecodeError::unsupported(
            va,
            data,
            "x87_fpu",
            "x87 floating-point instructions are unsupported",
        )),
        0xE4..=0xE7 | 0xEC..=0xEF => Err(DecodeError::unsupported(
            va,
            data,
            "port_io",
            "privileged I/O port instructions (IN/OUT) are unsupported",
        )),
        other => Err(DecodeError::unsupported(
            va,
            data,
            &format!("op_{other:02x}"),
            "unrecognized or unsupported x86/x86-64 opcode",
        )),
    }
}

pub fn reg_name(r: RegOp, is_64: bool) -> &'static str {
    if r.high_byte {
        return match r.idx {
            0 => "ah",
            1 => "ch",
            2 => "dh",
            3 => "bh",
            _ => "?",
        };
    }
    const R64: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    const R32: [&str; 16] = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d",
        "r12d", "r13d", "r14d", "r15d",
    ];
    const R16: [&str; 16] = [
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w",
        "r13w", "r14w", "r15w",
    ];
    const R8: [&str; 16] = [
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
        "r13b", "r14b", "r15b",
    ];
    let i = (r.idx & 15) as usize;
    match r.size {
        Size::B64 => R64[i],
        Size::B32 => {
            if is_64 || i < 8 {
                R32[i]
            } else {
                "?"
            }
        }
        Size::B16 => R16[i],
        Size::B8 => R8[i],
    }
}
