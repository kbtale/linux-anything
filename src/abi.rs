use crate::{
    build,
    conditions::{MacroEnv, State, states_strict},
    syntax::{self, text, walk},
};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Compare C/C++ and external caller struct layouts across ABIs")]
    Abi {
        library: PathBuf,
        #[arg(long)]
        caller: Option<PathBuf>,
        #[arg(long, default_value = "windows-x86_64")]
        source_target: String,
        #[arg(long, default_value = "linux-x86_64")]
        target: String,
        #[arg(long)]
        pack: Option<usize>,
        #[arg(short = 'D', long)]
        define: Vec<String>,
        #[arg(short = 'U', long)]
        undef: Vec<String>,
        #[arg(long)]
        compiler: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct AbiModel {
    pub name: &'static str,
    pub ptr: usize,
    pub long: usize,
    pub wchar: usize,
    pub long_double: usize,
    pub char_signed: bool,
}

pub fn model(name: &str) -> Result<AbiModel> {
    Ok(match name {
        "windows-x86_64" | "windows-x64" | "win64" => AbiModel {
            name: "windows-x86_64",
            ptr: 8,
            long: 4,
            wchar: 2,
            long_double: 8,
            char_signed: true,
        },
        "windows-x86" | "win32" => AbiModel {
            name: "windows-x86",
            ptr: 4,
            long: 4,
            wchar: 2,
            long_double: 8,
            char_signed: true,
        },
        "linux-x86_64" | "linux-x64" | "linux-amd64" => AbiModel {
            name: "linux-x86_64",
            ptr: 8,
            long: 8,
            wchar: 4,
            long_double: 16,
            char_signed: true,
        },
        "linux-arm64" | "linux-aarch64" => AbiModel {
            name: "linux-arm64",
            ptr: 8,
            long: 8,
            wchar: 4,
            long_double: 16,
            char_signed: false,
        },
        _ => bail!("unsupported ABI target {name}"),
    })
}

fn apply_compiler_sizes(mut m: AbiModel, env: &MacroEnv, os: &str) -> AbiModel {
    if let Some(v) = env.get_int("__SIZEOF_POINTER__", os)
        && matches!(v, 4 | 8)
    {
        m.ptr = v as usize;
    }
    if let Some(v) = env.get_int("__SIZEOF_LONG__", os)
        && matches!(v, 4 | 8)
    {
        m.long = v as usize;
    }
    if let Some(v) = env.get_int("__SIZEOF_WCHAR_T__", os)
        && matches!(v, 2 | 4)
    {
        m.wchar = v as usize;
    }
    m
}

fn target_os(name: &str) -> &'static str {
    if name.starts_with("windows") || name.starts_with("win") {
        "windows"
    } else if name.starts_with("mac") || name.starts_with("darwin") {
        "macos"
    } else {
        "linux"
    }
}

#[derive(Debug, Clone)]
struct RawField {
    name: String,
    ty: String,
    count: usize,
}

#[derive(Debug, Clone)]
struct RawStruct {
    name: String,
    pack: Option<usize>,
    fields: Vec<RawField>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FieldLayout {
    pub name: String,
    pub ty: String,
    pub offset: usize,
    pub size: usize,
    pub align: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StructLayout {
    pub name: String,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<FieldLayout>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbiMismatch {
    pub struct_name: String,
    pub kind: String,
    pub field: Option<String>,
    pub detail: String,
    pub left: String,
    pub right: String,
}

fn type_size_align(
    raw: &str,
    abi: AbiModel,
    known: &BTreeMap<String, StructLayout>,
) -> Option<(usize, usize)> {
    let clean = raw
        .replace("const ", "")
        .replace("volatile ", "")
        .replace("struct ", "")
        .replace("enum ", "")
        .replace("ctypes.", "")
        .trim()
        .to_string();
    if clean.ends_with('*')
        || clean.starts_with("*const ")
        || clean.starts_with("*mut ")
        || matches!(
            clean.as_str(),
            "HANDLE"
                | "HWND"
                | "LPVOID"
                | "PVOID"
                | "LPCWSTR"
                | "LPWSTR"
                | "LPCSTR"
                | "LPSTR"
                | "c_void_p"
                | "c_char_p"
                | "c_wchar_p"
                | "IntPtr"
                | "UIntPtr"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "c_size_t"
                | "c_ssize_t"
                | "usize"
                | "isize"
        )
    {
        return Some((abi.ptr, abi.ptr));
    }
    let normalized = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    let prim = match normalized.as_str() {
        "char" | "signed char" | "unsigned char" | "bool" | "_Bool" | "int8_t" | "uint8_t"
        | "BYTE" | "i8" | "u8" | "byte" | "sbyte" | "c_char" | "c_byte" | "c_ubyte" | "c_int8"
        | "c_uint8" | "c_bool" => (1, 1),
        "short" | "short int" | "signed short" | "unsigned short" | "unsigned short int"
        | "int16_t" | "uint16_t" | "WORD" | "i16" | "u16" | "ushort" | "c_short" | "c_ushort"
        | "c_int16" | "c_uint16" => (2, 2),
        "int" | "signed" | "signed int" | "unsigned" | "unsigned int" | "int32_t" | "uint32_t"
        | "DWORD" | "BOOL" | "i32" | "u32" | "uint" | "c_int" | "c_uint" | "c_int32"
        | "c_uint32" | "float" | "f32" | "c_float" => (4, 4),
        "long" | "long int" | "signed long" | "unsigned long" | "unsigned long int" | "LONG"
        | "ULONG" | "c_long" | "c_ulong" => (abi.long, abi.long),
        "long long"
        | "long long int"
        | "signed long long"
        | "unsigned long long"
        | "unsigned long long int"
        | "int64_t"
        | "uint64_t"
        | "LONGLONG"
        | "ULONGLONG"
        | "QWORD"
        | "i64"
        | "u64"
        | "c_longlong"
        | "c_ulonglong"
        | "c_int64"
        | "c_uint64"
        | "double"
        | "f64"
        | "c_double" => {
            let align = if abi.ptr == 4 && abi.name.starts_with("linux") {
                4
            } else {
                8
            };
            (8, align)
        }
        "wchar_t" | "WCHAR" | "c_wchar" => (abi.wchar, abi.wchar),
        "long double" => (abi.long_double, abi.long_double.min(16)),
        other => {
            let s = known.get(other)?;
            return Some((s.size, s.align));
        }
    };
    Some(prim)
}

fn layout_structs(
    raw: &[RawStruct],
    abi: AbiModel,
    override_pack: Option<usize>,
) -> Vec<StructLayout> {
    let mut known = BTreeMap::new();
    let mut out = Vec::new();
    for s in raw {
        let pack = override_pack.or(s.pack).filter(|&p| p > 0);
        let mut offset = 0usize;
        let mut max_align = 1usize;
        let mut fields = Vec::new();
        for f in &s.fields {
            let Some((elem_size, elem_align)) = type_size_align(&f.ty, abi, &known) else {
                continue;
            };
            let align = pack.map_or(elem_align, |p| elem_align.min(p)).max(1);
            let rem = offset % align;
            if rem != 0 {
                offset += align - rem;
            }
            let total = elem_size.saturating_mul(f.count.max(1));
            fields.push(FieldLayout {
                name: f.name.clone(),
                ty: if f.count > 1 {
                    format!("{}[{}]", f.ty, f.count)
                } else {
                    f.ty.clone()
                },
                offset,
                size: total,
                align,
            });
            offset += total;
            if align > max_align {
                max_align = align;
            }
        }
        let rem = offset % max_align;
        if rem != 0 {
            offset += max_align - rem;
        }
        let sl = StructLayout {
            name: s.name.clone(),
            size: offset,
            align: max_align,
            fields,
        };
        known.insert(s.name.clone(), sl.clone());
        out.push(sl);
    }
    out
}

fn pragma_packs(src: &str) -> Vec<Option<usize>> {
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut cur: Option<usize> = None;
    let mut out = Vec::new();
    for line in src.lines() {
        out.push(cur);
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("#pragma") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(inner) = rest
            .strip_prefix("pack")
            .and_then(|s| s.trim().strip_prefix('('))
            .and_then(|s| s.split(')').next())
        {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            match parts.as_slice() {
                [""] => cur = None,
                ["push"] => stack.push(cur),
                ["push", n] => {
                    stack.push(cur);
                    cur = n.parse::<usize>().ok().filter(|&v| v > 0);
                }
                ["pop"] => cur = stack.pop().flatten(),
                [n] => cur = n.parse::<usize>().ok().filter(|&v| v > 0),
                _ => {}
            }
        }
    }
    out
}

fn parse_c_structs(src: &str, os: &str, env: &MacroEnv) -> Result<Vec<RawStruct>> {
    let mut parser = syntax::parser("C++")?;
    let tree = parser.parse(src, None).context("parse C/C++ struct file")?;
    let root = tree.root_node();
    let mut ignored = vec![false; src.lines().count()];
    walk(root, |n| {
        if n.kind().contains("comment") || n.kind().contains("string_literal") {
            for r in n.start_position().row + 1..=n.end_position().row {
                if let Some(v) = ignored.get_mut(r) {
                    *v = true;
                }
            }
        }
    });
    let st = states_strict(src, os, &ignored, env);
    let packs = pragma_packs(src);
    let mut out = Vec::new();
    walk(root, |node| {
        if node.kind() != "struct_specifier" {
            return;
        }
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let row = node.start_position().row;
        if st.get(row).copied() == Some(State::Disabled) {
            return;
        }
        let mut name = node
            .child_by_field_name("name")
            .map(|n| text(n, src).to_string());
        if name.is_none()
            && let Some(parent) = node.parent()
            && parent.kind() == "type_definition"
            && let Some(dec) = parent.child_by_field_name("declarator")
        {
            name = Some(text(dec, src).trim().to_string());
        }
        let Some(struct_name) = name.filter(|s| !s.is_empty()) else {
            return;
        };
        let packed_attr = text(node, src).contains("packed")
            || node
                .parent()
                .is_some_and(|p| text(p, src).contains("__attribute__((packed))"));
        let pack = if packed_attr {
            Some(1)
        } else {
            packs.get(row).copied().flatten()
        };
        let mut fields = Vec::new();
        walk(body, |child| {
            if child.kind() != "field_declaration" {
                return;
            }
            if st.get(child.start_position().row).copied() == Some(State::Disabled) {
                return;
            }
            let Some(ty_node) = child.child_by_field_name("type") else {
                return;
            };
            let Some(dec_node) = child.child_by_field_name("declarator") else {
                return;
            };
            let base_ty = text(ty_node, src).trim().to_string();
            let raw_dec = text(dec_node, src).trim();
            let is_ptr = raw_dec.starts_with('*');
            let (fname, count) = if let Some((left, right)) = raw_dec.split_once('[') {
                let n = right
                    .split(']')
                    .next()
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(1);
                (left.trim().trim_start_matches('*').to_string(), n)
            } else {
                (raw_dec.trim_start_matches('*').to_string(), 1)
            };
            let ty = if is_ptr {
                format!("{base_ty}*")
            } else {
                base_ty
            };
            fields.push(RawField {
                name: fname,
                ty,
                count,
            });
        });
        if !fields.is_empty() {
            out.push(RawStruct {
                name: struct_name,
                pack,
                fields,
            });
        }
    });
    Ok(out)
}

fn parse_py_structs(src: &str) -> Result<Vec<RawStruct>> {
    let mut parser = syntax::parser("Python")?;
    let tree = parser.parse(src, None).context("parse Python caller")?;
    let mut out = Vec::new();
    walk(tree.root_node(), |node| {
        if node.kind() != "class_definition" {
            return;
        }
        let header = node
            .child_by_field_name("superclasses")
            .map_or("", |n| text(n, src));
        if !header.contains("Structure") {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .map(|n| text(n, src).to_string())
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let mut pack = None;
        let mut fields = Vec::new();
        walk(body, |n| {
            if n.kind() != "assignment" {
                return;
            }
            let (Some(left), Some(right)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ) else {
                return;
            };
            let lhs = text(left, src).trim();
            if lhs == "_pack_" {
                pack = text(right, src)
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0);
            } else if lhs == "_fields_" && right.kind() == "list" {
                let mut c = right.walk();
                for item in right.named_children(&mut c) {
                    if item.kind() != "tuple" {
                        continue;
                    }
                    let (Some(fn_node), Some(ft_node)) = (item.named_child(0), item.named_child(1))
                    else {
                        continue;
                    };
                    let fname = text(fn_node, src)
                        .trim()
                        .trim_matches(['\'', '"'])
                        .to_string();
                    let fty_raw = text(ft_node, src).trim();
                    let (ty, count) = if let Some((l, r)) = fty_raw.split_once('*') {
                        (l.trim().to_string(), r.trim().parse::<usize>().unwrap_or(1))
                    } else {
                        (fty_raw.to_string(), 1)
                    };
                    fields.push(RawField {
                        name: fname,
                        ty,
                        count,
                    });
                }
            }
        });
        if !fields.is_empty() {
            out.push(RawStruct { name, pack, fields });
        }
    });
    Ok(out)
}

fn parse_rust_structs(src: &str) -> Result<Vec<RawStruct>> {
    let mut parser = syntax::parser("Rust")?;
    let tree = parser.parse(src, None).context("parse Rust caller")?;
    let mut out = Vec::new();
    walk(tree.root_node(), |node| {
        if node.kind() != "struct_item" {
            return;
        }
        let mut repr_c = false;
        let mut pack = None;
        let mut sib = node.prev_named_sibling();
        while let Some(prev) = sib {
            if prev.kind() != "attribute_item" {
                break;
            }
            let raw = text(prev, src);
            if raw.contains("repr(") && raw.contains('C') {
                repr_c = true;
                if let Some(p) = raw
                    .split("packed(")
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .and_then(|s| s.trim().parse::<usize>().ok())
                {
                    pack = Some(p);
                } else if raw.contains("packed") {
                    pack = Some(1);
                }
            }
            sib = prev.prev_named_sibling();
        }
        if !repr_c {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .map(|n| text(n, src).to_string())
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let mut fields = Vec::new();
        let mut c = body.walk();
        for f in body.named_children(&mut c) {
            if f.kind() != "field_declaration" {
                continue;
            }
            let (Some(n), Some(t)) = (f.child_by_field_name("name"), f.child_by_field_name("type"))
            else {
                continue;
            };
            let t_raw = text(t, src).trim();
            let (ty, count) = if let Some(inner) =
                t_raw.strip_prefix('[').and_then(|v| v.strip_suffix(']'))
                && let Some((elem, cnt)) = inner.split_once(';')
            {
                (
                    elem.trim().to_string(),
                    cnt.trim().parse::<usize>().unwrap_or(1),
                )
            } else {
                (t_raw.to_string(), 1)
            };
            fields.push(RawField {
                name: text(n, src).trim().to_string(),
                ty,
                count,
            });
        }
        if !fields.is_empty() {
            out.push(RawStruct { name, pack, fields });
        }
    });
    Ok(out)
}

fn parse_cs_structs(src: &str) -> Result<Vec<RawStruct>> {
    let mut parser = syntax::parser("C#")?;
    let tree = parser.parse(src, None).context("parse C# caller")?;
    let mut out = Vec::new();
    walk(tree.root_node(), |node| {
        if node.kind() != "struct_declaration" {
            return;
        }
        let mut sequential = false;
        let mut pack = None;
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            if child.kind() == "attribute_list" {
                let raw = text(child, src);
                if raw.contains("StructLayout") && raw.contains("Sequential") {
                    sequential = true;
                    if let Some(p) = raw
                        .split("Pack")
                        .nth(1)
                        .and_then(|s| s.split('=').nth(1))
                        .and_then(|s| s.split([',', ')']).next())
                        .and_then(|s| s.trim().parse::<usize>().ok())
                    {
                        pack = Some(p);
                    }
                }
            }
        }
        if !sequential {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .map(|n| text(n, src).to_string())
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let mut fields = Vec::new();
        let mut bc = body.walk();
        for item in body.named_children(&mut bc) {
            if item.kind() != "field_declaration" {
                continue;
            }
            let raw = text(item, src).trim().trim_end_matches(';');
            let parts: Vec<&str> = raw.split_whitespace().collect();
            if parts.len() >= 2 {
                let fname = parts.last().unwrap().trim_end_matches(';').to_string();
                let ty = parts[parts.len() - 2].to_string();
                fields.push(RawField {
                    name: fname,
                    ty,
                    count: 1,
                });
            }
        }
        if !fields.is_empty() {
            out.push(RawStruct { name, pack, fields });
        }
    });
    Ok(out)
}

fn parse_file_structs(path: &Path, os: &str, env: &MacroEnv) -> Result<Vec<RawStruct>> {
    let src = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "py" | "pyw" => parse_py_structs(&src),
        "rs" => parse_rust_structs(&src),
        "cs" => parse_cs_structs(&src),
        _ => parse_c_structs(&src, os, env),
    }
}

fn compare_layouts(
    kind: &str,
    left_label: &str,
    left: &[StructLayout],
    right_label: &str,
    right: &[StructLayout],
    out: &mut Vec<AbiMismatch>,
) {
    for l in left {
        let Some(r) = right.iter().find(|x| x.name == l.name) else {
            continue;
        };
        if l.size != r.size {
            out.push(AbiMismatch {
                struct_name: l.name.clone(),
                kind: format!("{kind}-size"),
                field: None,
                detail: format!(
                    "struct {} total size differs between {left_label} and {right_label}",
                    l.name
                ),
                left: l.size.to_string(),
                right: r.size.to_string(),
            });
        }
        if l.align != r.align {
            out.push(AbiMismatch {
                struct_name: l.name.clone(),
                kind: format!("{kind}-align"),
                field: None,
                detail: format!(
                    "struct {} alignment differs between {left_label} and {right_label}",
                    l.name
                ),
                left: l.align.to_string(),
                right: r.align.to_string(),
            });
        }
        if l.fields.len() != r.fields.len() {
            out.push(AbiMismatch {
                struct_name: l.name.clone(),
                kind: format!("{kind}-field-count"),
                field: None,
                detail: format!(
                    "struct {} field count differs between {left_label} and {right_label}",
                    l.name
                ),
                left: l.fields.len().to_string(),
                right: r.fields.len().to_string(),
            });
            continue;
        }
        for (lf, rf) in l.fields.iter().zip(&r.fields) {
            if lf.offset != rf.offset || lf.size != rf.size {
                out.push(AbiMismatch {
                    struct_name: l.name.clone(),
                    kind: format!("{kind}-field"),
                    field: Some(lf.name.clone()),
                    detail: format!(
                        "field {} ({} vs {}) layout differs between {left_label} and {right_label}",
                        lf.name, lf.ty, rf.ty
                    ),
                    left: format!("offset={}, size={}, align={}", lf.offset, lf.size, lf.align),
                    right: format!("offset={}, size={}, align={}", rf.offset, rf.size, rf.align),
                });
            }
        }
    }
}

impl Action {
    pub fn run(&self, json_output: bool) -> Result<ExitCode> {
        let Self::Abi {
            library,
            caller,
            source_target,
            target,
            pack,
            define,
            undef,
            compiler,
        } = self;
        ensure!(
            library.is_file(),
            "library file not found: {}",
            library.display()
        );
        let src_abi = model(source_target)?;
        let mut dst_abi = model(target)?;
        let mut env = MacroEnv::from_flags(define, undef);
        if let Some(cc) = compiler {
            let probed = build::probe_compiler_macros(cc, &[])?;
            dst_abi = apply_compiler_sizes(dst_abi, &probed, target_os(target));
            let mut merged = probed;
            merged.merge(&env);
            env = merged;
        }
        let lib_raw_src = parse_file_structs(library, target_os(source_target), &env)?;
        let lib_raw_dst = parse_file_structs(library, target_os(target), &env)?;
        ensure!(
            !lib_raw_src.is_empty() || !lib_raw_dst.is_empty(),
            "no structs found in {}",
            library.display()
        );
        let src_layouts = layout_structs(&lib_raw_src, src_abi, *pack);
        let dst_layouts = layout_structs(&lib_raw_dst, dst_abi, *pack);
        let mut mismatches = Vec::new();
        compare_layouts(
            "cross-abi",
            src_abi.name,
            &src_layouts,
            dst_abi.name,
            &dst_layouts,
            &mut mismatches,
        );
        let caller_layouts = if let Some(cpath) = caller {
            ensure!(
                cpath.is_file(),
                "caller file not found: {}",
                cpath.display()
            );
            let craw = parse_file_structs(cpath, target_os(target), &env)?;
            let cl = layout_structs(&craw, dst_abi, *pack);
            compare_layouts(
                "caller-library",
                "library",
                &dst_layouts,
                "caller",
                &cl,
                &mut mismatches,
            );
            cl
        } else {
            Vec::new()
        };
        let status = if mismatches.is_empty() {
            "compatible"
        } else {
            "mismatch"
        };
        let result = json!({
            "schema_version": 1,
            "status": status,
            "source_target": src_abi.name,
            "target": dst_abi.name,
            "source_abi": src_abi,
            "target_abi": dst_abi,
            "source_structs": src_layouts,
            "structs": dst_layouts,
            "caller_structs": caller_layouts,
            "mismatches": mismatches,
        });
        if json_output {
            println!("{}", serde_json::to_string_pretty(&result)?);
        } else {
            println!(
                "{status}: {} structs checked ({} -> {}), {} mismatches",
                dst_layouts.len(),
                src_abi.name,
                dst_abi.name,
                mismatches.len()
            );
            for m in &mismatches {
                println!(
                    "  [{}] {}: {} ({} vs {})",
                    m.kind, m.struct_name, m.detail, m.left, m.right
                );
            }
        }
        Ok(ExitCode::from(u8::from(!mismatches.is_empty())))
    }
}
