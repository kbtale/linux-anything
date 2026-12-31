use super::{archive::safe_rel_path, bundles::OpaqueItem};
use crate::behavior::model::digest;
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Read, Seek, SeekFrom},
    path::Path,
};

#[derive(Debug, Clone, Serialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeImport {
    pub dll: String,
    pub functions: Vec<String>,
    pub delay_loaded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeResource {
    pub resource_type: String,
    pub name: String,
    pub language: u32,
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeInfo {
    pub arch: String,
    pub is_dll: bool,
    pub is_pe32_plus: bool,
    pub characteristics: u16,
    pub timestamp: u32,
    pub entry_rva: u32,
    pub subsystem: u16,
    pub image_base: u64,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub export_name: Option<String>,
    pub exports: Vec<String>,
    pub resources: Vec<PeResource>,
    pub manifest_xml: Option<String>,
    pub requested_execution_level: Option<String>,
    pub version_info: BTreeMap<String, String>,
    pub dialog_count: usize,
    pub string_table_count: usize,
    pub has_signature: bool,
    pub overlay_offset: u64,
    pub overlay_size: u64,
    pub clr_header: Option<(u32, u32)>,
    #[serde(skip)]
    pub rcdata: Vec<(String, Vec<u8>)>,
}

impl PeInfo {
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta < s.raw_size {
                    return s.raw_offset.checked_add(delta).map(|v| v as usize);
                }
                return None;
            }
        }
        None
    }

    pub fn rcdata_bytes(&self, target: &str) -> Option<&[u8]> {
        self.rcdata
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.as_slice())
    }
}

fn u16_le(data: &[u8], off: usize) -> Result<u16> {
    let s = data.get(off..off + 2).context("truncated PE u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(data: &[u8], off: usize) -> Result<u32> {
    let s = data.get(off..off + 4).context("truncated PE u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(data: &[u8], off: usize) -> Result<u64> {
    let s = data.get(off..off + 8).context("truncated PE u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn cstr(data: &[u8], off: usize, limit: usize) -> Option<String> {
    let tail = data.get(off..)?;
    let n = tail.iter().take(limit).position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&tail[..n]).into_owned())
}

fn utf16_z(data: &[u8], off: usize, max_chars: usize) -> Option<(String, usize)> {
    let mut chars = Vec::new();
    let mut pos = off;
    for _ in 0..max_chars {
        let s = data.get(pos..pos + 2)?;
        let unit = u16::from_le_bytes([s[0], s[1]]);
        pos += 2;
        if unit == 0 {
            return Some((String::from_utf16_lossy(&chars), pos));
        }
        chars.push(unit);
    }
    Some((String::from_utf16_lossy(&chars), pos))
}

fn align4(off: usize) -> usize {
    (off + 3) & !3
}

fn parse_version_info(raw: &[u8], out: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while pos + 6 <= raw.len() {
        let Some(slice) = raw.get(pos..pos + 6) else {
            break;
        };
        let w_len = u16::from_le_bytes([slice[0], slice[1]]) as usize;
        let w_val_len = u16::from_le_bytes([slice[2], slice[3]]) as usize;
        let _w_type = u16::from_le_bytes([slice[4], slice[5]]);
        if w_len < 6 {
            break;
        }
        let end = pos.saturating_add(w_len).min(raw.len());
        let Some((key, after_key)) = utf16_z(raw, pos + 6, 128) else {
            break;
        };
        let val_off = align4(after_key);
        if key == "VS_VERSION_INFO" {
            let next = align4(val_off.saturating_add(w_val_len));
            parse_version_block(raw, next, end, out);
            break;
        }
        pos = align4(end);
    }
}

fn parse_version_block(
    raw: &[u8],
    mut pos: usize,
    limit: usize,
    out: &mut BTreeMap<String, String>,
) {
    while pos + 6 <= limit {
        let Some(slice) = raw.get(pos..pos + 6) else {
            break;
        };
        let w_len = u16::from_le_bytes([slice[0], slice[1]]) as usize;
        let w_val_len = u16::from_le_bytes([slice[2], slice[3]]) as usize;
        let w_type = u16::from_le_bytes([slice[4], slice[5]]);
        if w_len < 6 {
            break;
        }
        let end = pos.saturating_add(w_len).min(limit);
        let Some((key, after_key)) = utf16_z(raw, pos + 6, 128) else {
            break;
        };
        let val_off = align4(after_key);
        if key == "StringFileInfo" || key == "VarFileInfo" || (key.len() == 8 && w_val_len == 0) {
            parse_version_block(raw, val_off, end, out);
        } else if w_type == 1 && w_val_len > 0 {
            let byte_len = w_val_len.saturating_mul(2).min(end.saturating_sub(val_off));
            if let Some(vbytes) = raw.get(val_off..val_off + byte_len) {
                let units: Vec<u16> = vbytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .take_while(|&u| u != 0)
                    .collect();
                let val = String::from_utf16_lossy(&units);
                if matches!(
                    key.as_str(),
                    "FileVersion"
                        | "ProductVersion"
                        | "ProductName"
                        | "CompanyName"
                        | "OriginalFilename"
                        | "FileDescription"
                        | "InternalName"
                ) && !val.is_empty()
                {
                    out.insert(key, val);
                }
            }
        }
        let next = align4(end);
        if next <= pos {
            break;
        }
        pos = next;
    }
}

fn parse_execution_level(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    for node in doc.descendants() {
        if node.is_element() && node.tag_name().name() == "requestedExecutionLevel" {
            return node.attribute("level").map(String::from);
        }
    }
    None
}

fn res_type_name(id: u32) -> String {
    match id {
        1 => "RT_CURSOR".into(),
        2 => "RT_BITMAP".into(),
        3 => "RT_ICON".into(),
        4 => "RT_MENU".into(),
        5 => "RT_DIALOG".into(),
        6 => "RT_STRING".into(),
        7 => "RT_FONTDIR".into(),
        8 => "RT_FONT".into(),
        9 => "RT_ACCELERATOR".into(),
        10 => "RT_RCDATA".into(),
        11 => "RT_MESSAGETABLE".into(),
        12 => "RT_GROUP_CURSOR".into(),
        14 => "RT_GROUP_ICON".into(),
        16 => "RT_VERSION".into(),
        24 => "RT_MANIFEST".into(),
        other => format!("RT_{other}"),
    }
}

fn res_entry_name(data: &[u8], base: usize, name_field: u32) -> String {
    if (name_field & 0x8000_0000) != 0 {
        let rel = (name_field & 0x7FFF_FFFF) as usize;
        if let Some(off) = base.checked_add(rel)
            && let Ok(len) = u16_le(data, off)
            && let Some(bytes) = data.get(off + 2..off + 2 + usize::from(len) * 2)
        {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        format!("name_{rel}")
    } else {
        format!("{name_field}")
    }
}

struct RsrcCtx<'a> {
    data: &'a [u8],
    pe: &'a mut PeInfo,
    base: usize,
    max_nodes: usize,
    visited: BTreeSet<usize>,
}

impl<'a> RsrcCtx<'a> {
    fn walk_dir(&mut self, rel: usize, depth: usize, path: &mut [u32; 3], names: &mut [String; 3]) {
        if depth >= 3 || self.max_nodes == 0 {
            return;
        }
        let Some(off) = self.base.checked_add(rel) else {
            return;
        };
        if !self.visited.insert(off) {
            return;
        }
        self.max_nodes -= 1;
        let Ok(n_named) = u16_le(self.data, off + 12) else {
            return;
        };
        let Ok(n_id) = u16_le(self.data, off + 14) else {
            return;
        };
        let total = usize::from(n_named) + usize::from(n_id);
        for i in 0..total.min(512) {
            let e_off = off + 16 + i * 8;
            let (Ok(name_field), Ok(child_field)) =
                (u32_le(self.data, e_off), u32_le(self.data, e_off + 4))
            else {
                break;
            };
            path[depth] = name_field;
            names[depth] = if depth == 0 && (name_field & 0x8000_0000) == 0 {
                res_type_name(name_field)
            } else {
                res_entry_name(self.data, self.base, name_field)
            };
            let child_rel = (child_field & 0x7FFF_FFFF) as usize;
            if (child_field & 0x8000_0000) != 0 {
                self.walk_dir(child_rel, depth + 1, path, names);
            } else {
                let Some(leaf_off) = self.base.checked_add(child_rel) else {
                    continue;
                };
                let (Ok(rva), Ok(size)) =
                    (u32_le(self.data, leaf_off), u32_le(self.data, leaf_off + 4))
                else {
                    continue;
                };
                let rtype = names[0].clone();
                let rname = if depth >= 1 {
                    names[1].clone()
                } else {
                    String::new()
                };
                let lang = if depth >= 2 && (path[2] & 0x8000_0000) == 0 {
                    path[2]
                } else {
                    0
                };
                if rtype == "RT_DIALOG" {
                    self.pe.dialog_count += 1;
                } else if rtype == "RT_STRING" {
                    self.pe.string_table_count += 1;
                }
                if let Some(raw_off) = self.pe.rva_to_offset(rva)
                    && let Some(raw) = self
                        .data
                        .get(raw_off..raw_off.saturating_add(size as usize))
                {
                    if rtype == "RT_MANIFEST" && self.pe.manifest_xml.is_none() {
                        let cleaned = String::from_utf8_lossy(raw)
                            .trim_end_matches('\0')
                            .to_string();
                        self.pe.requested_execution_level = parse_execution_level(&cleaned);
                        self.pe.manifest_xml = Some(cleaned);
                    } else if rtype == "RT_VERSION" {
                        parse_version_info(raw, &mut self.pe.version_info);
                    } else if rtype == "RT_RCDATA" && raw.len() <= 64 * 1024 * 1024 {
                        self.pe.rcdata.push((rname.clone(), raw.to_vec()));
                    }
                }
                self.pe.resources.push(PeResource {
                    resource_type: rtype,
                    name: rname,
                    language: lang,
                    rva,
                    size,
                });
            }
        }
    }
}

fn parse_import_thunks(data: &[u8], pe: &PeInfo, mut thunk_rva: u32, is_64: bool) -> Vec<String> {
    let mut out = Vec::new();
    let step = if is_64 { 8usize } else { 4usize };
    let ord_flag = if is_64 {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    for _ in 0..4096 {
        let Some(off) = pe.rva_to_offset(thunk_rva) else {
            break;
        };
        let entry = if is_64 {
            match u64_le(data, off) {
                Ok(v) => v,
                Err(_) => break,
            }
        } else {
            match u32_le(data, off) {
                Ok(v) => u64::from(v),
                Err(_) => break,
            }
        };
        if entry == 0 {
            break;
        }
        if (entry & ord_flag) != 0 {
            out.push(format!("ordinal#{}", entry & 0xFFFF));
        } else if let Some(name_off) = pe.rva_to_offset((entry & 0x7FFF_FFFF) as u32)
            && let Some(name) = cstr(data, name_off + 2, 512)
        {
            out.push(name);
        }
        thunk_rva = thunk_rva.saturating_add(step as u32);
    }
    out
}

pub fn parse_pe(data: &[u8]) -> Result<PeInfo> {
    ensure!(
        data.len() >= 64 && &data[0..2] == b"MZ",
        "expected PE executable starting with MZ"
    );
    let lfanew = usize::try_from(u32_le(data, 60)?)?;
    ensure!(
        data.get(lfanew..lfanew + 4) == Some(b"PE\0\0"),
        "invalid PE signature"
    );
    let coff = lfanew + 4;
    let machine = u16_le(data, coff)?;
    let num_sections = usize::from(u16_le(data, coff + 2)?);
    ensure!(num_sections <= 128, "excessive PE section count");
    let timestamp = u32_le(data, coff + 4)?;
    let opt_size = usize::from(u16_le(data, coff + 16)?);
    let characteristics = u16_le(data, coff + 18)?;
    let opt = coff + 20;
    ensure!(
        opt.checked_add(opt_size)
            .is_some_and(|end| end <= data.len())
            && opt_size >= 24,
        "truncated PE optional header"
    );
    let magic = u16_le(data, opt)?;
    let is_pe32_plus = match magic {
        0x10B => false,
        0x20B => true,
        _ => bail!("unsupported PE optional header magic 0x{magic:x}"),
    };
    let entry_rva = u32_le(data, opt + 16)?;
    let image_base = if is_pe32_plus {
        u64_le(data, opt + 24)?
    } else {
        u64::from(u32_le(data, opt + 28)?)
    };
    let subsystem = u16_le(data, opt + 68)?;
    let dd_off = opt + if is_pe32_plus { 112 } else { 96 };
    let num_dd = if opt + opt_size >= dd_off {
        u32_le(data, opt + if is_pe32_plus { 108 } else { 92 })
            .unwrap_or(0)
            .min(16) as usize
    } else {
        0
    };
    let mut dirs = [(0u32, 0u32); 16];
    for (i, slot) in dirs.iter_mut().take(num_dd).enumerate() {
        let p = dd_off + i * 8;
        if p + 8 <= opt + opt_size {
            *slot = (u32_le(data, p)?, u32_le(data, p + 4)?);
        }
    }
    let sec_off = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    let mut max_end = sec_off.saturating_add(num_sections * 40) as u64;
    for i in 0..num_sections {
        let p = sec_off + i * 40;
        let name_raw = data.get(p..p + 8).context("truncated PE section header")?;
        let name_len = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_raw[..name_len]).into_owned();
        let virtual_size = u32_le(data, p + 8)?;
        let virtual_address = u32_le(data, p + 12)?;
        let raw_size = u32_le(data, p + 16)?;
        let raw_offset = u32_le(data, p + 20)?;
        let sec_chars = u32_le(data, p + 36)?;
        let sec_end = u64::from(raw_offset).saturating_add(u64::from(raw_size));
        if raw_size > 0 && sec_end > max_end {
            max_end = sec_end;
        }
        sections.push(PeSection {
            name,
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
            characteristics: sec_chars,
        });
    }
    let arch = match machine {
        0x014C => "x86",
        0x8664 => "x86_64",
        0xAA64 => "arm64",
        0x01C0 | 0x01C4 => "arm",
        _ => "unknown",
    }
    .to_string();
    let overlay_offset = max_end.min(data.len() as u64);
    let overlay_size = (data.len() as u64).saturating_sub(overlay_offset);
    let clr_header = (dirs[14].0 != 0 && dirs[14].1 >= 72).then_some(dirs[14]);
    let mut pe = PeInfo {
        arch,
        is_dll: (characteristics & 0x2000) != 0,
        is_pe32_plus,
        characteristics,
        timestamp,
        entry_rva,
        subsystem,
        image_base,
        sections,
        imports: Vec::new(),
        export_name: None,
        exports: Vec::new(),
        resources: Vec::new(),
        manifest_xml: None,
        requested_execution_level: None,
        version_info: BTreeMap::new(),
        dialog_count: 0,
        string_table_count: 0,
        has_signature: dirs[4].0 != 0 && dirs[4].1 > 0,
        overlay_offset,
        overlay_size,
        clr_header,
        rcdata: Vec::new(),
    };
    if dirs[1].0 != 0
        && let Some(mut imp_off) = pe.rva_to_offset(dirs[1].0)
    {
        for _ in 0..512 {
            let (Ok(ilt), Ok(name_rva), Ok(iat)) = (
                u32_le(data, imp_off),
                u32_le(data, imp_off + 12),
                u32_le(data, imp_off + 16),
            ) else {
                break;
            };
            if ilt == 0 && name_rva == 0 && iat == 0 {
                break;
            }
            if let Some(n_off) = pe.rva_to_offset(name_rva)
                && let Some(dll) = cstr(data, n_off, 256)
            {
                let thunk = if ilt != 0 { ilt } else { iat };
                let functions = if thunk != 0 {
                    parse_import_thunks(data, &pe, thunk, is_pe32_plus)
                } else {
                    Vec::new()
                };
                pe.imports.push(PeImport {
                    dll,
                    functions,
                    delay_loaded: false,
                });
            }
            imp_off += 20;
        }
    }
    if dirs[13].0 != 0
        && let Some(mut d_off) = pe.rva_to_offset(dirs[13].0)
    {
        for _ in 0..256 {
            let (Ok(attrs), Ok(name_raw), Ok(int_raw)) = (
                u32_le(data, d_off),
                u32_le(data, d_off + 4),
                u32_le(data, d_off + 16),
            ) else {
                break;
            };
            if name_raw == 0 {
                break;
            }
            let rva_based = (attrs & 1) != 0;
            let name_rva = if rva_based {
                name_raw
            } else {
                u64::from(name_raw).saturating_sub(pe.image_base) as u32
            };
            let int_rva = if rva_based {
                int_raw
            } else {
                u64::from(int_raw).saturating_sub(pe.image_base) as u32
            };
            if let Some(n_off) = pe.rva_to_offset(name_rva)
                && let Some(dll) = cstr(data, n_off, 256)
            {
                let functions = if int_rva != 0 {
                    parse_import_thunks(data, &pe, int_rva, is_pe32_plus)
                } else {
                    Vec::new()
                };
                pe.imports.push(PeImport {
                    dll,
                    functions,
                    delay_loaded: true,
                });
            }
            d_off += 32;
        }
    }
    if dirs[0].0 != 0
        && let Some(exp_off) = pe.rva_to_offset(dirs[0].0)
        && let (Ok(name_rva), Ok(num_names), Ok(names_rva)) = (
            u32_le(data, exp_off + 12),
            u32_le(data, exp_off + 24),
            u32_le(data, exp_off + 32),
        )
    {
        if let Some(n_off) = pe.rva_to_offset(name_rva) {
            pe.export_name = cstr(data, n_off, 256);
        }
        if let Some(arr_off) = pe.rva_to_offset(names_rva) {
            for i in 0..(num_names as usize).min(4096) {
                if let Ok(rva) = u32_le(data, arr_off + i * 4)
                    && let Some(f_off) = pe.rva_to_offset(rva)
                    && let Some(name) = cstr(data, f_off, 512)
                {
                    pe.exports.push(name);
                }
            }
        }
    }
    if dirs[2].0 != 0
        && let Some(base) = pe.rva_to_offset(dirs[2].0)
    {
        let mut path = [0u32; 3];
        let mut names = [String::new(), String::new(), String::new()];
        let mut ctx = RsrcCtx {
            data,
            pe: &mut pe,
            base,
            max_nodes: 2048,
            visited: BTreeSet::new(),
        };
        ctx.walk_dir(0, 0, &mut path, &mut names);
    }
    Ok(pe)
}

pub fn parse_pe_iat(data: &[u8], pe: &PeInfo) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    let Some(lfanew) = u32_le(data, 60).ok().and_then(|v| usize::try_from(v).ok()) else {
        return out;
    };
    if data.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return out;
    }
    let coff = lfanew + 4;
    let Ok(opt_size) = u16_le(data, coff + 16).map(usize::from) else {
        return out;
    };
    let opt = coff + 20;
    let dd_off = opt + if pe.is_pe32_plus { 112 } else { 96 };
    let num_dd_off = opt + if pe.is_pe32_plus { 108 } else { 92 };
    let num_dd = u32_le(data, num_dd_off).unwrap_or(0).min(16) as usize;
    if num_dd < 2 || dd_off + 16 > opt + opt_size {
        return out;
    }
    let Ok(imp_dir_rva) = u32_le(data, dd_off + 8) else {
        return out;
    };
    if imp_dir_rva == 0 {
        return out;
    }
    let Some(mut imp_off) = pe.rva_to_offset(imp_dir_rva) else {
        return out;
    };
    let step = if pe.is_pe32_plus { 8usize } else { 4usize };
    let ord_flag = if pe.is_pe32_plus {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    for _ in 0..512 {
        let (Ok(ilt), Ok(name_rva), Ok(iat)) = (
            u32_le(data, imp_off),
            u32_le(data, imp_off + 12),
            u32_le(data, imp_off + 16),
        ) else {
            break;
        };
        if ilt == 0 && name_rva == 0 && iat == 0 {
            break;
        }
        if iat != 0
            && let Some(n_off) = pe.rva_to_offset(name_rva)
            && let Some(dll) = cstr(data, n_off, 256)
        {
            let mut ilt_rva = if ilt != 0 { ilt } else { iat };
            let mut iat_rva = iat;
            for _ in 0..4096 {
                let Some(off) = pe.rva_to_offset(ilt_rva) else {
                    break;
                };
                let entry = if pe.is_pe32_plus {
                    match u64_le(data, off) {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                } else {
                    match u32_le(data, off) {
                        Ok(v) => u64::from(v),
                        Err(_) => break,
                    }
                };
                if entry == 0 {
                    break;
                }
                let func = if (entry & ord_flag) != 0 {
                    format!("ordinal#{}", entry & 0xFFFF)
                } else if let Some(hint_off) = pe.rva_to_offset((entry & 0x7FFF_FFFF) as u32)
                    && let Some(name) = cstr(data, hint_off + 2, 512)
                {
                    name
                } else {
                    ilt_rva = ilt_rva.saturating_add(step as u32);
                    iat_rva = iat_rva.saturating_add(step as u32);
                    continue;
                };
                out.push((
                    pe.image_base.saturating_add(u64::from(iat_rva)),
                    dll.clone(),
                    func,
                ));
                ilt_rva = ilt_rva.saturating_add(step as u32);
                iat_rva = iat_rva.saturating_add(step as u32);
            }
        }
        imp_off += 20;
    }
    out
}

pub fn parse_pe_exports(data: &[u8], pe: &PeInfo) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Some(lfanew) = u32_le(data, 60).ok().and_then(|v| usize::try_from(v).ok()) else {
        return out;
    };
    if data.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return out;
    }
    let coff = lfanew + 4;
    let Ok(opt_size) = u16_le(data, coff + 16).map(usize::from) else {
        return out;
    };
    let opt = coff + 20;
    let dd_off = opt + if pe.is_pe32_plus { 112 } else { 96 };
    let num_dd_off = opt + if pe.is_pe32_plus { 108 } else { 92 };
    let num_dd = u32_le(data, num_dd_off).unwrap_or(0).min(16) as usize;
    if num_dd < 1 || dd_off + 8 > opt + opt_size {
        return out;
    }
    let Ok(exp_dir_rva) = u32_le(data, dd_off) else {
        return out;
    };
    if exp_dir_rva == 0 {
        return out;
    }
    let Some(exp_off) = pe.rva_to_offset(exp_dir_rva) else {
        return out;
    };
    let (Ok(num_funcs), Ok(num_names), Ok(funcs_rva), Ok(names_rva), Ok(ords_rva)) = (
        u32_le(data, exp_off + 20),
        u32_le(data, exp_off + 24),
        u32_le(data, exp_off + 28),
        u32_le(data, exp_off + 32),
        u32_le(data, exp_off + 36),
    ) else {
        return out;
    };
    let (Some(funcs_off), Some(names_off), Some(ords_off)) = (
        pe.rva_to_offset(funcs_rva),
        pe.rva_to_offset(names_rva),
        pe.rva_to_offset(ords_rva),
    ) else {
        return out;
    };
    for i in 0..(num_names as usize).min(4096) {
        let (Ok(name_rva), Ok(ord)) = (
            u32_le(data, names_off + i * 4),
            u16_le(data, ords_off + i * 2),
        ) else {
            break;
        };
        if u32::from(ord) >= num_funcs {
            continue;
        }
        if let (Some(n_off), Ok(fn_rva)) = (
            pe.rva_to_offset(name_rva),
            u32_le(data, funcs_off + usize::from(ord) * 4),
        ) && let Some(name) = cstr(data, n_off, 512)
        {
            out.insert(name, pe.image_base.saturating_add(u64::from(fn_rva)));
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct MsiCab {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MsiInfo {
    pub summary: BTreeMap<String, String>,
    pub streams: Vec<String>,
    pub tables: Vec<String>,
    pub properties: BTreeMap<String, String>,
    pub files: Vec<String>,
    pub components: Vec<String>,
    pub custom_actions: Vec<String>,
    pub binaries: Vec<String>,
    pub embedded_cabs: Vec<MsiCab>,
    #[serde(skip)]
    pub file_map: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct MsiExtractedFile {
    pub cab_name: String,
    pub cab_entry: String,
    pub path: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MsiCabinetOutcome {
    pub info: MsiInfo,
    pub extracted: Vec<MsiExtractedFile>,
    pub opaque: Vec<OpaqueItem>,
}

const CFBF_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const CAB_MAX_RATIO: u64 = 100;
const CAB_RATIO_THRESHOLD: u64 = 4096;

pub fn stream_sha256<R: Read>(reader: &mut R) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).context("stream size overflow")?;
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

fn msi_b64_char(v: u32) -> char {
    match v {
        0..=9 => (b'0' + v as u8) as char,
        10..=35 => (b'A' + (v - 10) as u8) as char,
        36..=61 => (b'a' + (v - 36) as u8) as char,
        62 => '.',
        _ => '_',
    }
}

fn decode_msi_name(raw: &str) -> (String, bool) {
    let mut is_table = false;
    let mut out = String::new();
    for ch in raw.chars() {
        let code = ch as u32;
        if code == 0x4840 {
            is_table = true;
        } else if (0x3800..0x4800).contains(&code) {
            let v = code - 0x3800;
            out.push(msi_b64_char(v & 0x3F));
            out.push(msi_b64_char((v >> 6) & 0x3F));
        } else if (0x4800..0x4840).contains(&code) {
            out.push(msi_b64_char(code - 0x4800));
        } else {
            out.push(ch);
        }
    }
    (out, is_table)
}

fn collect_chain(
    fat: &[u32],
    start: u32,
    max_sectors: Option<usize>,
) -> Result<Vec<u32>> {
    let mut sectors = Vec::new();
    let mut cur = start;
    let mut seen = BTreeSet::new();
    while cur != ENDOFCHAIN && cur != FREESECT {
        ensure!(seen.insert(cur), "cyclic CFBF sector chain");
        if let Some(limit) = max_sectors {
            ensure!(sectors.len() < limit, "CFBF stream exceeds limit");
        }
        let idx = usize::try_from(cur)?;
        sectors.push(cur);
        cur = *fat.get(idx).context("CFBF FAT index out of bounds")?;
    }
    Ok(sectors)
}

struct CfbStreamReader<'a, R: Read + Seek> {
    reader: &'a mut R,
    sectors: Vec<u32>,
    sector_size: usize,
    size: u64,
    pos: u64,
}

impl<'a, R: Read + Seek> CfbStreamReader<'a, R> {
    fn new(reader: &'a mut R, sectors: Vec<u32>, sector_size: usize, size: u64) -> Self {
        Self {
            reader,
            sectors,
            sector_size,
            size,
            pos: 0,
        }
    }
}

impl<R: Read + Seek> Read for CfbStreamReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let sec_size_u64 = self.sector_size as u64;
        let sec_idx = (self.pos / sec_size_u64) as usize;
        let sec_off = (self.pos % sec_size_u64) as usize;
        let Some(&sec) = self.sectors.get(sec_idx) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated CFBF sector chain",
            ));
        };
        let abs = ((sec as u64) + 1)
            .checked_mul(sec_size_u64)
            .and_then(|v| v.checked_add(sec_off as u64))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "CFBF sector offset overflow",
                )
            })?;
        self.reader.seek(SeekFrom::Start(abs))?;
        let remaining_in_sector = self.sector_size - sec_off;
        let remaining_in_stream = (self.size - self.pos) as usize;
        let to_read = buf.len().min(remaining_in_sector).min(remaining_in_stream);
        let n = self.reader.read(&mut buf[..to_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for CfbStreamReader<'_, R> {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let base: i128 = match style {
            SeekFrom::Start(n) => {
                self.pos = n;
                return Ok(self.pos);
            }
            SeekFrom::End(n) => self.size as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if base < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        self.pos = base as u64;
        Ok(self.pos)
    }
}

fn read_chain_bounded<R: Read + Seek>(
    reader: &mut R,
    fat: &[u32],
    start: u32,
    sector_size: usize,
    max_len: usize,
) -> Result<Vec<u8>> {
    let max_sectors = max_len.div_ceil(sector_size).max(1);
    let sectors = collect_chain(fat, start, Some(max_sectors))?;
    let total = (sectors.len() as u64).saturating_mul(sector_size as u64);
    let cap = total.min(max_len as u64);
    let mut sr = CfbStreamReader::new(reader, sectors, sector_size, total);
    let mut out = Vec::with_capacity(usize::try_from(cap)?);
    let mut take = (&mut sr).take(max_len as u64);
    take.read_to_end(&mut out)?;
    Ok(out)
}

fn read_mini_chain(
    mini_stream: &[u8],
    mini_fat: &[u32],
    start: u32,
    mini_size: usize,
    length: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(length);
    let mut cur = start;
    let mut seen = BTreeSet::new();
    while cur != ENDOFCHAIN && cur != FREESECT && out.len() < length {
        ensure!(seen.insert(cur), "cyclic CFBF mini-sector chain");
        let idx = usize::try_from(cur)?;
        let off = idx
            .checked_mul(mini_size)
            .context("CFBF mini-sector offset overflow")?;
        let chunk = mini_stream
            .get(off..off + mini_size)
            .context("truncated CFBF mini-sector")?;
        let take = (length - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
        cur = *mini_fat
            .get(idx)
            .context("CFBF MiniFAT index out of bounds")?;
    }
    Ok(out)
}

fn parse_summary_info(raw: &[u8], out: &mut BTreeMap<String, String>) {
    if raw.len() < 48 {
        return;
    }
    let Ok(sec_off) = u32_le(raw, 44).map(|v| v as usize) else {
        return;
    };
    if sec_off + 8 > raw.len() {
        return;
    }
    let Ok(count) = u32_le(raw, sec_off + 4).map(|v| v as usize) else {
        return;
    };
    for i in 0..count.min(64) {
        let p = sec_off + 8 + i * 8;
        let (Ok(pid), Ok(rel)) = (u32_le(raw, p), u32_le(raw, p + 4)) else {
            break;
        };
        let key = match pid {
            2 => "Title",
            3 => "Subject",
            4 => "Author",
            6 => "Comments",
            7 => "Template",
            9 => "RevisionNumber",
            _ => continue,
        };
        let voff = sec_off + rel as usize;
        if let (Ok(vt), Ok(len)) = (u32_le(raw, voff), u32_le(raw, voff + 4))
            && (vt == 30 || vt == 31)
        {
            if vt == 30 {
                if let Some(bytes) = raw.get(voff + 8..voff + 8 + len as usize) {
                    let s = String::from_utf8_lossy(bytes)
                        .trim_end_matches('\0')
                        .to_string();
                    if !s.is_empty() {
                        out.insert(key.into(), s);
                    }
                }
            } else if let Some(bytes) = raw.get(voff + 8..voff + 8 + (len as usize) * 2) {
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .take_while(|&u| u != 0)
                    .collect();
                let s = String::from_utf16_lossy(&units);
                if !s.is_empty() {
                    out.insert(key.into(), s);
                }
            }
        }
    }
}

fn decode_string_pool(pool: &[u8], data: &[u8]) -> Result<(Vec<String>, usize)> {
    ensure!(pool.len() >= 4, "truncated MSI _StringPool");
    let header_hi = u16_le(pool, 2)?;
    let ref_size = if (header_hi & 0x8000) != 0 { 3 } else { 2 };
    let mut strings = vec![String::new()];
    let mut pool_pos = 4usize;
    let mut data_pos = 0usize;
    while pool_pos + 4 <= pool.len() {
        let len = usize::from(u16_le(pool, pool_pos)?);
        let ref_count = u16_le(pool, pool_pos + 2)?;
        pool_pos += 4;
        if len == 0 && ref_count > 0 {
            ensure!(
                pool_pos + 4 <= pool.len(),
                "truncated MSI long string length"
            );
            let long_len = usize::try_from(u32_le(pool, pool_pos)?)?;
            pool_pos += 4;
            let bytes = data
                .get(data_pos..data_pos + long_len)
                .context("truncated MSI _StringData")?;
            data_pos += long_len;
            strings.push(String::from_utf8_lossy(bytes).into_owned());
        } else if len == 0 {
            strings.push(String::new());
        } else {
            let bytes = data
                .get(data_pos..data_pos + len)
                .context("truncated MSI _StringData")?;
            data_pos += len;
            strings.push(String::from_utf8_lossy(bytes).into_owned());
        }
    }
    Ok((strings, ref_size))
}

fn column_width(ty: u16, ref_size: usize) -> usize {
    if ty & 0x0800 != 0 {
        ref_size
    } else if ty & 0xff == 4 {
        4
    } else {
        2
    }
}

fn read_str_ref(raw: &[u8], off: usize, ref_size: usize, pool: &[String]) -> Option<String> {
    let idx = if ref_size == 3 {
        let s = raw.get(off..off + 3)?;
        u32::from_le_bytes([s[0], s[1], s[2], 0]) as usize
    } else {
        u16_le(raw, off).ok()? as usize
    };
    pool.get(idx).cloned()
}

#[allow(clippy::too_many_arguments)]
fn unpack_cab_stream<R: Read + Seek>(
    cab_reader: R,
    cab_meta: &mut MsiCab,
    file_map: &BTreeMap<String, String>,
    max_files: usize,
    max_bytes: u64,
    strict_limits: bool,
    extracted: &mut Vec<MsiExtractedFile>,
    opaque: &mut Vec<OpaqueItem>,
    used_names: &mut BTreeSet<String>,
    total_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<()> {
    let mut cabinet = match cab::Cabinet::new(cab_reader) {
        Ok(c) => c,
        Err(err) => {
            opaque.push(OpaqueItem {
                path: cab_meta.name.clone(),
                kind: "msi-cab".into(),
                reason: format!(
                    "embedded Microsoft Cabinet archive inside MSI could not be unpacked ({err}); extract externally with msiextract or 7z to inspect payloads"
                ),
                size: cab_meta.size,
                sha256: Some(cab_meta.sha256.clone()),
            });
            return Ok(());
        }
    };

    let mut cab_entries: Vec<(String, u64)> = Vec::new();
    let mut declared_total = 0u64;
    for folder in cabinet.folder_entries() {
        for file in folder.file_entries() {
            let name = file.name().to_string();
            let size = u64::from(file.uncompressed_size());
            declared_total = declared_total.saturating_add(size);
            cab_entries.push((name, size));
        }
    }

    if cab_entries.is_empty() {
        opaque.push(OpaqueItem {
            path: cab_meta.name.clone(),
            kind: "msi-cab".into(),
            reason: "embedded Microsoft Cabinet archive inside MSI contains no unpackable entries; extract externally with msiextract or 7z to inspect payloads".into(),
            size: cab_meta.size,
            sha256: Some(cab_meta.sha256.clone()),
        });
        return Ok(());
    }

    if declared_total > CAB_RATIO_THRESHOLD
        && cab_meta.size > 0
        && declared_total / cab_meta.size > CAB_MAX_RATIO
    {
        bail!(
            "MSI CAB {} exceeds compression ratio limit",
            cab_meta.name
        );
    }

    for (raw_name, declared_size) in cab_entries {
        let safe_raw = safe_rel_path(&raw_name)?;
        let mapped_raw = file_map.get(&raw_name).map(String::as_str).unwrap_or(&safe_raw);
        let mapped_safe = safe_rel_path(mapped_raw)?;
        let final_name = if used_names.insert(mapped_safe.to_ascii_lowercase()) {
            mapped_safe.clone()
        } else {
            let alt = format!("{}_{}", safe_raw.replace('/', "_"), mapped_safe);
            let alt_safe = safe_rel_path(&alt)?;
            used_names.insert(alt_safe.to_ascii_lowercase());
            alt_safe
        };

        if *total_files >= max_files {
            if strict_limits {
                bail!("MSI CAB extracted file count exceeds --max-files ({max_files})");
            }
            opaque.push(OpaqueItem {
                path: format!("{}!{final_name}", cab_meta.name),
                kind: "msi-cab-truncated".into(),
                reason: format!(
                    "MSI CAB entry skipped because extracted file count reached --max-files ({max_files}); re-run with a higher --max-files to inspect"
                ),
                size: declared_size,
                sha256: None,
            });
            continue;
        }

        let remaining = max_bytes.saturating_sub(*total_bytes);
        if declared_size > remaining || declared_size > max_bytes {
            if strict_limits {
                bail!(
                    "MSI CAB entry {final_name} ({declared_size} bytes) exceeds --max-bytes ({max_bytes})"
                );
            }
            opaque.push(OpaqueItem {
                path: format!("{}!{final_name}", cab_meta.name),
                kind: "msi-cab-oversized".into(),
                reason: format!(
                    "MSI CAB entry size ({declared_size} bytes) exceeds remaining --max-bytes ({max_bytes}); re-run with --max-bytes {} to inspect or unpack",
                    total_bytes.saturating_add(declared_size)
                ),
                size: declared_size,
                sha256: None,
            });
            continue;
        }

        let mut reader = match cabinet.read_file(&raw_name) {
            Ok(r) => r,
            Err(err) => {
                opaque.push(OpaqueItem {
                    path: format!("{}!{final_name}", cab_meta.name),
                    kind: "msi-cab".into(),
                    reason: format!(
                        "failed to decompress MSI CAB entry {raw_name} ({err}); extract externally with msiextract or 7z"
                    ),
                    size: declared_size,
                    sha256: None,
                });
                continue;
            }
        };
        let mut data = Vec::with_capacity(usize::try_from(declared_size.min(1024 * 1024)).unwrap_or(0));
        let limit = remaining.saturating_add(1);
        (&mut reader)
            .take(limit)
            .read_to_end(&mut data)
            .with_context(|| format!("read MSI CAB entry {raw_name}"))?;
        if data.len() as u64 > remaining {
            if strict_limits {
                bail!("MSI CAB extracted bytes exceed --max-bytes ({max_bytes})");
            }
            opaque.push(OpaqueItem {
                path: format!("{}!{final_name}", cab_meta.name),
                kind: "msi-cab-oversized".into(),
                reason: format!(
                    "MSI CAB entry exceeded remaining --max-bytes ({max_bytes}); re-run with a higher --max-bytes to inspect or unpack"
                ),
                size: declared_size,
                sha256: None,
            });
            continue;
        }

        *total_files += 1;
        *total_bytes = total_bytes
            .checked_add(data.len() as u64)
            .context("MSI CAB extracted size overflow")?;
        cab_meta.files.push(final_name.clone());
        extracted.push(MsiExtractedFile {
            cab_name: cab_meta.name.clone(),
            cab_entry: raw_name,
            path: final_name,
            data,
        });
    }
    Ok(())
}

pub fn parse_msi_reader<R: Read + Seek>(
    reader: &mut R,
    max_files: usize,
    max_bytes: u64,
    strict_limits: bool,
) -> Result<MsiCabinetOutcome> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    ensure!(file_len >= 512, "expected OLE2/CFBF MSI file");
    reader.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; 512];
    reader.read_exact(&mut header)?;
    ensure!(header[0..8] == CFBF_MAGIC, "expected OLE2/CFBF MSI file");

    let sector_shift = u16_le(&header, 30)?;
    ensure!(
        sector_shift == 9 || sector_shift == 12,
        "unsupported CFBF sector shift {sector_shift}"
    );
    let sector_size = 1usize << sector_shift;
    let mini_shift = u16_le(&header, 32)?;
    ensure!(mini_shift == 6, "unsupported CFBF mini-sector shift");
    let mini_size = 1usize << mini_shift;
    let fat_count = usize::try_from(u32_le(&header, 44)?)?;
    let dir_start = u32_le(&header, 48)?;
    let mini_cutoff = u32_le(&header, 56)? as u64;
    let minifat_start = u32_le(&header, 60)?;
    let mut difat_start = u32_le(&header, 68)?;
    let difat_count = usize::try_from(u32_le(&header, 72)?)?;

    let mut fat_sectors = Vec::with_capacity(fat_count.min(4096));
    for i in 0..109 {
        let s = u32_le(&header, 76 + i * 4)?;
        if s != FREESECT && s != ENDOFCHAIN {
            fat_sectors.push(s);
        }
    }
    let mut seen_difat = BTreeSet::new();
    let mut sec_buf = vec![0u8; sector_size];
    for _ in 0..difat_count.min(4096) {
        if difat_start == ENDOFCHAIN || difat_start == FREESECT {
            break;
        }
        ensure!(seen_difat.insert(difat_start), "cyclic CFBF DIFAT chain");
        let off = (u64::from(difat_start) + 1)
            .checked_mul(sector_size as u64)
            .context("CFBF DIFAT offset overflow")?;
        reader.seek(SeekFrom::Start(off))?;
        reader
            .read_exact(&mut sec_buf)
            .context("truncated CFBF DIFAT sector")?;
        let slots = (sector_size / 4) - 1;
        for i in 0..slots {
            let s = u32_le(&sec_buf, i * 4)?;
            if s != FREESECT && s != ENDOFCHAIN {
                fat_sectors.push(s);
            }
        }
        difat_start = u32_le(&sec_buf, slots * 4)?;
    }

    let mut fat = Vec::new();
    for sec_idx in fat_sectors.into_iter().take(fat_count) {
        let off = (u64::from(sec_idx) + 1)
            .checked_mul(sector_size as u64)
            .context("CFBF FAT offset overflow")?;
        reader.seek(SeekFrom::Start(off))?;
        reader
            .read_exact(&mut sec_buf)
            .context("truncated CFBF FAT sector")?;
        for &chunk in sec_buf.as_chunks::<4>().0 {
            fat.push(u32::from_le_bytes(chunk));
        }
    }

    let dir_bytes = read_chain_bounded(reader, &fat, dir_start, sector_size, 16 * 1024 * 1024)?;
    let mini_fat_bytes = if minifat_start != ENDOFCHAIN && minifat_start != FREESECT {
        read_chain_bounded(reader, &fat, minifat_start, sector_size, 8 * 1024 * 1024)?
    } else {
        Vec::new()
    };
    let mini_fat: Vec<u32> = mini_fat_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| u32::from_le_bytes(c))
        .collect();

    struct Entry {
        name: String,
        obj_type: u8,
        start: u32,
        size: u64,
    }
    let mut entries = Vec::new();
    for chunk in dir_bytes.as_chunks::<128>().0 {
        let obj_type = chunk[66];
        if obj_type == 0 {
            continue;
        }
        let name_len = usize::from(u16::from_le_bytes([chunk[64], chunk[65]]));
        let units_len = name_len.saturating_sub(2).min(64);
        let units: Vec<u16> = chunk[..units_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0)
            .collect();
        let name = String::from_utf16_lossy(&units);
        let start = u32::from_le_bytes([chunk[116], chunk[117], chunk[118], chunk[119]]);
        let size = u64::from_le_bytes([
            chunk[120], chunk[121], chunk[122], chunk[123], chunk[124], chunk[125], chunk[126],
            chunk[127],
        ]);
        let actual_size = if sector_size == 512 {
            size & 0xFFFF_FFFF
        } else {
            size
        };
        entries.push(Entry {
            name,
            obj_type,
            start,
            size: actual_size,
        });
    }

    let mini_stream = if let Some(root) = entries.iter().find(|e| e.obj_type == 5) {
        if root.size > 0 && root.start != ENDOFCHAIN && root.start != FREESECT {
            let mut raw =
                read_chain_bounded(reader, &fat, root.start, sector_size, 64 * 1024 * 1024)?;
            raw.truncate(usize::try_from(root.size).unwrap_or(raw.len()));
            raw
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let mut summary = BTreeMap::new();
    let mut streams = Vec::new();
    let mut tables = Vec::new();
    let mut raw_tables: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    struct PendingCab {
        name: String,
        start: u32,
        size: u64,
        in_mini: bool,
        sha256: String,
    }
    let mut pending_cabs = Vec::new();

    for entry in entries.iter().filter(|e| e.obj_type == 2) {
        let (decoded, is_table) = decode_msi_name(&entry.name);
        if decoded == "\x05SummaryInformation" {
            let raw = if entry.size == 0 {
                Ok(Vec::new())
            } else if entry.size < mini_cutoff {
                read_mini_chain(
                    &mini_stream,
                    &mini_fat,
                    entry.start,
                    mini_size,
                    usize::try_from(entry.size).unwrap_or(0),
                )
            } else {
                read_chain_bounded(reader, &fat, entry.start, sector_size, 64 * 1024 * 1024).map(
                    |mut r| {
                        r.truncate(usize::try_from(entry.size).unwrap_or(r.len()));
                        r
                    },
                )
            };
            if let Ok(buf) = raw {
                parse_summary_info(&buf, &mut summary);
            }
            streams.push("SummaryInformation".into());
            continue;
        }
        if is_table {
            tables.push(decoded.clone());
            if matches!(
                decoded.as_str(),
                "_StringPool"
                    | "_StringData"
                    | "_Columns"
                    | "Property"
                    | "File"
                    | "Component"
                    | "CustomAction"
                    | "Binary"
            ) {
                let raw = if entry.size == 0 {
                    Ok(Vec::new())
                } else if entry.size < mini_cutoff {
                    read_mini_chain(
                        &mini_stream,
                        &mini_fat,
                        entry.start,
                        mini_size,
                        usize::try_from(entry.size).unwrap_or(0),
                    )
                } else {
                    read_chain_bounded(reader, &fat, entry.start, sector_size, 64 * 1024 * 1024)
                        .map(|mut r| {
                            r.truncate(usize::try_from(entry.size).unwrap_or(r.len()));
                            r
                        })
                };
                if let Ok(buf) = raw {
                    raw_tables.insert(decoded, buf);
                }
            }
        } else {
            streams.push(decoded.clone());
            if entry.size >= 4 {
                let in_mini = entry.size < mini_cutoff;
                let is_cab = if in_mini {
                    read_mini_chain(&mini_stream, &mini_fat, entry.start, mini_size, 4)
                        .is_ok_and(|h| h.starts_with(b"MSCF"))
                } else if let Ok(sectors) = collect_chain(&fat, entry.start, None) {
                    let mut sr = CfbStreamReader::new(reader, sectors, sector_size, entry.size);
                    let mut magic = [0u8; 4];
                    sr.read_exact(&mut magic).is_ok() && &magic == b"MSCF"
                } else {
                    false
                };
                if is_cab {
                    let sha = if in_mini {
                        let raw = read_mini_chain(
                            &mini_stream,
                            &mini_fat,
                            entry.start,
                            mini_size,
                            usize::try_from(entry.size).unwrap_or(0),
                        )?;
                        digest(&raw)
                    } else {
                        let sectors = collect_chain(&fat, entry.start, None)?;
                        let mut sr = CfbStreamReader::new(reader, sectors, sector_size, entry.size);
                        stream_sha256(&mut sr)?.0
                    };
                    pending_cabs.push(PendingCab {
                        name: decoded,
                        start: entry.start,
                        size: entry.size,
                        in_mini,
                        sha256: sha,
                    });
                }
            }
        }
    }
    tables.sort();
    streams.sort();

    let mut properties = BTreeMap::new();
    let mut files = Vec::new();
    let mut components = Vec::new();
    let mut custom_actions = Vec::new();
    let mut binaries = Vec::new();
    let mut file_map = BTreeMap::new();
    if let (Some(pool_raw), Some(data_raw)) =
        (raw_tables.get("_StringPool"), raw_tables.get("_StringData"))
        && let Ok((pool, ref_size)) = decode_string_pool(pool_raw, data_raw)
    {
        if let Some(prop) = raw_tables.get("Property") {
            let row_bytes = ref_size * 2;
            if row_bytes > 0 && prop.len().is_multiple_of(row_bytes) {
                let rows = prop.len() / row_bytes;
                for r in 0..rows {
                    if let (Some(k), Some(v)) = (
                        read_str_ref(prop, r * ref_size, ref_size, &pool),
                        read_str_ref(prop, (rows + r) * ref_size, ref_size, &pool),
                    ) && !k.is_empty()
                    {
                        properties.insert(k, v);
                    }
                }
            }
        }
        let mut col_sizes: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
        if let Some(cols) = raw_tables.get("_Columns") {
            let stride = ref_size * 2 + 4;
            if stride > 0 && cols.len().is_multiple_of(stride) {
                let rows = cols.len() / stride;
                let mut entries_col: Vec<(String, u16, String, usize)> = Vec::new();
                for r in 0..rows {
                    let tbl = read_str_ref(cols, r * ref_size, ref_size, &pool).unwrap_or_default();
                    let num = u16_le(cols, rows * ref_size + r * 2)
                        .unwrap_or(0)
                        .wrapping_sub(0x8000);
                    let name =
                        read_str_ref(cols, rows * (ref_size + 2) + r * ref_size, ref_size, &pool)
                            .unwrap_or_default();
                    let ty = u16_le(cols, rows * (ref_size * 2 + 2) + r * 2)
                        .unwrap_or(0)
                        .wrapping_sub(0x8000);
                    let size = column_width(ty, ref_size);
                    entries_col.push((tbl, num, name, size));
                }
                entries_col.sort_by_key(|x| (x.0.clone(), x.1));
                for (tbl, _, name, size) in entries_col {
                    col_sizes.entry(tbl).or_default().push((name, size));
                }
            }
        }
        let extract_first_str = |table: &str, out: &mut Vec<String>| {
            if let Some(raw) = raw_tables.get(table)
                && let Some(cols) = col_sizes.get(table)
            {
                let row_size: usize = cols.iter().map(|(_, s)| *s).sum();
                if row_size > 0 && raw.len().is_multiple_of(row_size) && cols[0].1 == ref_size {
                    let rows = raw.len() / row_size;
                    for r in 0..rows {
                        if let Some(v) = read_str_ref(raw, r * ref_size, ref_size, &pool)
                            && !v.is_empty()
                        {
                            out.push(v);
                        }
                    }
                }
            }
        };
        extract_first_str("File", &mut files);
        extract_first_str("Component", &mut components);
        extract_first_str("CustomAction", &mut custom_actions);
        extract_first_str("Binary", &mut binaries);

        if let (Some(file_raw), Some(cols)) = (raw_tables.get("File"), col_sizes.get("File")) {
            let row_size: usize = cols.iter().map(|(_, s)| *s).sum();
            let mut key_off = None;
            let mut name_off = None;
            let mut acc = 0usize;
            for (cname, csize) in cols {
                if cname == "File" && *csize == ref_size {
                    key_off = Some(acc);
                } else if cname == "FileName" && *csize == ref_size {
                    name_off = Some(acc);
                }
                acc += *csize;
            }
            if row_size > 0
                && file_raw.len().is_multiple_of(row_size)
                && let (Some(ko), Some(no)) = (key_off, name_off)
            {
                let rows = file_raw.len() / row_size;
                for r in 0..rows {
                    if let (Some(key), Some(raw_fname)) = (
                        read_str_ref(file_raw, ko * rows + r * ref_size, ref_size, &pool),
                        read_str_ref(file_raw, no * rows + r * ref_size, ref_size, &pool),
                    ) {
                        let long_name = raw_fname.rsplit('|').next().unwrap_or(&raw_fname);
                        if !key.is_empty() && !long_name.is_empty() {
                            file_map.insert(key, long_name.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut embedded_cabs = Vec::with_capacity(pending_cabs.len());
    let mut extracted = Vec::new();
    let mut opaque = Vec::new();
    let mut used_names = BTreeSet::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for pc in pending_cabs {
        let mut meta = MsiCab {
            name: pc.name,
            size: pc.size,
            sha256: pc.sha256,
            files: Vec::new(),
        };
        if pc.in_mini {
            let raw = read_mini_chain(
                &mini_stream,
                &mini_fat,
                pc.start,
                mini_size,
                usize::try_from(pc.size).unwrap_or(0),
            )?;
            unpack_cab_stream(
                Cursor::new(raw),
                &mut meta,
                &file_map,
                max_files,
                max_bytes,
                strict_limits,
                &mut extracted,
                &mut opaque,
                &mut used_names,
                &mut total_files,
                &mut total_bytes,
            )?;
        } else {
            let sectors = collect_chain(&fat, pc.start, None)?;
            let sr = CfbStreamReader::new(reader, sectors, sector_size, pc.size);
            unpack_cab_stream(
                sr,
                &mut meta,
                &file_map,
                max_files,
                max_bytes,
                strict_limits,
                &mut extracted,
                &mut opaque,
                &mut used_names,
                &mut total_files,
                &mut total_bytes,
            )?;
        }
        embedded_cabs.push(meta);
    }

    Ok(MsiCabinetOutcome {
        info: MsiInfo {
            summary,
            streams,
            tables,
            properties,
            files,
            components,
            custom_actions,
            binaries,
            embedded_cabs,
            file_map,
        },
        extracted,
        opaque,
    })
}

pub fn parse_msi(data: &[u8]) -> Result<MsiInfo> {
    let mut cur = Cursor::new(data);
    Ok(parse_msi_reader(&mut cur, super::DEFAULT_MAX_FILES, super::DEFAULT_MAX_BYTES, false)?.info)
}

#[derive(Debug, Clone, Serialize)]
pub struct MachOSlice {
    pub arch: String,
    pub file_type: String,
    pub is_64: bool,
    pub install_name: Option<String>,
    pub min_os: Option<String>,
    pub dylibs: Vec<String>,
    pub rpaths: Vec<String>,
    pub dylinker: Option<String>,
    pub has_code_signature: bool,
    pub imported_symbols: Vec<String>,
    pub exported_symbols: Vec<String>,
    pub segments: Vec<String>,
    #[serde(skip)]
    pub sections_data: Vec<(String, String, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachOInfo {
    pub is_fat: bool,
    pub slices: Vec<MachOSlice>,
}

impl MachOInfo {
    pub fn section_bytes(&self, seg: &str, sect: &str) -> Option<&[u8]> {
        for slice in &self.slices {
            for (sg, sc, raw) in &slice.sections_data {
                if sg == seg && sc == sect {
                    return Some(raw.as_slice());
                }
            }
        }
        None
    }
}

fn macho_magic_kind(bytes: &[u8]) -> Option<(bool, bool)> {
    if bytes.len() < 4 {
        return None;
    }
    match [bytes[0], bytes[1], bytes[2], bytes[3]] {
        [0xCE, 0xFA, 0xED, 0xFE] => Some((false, true)),
        [0xFE, 0xED, 0xFA, 0xCE] => Some((false, false)),
        [0xCF, 0xFA, 0xED, 0xFE] => Some((true, true)),
        [0xFE, 0xED, 0xFA, 0xCF] => Some((true, false)),
        _ => None,
    }
}

pub fn is_fat_macho(data: &[u8]) -> bool {
    if data.len() < 28 {
        return false;
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let entry_size = match magic {
        0xCAFE_BABE => 20usize,
        0xCAFE_BABF => 32usize,
        _ => return false,
    };
    let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if !(1..=32).contains(&nfat) {
        return false;
    }
    let header_end = 8 + nfat * entry_size;
    if header_end > data.len() {
        return false;
    }
    let (off, size) = if entry_size == 20 {
        (
            u32::from_be_bytes([data[16], data[17], data[18], data[19]]) as usize,
            u32::from_be_bytes([data[20], data[21], data[22], data[23]]) as usize,
        )
    } else {
        (
            u64::from_be_bytes([
                data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
            ]) as usize,
            u64::from_be_bytes([
                data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
            ]) as usize,
        )
    };
    off >= header_end
        && off.checked_add(size).is_some_and(|e| e <= data.len())
        && data.get(off..off + 4).and_then(macho_magic_kind).is_some()
}

pub fn is_macho(data: &[u8]) -> bool {
    macho_magic_kind(data).is_some() || is_fat_macho(data)
}

fn ru32(data: &[u8], off: usize, le: bool) -> Result<u32> {
    let s = data.get(off..off + 4).context("truncated Mach-O u32")?;
    let arr = [s[0], s[1], s[2], s[3]];
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn ru64(data: &[u8], off: usize, le: bool) -> Result<u64> {
    let s = data.get(off..off + 8).context("truncated Mach-O u64")?;
    let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Ok(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn fixed_name(bytes: &[u8]) -> String {
    let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..n]).into_owned()
}

fn parse_macho_slice(data: &[u8]) -> Result<MachOSlice> {
    let (is_64, le) = macho_magic_kind(data).context("invalid Mach-O magic")?;
    let hdr_size = if is_64 { 32usize } else { 28usize };
    ensure!(data.len() >= hdr_size, "truncated Mach-O header");
    let cputype = ru32(data, 4, le)?;
    let filetype = ru32(data, 12, le)?;
    let ncmds = ru32(data, 16, le)? as usize;
    let sizeofcmds = ru32(data, 20, le)? as usize;
    ensure!(
        ncmds <= 4096 && hdr_size.saturating_add(sizeofcmds) <= data.len(),
        "invalid Mach-O load command bounds"
    );
    let arch = match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000C => "arm64",
        7 => "x86",
        12 => "arm",
        _ => "unknown",
    }
    .to_string();
    let file_type = match filetype {
        1 => "object",
        2 => "executable",
        6 => "dylib",
        8 => "bundle",
        _ => "other",
    }
    .to_string();
    let mut slice = MachOSlice {
        arch,
        file_type,
        is_64,
        install_name: None,
        min_os: None,
        dylibs: Vec::new(),
        rpaths: Vec::new(),
        dylinker: None,
        has_code_signature: false,
        imported_symbols: Vec::new(),
        exported_symbols: Vec::new(),
        segments: Vec::new(),
        sections_data: Vec::new(),
    };
    let mut pos = hdr_size;
    let end = hdr_size + sizeofcmds;
    for _ in 0..ncmds {
        ensure!(pos + 8 <= end, "truncated Mach-O load command");
        let cmd = ru32(data, pos, le)?;
        let cmdsize = ru32(data, pos + 4, le)? as usize;
        ensure!(
            cmdsize >= 8 && pos + cmdsize <= end,
            "invalid Mach-O cmdsize"
        );
        match cmd {
            0x0C | 0x8000_0018 | 0x8000_001F | 0x20 | 0x0D => {
                if cmdsize >= 24 {
                    let str_off = ru32(data, pos + 8, le)? as usize;
                    if str_off < cmdsize
                        && let Some(name) = cstr(data, pos + str_off, cmdsize - str_off)
                    {
                        if cmd == 0x0D {
                            slice.install_name = Some(name);
                        } else {
                            slice.dylibs.push(name);
                        }
                    }
                }
            }
            0x8000_001C => {
                if cmdsize >= 12 {
                    let str_off = ru32(data, pos + 8, le)? as usize;
                    if str_off < cmdsize
                        && let Some(name) = cstr(data, pos + str_off, cmdsize - str_off)
                    {
                        slice.rpaths.push(name);
                    }
                }
            }
            0x0E => {
                if cmdsize >= 12 {
                    let str_off = ru32(data, pos + 8, le)? as usize;
                    if str_off < cmdsize {
                        slice.dylinker = cstr(data, pos + str_off, cmdsize - str_off);
                    }
                }
            }
            0x1D => {
                slice.has_code_signature = true;
            }
            0x32 if cmdsize >= 24 => {
                let minos = ru32(data, pos + 12, le)?;
                slice.min_os = Some(format!(
                    "{}.{}.{}",
                    (minos >> 16) & 0xFFFF,
                    (minos >> 8) & 0xFF,
                    minos & 0xFF
                ));
            }
            0x24 if cmdsize >= 16 => {
                let minos = ru32(data, pos + 8, le)?;
                slice.min_os = Some(format!(
                    "{}.{}.{}",
                    (minos >> 16) & 0xFFFF,
                    (minos >> 8) & 0xFF,
                    minos & 0xFF
                ));
            }
            0x19 if cmdsize >= 72 => {
                let seg_name = fixed_name(&data[pos + 8..pos + 24]);
                slice.segments.push(seg_name.clone());
                let nsects = ru32(data, pos + 64, le)? as usize;
                let mut sp = pos + 72;
                for _ in 0..nsects.min(256) {
                    if sp + 80 > pos + cmdsize {
                        break;
                    }
                    let sect_name = fixed_name(&data[sp..sp + 16]);
                    let size = ru64(data, sp + 40, le)? as usize;
                    let offset = ru32(data, sp + 48, le)? as usize;
                    if (sect_name.contains("NODE_SEA") || seg_name.contains("NODE_SEA"))
                        && let Some(raw) = data.get(offset..offset.saturating_add(size))
                        && raw.len() <= 64 * 1024 * 1024
                    {
                        slice
                            .sections_data
                            .push((seg_name.clone(), sect_name, raw.to_vec()));
                    }
                    sp += 80;
                }
            }
            0x01 if cmdsize >= 56 => {
                let seg_name = fixed_name(&data[pos + 8..pos + 24]);
                slice.segments.push(seg_name.clone());
                let nsects = ru32(data, pos + 48, le)? as usize;
                let mut sp = pos + 56;
                for _ in 0..nsects.min(256) {
                    if sp + 68 > pos + cmdsize {
                        break;
                    }
                    let sect_name = fixed_name(&data[sp..sp + 16]);
                    let size = ru32(data, sp + 36, le)? as usize;
                    let offset = ru32(data, sp + 40, le)? as usize;
                    if (sect_name.contains("NODE_SEA") || seg_name.contains("NODE_SEA"))
                        && let Some(raw) = data.get(offset..offset.saturating_add(size))
                        && raw.len() <= 64 * 1024 * 1024
                    {
                        slice
                            .sections_data
                            .push((seg_name.clone(), sect_name, raw.to_vec()));
                    }
                    sp += 68;
                }
            }
            0x02 if cmdsize >= 24 => {
                let symoff = ru32(data, pos + 8, le)? as usize;
                let nsyms = ru32(data, pos + 12, le)? as usize;
                let stroff = ru32(data, pos + 16, le)? as usize;
                let strsize = ru32(data, pos + 20, le)? as usize;
                let nlist_size = if is_64 { 16usize } else { 12usize };
                if let Some(strtab) = data.get(stroff..stroff.saturating_add(strsize)) {
                    for i in 0..nsyms.min(4096) {
                        let e = symoff + i * nlist_size;
                        if e + nlist_size > data.len() {
                            break;
                        }
                        let strx = ru32(data, e, le)? as usize;
                        let n_type = data[e + 4];
                        let n_sect = data[e + 5];
                        if (n_type & 0xE0) != 0 {
                            continue;
                        }
                        if let Some(sym) = cstr(strtab, strx, 256)
                            && !sym.is_empty()
                        {
                            if n_sect == 0 && (n_type & 0x01) != 0 {
                                slice.imported_symbols.push(sym);
                            } else if (n_type & 0x01) != 0 && (n_type & 0x0E) == 0x0E {
                                slice.exported_symbols.push(sym);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        pos += cmdsize;
    }
    Ok(slice)
}

pub fn parse_macho(data: &[u8]) -> Result<MachOInfo> {
    if is_fat_macho(data) {
        let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let entry_size = if magic == 0xCAFE_BABF { 32 } else { 20 };
        let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let p = 8 + i * entry_size;
            let (off, size) = if entry_size == 20 {
                (
                    u32::from_be_bytes([data[p + 8], data[p + 9], data[p + 10], data[p + 11]])
                        as usize,
                    u32::from_be_bytes([data[p + 12], data[p + 13], data[p + 14], data[p + 15]])
                        as usize,
                )
            } else {
                (
                    u64::from_be_bytes([
                        data[p + 8],
                        data[p + 9],
                        data[p + 10],
                        data[p + 11],
                        data[p + 12],
                        data[p + 13],
                        data[p + 14],
                        data[p + 15],
                    ]) as usize,
                    u64::from_be_bytes([
                        data[p + 16],
                        data[p + 17],
                        data[p + 18],
                        data[p + 19],
                        data[p + 20],
                        data[p + 21],
                        data[p + 22],
                        data[p + 23],
                    ]) as usize,
                )
            };
            let slice_bytes = data
                .get(off..off.checked_add(size).context("fat slice overflow")?)
                .context("truncated fat Mach-O slice")?;
            slices.push(parse_macho_slice(slice_bytes)?);
        }
        return Ok(MachOInfo {
            is_fat: true,
            slices,
        });
    }
    Ok(MachOInfo {
        is_fat: false,
        slices: vec![parse_macho_slice(data)?],
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AppBundleInfo {
    pub bundle_id: Option<String>,
    pub name: Option<String>,
    pub executable: Option<String>,
    pub version: Option<String>,
    pub build_version: Option<String>,
    pub min_macos: Option<String>,
    pub macho: Option<MachOInfo>,
    pub frameworks: Vec<String>,
    pub plugins: Vec<String>,
    pub resources: Vec<String>,
    pub opaque_resources: Vec<String>,
    pub code_signed: bool,
}

fn list_children(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(read) = fs::read_dir(dir) {
        for entry in read.flatten() {
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    out.sort();
    out
}

pub fn inspect_app_bundle(dir: &Path) -> Result<AppBundleInfo> {
    let contents = dir.join("Contents");
    let info_path = contents.join("Info.plist");
    ensure!(info_path.is_file(), "missing Contents/Info.plist");
    let value = plist::Value::from_file(&info_path)
        .with_context(|| format!("parse {}", info_path.display()))?;
    let dict = value
        .as_dictionary()
        .context("Info.plist must be a dictionary")?;
    let get_str = |k: &str| {
        dict.get(k)
            .and_then(plist::Value::as_string)
            .map(String::from)
    };
    let executable = get_str("CFBundleExecutable");
    let macho = if let Some(ref exe) = executable {
        let exe_path = contents.join("MacOS").join(exe);
        if exe_path.is_file() {
            let bytes = fs::read(&exe_path)?;
            Some(parse_macho(&bytes)?)
        } else {
            None
        }
    } else {
        None
    };
    let resources = list_children(&contents.join("Resources"));
    let opaque_resources = resources
        .iter()
        .filter(|n| {
            let lower = n.to_ascii_lowercase();
            lower.ends_with(".nib")
                || lower.ends_with(".storyboardc")
                || lower.ends_with(".car")
                || lower.ends_with(".momd")
        })
        .cloned()
        .collect();
    let code_signed = contents.join("_CodeSignature/CodeResources").is_file();
    Ok(AppBundleInfo {
        bundle_id: get_str("CFBundleIdentifier"),
        name: get_str("CFBundleName"),
        executable,
        version: get_str("CFBundleShortVersionString"),
        build_version: get_str("CFBundleVersion"),
        min_macos: get_str("LSMinimumSystemVersion"),
        macho,
        frameworks: list_children(&contents.join("Frameworks")),
        plugins: list_children(&contents.join("PlugIns")),
        resources,
        opaque_resources,
        code_signed,
    })
}

#[test]
fn wix_column_offsets_follow_the_pool_reference_size() {
    for refs in [2, 3] {
        let widths = [0x2d48, 0x0d48, 0x0fff, 0x0104, 0x1d48, 0x1d14, 0x1502, 0x0104]
            .map(|ty| column_width(ty, refs));
        assert_eq!(widths, [refs, refs, refs, 4, refs, refs, 2, 4]);
        assert_eq!(read_str_ref(&[0, 1, 0, 0], 1, refs, &[String::new(), "A".into()]).as_deref(), Some("A"));
    }
}
