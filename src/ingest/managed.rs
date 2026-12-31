use super::native::PeInfo;
use crate::rules;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AssemblyRef {
    pub culture: String,
    pub public_key_token: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NativeImport {
    pub method: String,
    pub owner_type: String,
    pub library: String,
    pub entry_point: String,
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UiBinding {
    pub source: String,
    pub element: String,
    pub name: Option<String>,
    pub event: String,
    pub handler: String,
    pub x_class: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UiTrace {
    pub ui_element: String,
    pub ui_name: Option<String>,
    pub event: String,
    pub source: String,
    pub boundary_kind: String,
    pub library: String,
    pub target: String,
    pub rule: Option<String>,
    pub chain: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ManagedResource {
    pub name: String,
    pub kind: String,
    pub size: usize,
    pub parsed: bool,
    #[serde(skip)]
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalTypeRef {
    pub assembly: String,
    pub full_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalMemberRef {
    pub assembly: String,
    pub owner_type: String,
    pub member: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ManagedInfo {
    pub culture: String,
    pub public_key_token: String,
    pub assembly_name: String,
    pub assembly_version: String,
    pub runtime_version: String,
    pub target_framework: Option<String>,
    pub il_only: bool,
    pub requires_32bit: bool,
    pub strong_name_signed: bool,
    pub is_winrt: bool,
    pub entry_point: Option<String>,
    pub references: Vec<AssemblyRef>,
    pub native_imports: Vec<NativeImport>,
    pub winrt_types: Vec<String>,
    pub os_api_calls: Vec<String>,
    pub defined_types: Vec<String>,
    pub external_types: Vec<ExternalTypeRef>,
    pub external_members: Vec<ExternalMemberRef>,
    pub ui_bindings: Vec<UiBinding>,
    pub ui_traces: Vec<UiTrace>,
    pub resources: Vec<ManagedResource>,
    pub opaque_baml: Vec<String>,
}

fn u16_le(d: &[u8], o: usize) -> Result<u16> {
    let s = d.get(o..o + 2).context("truncated metadata u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(d: &[u8], o: usize) -> Result<u32> {
    let s = d.get(o..o + 4).context("truncated metadata u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(d: &[u8], o: usize) -> Result<u64> {
    let s = d.get(o..o + 8).context("truncated metadata u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_idx(d: &[u8], o: usize, w: usize) -> Result<u32> {
    if w == 4 {
        u32_le(d, o)
    } else {
        Ok(u32::from(u16_le(d, o)?))
    }
}

fn cstr(d: &[u8], o: usize) -> String {
    let Some(tail) = d.get(o..) else {
        return String::new();
    };
    let n = tail.iter().take(1024).position(|&b| b == 0).unwrap_or(0);
    String::from_utf8_lossy(&tail[..n]).into_owned()
}

fn read_7bit(d: &[u8], pos: &mut usize) -> Result<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *d.get(*pos).context("truncated 7-bit integer")?;
        *pos += 1;
        val |= usize::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    anyhow::bail!("invalid 7-bit integer")
}

fn read_7bit_str(d: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_7bit(d, pos)?;
    let bytes = d
        .get(*pos..pos.saturating_add(len))
        .context("truncated length-prefixed string")?;
    *pos += len;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn read_compressed_u32(d: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *d.get(*pos)?;
    if (b0 & 0x80) == 0 {
        *pos += 1;
        Some(usize::from(b0))
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *d.get(*pos + 1)?;
        *pos += 2;
        Some((usize::from(b0 & 0x3F) << 8) | usize::from(b1))
    } else if (b0 & 0xE0) == 0xC0 {
        let s = d.get(*pos..*pos + 4)?;
        *pos += 4;
        Some(
            (usize::from(s[0] & 0x1F) << 24)
                | (usize::from(s[1]) << 16)
                | (usize::from(s[2]) << 8)
                | usize::from(s[3]),
        )
    } else {
        None
    }
}

fn read_blob_slice(blob: &[u8], idx: usize) -> Option<&[u8]> {
    if idx == 0 {
        return Some(&[]);
    }
    let mut pos = idx;
    let len = read_compressed_u32(blob, &mut pos)?;
    blob.get(pos..pos.checked_add(len)?)
}

fn read_us_string(us: &[u8], idx: usize) -> Option<String> {
    let raw = read_blob_slice(us, idx)?;
    if raw.len() < 2 {
        return Some(String::new());
    }
    let payload = &raw[..raw.len() - 1];
    let units: Vec<u16> = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn coded_width(rows: &[u32; 64], tag_bits: u32, tables: &[usize]) -> usize {
    let limit = 1u32 << (16 - tag_bits);
    if tables.iter().any(|&t| rows[t] >= limit) {
        4
    } else {
        2
    }
}

fn tbl_width(rows: &[u32; 64], table: usize) -> usize {
    if rows[table] >= 65536 { 4 } else { 2 }
}

struct MethodRow {
    rva: u32,
    name: String,
    owner: String,
}

struct TypeDefRow {
    namespace: String,
    name: String,
    flags: u32,
    method_list: u32,
}

impl TypeDefRow {
    fn full_name(&self) -> String {
        if self.namespace.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.namespace, self.name)
        }
    }
}

struct TypeRefRow {
    scope_tag: u32,
    scope_row: u32,
    namespace: String,
    name: String,
}

impl TypeRefRow {
    fn full_name(&self) -> String {
        if self.namespace.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.namespace, self.name)
        }
    }
}

struct MemberRefRow {
    parent_tag: u32,
    parent_row: u32,
    name: String,
}

struct CilMethodInfo {
    calls: Vec<u32>,
    ldftns: Vec<u32>,
    strings: Vec<String>,
}

fn decode_cil(data: &[u8], pe: &PeInfo, rva: u32, us: &[u8]) -> Option<CilMethodInfo> {
    if rva == 0 {
        return None;
    }
    let off = pe.rva_to_offset(rva)?;
    let first = *data.get(off)?;
    let (code_start, code_len) = match first & 0x03 {
        0x02 => (off + 1, usize::from(first >> 2)),
        0x03 => {
            let flags_and_size = u16_le(data, off).ok()?;
            let header_words = usize::from(flags_and_size >> 12);
            let header_bytes = header_words * 4;
            let len = u32_le(data, off + 4).ok()? as usize;
            (off + header_bytes, len)
        }
        _ => return None,
    };
    let code = data.get(code_start..code_start.checked_add(code_len)?)?;
    let mut info = CilMethodInfo {
        calls: Vec::new(),
        ldftns: Vec::new(),
        strings: Vec::new(),
    };
    let mut ip = 0usize;
    while ip < code.len() {
        let op = code[ip];
        ip += 1;
        match op {
            0x27 | 0x28 | 0x6F | 0x73 => {
                if let Ok(tok) = u32_le(code, ip) {
                    info.calls.push(tok);
                }
                ip += 4;
            }
            0x72 => {
                if let Ok(tok) = u32_le(code, ip)
                    && (tok >> 24) == 0x70
                    && let Some(s) = read_us_string(us, (tok & 0x00FF_FFFF) as usize)
                {
                    info.strings.push(s);
                }
                ip += 4;
            }
            0x2B | 0x2C | 0x2D | 0x2E | 0x2F | 0x30 | 0x31 | 0x32 | 0x33 | 0x34 | 0x35 | 0x36
            | 0x37 | 0xDE | 0x0E | 0x0F | 0x10 | 0x11 | 0x12 | 0x13 | 0x1F => {
                ip += 1;
            }
            0x20 | 0x22 | 0x29 | 0x38 | 0x39 | 0x3A | 0x3B | 0x3C | 0x3D | 0x3E | 0x3F | 0x40
            | 0x41 | 0x42 | 0x43 | 0x44 | 0xDD | 0x70 | 0x71 | 0x74 | 0x75 | 0x79 | 0x7B | 0x7C
            | 0x7D | 0x7E | 0x7F | 0x80 | 0x81 | 0x8C | 0x8D | 0x8F | 0xA3 | 0xA4 | 0xA5 | 0xC2
            | 0xC6 | 0xD0 => {
                ip += 4;
            }
            0x21 | 0x23 => {
                ip += 8;
            }
            0x45 => {
                let Ok(count) = u32_le(code, ip) else {
                    break;
                };
                ip = ip.saturating_add(4 + (count as usize).saturating_mul(4));
            }
            0xFE => {
                let Some(&op2) = code.get(ip) else {
                    break;
                };
                ip += 1;
                match op2 {
                    0x06 | 0x07 => {
                        if let Ok(tok) = u32_le(code, ip) {
                            info.ldftns.push(tok);
                        }
                        ip += 4;
                    }
                    0x09..=0x0E => {
                        ip += 2;
                    }
                    0x12 | 0x19 => {
                        ip += 1;
                    }
                    0x15 | 0x16 | 0x1C => {
                        ip += 4;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Some(info)
}

const UI_EVENTS: &[&str] = &[
    "Click",
    "Checked",
    "Unchecked",
    "SelectionChanged",
    "TextChanged",
    "ValueChanged",
    "Loaded",
    "Unloaded",
    "Closing",
    "Closed",
    "KeyDown",
    "KeyUp",
    "MouseDown",
    "MouseUp",
    "MouseDoubleClick",
    "Tapped",
    "DoubleTapped",
    "GotFocus",
    "LostFocus",
];

fn parse_xaml(source: &str, raw: &[u8], out: &mut Vec<UiBinding>) -> bool {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim_start_matches('\u{FEFF}');
    let Ok(doc) = roxmltree::Document::parse(trimmed) else {
        return false;
    };
    let x_class = doc
        .root_element()
        .attributes()
        .find(|a| a.name() == "Class")
        .map(|a| a.value().to_string());
    for node in doc.descendants().filter(|n| n.is_element()) {
        let elem = node.tag_name().name().to_string();
        let name = node
            .attribute("Name")
            .or_else(|| {
                node.attributes()
                    .find(|a| a.name() == "Name")
                    .map(|a| a.value())
            })
            .map(String::from);
        for attr in node.attributes() {
            if UI_EVENTS.contains(&attr.name()) && !attr.value().trim().is_empty() {
                out.push(UiBinding {
                    source: source.to_string(),
                    element: elem.clone(),
                    name: name.clone(),
                    event: attr.name().to_string(),
                    handler: attr.value().trim().to_string(),
                    x_class: x_class.clone(),
                });
            }
        }
    }
    true
}

fn known_baml_type(id: u16) -> Option<&'static str> {
    if (id & 0x8000) == 0 {
        return None;
    }
    let idx = id & 0x7FFF;
    match idx {
        65 => Some("Button"),
        91 => Some("CheckBox"),
        104 => Some("ComboBox"),
        270 => Some("Grid"),
        347 => Some("Label"),
        359 => Some("ListBox"),
        381 => Some("Menu"),
        385 => Some("MenuItem"),
        466 => Some("RadioButton"),
        547 => Some("StackPanel"),
        575 => Some("TextBlock"),
        576 => Some("TextBox"),
        608 => Some("UserControl"),
        623 => Some("Window"),
        _ => None,
    }
}

fn parse_baml(
    source: &str,
    raw: &[u8],
    out: &mut Vec<UiBinding>,
    opaque: &mut Vec<String>,
) -> bool {
    if raw.len() < 28 {
        return false;
    }
    let Ok(sig_len) = u32_le(raw, 0).map(|v| v as usize) else {
        return false;
    };
    let Some(sig) = raw.get(4..4 + sig_len) else {
        return false;
    };
    let sig_units: Vec<u16> = sig
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    if String::from_utf16_lossy(&sig_units) != "MSBAML" {
        return false;
    }
    let mut pos = 4 + sig_len + 12;
    let mut types: BTreeMap<u16, String> = BTreeMap::new();
    let mut attrs: BTreeMap<u16, String> = BTreeMap::new();
    let mut strings: BTreeMap<u16, String> = BTreeMap::new();
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    let mut x_class: Option<String> = None;
    let mut pending_events: Vec<(usize, String, String)> = Vec::new();
    while pos < raw.len() {
        let rec = raw[pos];
        pos += 1;
        match rec {
            1 => {
                if pos + 6 > raw.len() {
                    break;
                }
                pos += 6;
            }
            2 | 4 => {
                if rec == 4 {
                    stack.pop();
                }
            }
            3 => {
                let Ok(type_id) = u16_le(raw, pos) else {
                    break;
                };
                pos += 3;
                let tname = types
                    .get(&type_id)
                    .cloned()
                    .or_else(|| known_baml_type(type_id).map(String::from))
                    .unwrap_or_else(|| format!("Type_{type_id}"));
                let short = tname.rsplit('.').next().unwrap_or(&tname).to_string();
                stack.push((short, None));
            }
            5 | 7 | 8 | 25 | 28 | 29 | 30 | 31 => {
                let Ok(size) = read_7bit(raw, &mut pos) else {
                    break;
                };
                let end = pos.saturating_add(size).min(raw.len());
                let mut sub = pos;
                match rec {
                    28 => {
                        if let Ok(_asm_id) = u16_le(raw, sub) {
                            sub += 2;
                            let _ = read_7bit_str(raw, &mut sub);
                        }
                    }
                    29 => {
                        if let (Ok(tid), Ok(_aid)) = (u16_le(raw, sub), u16_le(raw, sub + 2)) {
                            sub += 4;
                            if let Ok(full) = read_7bit_str(raw, &mut sub) {
                                types.insert(tid, full);
                            }
                        }
                    }
                    30 => {
                        if let (Ok(aid), Ok(_oid)) = (u16_le(raw, sub), u16_le(raw, sub + 2)) {
                            sub += 5;
                            if let Ok(name) = read_7bit_str(raw, &mut sub) {
                                attrs.insert(aid, name);
                            }
                        }
                    }
                    31 => {
                        if let Ok(sid) = u16_le(raw, sub) {
                            sub += 2;
                            if let Ok(val) = read_7bit_str(raw, &mut sub) {
                                strings.insert(sid, val);
                            }
                        }
                    }
                    5 | 7 | 8 => {
                        if let Ok(aid) = u16_le(raw, sub) {
                            sub += if rec == 7 { 4 } else { 2 };
                            if let Ok(val) = read_7bit_str(raw, &mut sub) {
                                let aname = attrs
                                    .get(&aid)
                                    .cloned()
                                    .unwrap_or_else(|| format!("Attr_{aid}"));
                                if aname == "Name" || aname == "x:Name" {
                                    if let Some(top) = stack.last_mut() {
                                        top.1 = Some(val);
                                    }
                                } else if aname == "x:Class" || aname == "Class" {
                                    x_class = Some(val);
                                } else if (rec == 8 || UI_EVENTS.contains(&aname.as_str()))
                                    && !val.is_empty()
                                {
                                    pending_events.push((
                                        stack.len().saturating_sub(1),
                                        aname,
                                        val,
                                    ));
                                }
                            }
                        }
                    }
                    25 => {
                        if let Ok(val) = read_7bit_str(raw, &mut sub)
                            && let Ok(name_id) = u16_le(raw, sub)
                        {
                            let aname = strings
                                .get(&name_id)
                                .cloned()
                                .unwrap_or_else(|| format!("Def_{name_id}"));
                            if aname == "Class" || aname == "x:Class" {
                                x_class = Some(val);
                            } else if (aname == "Name" || aname == "x:Name")
                                && let Some(top) = stack.last_mut()
                            {
                                top.1 = Some(val);
                            }
                        }
                    }
                    _ => {}
                }
                if rec != 25 && rec != 28 && rec != 29 && rec != 30 && rec != 31 {
                    for (depth, event, handler) in pending_events.drain(..) {
                        let (elem, name) = stack
                            .get(depth)
                            .cloned()
                            .unwrap_or_else(|| ("Element".into(), None));
                        out.push(UiBinding {
                            source: source.to_string(),
                            element: elem,
                            name,
                            event,
                            handler,
                            x_class: x_class.clone(),
                        });
                    }
                }
                pos = end;
            }
            19 => {
                let Ok(event_id) = u16_le(raw, pos) else {
                    break;
                };
                pos += 2;
                let Ok(val) = read_7bit_str(raw, &mut pos) else {
                    break;
                };
                let ename = attrs
                    .get(&event_id)
                    .cloned()
                    .unwrap_or_else(|| format!("Event_{event_id}"));
                let (elem, name) = stack
                    .last()
                    .cloned()
                    .unwrap_or_else(|| ("Element".into(), None));
                out.push(UiBinding {
                    source: source.to_string(),
                    element: elem,
                    name,
                    event: ename,
                    handler: val,
                    x_class: x_class.clone(),
                });
            }
            45 => {
                if pos + 4 > raw.len() {
                    break;
                }
                pos += 4;
            }
            other => {
                opaque.push(format!("{source}: unsupported BAML record type {other}"));
                break;
            }
        }
    }
    for (depth, event, handler) in pending_events {
        let (elem, name) = stack
            .get(depth)
            .cloned()
            .unwrap_or_else(|| ("Element".into(), None));
        out.push(UiBinding {
            source: source.to_string(),
            element: elem,
            name,
            event,
            handler,
            x_class: x_class.clone(),
        });
    }
    true
}

fn parse_dotnet_resources(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    ensure!(
        raw.len() >= 20 && u32_le(raw, 0)? == 0xBEEF_CACE,
        "not a .NET .resources container"
    );
    let hdr_bytes = u32_le(raw, 8)? as usize;
    let mut pos = 12usize
        .checked_add(hdr_bytes)
        .context("resources offset overflow")?;
    ensure!(pos + 12 <= raw.len(), "truncated .resources header");
    let _version = u32_le(raw, pos)?;
    let num_res = u32_le(raw, pos + 4)? as usize;
    let num_types = u32_le(raw, pos + 8)? as usize;
    ensure!(
        num_res <= 4096 && num_types <= 4096,
        "excessive .resources count"
    );
    pos += 12;
    for _ in 0..num_types {
        let _ = read_7bit_str(raw, &mut pos)?;
    }
    pos = (pos + 7) & !7;
    pos = pos
        .checked_add(num_res * 4)
        .context("resources hash table overflow")?;
    let mut name_offsets = Vec::with_capacity(num_res);
    for _ in 0..num_res {
        name_offsets.push(u32_le(raw, pos)? as usize);
        pos += 4;
    }
    let data_section = u32_le(raw, pos)? as usize;
    pos += 4;
    let name_section = pos;
    let mut entries = Vec::new();
    for rel in name_offsets {
        let mut np = name_section
            .checked_add(rel)
            .context("resource name offset overflow")?;
        let byte_len = read_7bit(raw, &mut np)?;
        let name_bytes = raw
            .get(np..np.checked_add(byte_len).context("resource name overflow")?)
            .context("truncated .resources entry name")?;
        let units: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let name = String::from_utf16_lossy(&units);
        let data_rel = u32_le(raw, np + byte_len)? as usize;
        let mut dp = data_section
            .checked_add(data_rel)
            .context("resource data offset overflow")?;
        let type_code = read_7bit(raw, &mut dp)?;
        if type_code == 0x20 || type_code == 0x21 {
            let len = u32_le(raw, dp)? as usize;
            dp += 4;
            if let Some(payload) = raw.get(dp..dp.saturating_add(len)) {
                entries.push((name, payload.to_vec()));
            }
        }
    }
    Ok(entries)
}

pub fn is_versioned_lib(stem: &str, prefix: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    let pref = prefix.to_ascii_lowercase();
    lower == pref
        || lower.starts_with(&format!("{pref}_"))
        || (lower.starts_with(&pref)
            && !lower[pref.len()..].is_empty()
            && lower[pref.len()..]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'_'))
}

fn rule_for_pinvoke(lib: &str, entry: &str) -> Option<String> {
    if super::closure::import_platform(lib) != "windows" {
        return None;
    }
    if let Some(r) = rules::lookup(entry) {
        return Some(r.id.to_string());
    }
    let lower = lib.to_ascii_lowercase();
    let stem = lower.trim_end_matches(".dll");
    if stem.starts_with("d3dcompiler_") {
        return Some("win.graphics_managed".into());
    }
    if is_versioned_lib(stem, "rlm")
        || is_versioned_lib(stem, "lmgr")
        || stem.starts_with("hasp_windows")
    {
        return Some("win.licensing".into());
    }
    rules::lookup(lib)
        .or_else(|| rules::lookup(&format!("{stem}.dll")))
        .map(|r| r.id.to_string())
}

fn parse_target_framework(blob: &[u8]) -> Option<String> {
    if blob.len() < 4 || blob[0] != 1 || blob[1] != 0 {
        return None;
    }
    let mut pos = 2usize;
    let len = read_compressed_u32(blob, &mut pos)?;
    let bytes = blob.get(pos..pos.checked_add(len)?)?;
    let s = std::str::from_utf8(bytes).ok()?;
    (!s.is_empty()).then(|| s.to_string())
}

pub fn parse_managed(data: &[u8], pe: &PeInfo, ext: &str) -> Result<ManagedInfo> {
    let (clr_rva, _clr_size) = pe.clr_header.context("PE has no CLR header")?;
    let clr_off = pe.rva_to_offset(clr_rva).context("unmapped CLR header")?;
    ensure!(clr_off + 72 <= data.len(), "truncated IMAGE_COR20_HEADER");
    let major_rt = u16_le(data, clr_off + 4)?;
    let minor_rt = u16_le(data, clr_off + 6)?;
    let md_rva = u32_le(data, clr_off + 8)?;
    let md_size = u32_le(data, clr_off + 12)? as usize;
    let cor_flags = u32_le(data, clr_off + 16)?;
    let entry_token = u32_le(data, clr_off + 20)?;
    let res_rva = u32_le(data, clr_off + 24)?;
    let res_size = u32_le(data, clr_off + 28)? as usize;

    let md_off = pe.rva_to_offset(md_rva).context("unmapped CLI metadata")?;
    let md = data
        .get(md_off..md_off.checked_add(md_size).context("metadata overflow")?)
        .context("truncated CLI metadata")?;
    ensure!(
        md.len() >= 20 && &md[0..4] == b"BSJB",
        "invalid ECMA-335 metadata signature"
    );
    let ver_len = u32_le(md, 12)? as usize;
    let ver_end = 16usize.checked_add(ver_len).context("version overflow")?;
    ensure!(ver_end + 4 <= md.len(), "truncated metadata version");
    let runtime_version = String::from_utf8_lossy(&md[16..ver_end])
        .trim_end_matches('\0')
        .to_string();
    let stream_count = u16_le(md, ver_end + 2)? as usize;
    let mut sp = ver_end + 4;
    let mut streams: BTreeMap<String, &[u8]> = BTreeMap::new();
    for _ in 0..stream_count.min(32) {
        let s_off = u32_le(md, sp)? as usize;
        let s_size = u32_le(md, sp + 4)? as usize;
        sp += 8;
        let name = cstr(md, sp);
        sp += (name.len() + 4) & !3;
        let slice = md
            .get(s_off..s_off.checked_add(s_size).context("stream overflow")?)
            .context("truncated metadata stream")?;
        streams.insert(name, slice);
    }

    let tbl_stream = streams
        .get("#~")
        .or_else(|| streams.get("#-"))
        .copied()
        .context("missing #~ or #- metadata table stream")?;
    let strings_heap = streams.get("#Strings").copied().unwrap_or(&[]);
    let us_heap = streams.get("#US").copied().unwrap_or(&[]);
    let blob_heap = streams.get("#Blob").copied().unwrap_or(&[]);
    ensure!(tbl_stream.len() >= 24, "truncated #~ stream header");
    let heap_sizes = tbl_stream[6];
    let str_w = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
    let guid_w = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
    let blob_w = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
    let valid = u64_le(tbl_stream, 8)?;
    let mut rows = [0u32; 64];
    let mut tp = 24usize;
    for (i, slot) in rows.iter_mut().enumerate() {
        if (valid & (1u64 << i)) != 0 {
            *slot = u32_le(tbl_stream, tp)?;
            tp += 4;
        }
    }
    if (heap_sizes & 0x40) != 0 {
        tp += 4;
    }

    let type_def_or_ref = coded_width(&rows, 2, &[0x02, 0x01, 0x1B]);
    let has_constant = coded_width(&rows, 2, &[0x04, 0x08, 0x17]);
    let has_custom_attr = coded_width(
        &rows,
        5,
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ],
    );
    let has_field_marshal = coded_width(&rows, 1, &[0x04, 0x08]);
    let has_decl_sec = coded_width(&rows, 2, &[0x02, 0x06, 0x20]);
    let member_ref_parent = coded_width(&rows, 3, &[0x02, 0x01, 0x1A, 0x06, 0x1B]);
    let has_semantics = coded_width(&rows, 1, &[0x14, 0x17]);
    let method_def_or_ref = coded_width(&rows, 1, &[0x06, 0x0A]);
    let member_forwarded = coded_width(&rows, 1, &[0x04, 0x06]);
    let implementation = coded_width(&rows, 2, &[0x26, 0x23, 0x27]);
    let custom_attr_type = coded_width(&rows, 3, &[0x06, 0x0A]);
    let resolution_scope = coded_width(&rows, 2, &[0x00, 0x1A, 0x23, 0x01]);
    let type_or_method_def = coded_width(&rows, 1, &[0x02, 0x06]);

    let row_size = |tid: usize| -> usize {
        match tid {
            0x00 => 2 + str_w + 3 * guid_w,
            0x01 => resolution_scope + 2 * str_w,
            0x02 => {
                4 + 2 * str_w + type_def_or_ref + tbl_width(&rows, 0x04) + tbl_width(&rows, 0x06)
            }
            0x03 => tbl_width(&rows, 0x04),
            0x04 => 2 + str_w + blob_w,
            0x05 => tbl_width(&rows, 0x06),
            0x06 => 4 + 2 + 2 + str_w + blob_w + tbl_width(&rows, 0x08),
            0x07 => tbl_width(&rows, 0x08),
            0x08 => 2 + 2 + str_w,
            0x09 => tbl_width(&rows, 0x02) + type_def_or_ref,
            0x0A => member_ref_parent + str_w + blob_w,
            0x0B => 2 + has_constant + blob_w,
            0x0C => has_custom_attr + custom_attr_type + blob_w,
            0x0D => has_field_marshal + blob_w,
            0x0E => 2 + has_decl_sec + blob_w,
            0x0F => 2 + 4 + tbl_width(&rows, 0x02),
            0x10 => 4 + tbl_width(&rows, 0x04),
            0x11 => blob_w,
            0x12 => tbl_width(&rows, 0x02) + tbl_width(&rows, 0x14),
            0x13 => tbl_width(&rows, 0x14),
            0x14 => 2 + str_w + type_def_or_ref,
            0x15 => tbl_width(&rows, 0x02) + tbl_width(&rows, 0x17),
            0x16 => tbl_width(&rows, 0x17),
            0x17 => 2 + str_w + blob_w,
            0x18 => 2 + tbl_width(&rows, 0x06) + has_semantics,
            0x19 => tbl_width(&rows, 0x02) + 2 * method_def_or_ref,
            0x1A => str_w,
            0x1B => blob_w,
            0x1C => 2 + member_forwarded + str_w + tbl_width(&rows, 0x1A),
            0x1D => 4 + tbl_width(&rows, 0x04),
            0x1E | 0x1F => 8,
            0x20 => 4 + 8 + 4 + blob_w + 2 * str_w,
            0x21 => 4,
            0x22 => 12,
            0x23 => 8 + 4 + 2 * blob_w + 2 * str_w,
            0x24 => 4 + tbl_width(&rows, 0x23),
            0x25 => 12 + tbl_width(&rows, 0x23),
            0x26 => 4 + str_w + blob_w,
            0x27 => 8 + 2 * str_w + implementation,
            0x28 => 8 + str_w + implementation,
            0x29 => 2 * tbl_width(&rows, 0x02),
            0x2A => 4 + type_or_method_def + str_w,
            0x2B => method_def_or_ref + blob_w,
            0x2C => tbl_width(&rows, 0x2A) + type_def_or_ref,
            _ => 0,
        }
    };

    let mut offsets = [0usize; 64];
    for (tid, slot) in offsets.iter_mut().enumerate() {
        if rows[tid] > 0 {
            *slot = tp;
            tp = tp
                .checked_add((rows[tid] as usize).saturating_mul(row_size(tid)))
                .context("metadata table overflow")?;
        }
    }
    ensure!(tp <= tbl_stream.len(), "truncated #~ metadata tables");

    let mut type_refs = Vec::new();
    let tr_step = row_size(0x01);
    for i in 0..rows[0x01] as usize {
        let p = offsets[0x01] + i * tr_step;
        let raw_scope = read_idx(tbl_stream, p, resolution_scope)?;
        let name = cstr(
            strings_heap,
            read_idx(tbl_stream, p + resolution_scope, str_w)? as usize,
        );
        let ns = cstr(
            strings_heap,
            read_idx(tbl_stream, p + resolution_scope + str_w, str_w)? as usize,
        );
        type_refs.push(TypeRefRow {
            scope_tag: raw_scope & 0x03,
            scope_row: raw_scope >> 2,
            namespace: ns,
            name,
        });
    }

    let mut type_defs = Vec::new();
    let td_step = row_size(0x02);
    let field_w = tbl_width(&rows, 0x04);
    for i in 0..rows[0x02] as usize {
        let p = offsets[0x02] + i * td_step;
        let flags = u32_le(tbl_stream, p)?;
        let name = cstr(strings_heap, read_idx(tbl_stream, p + 4, str_w)? as usize);
        let ns = cstr(
            strings_heap,
            read_idx(tbl_stream, p + 4 + str_w, str_w)? as usize,
        );
        let method_list = read_idx(
            tbl_stream,
            p + 4 + 2 * str_w + type_def_or_ref + field_w,
            tbl_width(&rows, 0x06),
        )?;
        type_defs.push(TypeDefRow {
            namespace: ns,
            name,
            flags,
            method_list,
        });
    }

    let mut methods = Vec::new();
    let md_step = row_size(0x06);
    for i in 0..rows[0x06] as usize {
        let p = offsets[0x06] + i * md_step;
        let rva = u32_le(tbl_stream, p)?;
        let name = cstr(strings_heap, read_idx(tbl_stream, p + 8, str_w)? as usize);
        methods.push(MethodRow {
            rva,
            name,
            owner: String::new(),
        });
    }
    for (i, td) in type_defs.iter().enumerate() {
        let start = td.method_list.saturating_sub(1) as usize;
        let end = type_defs
            .get(i + 1)
            .map_or(methods.len(), |n| n.method_list.saturating_sub(1) as usize)
            .min(methods.len());
        let owner = td.full_name();
        for m in methods.iter_mut().take(end).skip(start) {
            m.owner = owner.clone();
        }
    }

    let mut member_refs = Vec::new();
    let mr_step = row_size(0x0A);
    for i in 0..rows[0x0A] as usize {
        let p = offsets[0x0A] + i * mr_step;
        let parent = read_idx(tbl_stream, p, member_ref_parent)?;
        let name = cstr(
            strings_heap,
            read_idx(tbl_stream, p + member_ref_parent, str_w)? as usize,
        );
        member_refs.push(MemberRefRow {
            parent_tag: parent & 0x07,
            parent_row: parent >> 3,
            name,
        });
    }

    let mut module_refs = Vec::new();
    for i in 0..rows[0x1A] as usize {
        let p = offsets[0x1A] + i * str_w;
        module_refs.push(cstr(strings_heap, read_idx(tbl_stream, p, str_w)? as usize));
    }

    let mut pinvoke_map: BTreeMap<u32, NativeImport> = BTreeMap::new();
    let mut native_imports = Vec::new();
    let im_step = row_size(0x1C);
    for i in 0..rows[0x1C] as usize {
        let p = offsets[0x1C] + i * im_step;
        let forwarded = read_idx(tbl_stream, p + 2, member_forwarded)?;
        let import_name = cstr(
            strings_heap,
            read_idx(tbl_stream, p + 2 + member_forwarded, str_w)? as usize,
        );
        let mod_idx = read_idx(
            tbl_stream,
            p + 2 + member_forwarded + str_w,
            tbl_width(&rows, 0x1A),
        )?;
        let library = module_refs
            .get(mod_idx.saturating_sub(1) as usize)
            .cloned()
            .unwrap_or_default();
        if (forwarded & 1) == 1 {
            let m_idx = forwarded >> 1;
            let (owner, method) = methods
                .get(m_idx.saturating_sub(1) as usize)
                .map_or((String::new(), String::new()), |m| {
                    (m.owner.clone(), m.name.clone())
                });
            let entry = if import_name.is_empty() {
                method.clone()
            } else {
                import_name
            };
            let rule = rule_for_pinvoke(&library, &entry);
            let item = NativeImport {
                method,
                owner_type: owner,
                library,
                entry_point: entry,
                rule,
            };
            native_imports.push(item.clone());
            pinvoke_map.insert(m_idx, item);
        }
    }

    let token = |index: usize, full: bool| -> Result<String> {
        use sha1::{Digest, Sha1};
        let key = read_blob_slice(blob_heap, index).context("invalid assembly key index")?;
        if key.is_empty() {
            return Ok(String::new());
        }
        if full {
            let hash = Sha1::digest(key);
            return Ok(hash[12..].iter().rev().map(|b| format!("{b:02x}")).collect());
        }
        Ok(key.iter().map(|b| format!("{b:02x}")).collect())
    };
    let mut public_key_token = String::new();
    let mut culture = String::new();
    let mut assembly_name = String::new();
    let mut assembly_version = String::new();
    if rows[0x20] > 0 {
        let p = offsets[0x20];
        let maj = u16_le(tbl_stream, p + 4)?;
        let min = u16_le(tbl_stream, p + 6)?;
        let bld = u16_le(tbl_stream, p + 8)?;
        let rev = u16_le(tbl_stream, p + 10)?;
        public_key_token = token(read_idx(tbl_stream, p + 16, blob_w)? as usize, true)?;
        culture = cstr(strings_heap, read_idx(tbl_stream, p + 16 + blob_w + str_w, str_w)? as usize);
        assembly_version = format!("{maj}.{min}.{bld}.{rev}");
        assembly_name = cstr(
            strings_heap,
            read_idx(tbl_stream, p + 16 + blob_w, str_w)? as usize,
        );
    }

    let mut references = Vec::new();
    let ar_step = row_size(0x23);
    for i in 0..rows[0x23] as usize {
        let p = offsets[0x23] + i * ar_step;
        let maj = u16_le(tbl_stream, p)?;
        let min = u16_le(tbl_stream, p + 2)?;
        let bld = u16_le(tbl_stream, p + 4)?;
        let rev = u16_le(tbl_stream, p + 6)?;
        let name = cstr(
            strings_heap,
            read_idx(tbl_stream, p + 12 + blob_w, str_w)? as usize,
        );
        references.push(AssemblyRef {
            culture: cstr(strings_heap, read_idx(tbl_stream, p + 12 + blob_w + str_w, str_w)? as usize),
            public_key_token: token(read_idx(tbl_stream, p + 12, blob_w)? as usize, u32_le(tbl_stream, p + 8)? & 1 != 0)?,
            name,
            version: format!("{maj}.{min}.{bld}.{rev}"),
        });
    }

    fn resolve_typeref_assembly(
        type_refs: &[TypeRefRow],
        references: &[AssemblyRef],
        idx: usize,
        depth: u8,
    ) -> Option<String> {
        if depth >= 8 {
            return None;
        }
        let tr = type_refs.get(idx)?;
        match tr.scope_tag {
            2 => {
                let row = tr.scope_row.checked_sub(1)? as usize;
                references.get(row).map(|a| a.name.clone())
            }
            3 => {
                let row = tr.scope_row.checked_sub(1)? as usize;
                resolve_typeref_assembly(type_refs, references, row, depth + 1)
            }
            _ => None,
        }
    }

    fn resolve_typeref_full_name(type_refs: &[TypeRefRow], idx: usize, depth: u8) -> String {
        let Some(tr) = type_refs.get(idx) else {
            return String::new();
        };
        if depth < 8 && tr.scope_tag == 3 && tr.scope_row > 0 {
            let parent = resolve_typeref_full_name(
                type_refs,
                tr.scope_row.saturating_sub(1) as usize,
                depth + 1,
            );
            if !parent.is_empty() {
                return format!("{parent}+{}", tr.name);
            }
        }
        tr.full_name()
    }

    let mut external_types_set = BTreeSet::new();
    let mut resolved_tr: Vec<Option<(String, String)>> = Vec::with_capacity(type_refs.len());
    for i in 0..type_refs.len() {
        let full_name = resolve_typeref_full_name(&type_refs, i, 0);
        if let Some(asm) = resolve_typeref_assembly(&type_refs, &references, i, 0)
            && !full_name.is_empty()
        {
            external_types_set.insert(ExternalTypeRef {
                assembly: asm.clone(),
                full_name: full_name.clone(),
            });
            resolved_tr.push(Some((asm, full_name)));
        } else {
            resolved_tr.push(None);
        }
    }

    let mut external_members_set = BTreeSet::new();
    for mr in &member_refs {
        if mr.parent_tag == 1
            && mr.parent_row > 0
            && !mr.name.is_empty()
            && let Some(Some((asm, owner))) =
                resolved_tr.get(mr.parent_row.saturating_sub(1) as usize)
        {
            external_members_set.insert(ExternalMemberRef {
                assembly: asm.clone(),
                owner_type: owner.clone(),
                member: mr.name.clone(),
            });
        }
    }

    let defined_types: Vec<String> = type_defs
        .iter()
        .map(TypeDefRow::full_name)
        .filter(|n| !n.is_empty() && n != "<Module>" && !n.starts_with('<'))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut target_framework = None;
    let ca_step = row_size(0x0C);
    for i in 0..rows[0x0C] as usize {
        let p = offsets[0x0C] + i * ca_step;
        let ctor = read_idx(tbl_stream, p + has_custom_attr, custom_attr_type)?;
        let blob_idx =
            read_idx(tbl_stream, p + has_custom_attr + custom_attr_type, blob_w)? as usize;
        if (ctor & 0x07) == 3
            && let Some(mr) = member_refs.get((ctor >> 3).saturating_sub(1) as usize)
            && mr.parent_tag == 1
            && let Some(tr) = type_refs.get(mr.parent_row.saturating_sub(1) as usize)
            && tr.name == "TargetFrameworkAttribute"
            && let Some(raw) = read_blob_slice(blob_heap, blob_idx)
        {
            target_framework = parse_target_framework(raw);
        }
    }

    let mut method_specs: BTreeMap<u32, u32> = BTreeMap::new();
    let ms_step = row_size(0x2B);
    for i in 0..rows[0x2B] as usize {
        let p = offsets[0x2B] + i * ms_step;
        let tok = read_idx(tbl_stream, p, method_def_or_ref)?;
        method_specs.insert((i + 1) as u32, tok);
    }

    let mut call_edges: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut os_calls_set = BTreeSet::new();
    let mut managed_os_targets: BTreeMap<u32, Vec<(String, String, Option<String>)>> =
        BTreeMap::new();
    let mut cil_events: Vec<(String, String, u32)> = Vec::new();
    let member_ref_owner = |mr: &MemberRefRow| -> String {
        match mr.parent_tag {
            0 => type_defs
                .get(mr.parent_row.saturating_sub(1) as usize)
                .map_or(String::new(), TypeDefRow::full_name),
            1 => type_refs
                .get(mr.parent_row.saturating_sub(1) as usize)
                .map_or(String::new(), TypeRefRow::full_name),
            _ => String::new(),
        }
    };

    for (idx, method) in methods.iter().enumerate() {
        let mid = (idx + 1) as u32;
        let Some(cil) = decode_cil(data, pe, method.rva, us_heap) else {
            continue;
        };
        let mut last_ldftn: Option<u32> = None;
        for tok in cil.ldftns {
            if (tok >> 24) == 0x06 {
                last_ldftn = Some(tok & 0x00FF_FFFF);
            }
        }
        for raw_tok in cil.calls {
            let mut tok = raw_tok;
            if (tok >> 24) == 0x2B
                && let Some(&resolved) = method_specs.get(&(tok & 0x00FF_FFFF))
            {
                tok = if (resolved & 1) == 0 {
                    0x0600_0000 | (resolved >> 1)
                } else {
                    0x0A00_0000 | (resolved >> 1)
                };
            }
            let table = tok >> 24;
            let row = tok & 0x00FF_FFFF;
            if table == 0x06 {
                call_edges.entry(mid).or_default().push(row);
            } else if table == 0x0A
                && let Some(mr) = member_refs.get(row.saturating_sub(1) as usize)
            {
                let owner = member_ref_owner(mr);
                if let Some(ev) = mr.name.strip_prefix("add_")
                    && let Some(handler_mid) = last_ldftn
                {
                    let label = owner.rsplit('.').next().unwrap_or(&owner);
                    cil_events.push((label.to_string(), ev.to_string(), handler_mid));
                }
                let full = if owner.is_empty() {
                    mr.name.clone()
                } else {
                    format!("{owner}.{}", mr.name)
                };
                if owner.starts_with("Microsoft.Win32.Registry")
                    || owner.starts_with("Windows.")
                    || owner == "System.Windows.MessageBox"
                    || owner == "System.Windows.Forms.MessageBox"
                    || owner.starts_with("DevExpress.")
                    || owner.starts_with("Telerik.WinControls")
                    || owner.starts_with("Infragistics.Win")
                    || owner.starts_with("Syncfusion.Windows.Forms")
                    || owner.starts_with("SharpDX.")
                    || owner.starts_with("Vortice.")
                    || owner.starts_with("SlimDX.")
                    || owner.starts_with("CefSharp.")
                    || owner.starts_with("Microsoft.Web.WebView2")
                    || owner.starts_with("Playnite.SDK")
                    || rules::lookup(&owner).is_some()
                    || rules::lookup(&full).is_some()
                {
                    let rule_id = rules::lookup(&full)
                        .or_else(|| rules::lookup(&owner))
                        .map(|r| r.id.to_string());
                    os_calls_set.insert(full.clone());
                    managed_os_targets.entry(mid).or_default().push((
                        owner,
                        mr.name.clone(),
                        rule_id,
                    ));
                }
            }
        }
    }

    let mut resources = Vec::new();
    let mut ui_bindings = Vec::new();
    let mut opaque_baml = Vec::new();
    let res_base = if res_rva != 0 && res_size > 0 {
        pe.rva_to_offset(res_rva)
    } else {
        None
    };
    let mr_step_res = row_size(0x28);
    for i in 0..rows[0x28] as usize {
        let p = offsets[0x28] + i * mr_step_res;
        let offset = u32_le(tbl_stream, p)? as usize;
        let name = cstr(strings_heap, read_idx(tbl_stream, p + 8, str_w)? as usize);
        let impl_tok = read_idx(tbl_stream, p + 8 + str_w, implementation)?;
        if impl_tok != 0 {
            resources.push(ManagedResource {
                name,
                kind: "external".into(),
                size: 0,
                parsed: false,
                data: None,
            });
            continue;
        }
        let Some(base) = res_base else {
            continue;
        };
        let Some(len_off) = base.checked_add(offset) else {
            continue;
        };
        let Ok(byte_len) = u32_le(data, len_off).map(|v| v as usize) else {
            continue;
        };
        if byte_len > 64 * 1024 * 1024 {
            continue;
        }
        let Some(payload) = data.get(len_off + 4..len_off + 4 + byte_len) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".resources") {
            let mut parsed = false;
            if let Ok(sub_entries) = parse_dotnet_resources(payload) {
                parsed = true;
                for (sub_name, sub_bytes) in sub_entries {
                    let sub_lower = sub_name.to_ascii_lowercase();
                    let full_name = format!("{name}!{sub_name}");
                    if sub_lower.ends_with(".baml") {
                        let ok =
                            parse_baml(&full_name, &sub_bytes, &mut ui_bindings, &mut opaque_baml);
                        resources.push(ManagedResource {
                            name: full_name,
                            kind: "baml".into(),
                            size: sub_bytes.len(),
                            parsed: ok,
                            data: Some(sub_bytes),
                        });
                    } else if sub_lower.ends_with(".xaml") {
                        let ok = parse_xaml(&full_name, &sub_bytes, &mut ui_bindings);
                        resources.push(ManagedResource {
                            name: full_name,
                            kind: "xaml".into(),
                            size: sub_bytes.len(),
                            parsed: ok,
                            data: Some(sub_bytes),
                        });
                    } else {
                        resources.push(ManagedResource {
                            name: full_name,
                            kind: "resource-entry".into(),
                            size: sub_bytes.len(),
                            parsed: false,
                            data: Some(sub_bytes),
                        });
                    }
                }
            }
            resources.push(ManagedResource {
                name,
                kind: "dotnet-resources".into(),
                size: payload.len(),
                parsed,
                data: None,
            });
        } else if lower.ends_with(".xaml") {
            let ok = parse_xaml(&name, payload, &mut ui_bindings);
            resources.push(ManagedResource {
                name,
                kind: "xaml".into(),
                size: payload.len(),
                parsed: ok,
                data: Some(payload.to_vec()),
            });
        } else if lower.ends_with(".baml") {
            let ok = parse_baml(&name, payload, &mut ui_bindings, &mut opaque_baml);
            resources.push(ManagedResource {
                name,
                kind: "baml".into(),
                size: payload.len(),
                parsed: ok,
                data: Some(payload.to_vec()),
            });
        } else {
            resources.push(ManagedResource {
                name,
                kind: "embedded".into(),
                size: payload.len(),
                parsed: false,
                data: Some(payload.to_vec()),
            });
        }
    }

    let mut ui_traces = Vec::new();
    let mut seeds: Vec<(String, Option<String>, String, String, u32)> = Vec::new();
    for b in &ui_bindings {
        for (i, m) in methods.iter().enumerate() {
            if m.name == b.handler {
                let matches_class = b.x_class.as_ref().is_none_or(|cls| {
                    m.owner == *cls
                        || m.owner.ends_with(cls)
                        || cls.ends_with(&m.owner)
                        || m.owner.is_empty()
                });
                if matches_class {
                    seeds.push((
                        b.element.clone(),
                        b.name.clone(),
                        b.event.clone(),
                        b.source.clone(),
                        (i + 1) as u32,
                    ));
                }
            }
        }
    }
    for (elem, ev, mid) in cil_events {
        seeds.push((elem, None, ev, "cil-event".into(), mid));
    }

    let mut seen_traces = BTreeSet::new();
    for (ui_element, ui_name, event, source, start_mid) in seeds {
        let start_label = methods
            .get(start_mid.saturating_sub(1) as usize)
            .map_or_else(String::new, |m| {
                if m.owner.is_empty() {
                    m.name.clone()
                } else {
                    format!("{}.{}", m.owner, m.name)
                }
            });
        let mut queue = VecDeque::from([(start_mid, vec![start_label])]);
        let mut visited = BTreeSet::from([start_mid]);
        while let Some((cur, chain)) = queue.pop_front() {
            if chain.len() > 32 {
                continue;
            }
            if let Some(pinv) = pinvoke_map.get(&cur) {
                let key = (
                    ui_element.clone(),
                    event.clone(),
                    pinv.library.clone(),
                    pinv.entry_point.clone(),
                );
                if seen_traces.insert(key) {
                    ui_traces.push(UiTrace {
                        ui_element: ui_element.clone(),
                        ui_name: ui_name.clone(),
                        event: event.clone(),
                        source: source.clone(),
                        boundary_kind: "P/Invoke".into(),
                        library: pinv.library.clone(),
                        target: pinv.entry_point.clone(),
                        rule: pinv.rule.clone(),
                        chain: chain.clone(),
                    });
                }
            }
            if let Some(apis) = managed_os_targets.get(&cur) {
                for (owner, mname, rule_id) in apis {
                    let key = (
                        ui_element.clone(),
                        event.clone(),
                        owner.clone(),
                        mname.clone(),
                    );
                    if seen_traces.insert(key) {
                        ui_traces.push(UiTrace {
                            ui_element: ui_element.clone(),
                            ui_name: ui_name.clone(),
                            event: event.clone(),
                            source: source.clone(),
                            boundary_kind: "managed-os-api".into(),
                            library: owner.clone(),
                            target: mname.clone(),
                            rule: rule_id.clone(),
                            chain: chain.clone(),
                        });
                    }
                }
            }
            if let Some(nexts) = call_edges.get(&cur) {
                for &nxt in nexts {
                    if visited.insert(nxt)
                        && let Some(m) = methods.get(nxt.saturating_sub(1) as usize)
                    {
                        let mut next_chain = chain.clone();
                        let label = if m.owner.is_empty() {
                            m.name.clone()
                        } else {
                            format!("{}.{}", m.owner, m.name)
                        };
                        next_chain.push(label);
                        queue.push_back((nxt, next_chain));
                    }
                }
            }
        }
    }

    let is_winrt = ext.eq_ignore_ascii_case("winmd")
        || runtime_version.contains("WindowsRuntime")
        || type_defs.iter().any(|t| (t.flags & 0x4000) != 0);
    let winrt_types: Vec<String> = if is_winrt {
        type_defs
            .iter()
            .filter(|t| t.name != "<Module>")
            .map(TypeDefRow::full_name)
            .collect()
    } else {
        Vec::new()
    };

    let entry_point = if (entry_token >> 24) == 0x06 && (entry_token & 0x00FF_FFFF) > 0 {
        methods
            .get(((entry_token & 0x00FF_FFFF) - 1) as usize)
            .map(|m| {
                if m.owner.is_empty() {
                    m.name.clone()
                } else {
                    format!("{}.{}", m.owner, m.name)
                }
            })
    } else {
        None
    };

    Ok(ManagedInfo {
        culture,
        public_key_token,
        assembly_name,
        assembly_version,
        runtime_version: if runtime_version.is_empty() {
            format!("v{major_rt}.{minor_rt}")
        } else {
            runtime_version
        },
        target_framework,
        il_only: (cor_flags & 0x01) != 0,
        requires_32bit: (cor_flags & 0x02) != 0,
        strong_name_signed: (cor_flags & 0x08) != 0,
        is_winrt,
        entry_point,
        references,
        native_imports,
        winrt_types,
        os_api_calls: os_calls_set.into_iter().collect(),
        defined_types,
        external_types: external_types_set.into_iter().collect(),
        external_members: external_members_set.into_iter().collect(),
        ui_bindings,
        ui_traces,
        resources,
        opaque_baml,
    })
}
