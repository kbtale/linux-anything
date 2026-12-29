use super::archive::{self, safe_rel_path};
use super::native::{MachOInfo, PeInfo};
use crate::behavior::model::digest;
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, Cursor, Read, Seek, SeekFrom},
    path::Path,
};

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub path: String,
    pub data: Vec<u8>,
    pub kind: &'static str,
    pub origin: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpaqueItem {
    pub path: String,
    pub kind: String,
    pub reason: String,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleInfo {
    pub format: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub runtime: Option<String>,
    pub entry_points: Vec<String>,
    pub manifests: Vec<String>,
    pub assets: Vec<String>,
    pub native_extensions: Vec<String>,
    pub scripts: Vec<String>,
    pub metadata: BTreeMap<String, String>,
    pub opaque: Vec<OpaqueItem>,
    pub java_native_refs: Vec<String>,
    #[serde(skip)]
    pub extracted: Vec<ExtractedFile>,
}

fn u32_le(d: &[u8], o: usize) -> Result<u32> {
    let s = d.get(o..o + 4).context("truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(d: &[u8], o: usize) -> Result<u64> {
    let s = d.get(o..o + 8).context("truncated u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn u32_be(d: &[u8], o: usize) -> Result<u32> {
    let s = d.get(o..o + 4).context("truncated u32")?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16_be(d: &[u8], o: usize) -> Result<u16> {
    let s = d.get(o..o + 2).context("truncated u16")?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn classify_rel(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(
        file,
        "package.json" | "manifest.mf" | "meta-inf/manifest.mf" | "info.plist"
    ) || lower.ends_with("meta-inf/manifest.mf")
    {
        "manifest"
    } else if [".node", ".pyd", ".dll", ".so", ".dylib", ".jnilib"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        "native-extension"
    } else if [
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".ps1", ".psm1", ".bat", ".cmd",
        ".sh", ".vbs", ".rb", ".php", ".html", ".htm", ".css",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
    {
        "script"
    } else {
        "asset"
    }
}

fn record_extracted(info: &mut BundleInfo, path: String, data: Vec<u8>, origin: &str) {
    let kind = classify_rel(&path);
    match kind {
        "manifest" => info.manifests.push(path.clone()),
        "native-extension" => info.native_extensions.push(path.clone()),
        "script" => info.scripts.push(path.clone()),
        _ => info.assets.push(path.clone()),
    }
    info.extracted.push(ExtractedFile {
        path,
        data,
        kind,
        origin: origin.to_string(),
    });
}

fn apply_package_json(info: &mut BundleInfo, bytes: &[u8], default_nw: bool) {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    if let Some(name) = v["name"].as_str() {
        info.name = Some(name.to_string());
    }
    if let Some(ver) = v["version"].as_str() {
        info.version = Some(ver.to_string());
    }
    if let Some(main) = v["main"].as_str()
        && let Ok(clean) = safe_rel_path(main)
    {
        info.entry_points.push(clean);
    }
    if default_nw
        && let Some(node_main) = v["node-main"].as_str()
        && let Ok(clean) = safe_rel_path(node_main)
    {
        info.entry_points.push(clean);
    }
    for section in ["devDependencies", "dependencies", "optionalDependencies"] {
        if let Some(ver) = v[section]["electron"].as_str() {
            info.runtime = Some(format!("electron {ver}"));
        } else if let Some(ver) = v[section]["nw"].as_str() {
            info.runtime = Some(format!("nwjs {ver}"));
        }
    }
    if let Some(engines) = v["engines"].as_object() {
        for (k, val) in engines {
            if let Some(s) = val.as_str() {
                info.metadata.insert(format!("engine.{k}"), s.to_string());
                if info.runtime.is_none() && (k == "node" || k == "electron") {
                    info.runtime = Some(format!("{k} {s}"));
                }
            }
        }
    }
}

pub fn parse_asar_reader<R: Read + Seek>(
    mut reader: R,
    source_path: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<BundleInfo> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    ensure!(file_len >= 16, "truncated ASAR header");
    reader.seek(SeekFrom::Start(0))?;
    let mut prefix = [0u8; 16];
    reader.read_exact(&mut prefix)?;
    let size_pickle_len = u32_le(&prefix, 0)?;
    ensure!(size_pickle_len == 4, "invalid ASAR size pickle header");
    let header_pickle_size = u32_le(&prefix, 4)? as usize;
    let header_payload_size = u32_le(&prefix, 8)? as usize;
    let json_len = u32_le(&prefix, 12)? as usize;
    let base_offset = 8u64
        .checked_add(header_pickle_size as u64)
        .context("ASAR header offset overflow")?;
    ensure!(
        header_pickle_size >= header_payload_size
            && header_payload_size >= json_len.saturating_add(4)
            && base_offset <= file_len
            && header_pickle_size <= 64 * 1024 * 1024,
        "invalid ASAR header bounds"
    );
    let mut json_bytes = vec![0u8; json_len];
    reader
        .read_exact(&mut json_bytes)
        .context("truncated ASAR JSON index")?;
    let root: Value = serde_json::from_slice(&json_bytes).context("invalid ASAR JSON index")?;
    ensure!(root["files"].is_object(), "ASAR missing root files object");

    let unpacked_dir = {
        let name = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.asar");
        source_path.with_file_name(format!("{name}.unpacked"))
    };
    let unpacked_canon = unpacked_dir.canonicalize().ok();

    let mut info = BundleInfo {
        format: "electron-asar".into(),
        name: None,
        version: None,
        runtime: Some("electron".into()),
        entry_points: Vec::new(),
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: Vec::new(),
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: Vec::new(),
    };

    let mut count = 0usize;
    let mut total_bytes = 0u64;
    let mut stack = vec![(String::new(), &root["files"])];
    while let Some((prefix, node)) = stack.pop() {
        let obj = node.as_object().context("ASAR directory must be object")?;
        for (raw_name, meta) in obj {
            let rel_raw = if prefix.is_empty() {
                raw_name.clone()
            } else {
                format!("{prefix}/{raw_name}")
            };
            let rel = safe_rel_path(&rel_raw)?;
            if let Some(link) = meta["link"].as_str() {
                let _ = safe_rel_path(link)
                    .with_context(|| format!("ASAR symlink escapes bundle: {rel} -> {link}"))?;
                bail!("ASAR symlink rejected for safety: {rel} -> {link}");
            }
            if meta["files"].is_object() {
                stack.push((rel, &meta["files"]));
                continue;
            }
            count += 1;
            ensure!(count <= max_files, "ASAR entry count exceeds {max_files}");
            if meta["unpacked"].as_bool() == Some(true) {
                if let Some(ref uroot) = unpacked_canon {
                    let candidate = uroot.join(&rel);
                    let canon = candidate
                        .canonicalize()
                        .with_context(|| format!("missing unpacked ASAR entry {rel}"))?;
                    ensure!(
                        canon.starts_with(uroot),
                        "unpacked ASAR entry escapes directory: {rel}"
                    );
                    let meta_fs = fs::metadata(&canon)?;
                    let fsize = meta_fs.len();
                    total_bytes = total_bytes
                        .checked_add(fsize)
                        .context("ASAR size overflow")?;
                    ensure!(
                        total_bytes <= max_bytes,
                        "ASAR extracted bytes exceed limit"
                    );
                    let bytes = fs::read(&canon)?;
                    if rel.eq_ignore_ascii_case("package.json") {
                        apply_package_json(&mut info, &bytes, false);
                    }
                    record_extracted(&mut info, rel, bytes, "asar-unpacked");
                } else {
                    info.opaque.push(OpaqueItem {
                        path: rel.clone(),
                        kind: "unpacked-missing".into(),
                        reason: "entry marked unpacked but sibling .unpacked directory is absent"
                            .into(),
                        size: meta["size"].as_u64().unwrap_or(0),
                        sha256: None,
                    });
                    if classify_rel(&rel) == "native-extension" {
                        info.native_extensions.push(rel);
                    }
                }
                continue;
            }
            let size = meta["size"]
                .as_u64()
                .with_context(|| format!("ASAR entry {rel} missing size"))?;
            let off_str = meta["offset"]
                .as_str()
                .with_context(|| format!("ASAR entry {rel} missing offset"))?;
            let off = off_str
                .parse::<u64>()
                .with_context(|| format!("ASAR entry {rel} invalid offset"))?;
            total_bytes = total_bytes
                .checked_add(size)
                .context("ASAR extracted size overflow")?;
            ensure!(
                total_bytes <= max_bytes,
                "ASAR extracted bytes exceed limit"
            );
            let start = base_offset
                .checked_add(off)
                .context("ASAR offset overflow")?;
            let end = start.checked_add(size).context("ASAR entry end overflow")?;
            ensure!(end <= file_len, "truncated ASAR entry {rel}");
            reader.seek(SeekFrom::Start(start))?;
            let mut bytes = vec![0u8; usize::try_from(size)?];
            reader
                .read_exact(&mut bytes)
                .with_context(|| format!("truncated ASAR entry {rel}"))?;
            if rel.eq_ignore_ascii_case("package.json") {
                apply_package_json(&mut info, &bytes, false);
            }
            record_extracted(&mut info, rel, bytes, "asar");
        }
    }
    info.entry_points.sort();
    info.entry_points.dedup();
    Ok(info)
}

pub fn parse_asar_file(
    source_path: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<BundleInfo> {
    let file = File::open(source_path).with_context(|| format!("open {}", source_path.display()))?;
    parse_asar_reader(BufReader::new(file), source_path, max_files, max_bytes)
}

pub fn parse_asar(
    data: &[u8],
    source_path: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<BundleInfo> {
    parse_asar_reader(Cursor::new(data), source_path, max_files, max_bytes)
}

pub fn parse_nw_zip_entries(
    entries: Vec<archive::ZipEntry>,
    format_name: &str,
    max_bytes: u64,
) -> Result<BundleInfo> {
    let mut info = BundleInfo {
        format: format_name.into(),
        name: None,
        version: None,
        runtime: Some("nwjs".into()),
        entry_points: Vec::new(),
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: Vec::new(),
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: Vec::new(),
    };
    for e in entries {
        if e.is_dir {
            continue;
        }
        if e.oversized {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: "zip-entry-oversized".into(),
                reason: format!(
                    "ZIP entry uncompressed size ({} bytes) exceeds --max-bytes ({max_bytes}); re-run with --max-bytes {} to inspect or unpack",
                    e.uncompressed_size, e.uncompressed_size
                ),
                size: e.uncompressed_size,
                sha256: None,
            });
            continue;
        }
        if e.encrypted {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: "encrypted-zip-entry".into(),
                reason: "archive entry is encrypted".into(),
                size: e.uncompressed_size,
                sha256: None,
            });
            continue;
        }
        let Some(bytes) = e.data else {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: "unsupported-compression".into(),
                reason: format!("unsupported ZIP compression method {}", e.method),
                size: e.uncompressed_size,
                sha256: None,
            });
            continue;
        };
        if e.path.eq_ignore_ascii_case("package.json") {
            apply_package_json(&mut info, &bytes, true);
        }
        record_extracted(&mut info, e.path, bytes, format_name);
    }
    info.entry_points.sort();
    info.entry_points.dedup();
    Ok(info)
}

pub fn parse_nw_zip(
    data: &[u8],
    format_name: &str,
    max_files: usize,
    max_bytes: u64,
) -> Result<BundleInfo> {
    let entries = archive::parse_zip(data, max_files, max_bytes)?;
    parse_nw_zip_entries(entries, format_name, max_bytes)
}

pub fn parse_pyz_zipapp_entries(entries: Vec<archive::ZipEntry>) -> Result<BundleInfo> {
    let mut info = BundleInfo {
        format: "python-zipapp".into(),
        name: None,
        version: None,
        runtime: Some("python".into()),
        entry_points: Vec::new(),
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: Vec::new(),
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: Vec::new(),
    };
    for e in entries {
        if e.is_dir {
            continue;
        }
        if let Some(bytes) = e.data {
            if e.path == "__main__.py" {
                info.entry_points.push(e.path.clone());
            }
            record_extracted(&mut info, e.path, bytes, "python-zipapp");
        } else {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: if e.encrypted {
                    "encrypted-zip-entry"
                } else {
                    "unsupported-compression"
                }
                .into(),
                reason: "entry could not be decompressed".into(),
                size: e.uncompressed_size,
                sha256: None,
            });
        }
    }
    Ok(info)
}

pub fn parse_pyz_zipapp(data: &[u8], max_files: usize, max_bytes: u64) -> Result<BundleInfo> {
    let entries = archive::parse_zip(data, max_files, max_bytes)?;
    parse_pyz_zipapp_entries(entries)
}

fn parse_manifest_mf(raw: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut unfolded = Vec::<String>::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = unfolded.last_mut() {
                last.push_str(cont);
            }
        } else if !line.is_empty() {
            unfolded.push(line.to_string());
        }
    }
    let mut map = BTreeMap::new();
    for line in unfolded {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn parse_java_class(data: &[u8]) -> Option<(u16, Vec<String>)> {
    if data.len() < 10 || &data[0..4] != b"\xCA\xFE\xBA\xBE" {
        return None;
    }
    let major = u16_be(data, 6).ok()?;
    if major < 45 {
        return None;
    }
    let cp_count = u16_be(data, 8).ok()? as usize;
    let mut pos = 10usize;
    let mut utf8s: BTreeMap<usize, String> = BTreeMap::new();
    let mut classes: BTreeMap<usize, usize> = BTreeMap::new();
    let mut name_and_types: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut method_refs: Vec<(usize, usize)> = Vec::new();
    let mut idx = 1usize;
    while idx < cp_count && pos < data.len() {
        let tag = data[pos];
        pos += 1;
        match tag {
            1 => {
                let len = u16_be(data, pos).ok()? as usize;
                pos += 2;
                let bytes = data.get(pos..pos.checked_add(len)?)?;
                pos += len;
                utf8s.insert(idx, String::from_utf8_lossy(bytes).into_owned());
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => {
                if tag == 10 || tag == 11 {
                    let cls = u16_be(data, pos).ok()? as usize;
                    let nat = u16_be(data, pos + 2).ok()? as usize;
                    method_refs.push((cls, nat));
                } else if tag == 12 {
                    let n = u16_be(data, pos).ok()? as usize;
                    let d = u16_be(data, pos + 2).ok()? as usize;
                    name_and_types.insert(idx, (n, d));
                }
                pos += 4;
            }
            5 | 6 => {
                pos += 8;
                idx += 1;
            }
            7 => {
                let name_idx = u16_be(data, pos).ok()? as usize;
                classes.insert(idx, name_idx);
                pos += 2;
            }
            8 | 16 | 19 | 20 => {
                pos += 2;
            }
            15 => {
                pos += 3;
            }
            _ => return Some((major, Vec::new())),
        }
        idx += 1;
    }
    let mut hits = BTreeSet::new();
    for (cls_idx, nat_idx) in method_refs {
        if let (Some(&c_name_idx), Some(&(m_name_idx, _))) =
            (classes.get(&cls_idx), name_and_types.get(&nat_idx))
            && let (Some(cls), Some(meth)) = (utf8s.get(&c_name_idx), utf8s.get(&m_name_idx))
            && ((cls == "java/lang/System" && (meth == "loadLibrary" || meth == "load"))
                || cls.starts_with("com/sun/jna"))
        {
            hits.insert(format!("{cls}.{meth}"));
        }
    }
    for val in utf8s.values() {
        if val.starts_with("com/sun/jna/platform/win32")
            || val.eq_ignore_ascii_case("advapi32")
            || val.eq_ignore_ascii_case("kernel32")
            || val.eq_ignore_ascii_case("user32")
        {
            hits.insert(val.clone());
        }
    }
    Some((major, hits.into_iter().collect()))
}

pub fn parse_jar_entries(entries: Vec<archive::ZipEntry>) -> Result<BundleInfo> {
    let mut info = BundleInfo {
        format: "jar".into(),
        name: None,
        version: None,
        runtime: Some("jvm".into()),
        entry_points: Vec::new(),
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: Vec::new(),
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: Vec::new(),
    };
    let mut max_java_major = 0u16;
    let mut native_refs = BTreeSet::new();
    for e in entries {
        if e.is_dir {
            continue;
        }
        if e.encrypted {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: "encrypted-zip-entry".into(),
                reason: "JAR entry is encrypted".into(),
                size: e.uncompressed_size,
                sha256: None,
            });
            continue;
        }
        let Some(bytes) = e.data else {
            info.opaque.push(OpaqueItem {
                path: e.path,
                kind: "unsupported-compression".into(),
                reason: format!("unsupported ZIP compression method {}", e.method),
                size: e.uncompressed_size,
                sha256: None,
            });
            continue;
        };
        if e.path.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            let mf = parse_manifest_mf(&bytes);
            if let Some(mc) = mf.get("Main-Class") {
                info.entry_points.push(mc.clone());
            }
            if let Some(title) = mf.get("Implementation-Title") {
                info.name = Some(title.clone());
            }
            if let Some(ver) = mf.get("Implementation-Version") {
                info.version = Some(ver.clone());
            }
            if let Some(jdk) = mf.get("Build-Jdk").or_else(|| mf.get("Created-By")) {
                info.runtime = Some(format!("jvm ({jdk})"));
            }
            for (k, v) in mf {
                info.metadata.insert(format!("manifest.{k}"), v);
            }
        } else if e.path.to_ascii_lowercase().ends_with(".class")
            && let Some((major, refs)) = parse_java_class(&bytes)
        {
            if major > max_java_major {
                max_java_major = major;
            }
            for r in refs {
                native_refs.insert(format!("{}: {r}", e.path));
            }
        }
        record_extracted(&mut info, e.path, bytes, "jar");
    }
    if max_java_major >= 45 {
        let java_ver = max_java_major - 44;
        info.metadata
            .insert("java.bytecode_version".into(), java_ver.to_string());
    }
    info.java_native_refs = native_refs.into_iter().collect();
    Ok(info)
}

pub fn parse_jar(data: &[u8], max_files: usize, max_bytes: u64) -> Result<BundleInfo> {
    let entries = archive::parse_zip(data, max_files, max_bytes)?;
    parse_jar_entries(entries)
}

const PYI_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

pub fn has_pyinstaller(data: &[u8]) -> bool {
    let start = data.len().saturating_sub(4096);
    data[start..].windows(8).any(|w| w == PYI_MAGIC)
}

fn find_pyi_cookie(data: &[u8]) -> Option<(usize, usize)> {
    let start = data.len().saturating_sub(4096);
    let hay = &data[start..];
    for pos in (0..=hay.len().saturating_sub(24)).rev() {
        if &hay[pos..pos + 8] == PYI_MAGIC {
            let abs = start + pos;
            if abs + 88 <= data.len()
                && let Ok(pkg_len) = u32_be(data, abs + 8)
                && (pkg_len as usize) <= abs + 88
                && (pkg_len as usize) >= 88
            {
                return Some((abs, 88));
            }
            if abs + 24 <= data.len()
                && let Ok(pkg_len) = u32_be(data, abs + 8)
                && (pkg_len as usize) <= abs + 24
                && (pkg_len as usize) >= 24
            {
                return Some((abs, 24));
            }
        }
    }
    None
}

fn parse_pyz_modules(raw: &[u8]) -> (Option<String>, Vec<String>, bool) {
    if raw.len() < 12 || &raw[0..4] != b"PYZ\0" {
        return (None, Vec::new(), true);
    }
    let py_magic = u16::from_le_bytes([raw[4], raw[5]]);
    let py_ver = match py_magic {
        3495 => Some("3.11".into()),
        3531 => Some("3.12".into()),
        3571 => Some("3.13".into()),
        3600..=3699 => Some("3.14+".into()),
        3439 => Some("3.10".into()),
        3425 => Some("3.9".into()),
        _ => Some(format!("magic-{py_magic}")),
    };
    let Ok(toc_off) = u32_be(raw, 8).map(|v| v as usize) else {
        return (py_ver, Vec::new(), true);
    };
    let Some(toc) = raw.get(toc_off..) else {
        return (py_ver, Vec::new(), true);
    };
    let mut modules = Vec::new();
    let mut pos = 0usize;
    let Some(&tag) = toc.get(pos) else {
        return (py_ver, Vec::new(), true);
    };
    pos += 1;
    let kind = tag & 0x7F;
    if kind == b'[' || kind == b'(' {
        let Ok(count) = u32_le(toc, pos).map(|v| v as usize) else {
            return (py_ver, Vec::new(), true);
        };
        pos += 4;
        for _ in 0..count.min(4096) {
            if pos >= toc.len() {
                break;
            }
            let item_tag = toc[pos] & 0x7F;
            if item_tag == b'(' || item_tag == b')' {
                pos += 1;
                let item_len = if item_tag == b')' {
                    let Some(&l) = toc.get(pos) else { break };
                    pos += 1;
                    usize::from(l)
                } else {
                    let Ok(l) = u32_le(toc, pos).map(|v| v as usize) else {
                        break;
                    };
                    pos += 4;
                    l
                };
                if item_len == 0 {
                    continue;
                }
                let Some(&st) = toc.get(pos) else { break };
                let sk = st & 0x7F;
                pos += 1;
                let slen = match sk {
                    b'z' | b'Z' => {
                        let Some(&l) = toc.get(pos) else { break };
                        pos += 1;
                        usize::from(l)
                    }
                    b's' | b'a' | b'u' | b'A' | b'U' => {
                        let Ok(l) = u32_le(toc, pos).map(|v| v as usize) else {
                            break;
                        };
                        pos += 4;
                        l
                    }
                    _ => break,
                };
                if let Some(name_bytes) = toc.get(pos..pos.saturating_add(slen)) {
                    modules.push(String::from_utf8_lossy(name_bytes).into_owned());
                    pos += slen;
                } else {
                    break;
                }
                if pos < toc.len() && (toc[pos] & 0x7F) == b')' {
                    pos += 1;
                    let _ = toc.get(pos);
                    break;
                }
                let mut skip_left = item_len.saturating_sub(1);
                while skip_left > 0 && pos < toc.len() {
                    let tk = toc[pos] & 0x7F;
                    pos += 1;
                    match tk {
                        b')' => {
                            let Some(&n) = toc.get(pos) else { break };
                            pos += 1;
                            skip_left = skip_left.saturating_add(usize::from(n));
                        }
                        b'(' => {
                            let Ok(n) = u32_le(toc, pos).map(|v| v as usize) else {
                                break;
                            };
                            pos += 4;
                            skip_left = skip_left.saturating_add(n);
                        }
                        b'i' => {
                            pos = pos.saturating_add(4);
                        }
                        b'l' => {
                            let Ok(n) = u32_le(toc, pos).map(|v| v as usize) else {
                                break;
                            };
                            pos = pos.saturating_add(4 + n * 2);
                        }
                        _ => break,
                    }
                    skip_left -= 1;
                }
            } else {
                break;
            }
        }
    }
    (py_ver, modules, true)
}

pub fn parse_pyinstaller(data: &[u8], max_files: usize, max_bytes: u64) -> Result<BundleInfo> {
    let (cookie_pos, cookie_len) =
        find_pyi_cookie(data).context("missing PyInstaller MEI cookie")?;
    let pkg_len = u32_be(data, cookie_pos + 8)? as usize;
    let toc_rel = u32_be(data, cookie_pos + 12)? as usize;
    let toc_len = u32_be(data, cookie_pos + 16)? as usize;
    let pyvers = u32_be(data, cookie_pos + 20)?;
    let pylibname = if cookie_len == 88 {
        let raw = &data[cookie_pos + 24..cookie_pos + 88];
        let n = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..n]).into_owned())
    } else {
        None
    };
    let archive_end = cookie_pos + cookie_len;
    let archive_start = archive_end
        .checked_sub(pkg_len)
        .context("invalid PyInstaller package length")?;
    let toc_start = archive_start
        .checked_add(toc_rel)
        .context("invalid PyInstaller TOC offset")?;
    let toc_end = toc_start
        .checked_add(toc_len)
        .context("invalid PyInstaller TOC length")?;
    ensure!(toc_end <= cookie_pos, "PyInstaller TOC overlaps cookie");

    let mut info = BundleInfo {
        format: "pyinstaller".into(),
        name: None,
        version: None,
        runtime: Some(match pylibname {
            Some(ref lib) if !lib.is_empty() => format!("python {pyvers} ({lib})"),
            _ => format!("python {pyvers}"),
        }),
        entry_points: Vec::new(),
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: Vec::new(),
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: Vec::new(),
    };
    let mut pos = toc_start;
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    while pos < toc_end {
        ensure!(pos + 18 <= toc_end, "truncated PyInstaller TOC entry");
        let entry_len = u32_be(data, pos)? as usize;
        ensure!(
            entry_len >= 18 && pos + entry_len <= toc_end,
            "corrupt PyInstaller TOC entry length"
        );
        let dpos = u32_be(data, pos + 4)? as usize;
        let dlen = u32_be(data, pos + 8)? as usize;
        let ulen = u32_be(data, pos + 12)? as usize;
        let cflag = data[pos + 16];
        let typecode = data[pos + 17] as char;
        let name_raw = &data[pos + 18..pos + entry_len];
        let n = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let raw_name =
            std::str::from_utf8(&name_raw[..n]).context("invalid PyInstaller entry name")?;
        let rel = safe_rel_path(raw_name)?;
        pos += entry_len;
        count += 1;
        ensure!(count <= max_files, "PyInstaller entry count exceeds limit");
        let start = archive_start
            .checked_add(dpos)
            .context("PyInstaller entry offset overflow")?;
        let end = start
            .checked_add(dlen)
            .context("PyInstaller entry length overflow")?;
        let raw_payload = data
            .get(start..end)
            .with_context(|| format!("truncated PyInstaller entry {rel}"))?;
        let remaining = usize::try_from(
            max_bytes
                .checked_sub(total_bytes)
                .context("PyInstaller extracted bytes exceed limit")?,
        )
        .unwrap_or(usize::MAX);
        let payload = if cflag == 1 {
            let out = archive::inflate_zlib(raw_payload, remaining)
                .with_context(|| format!("decompress PyInstaller entry {rel}"))?;
            if ulen != 0 {
                ensure!(
                    out.len() == ulen,
                    "PyInstaller decompressed size mismatch for {rel}"
                );
            }
            out
        } else {
            ensure!(
                raw_payload.len() <= remaining,
                "PyInstaller extracted bytes exceed limit"
            );
            raw_payload.to_vec()
        };
        total_bytes = total_bytes
            .checked_add(payload.len() as u64)
            .context("PyInstaller size overflow")?;
        match typecode {
            's' => {
                info.entry_points.push(rel.clone());
                let script_path = if rel.ends_with(".py") {
                    rel
                } else {
                    format!("{rel}.py")
                };
                info.scripts.push(script_path.clone());
                info.extracted.push(ExtractedFile {
                    path: script_path,
                    data: payload,
                    kind: "script",
                    origin: "pyinstaller".into(),
                });
            }
            'b' => {
                info.native_extensions.push(rel.clone());
                info.extracted.push(ExtractedFile {
                    path: rel,
                    data: payload,
                    kind: "native-extension",
                    origin: "pyinstaller".into(),
                });
            }
            'z' => {
                let (py_ver, mods, opaque_pyc) = parse_pyz_modules(&payload);
                if let Some(v) = py_ver {
                    info.metadata.insert("pyz.python_version".into(), v);
                }
                if !mods.is_empty() {
                    info.metadata.insert("pyz.modules".into(), mods.join(","));
                }
                if opaque_pyc {
                    info.opaque.push(OpaqueItem {
                        path: rel.clone(),
                        kind: "pyz-bytecode".into(),
                        reason: "compiled Python bytecode archive inside PYZ".into(),
                        size: payload.len() as u64,
                        sha256: Some(digest(&payload)),
                    });
                }
                info.extracted.push(ExtractedFile {
                    path: rel,
                    data: payload,
                    kind: "asset",
                    origin: "pyinstaller".into(),
                });
            }
            'm' | 'M' => {
                info.opaque.push(OpaqueItem {
                    path: rel.clone(),
                    kind: "pyc-module".into(),
                    reason: "compiled Python bytecode module".into(),
                    size: payload.len() as u64,
                    sha256: Some(digest(&payload)),
                });
                info.extracted.push(ExtractedFile {
                    path: rel,
                    data: payload,
                    kind: "asset",
                    origin: "pyinstaller".into(),
                });
            }
            _ => {
                record_extracted(&mut info, rel, payload, "pyinstaller");
            }
        }
    }
    Ok(info)
}

const NODE_SEA_FUSE_PREFIX: &[u8] = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:";
const NODE_SEA_MAGIC: u32 = 0x0143_DA20;

pub fn parse_node_sea(
    data: &[u8],
    pe: Option<&PeInfo>,
    macho: Option<&MachOInfo>,
    max_files: usize,
    max_bytes: u64,
) -> Option<Result<BundleInfo>> {
    let fuse_pos = data
        .windows(NODE_SEA_FUSE_PREFIX.len() + 1)
        .position(|w| w.starts_with(NODE_SEA_FUSE_PREFIX));
    let fuse_enabled = fuse_pos.map(|p| data[p + NODE_SEA_FUSE_PREFIX.len()] == b'1');
    let blob = pe
        .and_then(|p| p.rcdata_bytes("NODE_SEA_BLOB"))
        .or_else(|| macho.and_then(|m| m.section_bytes("__NODE_SEA", "__NODE_SEA_BLOB")));
    if fuse_pos.is_none() && blob.is_none() {
        return None;
    }
    Some((|| {
        let mut info = BundleInfo {
            format: "node-sea".into(),
            name: None,
            version: None,
            runtime: Some("node-sea".into()),
            entry_points: Vec::new(),
            manifests: Vec::new(),
            assets: Vec::new(),
            native_extensions: Vec::new(),
            scripts: Vec::new(),
            metadata: BTreeMap::new(),
            opaque: Vec::new(),
            java_native_refs: Vec::new(),
            extracted: Vec::new(),
        };
        if let Some(enabled) = fuse_enabled {
            info.metadata
                .insert("sea.fuse_enabled".into(), enabled.to_string());
        }
        let Some(raw) = blob else {
            info.opaque.push(OpaqueItem {
                path: "NODE_SEA_BLOB".into(),
                kind: "missing-sea-blob".into(),
                reason: "Node SEA fuse present but NODE_SEA_BLOB resource/section not found".into(),
                size: 0,
                sha256: None,
            });
            return Ok(info);
        };
        ensure!(
            raw.len() >= 16 && u32_le(raw, 0)? == NODE_SEA_MAGIC,
            "invalid NODE_SEA_BLOB magic"
        );
        let flags = u32_le(raw, 4)?;
        info.metadata
            .insert("sea.flags".into(), format!("0x{flags:x}"));
        let mut pos = 8usize;
        let path_len = usize::try_from(u64_le(raw, pos)?)?;
        pos += 8;
        let code_path_bytes = raw
            .get(pos..pos.checked_add(path_len).context("SEA path overflow")?)
            .context("truncated SEA code path")?;
        pos += path_len;
        let code_path = safe_rel_path(std::str::from_utf8(code_path_bytes)?)?;
        let main_len = usize::try_from(u64_le(raw, pos)?)?;
        pos += 8;
        ensure!(
            main_len as u64 <= max_bytes,
            "SEA main script exceeds limit"
        );
        let main_bytes = raw
            .get(pos..pos.checked_add(main_len).context("SEA main overflow")?)
            .context("truncated SEA main script")?
            .to_vec();
        pos += main_len;
        info.entry_points.push(code_path.clone());
        record_extracted(&mut info, code_path, main_bytes, "node-sea");
        if (flags & 0x01) != 0 {
            info.opaque.push(OpaqueItem {
                path: "NODE_SEA_BLOB#snapshot".into(),
                kind: "v8-snapshot".into(),
                reason: "Node SEA blob flags indicate embedded V8 snapshot".into(),
                size: raw.len() as u64,
                sha256: Some(digest(raw)),
            });
        }
        if (flags & 0x02) != 0 {
            info.opaque.push(OpaqueItem {
                path: "NODE_SEA_BLOB#code-cache".into(),
                kind: "v8-code-cache".into(),
                reason: "Node SEA blob flags indicate embedded V8 code cache".into(),
                size: raw.len() as u64,
                sha256: Some(digest(raw)),
            });
        }
        let mut total_bytes = main_len as u64;
        if pos + 8 <= raw.len() {
            let asset_count = u64_le(raw, pos)? as usize;
            pos += 8;
            if asset_count > 0 && asset_count <= max_files {
                for _ in 0..asset_count {
                    if pos + 8 > raw.len() {
                        break;
                    }
                    let klen = usize::try_from(u64_le(raw, pos)?)?;
                    pos += 8;
                    let key_bytes = raw
                        .get(pos..pos.checked_add(klen).context("SEA asset key overflow")?)
                        .context("truncated SEA asset key")?;
                    pos += klen;
                    let rel = safe_rel_path(std::str::from_utf8(key_bytes)?)?;
                    let vlen = usize::try_from(u64_le(raw, pos)?)?;
                    pos += 8;
                    total_bytes = total_bytes
                        .checked_add(vlen as u64)
                        .context("SEA asset size overflow")?;
                    ensure!(total_bytes <= max_bytes, "SEA extracted bytes exceed limit");
                    let val_bytes = raw
                        .get(pos..pos.checked_add(vlen).context("SEA asset overflow")?)
                        .context("truncated SEA asset payload")?
                        .to_vec();
                    pos += vlen;
                    record_extracted(&mut info, rel, val_bytes, "node-sea");
                }
            }
        }
        Ok(info)
    })())
}

pub fn parse_script(name: &str, data: &[u8]) -> BundleInfo {
    let mut info = BundleInfo {
        format: "packaged-script".into(),
        name: Some(name.into()),
        version: None,
        runtime: None,
        entry_points: vec![name.into()],
        manifests: Vec::new(),
        assets: Vec::new(),
        native_extensions: Vec::new(),
        scripts: vec![name.into()],
        metadata: BTreeMap::new(),
        opaque: Vec::new(),
        java_native_refs: Vec::new(),
        extracted: vec![ExtractedFile {
            path: name.into(),
            data: data.to_vec(),
            kind: "script",
            origin: "packaged-script".into(),
        }],
    };
    let lower = name.to_ascii_lowercase();
    info.runtime = if lower.ends_with(".ps1") || lower.ends_with(".psm1") {
        Some("powershell".into())
    } else if lower.ends_with(".bat") || lower.ends_with(".cmd") {
        Some("cmd.exe".into())
    } else if lower.ends_with(".py") {
        Some("python".into())
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
        Some("node".into())
    } else if lower.ends_with(".sh") || lower.ends_with(".bash") {
        Some("sh".into())
    } else if lower.ends_with(".vbs") {
        Some("wscript".into())
    } else {
        None
    };
    info
}
