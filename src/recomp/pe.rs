use crate::{
    behavior::model::digest,
    ingest::native::{self, PeInfo},
};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Debug, Clone)]
pub struct LoadedSection {
    pub name: String,
    pub va: u64,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub data: Vec<u8>,
    pub writable: bool,
    pub executable: bool,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct LoadedPe {
    pub source_path: String,
    pub source_sha256: String,
    pub arch: String,
    pub is_64: bool,
    pub image_base: u64,
    pub entry_va: u64,
    pub sections: Vec<LoadedSection>,
    pub iat_map: BTreeMap<u64, (String, String)>,
    pub exports: BTreeMap<String, u64>,
    pub pe: PeInfo,
}

impl LoadedPe {
    pub fn from_file(path: &Path) -> Result<Self> {
        let data = fs::read(path).with_context(|| format!("read PE {}", path.display()))?;
        Self::from_bytes(path.to_string_lossy().into_owned(), &data)
    }

    pub fn from_bytes(source_path: String, data: &[u8]) -> Result<Self> {
        ensure!(data.len() <= 64 * 1024 * 1024, "PE exceeds 64 MiB limit");
        let pe = native::parse_pe(data)?;
        if pe.clr_header.is_some() {
            bail!(
                "managed CLR/PE assembly is not supported by static native recompilation; use Strategy 2 via ingest"
            );
        }
        let is_64 = match pe.arch.as_str() {
            "x86_64" => true,
            "x86" => false,
            other => bail!("unsupported PE architecture '{other}'; expected x86 or x86_64"),
        };
        let source_sha256 = digest(data);
        let mut sections = Vec::with_capacity(pe.sections.len());
        for s in &pe.sections {
            let start = s.raw_offset as usize;
            let raw_len = s.raw_size as usize;
            let bytes = if raw_len > 0 && start < data.len() {
                let end = start.saturating_add(raw_len).min(data.len());
                data[start..end].to_vec()
            } else {
                Vec::new()
            };
            let virtual_size = u64::from(s.virtual_size.max(s.raw_size));
            let va = pe.image_base.saturating_add(u64::from(s.virtual_address));
            let executable = (s.characteristics & 0x2000_0000) != 0;
            let writable = (s.characteristics & 0x8000_0000) != 0;
            let sha256 = digest(&bytes);
            sections.push(LoadedSection {
                name: s.name.clone(),
                va,
                virtual_size,
                raw_size: u64::from(s.raw_size),
                data: bytes,
                writable,
                executable,
                sha256,
            });
        }
        let mut iat_map = BTreeMap::new();
        for (iat_va, dll, func) in native::parse_pe_iat(data, &pe) {
            iat_map.insert(iat_va, (dll, func));
        }
        let exports = native::parse_pe_exports(data, &pe);
        let entry_va = pe.image_base.saturating_add(u64::from(pe.entry_rva));
        Ok(Self {
            source_path,
            source_sha256,
            arch: pe.arch.clone(),
            is_64,
            image_base: pe.image_base,
            entry_va,
            sections,
            iat_map,
            exports,
            pe,
        })
    }

    pub fn va_section(&self, va: u64) -> Option<&LoadedSection> {
        self.sections.iter().find(|s| {
            va >= s.va && va < s.va.saturating_add(s.virtual_size)
        })
    }

    pub fn va_in_code(&self, va: u64) -> bool {
        self.va_section(va).is_some_and(|s| s.executable)
    }

    pub fn read_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let s = self.va_section(va)?;
        let off = usize::try_from(va - s.va).ok()?;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let idx = off.checked_add(i)?;
            if u64::try_from(idx).ok()? >= s.virtual_size {
                return None;
            }
            out.push(s.data.get(idx).copied().unwrap_or(0));
        }
        Some(out)
    }

    pub fn code_slice(&self, va: u64, max_len: usize) -> Option<Vec<u8>> {
        let s = self.va_section(va)?;
        if !s.executable {
            return None;
        }
        let off = usize::try_from(va - s.va).ok()?;
        let avail = s.data.len().checked_sub(off)?;
        if avail == 0 {
            return None;
        }
        let take = avail.min(max_len);
        Some(s.data[off..off + take].to_vec())
    }
}
