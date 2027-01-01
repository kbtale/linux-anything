use super::{
    BTreeMap, BTreeSet, CFBF_MAGIC, Cursor, MsiCab, OpaqueItem, PeInfo, digest, u16_le, u32_le,
    unpack_cab_stream,
};
use anyhow::{Context, Result, ensure};

pub struct AttachedMsi {
    pub origin: String,
    pub data: Vec<u8>,
    pub remaining_files: usize,
    pub remaining_bytes: u64,
}

fn is_installer(data: &[u8]) -> bool {
    const INSTALLER_CLSID: [u8; 16] = [
        0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ];
    if !data.starts_with(&CFBF_MAGIC) {
        return false;
    }
    let (Ok(shift @ (9 | 12)), Ok(directory)) = (u16_le(data, 30), u32_le(data, 48)) else {
        return false;
    };
    let root = (u64::from(directory) + 1) << shift;
    usize::try_from(root)
        .ok()
        .and_then(|offset| data.get(offset..))
        .and_then(|record| record.get(80..96))
        == Some(INSTALLER_CLSID.as_slice())
}

fn containers<'a>(data: &'a [u8], pe: &PeInfo) -> Result<Vec<&'a [u8]>> {
    let Some(section) = pe.sections.iter().find(|s| s.name == ".wixburn") else {
        return Ok(Vec::new());
    };
    let header = data
        .get(section.raw_offset as usize..)
        .and_then(|rest| rest.get(..section.raw_size as usize))
        .context("truncated WiX Burn section")?;
    if u32_le(header, 0)? != 0x00f1_4300 || u32_le(header, 4)? != 2 || u32_le(header, 40)? != 1 {
        return Ok(Vec::new());
    }
    let count = u32_le(header, 44)? as usize;
    if count < 2 {
        return Ok(Vec::new());
    }
    ensure!(
        count <= (header.len() - 48) / 4,
        "invalid Burn container table"
    );
    let stub = u64::from(u32_le(header, 24)?);
    let ux_end = stub + u64::from(u32_le(header, 48)?);
    let signature = u64::from(u32_le(header, 32)?);
    let mut start = if signature == 0 {
        ux_end
    } else {
        ensure!(signature >= ux_end, "invalid Burn signature offset");
        signature + u64::from(u32_le(header, 36)?)
    };
    ensure!(stub >= pe.overlay_offset, "invalid Burn stub size");
    let mut result = Vec::new();
    for index in 1..count {
        let end = start + u64::from(u32_le(header, 48 + 4 * index)?);
        let cabinet = data
            .get(usize::try_from(start)?..usize::try_from(end)?)
            .context("truncated Burn attached container")?;
        ensure!(
            cabinet.starts_with(b"MSCF") && u32_le(cabinet, 8)? as usize == cabinet.len(),
            "invalid Burn cabinet extent"
        );
        result.push(cabinet);
        start = end;
    }
    Ok(result)
}

pub fn attached_msi(
    data: &[u8],
    pe: &PeInfo,
    max_files: usize,
    max_bytes: u64,
    unpacking: bool,
    opaque: &mut Vec<OpaqueItem>,
) -> Result<Option<AttachedMsi>> {
    let mut files = 0;
    let mut bytes = 0;
    let mut found = None;
    for (index, cabinet) in containers(data, pe)?.into_iter().enumerate() {
        let mut meta = MsiCab {
            name: format!("attached-{}.cab", index + 1),
            size: cabinet.len() as u64,
            sha256: digest(cabinet),
            files: Vec::new(),
        };
        unpack_cab_stream(
            Cursor::new(cabinet),
            &mut meta,
            &BTreeMap::new(),
            max_files,
            max_bytes,
            unpacking,
            &mut |entry| {
                if is_installer(&entry.data) {
                    ensure!(found.is_none(), "multiple MSI payloads in Burn bundle");
                    let origin = format!("{}!{}", entry.cab_name, entry.cab_entry);
                    found = Some((origin, entry.data));
                }
                Ok(())
            },
            opaque,
            &mut BTreeSet::new(),
            &mut files,
            &mut bytes,
        )?;
    }
    Ok(found.map(|(origin, data)| AttachedMsi {
        origin,
        data,
        remaining_files: max_files - files,
        remaining_bytes: max_bytes - bytes,
    }))
}
