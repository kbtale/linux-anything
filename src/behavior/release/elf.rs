use super::*;

#[derive(Debug, Default, Serialize)]
pub struct Elf {
    pub arch: String,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub requires: BTreeMap<String, BTreeSet<String>>,
    pub provides: BTreeSet<String>,
}

struct Bytes<'a>(&'a [u8]);
impl<'a> Bytes<'a> {
    fn slice(&self, off: u64, len: u64) -> Result<&'a [u8]> {
        let end = off.checked_add(len).context("ELF offset overflow")?;
        self.0
            .get(usize::try_from(off)?..usize::try_from(end)?)
            .context("truncated ELF")
    }
    fn u16(&self, off: u64) -> Result<u16> {
        Ok(u16::from_le_bytes(self.slice(off, 2)?.try_into()?))
    }
    fn u32(&self, off: u64) -> Result<u32> {
        Ok(u32::from_le_bytes(self.slice(off, 4)?.try_into()?))
    }
    fn u64(&self, off: u64) -> Result<u64> {
        Ok(u64::from_le_bytes(self.slice(off, 8)?.try_into()?))
    }
    fn string(&self, off: u64) -> Result<String> {
        let data = self
            .0
            .get(usize::try_from(off)?..)
            .context("invalid ELF string offset")?;
        let n = data
            .iter()
            .take(4096)
            .position(|v| *v == 0)
            .context("unterminated ELF name")?;
        Ok(std::str::from_utf8(&data[..n])?.into())
    }
}

pub fn parse(data: &[u8]) -> Result<Elf> {
    let b = Bytes(data);
    ensure!(
        b.slice(0, 7)? == b"\x7fELF\x02\x01\x01" && matches!(b.u16(16)?, 2 | 3),
        "expected a 64-bit little-endian ELF executable or shared library"
    );
    let mut elf = Elf {
        arch: match b.u16(18)? {
            62 => "x86_64",
            183 => "arm64",
            _ => bail!("unsupported ELF machine"),
        }
        .into(),
        ..Elf::default()
    };
    let phoff = b.u64(32)?;
    let count = u64::from(b.u16(56)?);
    ensure!(
        b.u16(54)? == 56 && (1..=1024).contains(&count),
        "invalid program headers"
    );
    let headers = Bytes(b.slice(phoff, count * 56)?);
    let mut loads = vec![];
    let mut dynamic = None;
    for i in 0..count {
        let p = i * 56;
        let (off, addr, size) = (
            headers.u64(p + 8)?,
            headers.u64(p + 16)?,
            headers.u64(p + 32)?,
        );
        let segment = Bytes(b.slice(off, size)?);
        match headers.u32(p)? {
            1 => loads.push((addr, off, size)),
            2 => ensure!(
                dynamic.replace(segment).is_none(),
                "duplicate dynamic segment"
            ),
            3 => elf.interpreter = Some(segment.string(0)?),
            _ => {}
        }
    }
    ensure!(!loads.is_empty(), "missing load segment");
    let Some(d) = dynamic else { return Ok(elf) };
    let offset = |v: u64| -> Result<u64> {
        loads
            .iter()
            .find_map(|&(addr, file, size)| {
                let delta = v.checked_sub(addr)?;
                (delta < size).then(|| file + delta)
            })
            .context("unmapped ELF dynamic address")
    };
    let mut tags = BTreeMap::new();
    let mut names = vec![];
    ensure!(d.0.len() <= 1024 * 1024, "oversize dynamic table");
    let mut terminated = false;
    for index in 0..(d.0.len() / 16) as u64 {
        let tag = d.u64(index * 16)?;
        if tag == 0 {
            terminated = true;
            break;
        }
        let value = d.u64(index * 16 + 8)?;
        if tag == 1 {
            names.push(value)
        } else {
            tags.insert(tag, value);
        }
    }
    ensure!(terminated && names.len() <= 1024, "invalid dynamic table");
    let required = |key| tags.get(&key).copied().context("missing ELF dynamic tag");
    let strings = Bytes(b.slice(offset(required(5)?)?, required(10)?)?);
    for name in names {
        elf.needed.push(strings.string(name)?)
    }
    if let Some(&v) = tags.get(&14) {
        elf.soname = Some(strings.string(v)?)
    }
    for (key, paths) in [(15, &mut elf.rpath), (29, &mut elf.runpath)] {
        if let Some(&v) = tags.get(&key) {
            paths.extend(strings.string(v)?.split(':').map(String::from));
        }
    }
    let mut remaining = 8192usize;
    for (tag, num, need) in [
        (0x6ffffffe, 0x6fffffff, true),
        (0x6ffffffc, 0x6ffffffd, false),
    ] {
        if let Some(&v) = tags.get(&tag) {
            let mut p = offset(v)?;
            let count = required(num)?;
            ensure!(count <= 4096, "oversize ELF version table");
            for i in 0..count {
                let key = if need {
                    strings.string(u64::from(b.u32(p + 4)?))?
                } else {
                    String::new()
                };
                let extra = if need { 8 } else { 12 };
                let mut q = p + u64::from(b.u32(p + extra)?);
                let n = if need { b.u16(p + 2)? } else { 1 };
                for j in 0..n {
                    remaining = remaining.checked_sub(1).context("too many ELF versions")?;
                    let name = strings.string(u64::from(b.u32(q + if need { 8 } else { 0 })?))?;
                    if need {
                        elf.requires.entry(key.clone()).or_default().insert(name);
                    } else {
                        elf.provides.insert(name);
                    }
                    if j + 1 < n {
                        q += u64::from(b.u32(q + 12)?);
                    }
                }
                if i + 1 < count {
                    let delta = b.u32(p + extra + 4)?;
                    ensure!(delta > 0, "invalid version chain");
                    p += u64::from(delta);
                }
            }
        }
    }
    Ok(elf)
}
