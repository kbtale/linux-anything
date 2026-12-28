use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

const MAX_PATH_LEN: usize = 1024;
const MAX_RATIO: u64 = 100;
const RATIO_THRESHOLD: u64 = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct ZipEntry {
    pub path: String,
    pub is_dir: bool,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: u16,
    pub encrypted: bool,
    pub crc32: u32,
    #[serde(skip)]
    pub data: Option<Vec<u8>>,
}

pub fn safe_rel_path(raw: &str) -> Result<String> {
    ensure!(!raw.is_empty(), "empty archive path");
    ensure!(!raw.contains('\0'), "archive path contains NUL byte");
    let normalized = raw.replace('\\', "/");
    ensure!(
        normalized.len() <= MAX_PATH_LEN,
        "archive path exceeds {MAX_PATH_LEN} bytes"
    );
    ensure!(
        !normalized.starts_with('/'),
        "absolute archive path rejected: {raw}"
    );
    let trimmed = normalized.trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "root archive path rejected: {raw}");
    let bytes = trimmed.as_bytes();
    ensure!(
        !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'),
        "drive-prefixed archive path rejected: {raw}"
    );
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        ensure!(
            !part.is_empty() && part != "." && part != "..",
            "unsafe archive path segment in {raw}"
        );
        ensure!(
            !part.contains(':') && !part.ends_with(['.', ' ']),
            "invalid archive path component in {raw}"
        );
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit());
        ensure!(!reserved, "reserved device name in archive path: {raw}");
        parts.push(part);
    }
    Ok(parts.join("/"))
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn ensure_bits(&mut self, count: u32) -> Result<()> {
        while self.bits < count {
            if self.pos >= self.data.len() {
                bail!("truncated deflate bitstream");
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, count: u32) -> Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure_bits(count)?;
        let mask = (1u64 << count) - 1;
        let val = (self.buf & mask) as u32;
        self.buf >>= count;
        self.bits -= count;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bits & 7;
        self.buf >>= drop_bits;
        self.bits -= drop_bits;
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        ensure!(
            self.bits == 0 || self.bits.is_multiple_of(8),
            "unaligned read"
        );
        while self.bits > 0 {
            self.pos = self.pos.checked_sub(1).context("bit reader underflow")?;
            self.bits -= 8;
        }
        self.buf = 0;
        let end = self
            .pos
            .checked_add(len)
            .context("deflate offset overflow")?;
        let slice = self
            .data
            .get(self.pos..end)
            .context("truncated stored deflate block")?;
        self.pos = end;
        Ok(slice)
    }
}

struct Huffman {
    counts: [u32; 16],
    symbols: Vec<u16>,
    first_code: [u32; 16],
    first_sym: [usize; 16],
    max_len: usize,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u32; 16];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            ensure!(l <= 15, "invalid huffman code length {l}");
            if l > 0 {
                counts[l] += 1;
                if l > max_len {
                    max_len = l;
                }
            }
        }
        if max_len == 0 {
            return Ok(Self {
                counts,
                symbols: Vec::new(),
                first_code: [0; 16],
                first_sym: [0; 16],
                max_len: 0,
            });
        }
        let mut left = 1i32;
        for &c in &counts[1..=max_len] {
            left <<= 1;
            left -= c as i32;
            ensure!(left >= 0, "oversubscribed huffman tree");
        }
        let mut next_code = [0u32; 16];
        let mut first_code = [0u32; 16];
        let mut first_sym = [0usize; 16];
        let mut code = 0u32;
        let mut offset = 0usize;
        for bits in 1..=15 {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
            first_code[bits] = code;
            first_sym[bits] = offset;
            offset += counts[bits] as usize;
        }
        let mut symbols = vec![0u16; offset];
        let mut cursor = first_sym;
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l != 0 {
                let idx = cursor[l];
                symbols[idx] = sym as u16;
                cursor[l] += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            first_code,
            first_sym,
            max_len,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        ensure!(self.max_len > 0, "empty huffman tree");
        let mut code = 0u32;
        for len in 1..=self.max_len {
            let bit = reader.read_bits(1)?;
            code = (code << 1) | bit;
            let count = self.counts[len];
            if count > 0 {
                let first = self.first_code[len];
                if code >= first && code - first < count {
                    let idx = self.first_sym[len] + (code - first) as usize;
                    return Ok(self.symbols[idx]);
                }
            }
        }
        bail!("invalid huffman symbol in deflate stream")
    }
}

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_trees() -> Result<(Huffman, Huffman)> {
    let mut lit_len = [0u8; 288];
    for entry in &mut lit_len[0..=143] {
        *entry = 8;
    }
    for entry in &mut lit_len[144..=255] {
        *entry = 9;
    }
    for entry in &mut lit_len[256..=279] {
        *entry = 7;
    }
    for entry in &mut lit_len[280..=287] {
        *entry = 8;
    }
    let dist = [5u8; 32];
    Ok((
        Huffman::from_lengths(&lit_len)?,
        Huffman::from_lengths(&dist)?,
    ))
}

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    ensure!(hlit <= 286 && hdist <= 30, "invalid dynamic huffman header");
    let mut cl_lens = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl_lens[idx] = reader.read_bits(3)? as u8;
    }
    let cl_tree = Huffman::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens.last().context("invalid repeat code 16")?;
                let repeat = reader.read_bits(2)? as usize + 3;
                ensure!(lens.len() + repeat <= total, "code length overflow");
                lens.resize(lens.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                ensure!(lens.len() + repeat <= total, "code length overflow");
                lens.resize(lens.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                ensure!(lens.len() + repeat <= total, "code length overflow");
                lens.resize(lens.len() + repeat, 0);
            }
            _ => bail!("invalid code length symbol {sym}"),
        }
    }
    Ok((
        Huffman::from_lengths(&lens[..hlit])?,
        Huffman::from_lengths(&lens[hlit..])?,
    ))
}

fn inflate_raw_inner(input: &[u8], max_out: usize) -> Result<(Vec<u8>, usize)> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let header = reader.read_bytes(4)?;
                let len = u16::from_le_bytes([header[0], header[1]]);
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                ensure!(len == !nlen, "corrupt stored deflate block length");
                let count = usize::from(len);
                ensure!(
                    out.len().saturating_add(count) <= max_out,
                    "decompressed data exceeds limit"
                );
                let chunk = reader.read_bytes(count)?;
                out.extend_from_slice(chunk);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    dynamic_trees(&mut reader)?
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    if sym < 256 {
                        ensure!(out.len() < max_out, "decompressed data exceeds limit");
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = usize::from(sym) - 257;
                        ensure!(li < LEN_BASE.len(), "invalid deflate length symbol {sym}");
                        let extra = reader.read_bits(LEN_EXTRA[li])? as usize;
                        let length = LEN_BASE[li] + extra;
                        let di = usize::from(dist_tree.decode(&mut reader)?);
                        ensure!(di < DIST_BASE.len(), "invalid deflate distance symbol {di}");
                        let dist_extra = reader.read_bits(DIST_EXTRA[di])? as usize;
                        let dist = DIST_BASE[di] + dist_extra;
                        ensure!(
                            dist > 0 && dist <= out.len(),
                            "invalid deflate back-reference distance"
                        );
                        ensure!(
                            out.len().saturating_add(length) <= max_out,
                            "decompressed data exceeds limit"
                        );
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => bail!("reserved deflate block type"),
        }
        if bfinal == 1 {
            break;
        }
    }
    reader.align_byte();
    let unused_bytes = (reader.bits / 8) as usize;
    let consumed = reader.pos.saturating_sub(unused_bytes);
    Ok((out, consumed))
}

pub fn inflate_raw(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    Ok(inflate_raw_inner(input, max_out)?.0)
}

pub fn inflate_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    ensure!(input.len() >= 6, "truncated zlib stream");
    let cmf = input[0];
    let flg = input[1];
    ensure!((cmf & 0x0F) == 8, "unsupported zlib compression method");
    ensure!(
        ((u16::from(cmf) << 8) | u16::from(flg)).is_multiple_of(31),
        "invalid zlib header checksum"
    );
    ensure!((flg & 0x20) == 0, "unsupported zlib preset dictionary");
    let (out, consumed) = inflate_raw_inner(&input[2..], max_out)?;
    let trailer_pos = 2 + consumed;
    let trailer = input
        .get(trailer_pos..trailer_pos + 4)
        .context("truncated zlib adler32 trailer")?;
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    ensure!(adler32(&out) == expected, "zlib adler32 checksum mismatch");
    Ok(out)
}

fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    let s = data.get(off..off + 2).context("truncated archive u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    let s = data.get(off..off + 4).context("truncated archive u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let start = data.len().saturating_sub(65_557);
    let mut pos = data.len() - 22;
    loop {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = usize::from(u16::from_le_bytes([data[pos + 20], data[pos + 21]]));
            if pos + 22 + comment_len == data.len() {
                return Some(pos);
            }
        }
        if pos == start {
            break;
        }
        pos -= 1;
    }
    None
}

pub fn find_zip_overlay(data: &[u8]) -> Option<usize> {
    let eocd = find_eocd(data)?;
    let cd_size = u32::from_le_bytes([
        data[eocd + 12],
        data[eocd + 13],
        data[eocd + 14],
        data[eocd + 15],
    ]) as usize;
    let cd_off = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;
    let end = cd_off.checked_add(cd_size)?;
    let base = eocd.checked_sub(end)?;
    if base > 0
        && data
            .get(base + cd_off..base + cd_off + 4)
            .is_some_and(|s| s == b"PK\x01\x02")
    {
        Some(base)
    } else {
        None
    }
}

pub fn parse_zip(data: &[u8], max_files: usize, max_bytes: u64) -> Result<Vec<ZipEntry>> {
    let eocd = find_eocd(data).context("missing ZIP end-of-central-directory record")?;
    let total_entries = usize::from(read_u16(data, eocd + 10)?);
    ensure!(
        total_entries <= max_files,
        "ZIP entry count {total_entries} exceeds limit {max_files}"
    );
    let cd_size = u64::from(read_u32(data, eocd + 12)?);
    let cd_off = u64::from(read_u32(data, eocd + 16)?);
    let cd_end = cd_off.checked_add(cd_size).context("ZIP offset overflow")?;
    let base = (eocd as u64)
        .checked_sub(cd_end)
        .context("corrupt ZIP central directory offset")?;
    let mut cursor = usize::try_from(base.checked_add(cd_off).context("ZIP offset overflow")?)?;
    let limit = usize::try_from(base.checked_add(cd_end).context("ZIP offset overflow")?)?;
    let mut entries = Vec::with_capacity(total_entries);
    let mut total_bytes = 0u64;
    for _ in 0..total_entries {
        ensure!(
            cursor + 46 <= limit && &data[cursor..cursor + 4] == b"PK\x01\x02",
            "corrupt ZIP central directory header"
        );
        let flags = read_u16(data, cursor + 8)?;
        let method = read_u16(data, cursor + 10)?;
        let expected_crc = read_u32(data, cursor + 16)?;
        let comp_size = u64::from(read_u32(data, cursor + 20)?);
        let uncomp_size = u64::from(read_u32(data, cursor + 24)?);
        let name_len = usize::from(read_u16(data, cursor + 28)?);
        let extra_len = usize::from(read_u16(data, cursor + 30)?);
        let comment_len = usize::from(read_u16(data, cursor + 32)?);
        let lfh_rel = u64::from(read_u32(data, cursor + 42)?);
        let name_end = cursor + 46 + name_len;
        ensure!(name_end <= limit, "truncated ZIP entry name");
        let raw_name =
            std::str::from_utf8(&data[cursor + 46..name_end]).context("non-UTF8 ZIP entry name")?;
        let is_dir = raw_name.ends_with('/') || raw_name.ends_with('\\');
        let path = safe_rel_path(raw_name)?;
        cursor = name_end + extra_len + comment_len;
        ensure!(cursor <= limit, "truncated ZIP central directory entry");
        let encrypted = (flags & 1) != 0;
        if is_dir {
            entries.push(ZipEntry {
                path,
                is_dir: true,
                compressed_size: 0,
                uncompressed_size: 0,
                method,
                encrypted,
                crc32: expected_crc,
                data: None,
            });
            continue;
        }
        ensure!(
            uncomp_size <= max_bytes,
            "ZIP entry {path} exceeds size limit {max_bytes}"
        );
        if uncomp_size > RATIO_THRESHOLD && comp_size > 0 && uncomp_size / comp_size > MAX_RATIO {
            bail!("ZIP entry {path} exceeds compression ratio limit");
        }
        let lfh_pos = usize::try_from(base.checked_add(lfh_rel).context("ZIP offset overflow")?)?;
        ensure!(
            lfh_pos + 30 <= data.len() && &data[lfh_pos..lfh_pos + 4] == b"PK\x03\x04",
            "corrupt ZIP local file header for {path}"
        );
        let lfh_name_len = usize::from(read_u16(data, lfh_pos + 26)?);
        let lfh_extra_len = usize::from(read_u16(data, lfh_pos + 28)?);
        let payload_start = lfh_pos + 30 + lfh_name_len + lfh_extra_len;
        let payload_end = payload_start
            .checked_add(usize::try_from(comp_size)?)
            .context("ZIP payload offset overflow")?;
        let payload = data
            .get(payload_start..payload_end)
            .with_context(|| format!("truncated ZIP entry payload for {path}"))?;
        let remaining = usize::try_from(
            max_bytes
                .checked_sub(total_bytes)
                .context("ZIP extracted size exceeds limit")?,
        )
        .unwrap_or(usize::MAX);
        let decoded = if encrypted {
            None
        } else {
            match method {
                0 => {
                    ensure!(
                        payload.len() as u64 == uncomp_size,
                        "stored ZIP size mismatch for {path}"
                    );
                    ensure!(
                        payload.len() <= remaining,
                        "ZIP extracted size exceeds limit"
                    );
                    let actual_crc = crc32(payload);
                    ensure!(actual_crc == expected_crc, "ZIP CRC mismatch for {path}");
                    total_bytes = total_bytes
                        .checked_add(payload.len() as u64)
                        .context("ZIP size overflow")?;
                    Some(payload.to_vec())
                }
                8 => {
                    let out = inflate_raw(payload, remaining)
                        .with_context(|| format!("inflate ZIP entry {path}"))?;
                    if uncomp_size != 0 || !out.is_empty() {
                        ensure!(
                            out.len() as u64 == uncomp_size,
                            "deflated ZIP size mismatch for {path}"
                        );
                    }
                    ensure!(crc32(&out) == expected_crc, "ZIP CRC mismatch for {path}");
                    total_bytes = total_bytes
                        .checked_add(out.len() as u64)
                        .context("ZIP size overflow")?;
                    Some(out)
                }
                _ => None,
            }
        };
        entries.push(ZipEntry {
            path,
            is_dir: false,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            method,
            encrypted,
            crc32: expected_crc,
            data: decoded,
        });
    }
    Ok(entries)
}
