use super::{u16_le, u32_le};
use anyhow::{Context, Result, ensure};
use std::io::{self, BufReader, Read, Seek, SeekFrom};

pub(super) struct Member {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

impl Member {
    pub fn same_range(&self, other: &Self) -> bool {
        self.offset == other.offset && self.size == other.size
    }
}

pub(super) struct Folder {
    pub members: Vec<Member>,
    pub stream: String,
}

pub(super) struct FolderView<R> {
    source: R,
    directory: Vec<u8>,
    start: u64,
    pos: u64,
}

impl<R: Read> Read for FolderView<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(bytes)?;
        let first = self.pos.max(self.start);
        let end = (self.pos + n as u64).min(self.start + self.directory.len() as u64);
        if first < end {
            bytes[(first - self.pos) as usize..(end - self.pos) as usize].copy_from_slice(
                &self.directory[(first - self.start) as usize..(end - self.start) as usize],
            );
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for FolderView<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if pos == SeekFrom::Start(self.pos) {
            return Ok(self.pos);
        }
        self.pos = self.source.seek(pos)?;
        Ok(self.pos)
    }
}

type Streams<R> = (cab::Cabinet<FolderView<R>>, Vec<Folder>);

pub(super) fn open<R: Read + Seek>(source: R) -> Result<Streams<R>> {
    let mut source = BufReader::new(source);
    let mut header = [0; 36];
    source.read_exact(&mut header)?;
    ensure!(&header[..4] == b"MSCF", "invalid CAB signature");
    let start = u64::from(u32_le(&header, 16)?);
    ensure!(start >= 36, "invalid CAB directory offset");
    let mut groups = (0..u16_le(&header, 26)?)
        .map(|_| Vec::new())
        .collect::<Vec<_>>();
    source.seek(SeekFrom::Start(start))?;
    let mut directory = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for _ in 0..u16_le(&header, 28)? {
        let index = directory.len();
        let mut record = [0; 16];
        source.read_exact(&mut record)?;
        directory.extend_from_slice(&record);
        loop {
            let mut b = [0];
            source.read_exact(&mut b)?;
            directory.push(b[0]);
            ensure!(
                directory.len() - index <= 4113 && directory.len() <= 32 * 1024 * 1024,
                "CAB directory too large"
            );
            if b[0] == 0 {
                break;
            }
        }
        let name =
            String::from_utf8_lossy(&directory[index + 16..directory.len() - 1]).into_owned();
        ensure!(
            !name.is_empty() && names.insert(name.clone()),
            "duplicate or empty CAB identifier"
        );
        let group = groups
            .get_mut(usize::from(u16_le(&record, 8)?))
            .context("invalid or continued CAB folder")?;
        group.push((
            index,
            Member {
                name,
                offset: u64::from(u32_le(&record, 4)?),
                size: u64::from(u32_le(&record, 0)?),
            },
        ));
    }
    let mut folders = Vec::new();
    for mut group in groups.into_iter().filter(|g| !g.is_empty()) {
        group.sort_by_key(|(_, m)| (m.offset, m.size));
        for pair in group.windows(2) {
            let (previous, next) = (&pair[0].1, &pair[1].1);
            ensure!(
                previous.same_range(next) || previous.offset + previous.size <= next.offset,
                "overlapping CAB members"
            );
        }
        let last = &group.last().unwrap().1;
        let end = last.offset + last.size;
        let (index, first) = &group[0];
        directory[*index..*index + 4].copy_from_slice(&u32::try_from(end)?.to_le_bytes());
        directory[*index + 4..*index + 8].fill(0);
        folders.push(Folder {
            stream: first.name.clone(),
            members: group.into_iter().map(|(_, m)| m).collect(),
        });
    }
    let mut source = source.into_inner();
    source.rewind()?;
    let reader = FolderView {
        source,
        directory,
        start,
        pos: 0,
    };
    Ok((cab::Cabinet::new(reader)?, folders))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        io::{Cursor, Write},
        rc::Rc,
        time::Instant,
    };

    struct Meter(Cursor<Vec<u8>>, Rc<Cell<usize>>);
    impl Read for Meter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.set(self.1.get() + n);
            Ok(n)
        }
    }
    impl Seek for Meter {
        fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
            self.0.seek(p)
        }
    }

    #[test]
    fn sequential_cab_reads() -> Result<()> {
        let n: usize = std::env::var("LA_CAB_FILES").map_or(Ok(32), |s| s.parse())?;
        let mut builder = cab::CabinetBuilder::new();
        for i in 0..2 {
            let folder = builder.add_folder(cab::CompressionType::MsZip);
            for j in 0..n {
                folder.add_file(format!("f{i}-{j}"));
            }
        }
        let mut writer = builder.build(Cursor::new(Vec::new()))?;
        let mut seed = 1234u32;
        let mut bytes = Vec::new();
        while let Some(mut file) = writer.next_file()? {
            let data: Vec<u8> = (0..32768)
                .map(|_| {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    (seed >> 24) as u8
                })
                .collect();
            file.write_all(&data)?;
            bytes.extend(data);
        }
        let encoded = writer.finish()?.into_inner();
        let total = encoded.len();
        let meter = Rc::new(Cell::new(0));
        let mut old = cab::Cabinet::new(Meter(Cursor::new(encoded.clone()), meter.clone()))?;
        let mut original = Vec::new();
        let start = Instant::now();
        for i in 0..2 {
            for j in 0..n {
                old.read_file(&format!("f{i}-{j}"))?
                    .read_to_end(&mut original)?;
            }
        }
        let old_time = start.elapsed();
        assert_eq!(original, bytes);
        let before = meter.replace(0);
        let start = Instant::now();
        let (mut cab, folders) = open(Meter(Cursor::new(encoded), meter.clone()))?;
        let mut decoded = Vec::new();
        for folder in folders {
            cab.read_file(&folder.stream)?.read_to_end(&mut decoded)?;
        }
        let elapsed = start.elapsed();
        assert_eq!(decoded, bytes);
        println!(
            "CAB files={} compressed={total} old_reads={before} new_reads={} old={old_time:?} new={elapsed:?}",
            2 * n,
            meter.get()
        );
        assert!(meter.get() <= total + 65536);
        Ok(())
    }
}
