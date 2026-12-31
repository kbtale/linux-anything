use super::{ManagedInfo, PeInfo, managed, storage};
use crate::behavior::model::digest;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default, Serialize)]
pub struct CacheStats {
    hits: usize,
    misses: usize,
}

pub(super) struct Cache {
    dir: PathBuf,
    pub stats: CacheStats,
}

impl Cache {
    pub fn new(root: &Path, input: &Path) -> Result<Self> {
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        ensure!(
            !root.starts_with(input.canonicalize()?),
            "place --cache-dir outside the scanned directory"
        );
        let version = digest(
            concat!(
                env!("CARGO_PKG_VERSION"),
                include_str!("managed.rs"),
                include_str!("closure.rs"),
                include_str!("native.rs"),
                include_str!("../rules.rs")
            )
            .as_bytes(),
        );
        let dir = root.join(version);
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            stats: CacheStats::default(),
        })
    }

    pub fn analyze(&mut self, bytes: &[u8], pe: &PeInfo, ext: &str) -> Result<ManagedInfo> {
        let key = digest(format!("{}:{ext}", digest(bytes)).as_bytes());
        let path = self.dir.join(&key);
        if let Ok(meta) = path.symlink_metadata()
            && meta.is_file()
            && meta.len() <= 64 * 1024 * 1024
            && let Ok(raw) = fs::read(&path)
            && let Some((header, body)) = raw.split_at_checked(128)
            && header[..64] == *key.as_bytes()
            && header[64..] == *digest(body).as_bytes()
            && let Ok(info) = serde_json::from_slice::<ManagedInfo>(body)
        {
            self.stats.hits += 1;
            return Ok(info);
        }
        self.stats.misses += 1;
        let info = managed::parse_managed(bytes, pe, ext)?;
        let body = serde_json::to_vec(&info)?;
        if body.len() <= 64 * 1024 * 1024 {
            let mut entry = format!("{key}{}", digest(&body)).into_bytes();
            entry.extend(body);
            storage::write(&path, &entry, true)?;
        }
        Ok(info)
    }
}
