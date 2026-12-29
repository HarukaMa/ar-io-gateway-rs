use std::{
    fs, io,
    path::Path,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context, Result};

use super::{TagIndex, TagIndexPaths};

#[derive(Clone, Copy, PartialEq, Eq)]
struct ManifestStamp {
    modified: SystemTime,
    len: u64,
}

struct CachedIndex {
    stamp: Option<ManifestStamp>,
    index: Arc<TagIndex>,
}

pub struct TagIndexHandle {
    paths: TagIndexPaths,
    cached: Mutex<Option<CachedIndex>>,
}

impl TagIndexHandle {
    pub fn new(paths: TagIndexPaths) -> Self {
        Self {
            paths,
            cached: Mutex::new(None),
        }
    }

    pub fn from_env() -> Option<Arc<Self>> {
        TagIndexPaths::from_env().map(|paths| Arc::new(Self::new(paths)))
    }

    pub fn paths(&self) -> &TagIndexPaths {
        &self.paths
    }

    pub async fn load(self: &Arc<Self>) -> Result<Arc<TagIndex>> {
        let handle = Arc::clone(self);
        tokio::task::spawn_blocking(move || handle.load_blocking())
            .await
            .context("tag index load task failed")?
    }

    fn load_blocking(&self) -> Result<Arc<TagIndex>> {
        let manifest = self.paths.manifest_path();
        let before = manifest_stamp(&manifest)?;
        {
            let guard = self.cached.lock().expect("tag index cache lock");
            if let Some(cached) = guard.as_ref()
                && cached.stamp == before
            {
                return Ok(Arc::clone(&cached.index));
            }
        }
        let index = Arc::new(TagIndex::open(self.paths.clone())?);
        let stamp = manifest_stamp(&manifest)?.or(before);
        let mut guard = self.cached.lock().expect("tag index cache lock");
        *guard = Some(CachedIndex {
            stamp,
            index: Arc::clone(&index),
        });
        Ok(index)
    }
}

fn manifest_stamp(path: &Path) -> Result<Option<ManifestStamp>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(ManifestStamp {
            modified: metadata
                .modified()
                .with_context(|| format!("cannot read mtime of {}", path.display()))?,
            len: metadata.len(),
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("cannot stat {}", path.display())),
    }
}
