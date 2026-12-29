use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{FORMAT_VERSION, write_atomic};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SegmentTier {
    Base,
    Delta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageTier {
    Hot,
    Cold,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagIndexPaths {
    pub ssd_dir: PathBuf,
    pub hdd_dir: PathBuf,
}

impl TagIndexPaths {
    pub fn new(ssd_dir: impl Into<PathBuf>, hdd_dir: impl Into<PathBuf>) -> Self {
        Self {
            ssd_dir: ssd_dir.into(),
            hdd_dir: hdd_dir.into(),
        }
    }

    pub fn from_env() -> Option<Self> {
        let ssd_dir = std::env::var("AR_IO_TAG_INDEX_SSD_DIR")
            .ok()
            .filter(|value| !value.is_empty())?;
        let hdd_dir = std::env::var("AR_IO_TAG_INDEX_HDD_DIR")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| ssd_dir.clone());
        Some(Self::new(ssd_dir, hdd_dir))
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.ssd_dir.join("manifest.json")
    }

    pub fn bloom_path(&self, segment_id: u64) -> PathBuf {
        self.ssd_dir.join(segment_file_name(segment_id, "bloom"))
    }

    pub fn docs_path(&self, segment_id: u64, storage: StorageTier) -> PathBuf {
        self.data_dir(storage)
            .join(segment_file_name(segment_id, "docs"))
    }

    pub fn terms_path(&self, segment_id: u64, storage: StorageTier) -> PathBuf {
        self.data_dir(storage)
            .join(segment_file_name(segment_id, "terms"))
    }

    pub fn post_path(&self, segment_id: u64, storage: StorageTier) -> PathBuf {
        self.data_dir(storage)
            .join(segment_file_name(segment_id, "post"))
    }

    fn data_dir(&self, storage: StorageTier) -> &Path {
        match storage {
            StorageTier::Hot => &self.ssd_dir,
            StorageTier::Cold => &self.hdd_dir,
        }
    }
}

fn segment_file_name(segment_id: u64, extension: &str) -> String {
    format!("segment-{segment_id:020}.{extension}")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub id: u64,
    pub tier: SegmentTier,
    pub storage: StorageTier,
    pub doc_count: u64,
    pub term_count: u64,
    pub min_block_height: i64,
    pub max_block_height: i64,
    pub docs_sha256: [u8; 32],
    pub terms_sha256: [u8; 32],
    pub post_sha256: [u8; 32],
    pub bloom_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagIndexManifest {
    pub format_version: u32,
    pub watermark_object_key: i64,
    pub stable_height: i64,
    pub next_segment_id: u64,
    pub segments: Vec<SegmentMeta>,
}

impl Default for TagIndexManifest {
    fn default() -> Self {
        Self {
            format_version: FORMAT_VERSION,
            watermark_object_key: 0,
            stable_height: 0,
            next_segment_id: 0,
            segments: Vec::new(),
        }
    }
}

impl TagIndexManifest {
    pub fn load_or_init(paths: &TagIndexPaths) -> Result<Self> {
        fs::create_dir_all(&paths.ssd_dir)
            .with_context(|| format!("cannot create {}", paths.ssd_dir.display()))?;
        fs::create_dir_all(&paths.hdd_dir)
            .with_context(|| format!("cannot create {}", paths.hdd_dir.display()))?;
        let path = paths.manifest_path();
        match fs::read(&path) {
            Ok(bytes) => {
                let manifest: Self = serde_json::from_slice(&bytes)
                    .with_context(|| format!("cannot parse {}", path.display()))?;
                manifest
                    .validate()
                    .with_context(|| format!("invalid {}", path.display()))?;
                Ok(manifest)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let manifest = Self::default();
                manifest.save(paths)?;
                Ok(manifest)
            }
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn save(&self, paths: &TagIndexPaths) -> Result<()> {
        self.validate()?;
        let mut bytes =
            serde_json::to_vec_pretty(self).context("cannot encode tag index manifest")?;
        bytes.push(b'\n');
        write_atomic(&paths.manifest_path(), &bytes)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.format_version == FORMAT_VERSION,
            "unsupported manifest format version {}",
            self.format_version
        );
        let mut seen = HashSet::with_capacity(self.segments.len());
        for segment in &self.segments {
            ensure!(
                seen.insert(segment.id),
                "duplicate segment id {}",
                segment.id
            );
            ensure!(
                segment.id < self.next_segment_id,
                "segment id {} is not below next_segment_id {}",
                segment.id,
                self.next_segment_id
            );
            if segment.doc_count > 0 {
                ensure!(
                    segment.min_block_height <= segment.max_block_height,
                    "segment {} has inverted block-height range",
                    segment.id
                );
            }
        }
        Ok(())
    }

    pub fn allocate_segment_id(&mut self) -> Result<u64> {
        let id = self.next_segment_id;
        self.next_segment_id = id.checked_add(1).context("tag index segment id overflow")?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta(id: u64) -> SegmentMeta {
        SegmentMeta {
            id,
            tier: SegmentTier::Base,
            storage: StorageTier::Hot,
            doc_count: 1,
            term_count: 1,
            min_block_height: 5,
            max_block_height: 5,
            docs_sha256: [1; 32],
            terms_sha256: [2; 32],
            post_sha256: [3; 32],
            bloom_sha256: [4; 32],
        }
    }

    #[test]
    fn load_or_init_creates_and_roundtrips() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        assert_eq!(manifest.format_version, 1);
        assert!(manifest.segments.is_empty());
        assert!(paths.manifest_path().exists());

        let first = manifest.allocate_segment_id()?;
        let second = manifest.allocate_segment_id()?;
        assert_eq!((first, second), (0, 1));
        manifest.segments.push(sample_meta(first));
        manifest.watermark_object_key = 9;
        manifest.stable_height = 4;
        manifest.save(&paths)?;

        let loaded = TagIndexManifest::load_or_init(&paths)?;
        assert_eq!(loaded, manifest);
        Ok(())
    }

    #[test]
    fn rejects_corrupt_manifest_state() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        let id = manifest.allocate_segment_id()?;
        manifest.segments.push(sample_meta(id));
        manifest.save(&paths)?;

        let valid = fs::read_to_string(paths.manifest_path())?;
        let bad_version = valid.replace("\"format_version\": 1", "\"format_version\": 2");
        assert_ne!(bad_version, valid);
        fs::write(paths.manifest_path(), bad_version)?;
        assert!(TagIndexManifest::load_or_init(&paths).is_err());

        fs::write(paths.manifest_path(), &valid)?;
        let mut duplicate = TagIndexManifest::load_or_init(&paths)?;
        duplicate.segments.push(sample_meta(id));
        assert!(duplicate.validate().is_err());
        assert!(duplicate.save(&paths).is_err());

        let mut inverted = TagIndexManifest::load_or_init(&paths)?;
        inverted.segments[0].min_block_height = 10;
        inverted.segments[0].max_block_height = 1;
        assert!(inverted.validate().is_err());
        Ok(())
    }
}
