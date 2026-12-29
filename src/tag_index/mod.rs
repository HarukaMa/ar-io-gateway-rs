mod bloom;
mod builder;
mod compact;
mod handle;
mod manifest;
mod query;
mod segment;

pub use bloom::BloomFilter;
pub use builder::{
    TagIndexBuildConfig, TagIndexBuildReport, build_or_catch_up_tag_index, decode_tag_refs,
};
pub use compact::{CompactionReport, compact_segments};
pub use handle::TagIndexHandle;
pub use manifest::{SegmentMeta, SegmentTier, StorageTier, TagIndexManifest, TagIndexPaths};
pub use query::{TagCursor, TagFilterGroup, TagIndex, TagMatch, TagQuery, TagSortOrder};
pub use segment::{
    DocRange, DocRecord, PlacementKey, SegmentDoc, SegmentReader, TermEntry, write_segment,
};

use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

pub(crate) const FORMAT_VERSION: u32 = 1;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("invalid file path {}", path.display()))?;
    let temporary = path.with_file_name(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let mut file = File::create(&temporary)
            .with_context(|| format!("cannot create {}", temporary.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("cannot write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot sync {}", temporary.display()))?;
        drop(file);
        fs::rename(&temporary, path).with_context(|| format!("cannot replace {}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn push_file_header(out: &mut Vec<u8>, magic: &[u8; 4]) {
    out.extend_from_slice(magic);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
}

pub(crate) fn check_file_header<'a>(
    bytes: &'a [u8],
    magic: &[u8; 4],
    kind: &str,
) -> Result<&'a [u8]> {
    ensure!(bytes.len() >= 8, "truncated {kind} header");
    ensure!(&bytes[..4] == magic, "invalid {kind} magic");
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("header version slice"));
    ensure!(
        version == FORMAT_VERSION,
        "unsupported {kind} format version {version}"
    );
    Ok(&bytes[8..])
}

pub(crate) fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).context("binary offset overflow")?;
    ensure!(end <= bytes.len(), "truncated binary record");
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

pub(crate) fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let slice = take(bytes, pos, 4)?;
    Ok(u32::from_le_bytes(slice.try_into().expect("u32 slice")))
}

pub(crate) fn read_u64_le(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let slice = take(bytes, pos, 8)?;
    Ok(u64::from_le_bytes(slice.try_into().expect("u64 slice")))
}

pub(crate) fn read_i64_le(bytes: &[u8], pos: &mut usize) -> Result<i64> {
    let slice = take(bytes, pos, 8)?;
    Ok(i64::from_le_bytes(slice.try_into().expect("i64 slice")))
}

pub(crate) fn read_i32_le(bytes: &[u8], pos: &mut usize) -> Result<i32> {
    let slice = take(bytes, pos, 4)?;
    Ok(i32::from_le_bytes(slice.try_into().expect("i32 slice")))
}

pub(crate) fn read_i16_le(bytes: &[u8], pos: &mut usize) -> Result<i16> {
    let slice = take(bytes, pos, 2)?;
    Ok(i16::from_le_bytes(slice.try_into().expect("i16 slice")))
}

pub(crate) fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

pub(crate) fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        ensure!(*pos < bytes.len(), "truncated varint");
        let byte = bytes[*pos];
        *pos += 1;
        let shift = (index * 7) as u32;
        let payload = u64::from(byte & 0x7F);
        if shift == 63 && payload > 1 {
            anyhow::bail!("varint overflow");
        }
        value |= payload << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    anyhow::bail!("varint overflow")
}

pub(crate) fn zigzag_encode(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

pub(crate) fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}
