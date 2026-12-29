use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, anyhow, ensure};

use super::{
    BloomFilter, SegmentMeta, SegmentTier, StorageTier, TagIndexPaths, check_file_header,
    push_file_header, push_varint, read_i16_le, read_i32_le, read_i64_le, read_u32_le, read_u64_le,
    read_varint, sha256_digest, take, write_atomic, zigzag_decode, zigzag_encode,
};

const DOCS_MAGIC: &[u8; 4] = b"TDOC";
const TERMS_MAGIC: &[u8; 4] = b"TTRM";
const POST_MAGIC: &[u8; 4] = b"TPST";

const DOCS_BLOCK_SIZE: usize = 1024;
const TERM_INDEX_STRIDE: u64 = 128;
const POSTING_BLOCK_SIZE: usize = 128;

const DOCS_HEADER_LEN: usize = 8 + 8 + 4 + 4;
const PLACEMENT_LEN: usize = 8 + 4 + 2 + 32;
const DOCS_BLOCK_META_LEN: usize = PLACEMENT_LEN * 2 + 8 + 4;
const TERMS_HEADER_LEN: usize = 8 + 8;
const TERM_RECORD_LEN: usize = 8 + 8 + 4 + 8 + 4;
const POST_HEADER_LEN: usize = 8;
const POST_STREAM_HEADER_LEN: usize = 4;
const POST_BLOCK_META_LEN: usize = 8 + 8 + 4 + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlacementKey {
    pub block_height: i64,
    pub position: i32,
    pub kind: i16,
    pub id: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocRecord {
    pub object_key: i64,
    pub block_height: i64,
    pub position: i32,
    pub kind: i16,
    pub id: [u8; 32],
}

impl DocRecord {
    pub fn placement(&self) -> PlacementKey {
        PlacementKey {
            block_height: self.block_height,
            position: self.position,
            kind: self.kind,
            id: self.id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentDoc {
    pub object_key: i64,
    pub block_height: i64,
    pub position: i32,
    pub kind: i16,
    pub id: [u8; 32],
    pub tags: Vec<(i64, i64)>,
}

impl SegmentDoc {
    pub fn placement(&self) -> PlacementKey {
        PlacementKey {
            block_height: self.block_height,
            position: self.position,
            kind: self.kind,
            id: self.id,
        }
    }
}

impl From<&SegmentDoc> for DocRecord {
    fn from(doc: &SegmentDoc) -> Self {
        Self {
            object_key: doc.object_key,
            block_height: doc.block_height,
            position: doc.position,
            kind: doc.kind,
            id: doc.id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocRange {
    /// Inclusive first document id.
    pub start: u64,
    /// Exclusive end document id.
    pub end: u64,
}

impl DocRange {
    pub fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermEntry {
    pub name_key: i64,
    pub value_key: i64,
    pub doc_freq: u32,
    /// Inline `doc_id` for singletons, or the posting-stream byte offset otherwise.
    pub payload: u64,
    /// Posting-stream byte length, zero for inline singletons.
    pub post_len: u32,
}

pub fn write_segment(
    paths: &TagIndexPaths,
    id: u64,
    tier: SegmentTier,
    storage: StorageTier,
    mut docs: Vec<SegmentDoc>,
) -> Result<SegmentMeta> {
    for doc in &mut docs {
        doc.tags.sort_unstable();
        doc.tags.dedup();
    }
    docs.sort_by_key(SegmentDoc::placement);

    let doc_count = u64::try_from(docs.len()).context("segment document count overflow")?;
    let (min_block_height, max_block_height) = match (docs.first(), docs.last()) {
        (Some(first), Some(last)) => (first.block_height, last.block_height),
        _ => (0, 0),
    };

    let mut postings: BTreeMap<(i64, i64), Vec<u64>> = BTreeMap::new();
    for (doc_index, doc) in docs.iter().enumerate() {
        let doc_id = u64::try_from(doc_index).context("document id overflow")?;
        for &(name_key, value_key) in &doc.tags {
            postings
                .entry((name_key, value_key))
                .or_default()
                .push(doc_id);
        }
    }
    let term_count = postings.len();

    let mut bloom = BloomFilter::new(term_count);
    for &(name_key, value_key) in postings.keys() {
        bloom.insert(name_key, value_key);
    }

    let mut post = Vec::new();
    push_file_header(&mut post, POST_MAGIC);
    let mut term_locations = Vec::with_capacity(term_count);
    for doc_ids in postings.values() {
        if doc_ids.len() == 1 {
            term_locations.push((doc_ids[0], 0u32));
        } else {
            let payload = u64::try_from(post.len()).context("posting file too large")?;
            let stream_len = append_posting_stream(&mut post, doc_ids)?;
            let post_len = u32::try_from(stream_len).context("posting stream too large")?;
            term_locations.push((payload, post_len));
        }
    }

    let mut terms = Vec::with_capacity(TERMS_HEADER_LEN + term_count * TERM_RECORD_LEN);
    push_file_header(&mut terms, TERMS_MAGIC);
    terms.extend_from_slice(
        &u64::try_from(term_count)
            .context("term count overflow")?
            .to_le_bytes(),
    );
    for (((name_key, value_key), doc_ids), (payload, post_len)) in
        postings.iter().zip(term_locations)
    {
        let doc_freq = u32::try_from(doc_ids.len()).context("term document frequency overflow")?;
        terms.extend_from_slice(&name_key.to_le_bytes());
        terms.extend_from_slice(&value_key.to_le_bytes());
        terms.extend_from_slice(&doc_freq.to_le_bytes());
        terms.extend_from_slice(&payload.to_le_bytes());
        terms.extend_from_slice(&post_len.to_le_bytes());
    }
    ensure!(
        terms.len() == TERMS_HEADER_LEN + term_count * TERM_RECORD_LEN,
        "terms file size mismatch"
    );

    let bloom_bytes = bloom.to_bytes();
    let docs_bytes = build_docs_file(&docs)?;

    let meta = SegmentMeta {
        id,
        tier,
        storage,
        doc_count,
        term_count: u64::try_from(term_count).context("term count overflow")?,
        min_block_height,
        max_block_height,
        docs_sha256: sha256_digest(&docs_bytes),
        terms_sha256: sha256_digest(&terms),
        post_sha256: sha256_digest(&post),
        bloom_sha256: sha256_digest(&bloom_bytes),
    };

    write_atomic(&paths.docs_path(id, storage), &docs_bytes)?;
    write_atomic(&paths.terms_path(id, storage), &terms)?;
    write_atomic(&paths.post_path(id, storage), &post)?;
    write_atomic(&paths.bloom_path(id), &bloom_bytes)?;

    Ok(meta)
}

fn append_posting_stream(post: &mut Vec<u8>, doc_ids: &[u64]) -> Result<usize> {
    ensure!(
        doc_ids.len() >= 2,
        "posting stream needs multiple documents"
    );
    let block_count = doc_ids.len().div_ceil(POSTING_BLOCK_SIZE);
    let directory_len = POST_STREAM_HEADER_LEN + block_count * POST_BLOCK_META_LEN;

    let mut block_bounds = Vec::with_capacity(block_count);
    let mut encoded_blocks = Vec::with_capacity(block_count);
    for chunk in doc_ids.chunks(POSTING_BLOCK_SIZE) {
        let mut encoded = Vec::new();
        push_varint(&mut encoded, chunk[0]);
        for pair in chunk.windows(2) {
            let delta = pair[1] - pair[0];
            ensure!(delta > 0, "posting doc ids are not strictly increasing");
            push_varint(&mut encoded, delta);
        }
        let byte_len = u32::try_from(encoded.len()).context("posting block too large")?;
        block_bounds.push((chunk[0], chunk[chunk.len() - 1], byte_len));
        encoded_blocks.push(encoded);
    }

    let mut offsets = Vec::with_capacity(block_count);
    let mut relative = directory_len;
    for encoded in &encoded_blocks {
        offsets.push(u32::try_from(relative).context("posting stream too large")?);
        relative = relative
            .checked_add(encoded.len())
            .context("posting stream too large")?;
    }

    let stream_start = post.len();
    let block_count_u32 = u32::try_from(block_count).context("posting block count overflow")?;
    post.extend_from_slice(&block_count_u32.to_le_bytes());
    for (index, (min_doc_id, max_doc_id, byte_len)) in block_bounds.iter().enumerate() {
        post.extend_from_slice(&min_doc_id.to_le_bytes());
        post.extend_from_slice(&max_doc_id.to_le_bytes());
        post.extend_from_slice(&offsets[index].to_le_bytes());
        post.extend_from_slice(&byte_len.to_le_bytes());
    }
    for encoded in encoded_blocks {
        post.extend_from_slice(&encoded);
    }
    Ok(post.len() - stream_start)
}

fn build_docs_file(docs: &[SegmentDoc]) -> Result<Vec<u8>> {
    let block_count = docs.len().div_ceil(DOCS_BLOCK_SIZE);
    let directory_len = DOCS_HEADER_LEN + block_count * DOCS_BLOCK_META_LEN;

    let mut payloads = Vec::with_capacity(block_count);
    let mut metas = Vec::with_capacity(block_count);
    let mut offset = directory_len;
    for chunk in docs.chunks(DOCS_BLOCK_SIZE) {
        let payload = encode_docs_block(chunk)?;
        let byte_len = u32::try_from(payload.len()).context("docs block too large")?;
        metas.push((
            chunk[0].placement(),
            chunk[chunk.len() - 1].placement(),
            u64::try_from(offset).context("docs file too large")?,
            byte_len,
        ));
        offset = offset
            .checked_add(payload.len())
            .context("docs file too large")?;
        payloads.push(payload);
    }

    let mut out = Vec::with_capacity(offset);
    push_file_header(&mut out, DOCS_MAGIC);
    out.extend_from_slice(
        &u64::try_from(docs.len())
            .context("document count overflow")?
            .to_le_bytes(),
    );
    out.extend_from_slice(&(DOCS_BLOCK_SIZE as u32).to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(block_count)
            .context("docs block count overflow")?
            .to_le_bytes(),
    );
    for (min_key, max_key, block_offset, byte_len) in metas {
        push_placement(&mut out, &min_key);
        push_placement(&mut out, &max_key);
        out.extend_from_slice(&block_offset.to_le_bytes());
        out.extend_from_slice(&byte_len.to_le_bytes());
    }
    for payload in payloads {
        out.extend_from_slice(&payload);
    }
    Ok(out)
}

fn encode_docs_block(docs: &[SegmentDoc]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut prev_height = 0i64;
    let mut prev_position = 0i64;
    let mut prev_kind = 0i64;
    for doc in docs {
        let height_delta = doc
            .block_height
            .checked_sub(prev_height)
            .context("block height delta overflow")?;
        let position = i64::from(doc.position);
        let position_delta = position
            .checked_sub(prev_position)
            .context("position delta overflow")?;
        let kind = i64::from(doc.kind);
        let kind_delta = kind.checked_sub(prev_kind).context("kind delta overflow")?;
        push_varint(&mut out, zigzag_encode(height_delta));
        push_varint(&mut out, zigzag_encode(position_delta));
        push_varint(&mut out, zigzag_encode(kind_delta));
        push_varint(&mut out, zigzag_encode(doc.object_key));
        out.extend_from_slice(&doc.id);
        prev_height = doc.block_height;
        prev_position = position;
        prev_kind = kind;
    }
    Ok(out)
}

fn decode_docs_block(payload: &[u8], expected: usize) -> Result<Vec<DocRecord>> {
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0usize;
    let mut prev_height = 0i64;
    let mut prev_position = 0i64;
    let mut prev_kind = 0i64;
    for _ in 0..expected {
        let height_delta = zigzag_decode(read_varint(payload, &mut pos)?);
        let block_height = prev_height
            .checked_add(height_delta)
            .context("block height overflow")?;
        let position_delta = zigzag_decode(read_varint(payload, &mut pos)?);
        prev_position = prev_position
            .checked_add(position_delta)
            .context("position overflow")?;
        let position = i32::try_from(prev_position).context("position out of range")?;
        let kind_delta = zigzag_decode(read_varint(payload, &mut pos)?);
        prev_kind = prev_kind.checked_add(kind_delta).context("kind overflow")?;
        let kind = i16::try_from(prev_kind).context("kind out of range")?;
        let object_key = zigzag_decode(read_varint(payload, &mut pos)?);
        let id_slice = take(payload, &mut pos, 32)?;
        let mut id = [0u8; 32];
        id.copy_from_slice(id_slice);
        out.push(DocRecord {
            object_key,
            block_height,
            position,
            kind,
            id,
        });
        prev_height = block_height;
    }
    ensure!(pos == payload.len(), "trailing bytes in docs block");
    Ok(out)
}

fn push_placement(out: &mut Vec<u8>, key: &PlacementKey) {
    out.extend_from_slice(&key.block_height.to_le_bytes());
    out.extend_from_slice(&key.position.to_le_bytes());
    out.extend_from_slice(&key.kind.to_le_bytes());
    out.extend_from_slice(&key.id);
}

fn read_placement(bytes: &[u8], pos: &mut usize) -> Result<PlacementKey> {
    let block_height = read_i64_le(bytes, pos)?;
    let position = read_i32_le(bytes, pos)?;
    let kind = read_i16_le(bytes, pos)?;
    let id_slice = take(bytes, pos, 32)?;
    let mut id = [0u8; 32];
    id.copy_from_slice(id_slice);
    Ok(PlacementKey {
        block_height,
        position,
        kind,
        id,
    })
}

struct TermsReader {
    file: Mutex<fs::File>,
    term_count: u64,
    sparse: Vec<(i64, i64)>,
}

impl TermsReader {
    fn open(path: &Path, expected_sha256: &[u8; 32]) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            sha256_digest(&bytes) == *expected_sha256,
            "terms checksum mismatch for {}",
            path.display()
        );
        let rest = check_file_header(&bytes, TERMS_MAGIC, "tag index terms")?;
        let mut pos = 0usize;
        let term_count = read_u64_le(rest, &mut pos)?;
        let expected_len = (TERMS_HEADER_LEN as u64)
            .checked_add(
                term_count
                    .checked_mul(TERM_RECORD_LEN as u64)
                    .context("terms file size overflow")?,
            )
            .context("terms file size overflow")?;
        ensure!(
            u64::try_from(bytes.len()).context("terms file size overflow")? == expected_len,
            "terms file length mismatch"
        );

        let record_bytes = usize::try_from(term_count)
            .ok()
            .and_then(|count| count.checked_mul(TERM_RECORD_LEN))
            .context("terms file size overflow")?;
        let records = &bytes[TERMS_HEADER_LEN..TERMS_HEADER_LEN + record_bytes];
        let mut sparse = Vec::new();
        let mut previous_key: Option<(i64, i64)> = None;
        for (index, record) in records.chunks_exact(TERM_RECORD_LEN).enumerate() {
            let entry = parse_term_record(record)?;
            let key = (entry.name_key, entry.value_key);
            if index as u64 % TERM_INDEX_STRIDE == 0 {
                sparse.push(key);
            }
            if let Some(previous) = previous_key {
                ensure!(previous < key, "terms are not strictly sorted");
            }
            ensure!(entry.doc_freq > 0, "term has zero document frequency");
            if entry.doc_freq == 1 {
                ensure!(entry.post_len == 0, "singleton term has postings");
            } else {
                ensure!(entry.post_len > 0, "multi-doc term has no postings");
            }
            previous_key = Some(key);
        }
        let file =
            fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        Ok(Self {
            file: Mutex::new(file),
            term_count,
            sparse,
        })
    }

    fn lookup(&self, name_key: i64, value_key: i64) -> Result<Option<TermEntry>> {
        if self.term_count == 0 {
            return Ok(None);
        }
        let target = (name_key, value_key);
        let block_index = match self.sparse.binary_search(&target) {
            Ok(index) => index,
            Err(0) => return Ok(None),
            Err(index) => index - 1,
        };
        let first = (block_index as u64) * TERM_INDEX_STRIDE;
        let count = (self.term_count - first).min(TERM_INDEX_STRIDE) as usize;
        let offset = (TERMS_HEADER_LEN as u64) + first * (TERM_RECORD_LEN as u64);
        let mut buffer = vec![0u8; count * TERM_RECORD_LEN];
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = self
                .file
                .lock()
                .map_err(|_| anyhow!("terms reader lock poisoned"))?;
            file.seek(SeekFrom::Start(offset))
                .context("cannot seek terms file")?;
            file.read_exact(&mut buffer)
                .context("cannot read terms block")?;
        }
        let mut low = 0usize;
        let mut high = count;
        while low < high {
            let middle = (low + high) / 2;
            let record = &buffer[middle * TERM_RECORD_LEN..(middle + 1) * TERM_RECORD_LEN];
            let entry = parse_term_record(record)?;
            if (entry.name_key, entry.value_key) < target {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < count {
            let record = &buffer[low * TERM_RECORD_LEN..(low + 1) * TERM_RECORD_LEN];
            let entry = parse_term_record(record)?;
            if (entry.name_key, entry.value_key) == target {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    fn read_all(&self) -> Result<Vec<TermEntry>> {
        let record_bytes = usize::try_from(self.term_count)
            .ok()
            .and_then(|count| count.checked_mul(TERM_RECORD_LEN))
            .context("terms file size overflow")?;
        let mut buffer = vec![0u8; record_bytes];
        if !buffer.is_empty() {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = self
                .file
                .lock()
                .map_err(|_| anyhow!("terms reader lock poisoned"))?;
            file.seek(SeekFrom::Start(TERMS_HEADER_LEN as u64))
                .context("cannot seek terms file")?;
            file.read_exact(&mut buffer)
                .context("cannot read terms file")?;
        }
        buffer
            .chunks_exact(TERM_RECORD_LEN)
            .map(parse_term_record)
            .collect()
    }
}

fn parse_term_record(record: &[u8]) -> Result<TermEntry> {
    ensure!(record.len() == TERM_RECORD_LEN, "truncated term record");
    let mut pos = 0usize;
    let name_key = read_i64_le(record, &mut pos)?;
    let value_key = read_i64_le(record, &mut pos)?;
    let doc_freq = read_u32_le(record, &mut pos)?;
    let payload = read_u64_le(record, &mut pos)?;
    let post_len = read_u32_le(record, &mut pos)?;
    Ok(TermEntry {
        name_key,
        value_key,
        doc_freq,
        payload,
        post_len,
    })
}

struct PostReader {
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct PostBlock {
    min_doc_id: u64,
    max_doc_id: u64,
    offset: usize,
    byte_len: usize,
}

impl PostReader {
    fn open(path: &Path, expected_sha256: &[u8; 32]) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            sha256_digest(&bytes) == *expected_sha256,
            "postings checksum mismatch for {}",
            path.display()
        );
        let _ = check_file_header(&bytes, POST_MAGIC, "tag index postings")?;
        Ok(Self { bytes })
    }

    fn read(
        &self,
        entry: &TermEntry,
        doc_count: u64,
        range: DocRange,
        descending: bool,
    ) -> Result<Vec<u64>> {
        let doc_freq = u64::from(entry.doc_freq);
        let start = usize::try_from(entry.payload).context("posting offset overflow")?;
        let len = usize::try_from(entry.post_len).context("posting length overflow")?;
        let end = start
            .checked_add(len)
            .context("posting stream range overflow")?;
        ensure!(
            start >= POST_HEADER_LEN && end <= self.bytes.len(),
            "posting stream out of bounds"
        );
        let stream = &self.bytes[start..end];
        ensure!(
            stream.len() >= POST_STREAM_HEADER_LEN,
            "truncated posting stream"
        );
        let mut pos = 0usize;
        let block_count = read_u32_le(stream, &mut pos)? as usize;
        let expected_blocks = usize::try_from(doc_freq.div_ceil(POSTING_BLOCK_SIZE as u64))
            .context("posting block count overflow")?;
        ensure!(
            block_count == expected_blocks,
            "posting stream block count mismatch"
        );
        let directory_end = POST_STREAM_HEADER_LEN + block_count * POST_BLOCK_META_LEN;
        ensure!(directory_end <= stream.len(), "truncated posting directory");

        let mut blocks = Vec::with_capacity(block_count);
        let mut previous_max: Option<u64> = None;
        let mut expected_offset = directory_end;
        for _ in 0..block_count {
            let min_doc_id = read_u64_le(stream, &mut pos)?;
            let max_doc_id = read_u64_le(stream, &mut pos)?;
            let offset =
                usize::try_from(read_u32_le(stream, &mut pos)?).context("block offset overflow")?;
            let byte_len =
                usize::try_from(read_u32_le(stream, &mut pos)?).context("block size overflow")?;
            ensure!(min_doc_id <= max_doc_id, "posting block bounds inverted");
            ensure!(max_doc_id < doc_count, "posting doc id out of bounds");
            if let Some(previous) = previous_max {
                ensure!(
                    previous < min_doc_id,
                    "posting blocks overlap or are unsorted"
                );
            }
            ensure!(
                offset == expected_offset && byte_len > 0,
                "non-contiguous posting block"
            );
            let block_end = offset
                .checked_add(byte_len)
                .context("posting block range overflow")?;
            ensure!(block_end <= stream.len(), "posting block out of bounds");
            previous_max = Some(max_doc_id);
            expected_offset = block_end;
            blocks.push(PostBlock {
                min_doc_id,
                max_doc_id,
                offset,
                byte_len,
            });
        }
        ensure!(
            expected_offset == stream.len(),
            "trailing bytes in posting stream"
        );

        if range.start >= range.end {
            return Ok(Vec::new());
        }
        let first = blocks.partition_point(|block| block.max_doc_id < range.start);
        let mut out = Vec::new();
        if !descending {
            for (index, block) in blocks.iter().enumerate().skip(first) {
                if block.min_doc_id >= range.end {
                    break;
                }
                let decoded = decode_posting_block(stream, block, doc_freq, doc_count, index)?;
                for doc_id in decoded {
                    if doc_id >= range.start && doc_id < range.end {
                        out.push(doc_id);
                    }
                }
            }
        } else {
            for index in (first..blocks.len()).rev() {
                let block = &blocks[index];
                if block.min_doc_id >= range.end {
                    continue;
                }
                if block.max_doc_id < range.start {
                    break;
                }
                let decoded = decode_posting_block(stream, block, doc_freq, doc_count, index)?;
                for doc_id in decoded.into_iter().rev() {
                    if doc_id >= range.start && doc_id < range.end {
                        out.push(doc_id);
                    }
                }
            }
        }
        Ok(out)
    }
}

fn decode_posting_block(
    stream: &[u8],
    block: &PostBlock,
    doc_freq: u64,
    doc_count: u64,
    block_index: usize,
) -> Result<Vec<u64>> {
    let payload = &stream[block.offset..block.offset + block.byte_len];
    let expected = usize::try_from(
        (doc_freq - (block_index as u64) * (POSTING_BLOCK_SIZE as u64))
            .min(POSTING_BLOCK_SIZE as u64),
    )
    .expect("posting block size fits usize");
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0usize;
    let mut previous = 0u64;
    while pos < payload.len() {
        let value = read_varint(payload, &mut pos)?;
        let doc_id = if out.is_empty() {
            ensure!(value == block.min_doc_id, "posting block min mismatch");
            value
        } else {
            ensure!(value > 0, "posting delta must be positive");
            previous
                .checked_add(value)
                .context("posting delta overflow")?
        };
        ensure!(
            doc_id <= block.max_doc_id,
            "posting doc id exceeds block max"
        );
        ensure!(doc_id < doc_count, "posting doc id exceeds document count");
        ensure!(out.len() < expected, "posting block too large");
        out.push(doc_id);
        previous = doc_id;
    }
    ensure!(!out.is_empty(), "empty posting block");
    ensure!(previous == block.max_doc_id, "posting block max mismatch");
    ensure!(
        out.len() == expected,
        "posting block document count mismatch"
    );
    Ok(out)
}

struct DocsBlockMeta {
    min_key: PlacementKey,
    max_key: PlacementKey,
    offset: usize,
    byte_len: usize,
}

struct DocsReader {
    bytes: Vec<u8>,
    doc_count: u64,
    block_size: usize,
    blocks: Vec<DocsBlockMeta>,
}

impl DocsReader {
    fn open(path: &Path, expected_sha256: &[u8; 32], expected_doc_count: u64) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            sha256_digest(&bytes) == *expected_sha256,
            "docs checksum mismatch for {}",
            path.display()
        );
        let rest = check_file_header(&bytes, DOCS_MAGIC, "tag index docs")?;
        let mut pos = 0usize;
        let doc_count = read_u64_le(rest, &mut pos)?;
        ensure!(
            doc_count == expected_doc_count,
            "docs document count mismatch"
        );
        let block_size =
            usize::try_from(read_u32_le(rest, &mut pos)?).context("block size overflow")?;
        ensure!(
            block_size > 0 && block_size <= (1 << 20),
            "invalid docs block size {block_size}"
        );
        let block_count =
            usize::try_from(read_u32_le(rest, &mut pos)?).context("block count overflow")?;
        let expected_blocks = usize::try_from(doc_count.div_ceil(block_size as u64))
            .context("docs block count overflow")?;
        ensure!(block_count == expected_blocks, "docs block count mismatch");
        let directory_end = DOCS_HEADER_LEN + block_count * DOCS_BLOCK_META_LEN;
        ensure!(directory_end <= bytes.len(), "truncated docs directory");

        let mut blocks: Vec<DocsBlockMeta> = Vec::with_capacity(block_count);
        let mut expected_offset = directory_end;
        for _ in 0..block_count {
            let min_key = read_placement(rest, &mut pos)?;
            let max_key = read_placement(rest, &mut pos)?;
            let offset =
                usize::try_from(read_u64_le(rest, &mut pos)?).context("docs offset overflow")?;
            let byte_len = usize::try_from(read_u32_le(rest, &mut pos)?)
                .context("docs block size overflow")?;
            ensure!(min_key <= max_key, "docs block bounds inverted");
            ensure!(
                offset == expected_offset && byte_len > 0,
                "non-contiguous docs block"
            );
            let block_end = offset
                .checked_add(byte_len)
                .context("docs block range overflow")?;
            ensure!(block_end <= bytes.len(), "docs block out of bounds");
            if let Some(previous) = blocks.last() {
                ensure!(
                    previous.max_key <= min_key,
                    "docs blocks overlap or are unsorted"
                );
            }
            expected_offset = block_end;
            blocks.push(DocsBlockMeta {
                min_key,
                max_key,
                offset,
                byte_len,
            });
        }
        ensure!(
            expected_offset == bytes.len(),
            "trailing bytes in docs file"
        );
        Ok(Self {
            bytes,
            doc_count,
            block_size,
            blocks,
        })
    }

    fn block_doc_count(&self, block_index: usize) -> Result<usize> {
        let first = (block_index as u64)
            .checked_mul(self.block_size as u64)
            .context("docs block offset overflow")?;
        ensure!(first < self.doc_count, "docs block index out of range");
        let remaining = self.doc_count - first;
        usize::try_from(remaining.min(self.block_size as u64)).context("docs block size overflow")
    }

    fn decode_block(&self, block_index: usize) -> Result<Vec<DocRecord>> {
        let block = self
            .blocks
            .get(block_index)
            .context("docs block index out of range")?;
        let payload = &self.bytes[block.offset..block.offset + block.byte_len];
        let expected = self.block_doc_count(block_index)?;
        let docs = decode_docs_block(payload, expected)?;
        ensure!(!docs.is_empty(), "empty docs block");
        ensure!(
            docs[0].placement() == block.min_key && docs[expected - 1].placement() == block.max_key,
            "docs block placement bounds mismatch"
        );
        for pair in docs.windows(2) {
            ensure!(
                pair[0].placement() <= pair[1].placement(),
                "docs block not sorted"
            );
        }
        Ok(docs)
    }

    fn read_doc(&self, doc_id: u64) -> Result<DocRecord> {
        ensure!(doc_id < self.doc_count, "document id {doc_id} out of range");
        let block_index = usize::try_from(doc_id / self.block_size as u64)
            .context("docs block index overflow")?;
        let local = usize::try_from(doc_id % self.block_size as u64)
            .context("docs block offset overflow")?;
        let docs = self.decode_block(block_index)?;
        Ok(docs[local])
    }

    fn read_docs(&self, doc_ids: &[u64]) -> Result<Vec<DocRecord>> {
        let mut records = Vec::with_capacity(doc_ids.len());
        let mut cached_block: Option<usize> = None;
        let mut cached_docs = Vec::new();
        for &doc_id in doc_ids {
            ensure!(doc_id < self.doc_count, "document id {doc_id} out of range");
            let block_index = usize::try_from(doc_id / self.block_size as u64)
                .context("docs block index overflow")?;
            let local = usize::try_from(doc_id % self.block_size as u64)
                .context("docs block offset overflow")?;
            if cached_block != Some(block_index) {
                cached_docs = self.decode_block(block_index)?;
                cached_block = Some(block_index);
            }
            records.push(
                *cached_docs
                    .get(local)
                    .context("document offset out of block range")?,
            );
        }
        Ok(records)
    }

    fn read_all(&self) -> Result<Vec<DocRecord>> {
        let mut out =
            Vec::with_capacity(usize::try_from(self.doc_count).context("document count overflow")?);
        for block_index in 0..self.blocks.len() {
            out.extend(self.decode_block(block_index)?);
        }
        ensure!(
            u64::try_from(out.len()).context("document count overflow")? == self.doc_count,
            "docs document count mismatch"
        );
        Ok(out)
    }

    fn lower_bound(&self, key: PlacementKey) -> Result<u64> {
        if self.blocks.is_empty() {
            return Ok(0);
        }
        let index = self.blocks.partition_point(|block| block.max_key < key);
        if index == self.blocks.len() {
            return Ok(self.doc_count);
        }
        let block_start = (index as u64) * (self.block_size as u64);
        if key <= self.blocks[index].min_key {
            return Ok(block_start);
        }
        let docs = self.decode_block(index)?;
        let local = docs.partition_point(|doc| doc.placement() < key);
        Ok(block_start + local as u64)
    }

    fn upper_bound(&self, key: PlacementKey) -> Result<u64> {
        if self.blocks.is_empty() {
            return Ok(0);
        }
        let index = self.blocks.partition_point(|block| block.max_key <= key);
        if index == self.blocks.len() {
            return Ok(self.doc_count);
        }
        let block_start = (index as u64) * (self.block_size as u64);
        if key < self.blocks[index].min_key {
            return Ok(block_start);
        }
        let docs = self.decode_block(index)?;
        let local = docs.partition_point(|doc| doc.placement() <= key);
        Ok(block_start + local as u64)
    }
}

pub struct SegmentReader {
    paths: TagIndexPaths,
    meta: SegmentMeta,
    bloom: BloomFilter,
    terms: Mutex<Option<Arc<TermsReader>>>,
    post: Mutex<Option<Arc<PostReader>>>,
    docs: Mutex<Option<Arc<DocsReader>>>,
}

impl SegmentReader {
    pub fn open(paths: &TagIndexPaths, meta: &SegmentMeta) -> Result<Self> {
        let bloom_path = paths.bloom_path(meta.id);
        let bytes = fs::read(&bloom_path)
            .with_context(|| format!("cannot read {}", bloom_path.display()))?;
        ensure!(
            sha256_digest(&bytes) == meta.bloom_sha256,
            "bloom checksum mismatch for segment {}",
            meta.id
        );
        let bloom = BloomFilter::from_bytes(&bytes)
            .with_context(|| format!("cannot parse {}", bloom_path.display()))?;
        Ok(Self {
            paths: paths.clone(),
            meta: meta.clone(),
            bloom,
            terms: Mutex::new(None),
            post: Mutex::new(None),
            docs: Mutex::new(None),
        })
    }

    pub fn meta(&self) -> &SegmentMeta {
        &self.meta
    }

    pub fn might_contain_term(&self, name_key: i64, value_key: i64) -> bool {
        self.bloom.might_contain(name_key, value_key)
    }

    fn terms_reader(&self) -> Result<Arc<TermsReader>> {
        let mut slot = self
            .terms
            .lock()
            .map_err(|_| anyhow!("terms reader lock poisoned"))?;
        if let Some(reader) = slot.as_ref() {
            return Ok(Arc::clone(reader));
        }
        let path = self.paths.terms_path(self.meta.id, self.meta.storage);
        let reader = Arc::new(TermsReader::open(&path, &self.meta.terms_sha256)?);
        *slot = Some(Arc::clone(&reader));
        Ok(reader)
    }

    fn post_reader(&self) -> Result<Arc<PostReader>> {
        let mut slot = self
            .post
            .lock()
            .map_err(|_| anyhow!("postings reader lock poisoned"))?;
        if let Some(reader) = slot.as_ref() {
            return Ok(Arc::clone(reader));
        }
        let path = self.paths.post_path(self.meta.id, self.meta.storage);
        let reader = Arc::new(PostReader::open(&path, &self.meta.post_sha256)?);
        *slot = Some(Arc::clone(&reader));
        Ok(reader)
    }

    fn docs_reader(&self) -> Result<Arc<DocsReader>> {
        let mut slot = self
            .docs
            .lock()
            .map_err(|_| anyhow!("docs reader lock poisoned"))?;
        if let Some(reader) = slot.as_ref() {
            return Ok(Arc::clone(reader));
        }
        let path = self.paths.docs_path(self.meta.id, self.meta.storage);
        let reader = Arc::new(DocsReader::open(
            &path,
            &self.meta.docs_sha256,
            self.meta.doc_count,
        )?);
        *slot = Some(Arc::clone(&reader));
        Ok(reader)
    }

    pub fn lookup_term(&self, name_key: i64, value_key: i64) -> Result<Option<TermEntry>> {
        if !self.bloom.might_contain(name_key, value_key) {
            return Ok(None);
        }
        self.terms_reader()?.lookup(name_key, value_key)
    }

    pub fn read_postings_range(
        &self,
        entry: &TermEntry,
        range: DocRange,
        descending: bool,
    ) -> Result<Vec<u64>> {
        ensure!(
            entry.doc_freq > 0,
            "posting entry has zero document frequency"
        );
        if entry.doc_freq == 1 {
            ensure!(entry.post_len == 0, "singleton posting must be inline");
            let doc_id = entry.payload;
            ensure!(
                doc_id < self.meta.doc_count,
                "singleton posting doc id out of range"
            );
            return Ok(if doc_id >= range.start && doc_id < range.end {
                vec![doc_id]
            } else {
                Vec::new()
            });
        }
        ensure!(entry.post_len > 0, "multi-doc posting must be stored");
        self.post_reader()?
            .read(entry, self.meta.doc_count, range, descending)
    }

    pub fn read_doc(&self, doc_id: u64) -> Result<DocRecord> {
        self.docs_reader()?.read_doc(doc_id)
    }

    pub fn read_docs(&self, doc_ids: &[u64]) -> Result<Vec<DocRecord>> {
        self.docs_reader()?.read_docs(doc_ids)
    }

    pub fn read_all_docs_with_tags(&self) -> Result<Vec<SegmentDoc>> {
        let records = self.docs_reader()?.read_all()?;
        let doc_count = u64::try_from(records.len()).context("segment document count overflow")?;
        ensure!(
            doc_count == self.meta.doc_count,
            "segment document count mismatch"
        );
        let mut tags: Vec<Vec<(i64, i64)>> = vec![Vec::new(); records.len()];
        let terms = self.terms_reader()?.read_all()?;
        ensure!(
            u64::try_from(terms.len()).context("term count overflow")? == self.meta.term_count,
            "segment term count mismatch"
        );
        let range = DocRange::new(0, doc_count);
        for entry in &terms {
            let postings = self.read_postings_range(entry, range, false)?;
            ensure!(
                u64::from(entry.doc_freq)
                    == u64::try_from(postings.len()).context("posting count overflow")?,
                "posting count mismatch"
            );
            for doc_id in postings {
                let index = usize::try_from(doc_id).context("document id overflow")?;
                let doc_tags = tags
                    .get_mut(index)
                    .context("posting document out of range")?;
                doc_tags.push((entry.name_key, entry.value_key));
            }
        }
        Ok(records
            .into_iter()
            .zip(tags)
            .map(|(record, tags)| SegmentDoc {
                object_key: record.object_key,
                block_height: record.block_height,
                position: record.position,
                kind: record.kind,
                id: record.id,
                tags,
            })
            .collect())
    }

    pub fn lower_bound(&self, key: PlacementKey) -> Result<u64> {
        if self.meta.doc_count == 0 {
            return Ok(0);
        }
        self.docs_reader()?.lower_bound(key)
    }

    pub fn upper_bound(&self, key: PlacementKey) -> Result<u64> {
        if self.meta.doc_count == 0 {
            return Ok(0);
        }
        self.docs_reader()?.upper_bound(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag_index::TagIndexManifest;

    fn id_from(value: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&value.to_le_bytes());
        for (index, byte) in id.iter_mut().enumerate() {
            *byte ^= (index as u8).wrapping_mul(37);
        }
        id
    }

    fn simple_doc(
        object_key: i64,
        block_height: i64,
        position: i32,
        kind: i16,
        id_seed: u64,
        tags: Vec<(i64, i64)>,
    ) -> SegmentDoc {
        SegmentDoc {
            object_key,
            block_height,
            position,
            kind,
            id: id_from(id_seed),
            tags,
        }
    }

    #[test]
    fn split_tier_paths_and_manifest_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));

        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        assert!(manifest.segments.is_empty());
        assert!(paths.manifest_path().exists());

        let hot_id = manifest.allocate_segment_id()?;
        let hot_docs = vec![
            simple_doc(11, 10, 0, 0, 1, vec![(100, 200)]),
            simple_doc(12, 11, 0, 1, 2, vec![(100, 200), (100, 201)]),
        ];
        let hot_meta = write_segment(
            &paths,
            hot_id,
            SegmentTier::Base,
            StorageTier::Hot,
            hot_docs.clone(),
        )?;
        manifest.segments.push(hot_meta.clone());

        let cold_id = manifest.allocate_segment_id()?;
        let cold_docs = vec![
            simple_doc(21, 5, 0, 0, 3, vec![(300, 400)]),
            simple_doc(22, 6, 1, 0, 4, vec![(300, 401), (301, 402)]),
        ];
        let cold_meta = write_segment(
            &paths,
            cold_id,
            SegmentTier::Delta,
            StorageTier::Cold,
            cold_docs.clone(),
        )?;
        manifest.segments.push(cold_meta.clone());
        manifest.watermark_object_key = 77;
        manifest.stable_height = 12;
        manifest.save(&paths)?;

        let ssd_names: Vec<String> = fs::read_dir(&paths.ssd_dir)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<_>>()?;
        let hdd_names: Vec<String> = fs::read_dir(&paths.hdd_dir)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<_>>()?;

        assert!(ssd_names.contains(&"manifest.json".to_string()));
        assert!(
            ssd_names.iter().all(|name| !name.contains(".tmp-")),
            "atomic write left temporary files: {ssd_names:?}"
        );
        assert!(
            hdd_names.iter().all(|name| !name.contains(".tmp-")),
            "atomic write left temporary files: {hdd_names:?}"
        );
        assert_eq!(
            paths.bloom_path(hot_id).parent(),
            Some(paths.ssd_dir.as_path())
        );
        assert_eq!(
            paths.bloom_path(cold_id).parent(),
            Some(paths.ssd_dir.as_path())
        );
        assert_eq!(
            paths.docs_path(hot_id, StorageTier::Hot).parent(),
            Some(paths.ssd_dir.as_path())
        );
        assert_eq!(
            paths.terms_path(cold_id, StorageTier::Cold).parent(),
            Some(paths.hdd_dir.as_path())
        );
        assert_eq!(
            paths.post_path(cold_id, StorageTier::Cold).parent(),
            Some(paths.hdd_dir.as_path())
        );

        for extension in ["docs", "terms", "post", "bloom"] {
            assert!(
                ssd_names.contains(&format!("segment-{hot_id:020}.{extension}")),
                "missing hot {extension}"
            );
        }
        assert!(ssd_names.contains(&format!("segment-{cold_id:020}.bloom")));
        assert!(!ssd_names.contains(&format!("segment-{cold_id:020}.docs")));
        assert!(!ssd_names.contains(&format!("segment-{cold_id:020}.terms")));
        assert!(!ssd_names.contains(&format!("segment-{cold_id:020}.post")));
        for extension in ["docs", "terms", "post"] {
            assert!(hdd_names.contains(&format!("segment-{cold_id:020}.{extension}")));
            assert!(!hdd_names.contains(&format!("segment-{hot_id:020}.{extension}")));
        }
        assert!(hdd_names.iter().all(|name| !name.ends_with(".bloom")));
        assert!(!hdd_names.contains(&"manifest.json".to_string()));

        let loaded = TagIndexManifest::load_or_init(&paths)?;
        assert_eq!(loaded, manifest);

        let reader = SegmentReader::open(&paths, &cold_meta)?;
        assert_eq!(reader.read_doc(0)?, DocRecord::from(&cold_docs[0]));
        assert_eq!(reader.read_doc(1)?, DocRecord::from(&cold_docs[1]));
        assert!(reader.lookup_term(300, 400)?.is_some());
        Ok(())
    }

    #[test]
    fn inline_singletons_and_skip_block_postings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));

        let mut docs = Vec::new();
        for index in 0..500u64 {
            let mut tags = Vec::new();
            if index < 450 {
                tags.push((10, 20));
                tags.push((10, 20));
            }
            if index == 37 {
                tags.push((30, 40));
            }
            if index == 128 || index == 255 {
                tags.push((50, 60));
            }
            docs.push(simple_doc(
                index as i64 + 1_000,
                (index / 5) as i64,
                (index % 5) as i32,
                0,
                index + 1,
                tags,
            ));
        }

        let meta = write_segment(&paths, 7, SegmentTier::Base, StorageTier::Hot, docs.clone())?;
        assert_eq!(meta.doc_count, 500);
        assert_eq!(meta.term_count, 3);
        assert_eq!(meta.min_block_height, 0);
        assert_eq!(meta.max_block_height, 99);

        let reader = SegmentReader::open(&paths, &meta)?;
        let hot = reader
            .lookup_term(10, 20)?
            .expect("multi-document term exists");
        assert_eq!(hot.doc_freq, 450);
        assert!(hot.post_len > 0);

        let singleton = reader.lookup_term(30, 40)?.expect("singleton term exists");
        assert_eq!(singleton.doc_freq, 1);
        assert_eq!(singleton.post_len, 0);
        assert_eq!(singleton.payload, 37);

        let two_docs = reader
            .lookup_term(50, 60)?
            .expect("two-document term exists");
        assert_eq!(two_docs.doc_freq, 2);
        assert!(two_docs.post_len > 0);
        assert_eq!(
            reader.read_postings_range(&two_docs, DocRange::new(0, 500), false)?,
            vec![128, 255]
        );
        assert_eq!(
            reader.read_postings_range(&two_docs, DocRange::new(0, 500), true)?,
            vec![255, 128]
        );

        assert!(reader.lookup_term(999_999, 888_888)?.is_none());

        let all: Vec<u64> = (0..450).collect();
        assert_eq!(
            reader.read_postings_range(&hot, DocRange::new(0, 500), false)?,
            all
        );
        let reversed: Vec<u64> = all.iter().rev().copied().collect();
        assert_eq!(
            reader.read_postings_range(&hot, DocRange::new(0, 500), true)?,
            reversed
        );

        for (start, end) in [
            (0u64, 1u64),
            (0, 128),
            (127, 129),
            (128, 256),
            (200, 385),
            (383, 450),
            (450, 500),
            (100, 100),
        ] {
            let expected: Vec<u64> = (start..end.min(450)).collect();
            let expected_reversed: Vec<u64> = expected.iter().rev().copied().collect();
            assert_eq!(
                reader.read_postings_range(&hot, DocRange::new(start, end), false)?,
                expected,
                "forward range {start}..{end}"
            );
            assert_eq!(
                reader.read_postings_range(&hot, DocRange::new(start, end), true)?,
                expected_reversed,
                "reverse range {start}..{end}"
            );
        }

        assert_eq!(
            reader.read_postings_range(&singleton, DocRange::new(37, 38), false)?,
            vec![37]
        );
        assert_eq!(
            reader.read_postings_range(&singleton, DocRange::new(37, 38), true)?,
            vec![37]
        );
        assert!(
            reader
                .read_postings_range(&singleton, DocRange::new(38, 500), false)?
                .is_empty()
        );

        assert_eq!(reader.read_doc(499)?, DocRecord::from(&docs[499]));
        assert_eq!(reader.read_doc(0)?, DocRecord::from(&docs[0]));
        assert!(reader.read_doc(500).is_err());

        // A segment containing only singleton terms never appends to .post.
        let singleton_only = vec![simple_doc(1, 1, 0, 0, 9, vec![(7, 8)])];
        let singleton_meta = write_segment(
            &paths,
            8,
            SegmentTier::Base,
            StorageTier::Hot,
            singleton_only,
        )?;
        let post_bytes = fs::read(paths.post_path(8, StorageTier::Hot))?;
        assert_eq!(post_bytes.len(), POST_HEADER_LEN);
        let singleton_reader = SegmentReader::open(&paths, &singleton_meta)?;
        let entry = singleton_reader.lookup_term(7, 8)?.expect("singleton");
        assert_eq!(entry.payload, 0);
        assert_eq!(entry.post_len, 0);
        Ok(())
    }

    #[test]
    fn docs_blocks_serve_random_lookup_and_cursor_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));

        let docs: Vec<SegmentDoc> = (0..2_100u64)
            .map(|index| {
                simple_doc(
                    index as i64 + 500,
                    (index / 10) as i64,
                    (index % 10) as i32,
                    ((index / 3) % 2) as i16,
                    index + 1,
                    vec![(1, 2)],
                )
            })
            .collect();
        let meta = write_segment(
            &paths,
            11,
            SegmentTier::Base,
            StorageTier::Cold,
            docs.clone(),
        )?;
        assert_eq!(meta.doc_count, 2_100);
        let reader = SegmentReader::open(&paths, &meta)?;

        for doc_id in [0u64, 1, 1023, 1024, 1025, 2047, 2048, 2099] {
            assert_eq!(
                reader.read_doc(doc_id)?,
                DocRecord::from(&docs[doc_id as usize]),
                "doc {doc_id}"
            );
        }
        assert_eq!(
            reader.read_docs(&[0, 1024, 2099])?,
            vec![
                DocRecord::from(&docs[0]),
                DocRecord::from(&docs[1024]),
                DocRecord::from(&docs[2099]),
            ]
        );

        for doc_id in [0usize, 1, 511, 512, 1023, 1024, 1500, 2099] {
            let key = docs[doc_id].placement();
            assert_eq!(reader.lower_bound(key)?, doc_id as u64);
            assert_eq!(reader.upper_bound(key)?, doc_id as u64 + 1);
        }
        let before = PlacementKey {
            block_height: -1,
            position: 0,
            kind: 0,
            id: [0u8; 32],
        };
        assert_eq!(reader.lower_bound(before)?, 0);
        let after = PlacementKey {
            block_height: 1_000,
            position: 0,
            kind: 0,
            id: [0u8; 32],
        };
        assert_eq!(reader.lower_bound(after)?, 2_100);
        assert_eq!(reader.upper_bound(after)?, 2_100);
        Ok(())
    }
}
