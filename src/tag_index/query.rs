use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap},
};

use anyhow::{Context, Result, ensure};

use super::{
    SegmentReader, TagIndexManifest, TagIndexPaths,
    segment::{DocRange, DocRecord, PlacementKey, TermEntry},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum TagSortOrder {
    HeightAsc,
    #[default]
    HeightDesc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TagCursor {
    pub block_height: i64,
    pub position: i32,
    pub kind: i16,
    pub id: [u8; 32],
}

impl From<TagCursor> for PlacementKey {
    fn from(cursor: TagCursor) -> Self {
        Self {
            block_height: cursor.block_height,
            position: cursor.position,
            kind: cursor.kind,
            id: cursor.id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagFilterGroup {
    pub pairs: Vec<(i64, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagQuery {
    pub groups: Vec<TagFilterGroup>,
    pub block_min: Option<i64>,
    pub block_max: Option<i64>,
    pub sort: TagSortOrder,
    pub cursor: Option<TagCursor>,
    pub limit: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagMatch {
    pub object_key: i64,
    pub block_height: i64,
    pub position: i32,
    pub kind: i16,
    pub id: [u8; 32],
}

pub struct TagIndex {
    manifest: TagIndexManifest,
    readers: Vec<SegmentReader>,
}

impl TagIndex {
    pub fn open(paths: TagIndexPaths) -> Result<Self> {
        let manifest = TagIndexManifest::load_or_init(&paths)?;
        let mut readers = Vec::with_capacity(manifest.segments.len());
        for meta in &manifest.segments {
            readers.push(SegmentReader::open(&paths, meta)?);
        }
        Ok(Self { manifest, readers })
    }

    pub fn manifest(&self) -> &TagIndexManifest {
        &self.manifest
    }

    pub fn watermark_object_key(&self) -> i64 {
        self.manifest.watermark_object_key
    }

    pub fn stable_height(&self) -> i64 {
        self.manifest.stable_height
    }

    pub fn query(&self, query: &TagQuery) -> Result<Vec<TagMatch>> {
        if query.limit == 0 || query.groups.iter().any(|group| group.pairs.is_empty()) {
            return Ok(Vec::new());
        }
        if let (Some(min), Some(max)) = (query.block_min, query.block_max)
            && min > max
        {
            return Ok(Vec::new());
        }
        let cursor_key = query.cursor.map(PlacementKey::from);

        let mut segment_docs: Vec<Vec<DocRecord>> = Vec::new();
        for reader in &self.readers {
            let meta = reader.meta();
            if meta.doc_count == 0 {
                continue;
            }
            if query
                .block_min
                .is_some_and(|min| meta.max_block_height < min)
            {
                continue;
            }
            if query
                .block_max
                .is_some_and(|max| meta.min_block_height > max)
            {
                continue;
            }
            if !query.groups.is_empty()
                && !query.groups.iter().all(|group| {
                    group.pairs.iter().any(|&(name_key, value_key)| {
                        reader.might_contain_term(name_key, value_key)
                    })
                })
            {
                continue;
            }
            let range = segment_doc_range(reader, query, cursor_key)?;
            if range.start >= range.end {
                continue;
            }
            let candidates = segment_candidates(reader, query, range)?;
            if candidates.is_empty() {
                continue;
            }
            let docs = reader.read_docs(&candidates)?;
            ensure!(
                docs.len() == candidates.len(),
                "segment {} returned an incomplete document batch",
                meta.id
            );
            segment_docs.push(docs);
        }

        Ok(merge_matches(segment_docs, query, cursor_key))
    }
}

fn segment_doc_range(
    reader: &SegmentReader,
    query: &TagQuery,
    cursor_key: Option<PlacementKey>,
) -> Result<DocRange> {
    let mut start = 0u64;
    let mut end = reader.meta().doc_count;
    if let Some(min) = query.block_min {
        let key = PlacementKey {
            block_height: min,
            position: i32::MIN,
            kind: i16::MIN,
            id: [0u8; 32],
        };
        start = start.max(reader.lower_bound(key)?);
    }
    if let Some(max) = query.block_max {
        let key = PlacementKey {
            block_height: max,
            position: i32::MAX,
            kind: i16::MAX,
            id: [0xFFu8; 32],
        };
        end = end.min(reader.upper_bound(key)?);
    }
    if let Some(cursor_key) = cursor_key {
        match query.sort {
            TagSortOrder::HeightAsc => start = start.max(reader.upper_bound(cursor_key)?),
            TagSortOrder::HeightDesc => end = end.min(reader.lower_bound(cursor_key)?),
        }
    }
    if start >= end {
        return Ok(DocRange::new(0, 0));
    }
    Ok(DocRange::new(start, end))
}

fn segment_candidates(
    reader: &SegmentReader,
    query: &TagQuery,
    range: DocRange,
) -> Result<Vec<u64>> {
    if query.groups.is_empty() {
        return Ok((range.start..range.end).collect());
    }

    let mut term_cache: HashMap<(i64, i64), Option<TermEntry>> = HashMap::new();
    let mut group_entries: Vec<(u32, Vec<TermEntry>)> = Vec::with_capacity(query.groups.len());
    for group in &query.groups {
        let mut pairs = group.pairs.clone();
        pairs.sort_unstable();
        pairs.dedup();

        let mut entries = Vec::with_capacity(pairs.len());
        for (name_key, value_key) in pairs {
            let entry = if let Some(cached) = term_cache.get(&(name_key, value_key)) {
                *cached
            } else {
                let found = reader.lookup_term(name_key, value_key)?;
                term_cache.insert((name_key, value_key), found);
                found
            };
            if let Some(entry) = entry {
                entries.push(entry);
            }
        }
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        entries.sort_by_key(|entry| entry.doc_freq);
        let lowest_doc_freq = entries
            .first()
            .map(|entry| entry.doc_freq)
            .context("non-empty group has no terms")?;
        group_entries.push((lowest_doc_freq, entries));
    }

    group_entries.sort_by_key(|(lowest_doc_freq, _)| *lowest_doc_freq);
    let mut candidates: Option<Vec<u64>> = None;
    for (_, entries) in group_entries {
        let mut union: Vec<u64> = Vec::new();
        for entry in &entries {
            let postings = reader.read_postings_range(entry, range, false)?;
            union = union_sorted(&union, &postings);
        }
        if union.is_empty() {
            return Ok(Vec::new());
        }
        candidates = match candidates {
            None => Some(union),
            Some(current) => {
                let intersection = intersect_sorted(&current, &union);
                if intersection.is_empty() {
                    return Ok(Vec::new());
                }
                Some(intersection)
            }
        };
    }
    Ok(candidates.unwrap_or_default())
}

fn union_sorted(left: &[u64], right: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(left.len() + right.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            Ordering::Less => {
                out.push(left[i]);
                i += 1;
            }
            Ordering::Greater => {
                out.push(right[j]);
                j += 1;
            }
            Ordering::Equal => {
                out.push(left[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&left[i..]);
    out.extend_from_slice(&right[j..]);
    out
}

fn intersect_sorted(left: &[u64], right: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(left.len().min(right.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                out.push(left[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

struct MergeEntry {
    record: DocRecord,
    placement: PlacementKey,
    segment: usize,
    index: usize,
    descending: bool,
}

impl PartialEq for MergeEntry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for MergeEntry {}

impl Ord for MergeEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        let ordering = self
            .placement
            .cmp(&other.placement)
            .then_with(|| self.segment.cmp(&other.segment))
            .then_with(|| self.index.cmp(&other.index))
            .then_with(|| self.descending.cmp(&other.descending));
        if self.descending {
            ordering
        } else {
            ordering.reverse()
        }
    }
}

impl PartialOrd for MergeEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn merge_matches(
    mut segment_docs: Vec<Vec<DocRecord>>,
    query: &TagQuery,
    cursor_key: Option<PlacementKey>,
) -> Vec<TagMatch> {
    let descending = query.sort == TagSortOrder::HeightDesc;
    if descending {
        for docs in &mut segment_docs {
            docs.reverse();
        }
    }

    let mut heap = BinaryHeap::new();
    for (segment, docs) in segment_docs.iter().enumerate() {
        if let Some(record) = docs.first() {
            heap.push(MergeEntry {
                record: *record,
                placement: record.placement(),
                segment,
                index: 0,
                descending,
            });
        }
    }

    let mut results = Vec::new();
    let mut last_placement: Option<PlacementKey> = None;
    while let Some(entry) = heap.pop() {
        let record = entry.record;
        let placement = entry.placement;
        let next_index = entry.index + 1;
        if let Some(next) = segment_docs[entry.segment].get(next_index) {
            heap.push(MergeEntry {
                record: *next,
                placement: next.placement(),
                segment: entry.segment,
                index: next_index,
                descending,
            });
        }
        if last_placement == Some(placement) {
            continue;
        }
        if query.block_min.is_some_and(|min| record.block_height < min)
            || query.block_max.is_some_and(|max| record.block_height > max)
        {
            continue;
        }
        if let Some(cursor_key) = cursor_key {
            match query.sort {
                TagSortOrder::HeightAsc if placement <= cursor_key => continue,
                TagSortOrder::HeightDesc if placement >= cursor_key => continue,
                _ => {}
            }
        }
        last_placement = Some(placement);
        results.push(TagMatch {
            object_key: record.object_key,
            block_height: record.block_height,
            position: record.position,
            kind: record.kind,
            id: record.id,
        });
        if results.len() >= query.limit {
            break;
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::tag_index::{
        SegmentDoc, SegmentTier, StorageTier, TagIndexManifest, TagIndexPaths, write_segment,
    };

    const NAMES: [i64; 5] = [1, 2, 3, 4, 5];
    const VALUES: [i64; 5] = [10, 11, 12, 13, 14];
    const ABSENT_PAIRS: [(i64, i64); 2] = [(100, 200), (999, 1_000)];

    fn mix64(value: u64) -> u64 {
        let mut z = value;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            mix64(self.0)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    fn id_from(index: u64, salt: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        let mut state = mix64(salt ^ index);
        for chunk in id[..16].chunks_exact_mut(8) {
            state = mix64(state);
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        id[16..24].copy_from_slice(&index.to_le_bytes());
        id[24..32].copy_from_slice(&index.wrapping_mul(31).to_le_bytes());
        id
    }

    fn generate_docs(
        rng: &mut Rng,
        count: u64,
        base_index: u64,
        height_min: u64,
        height_max: u64,
    ) -> Vec<SegmentDoc> {
        (0..count)
            .map(|offset| {
                let index = base_index + offset;
                let block_height = (height_min + rng.below(height_max - height_min + 1)) as i64;
                let position = rng.below(200) as i32;
                let kind = rng.below(2) as i16;
                let object_key = (index as i64) * 3 + 1_000;
                let mut tags = Vec::new();
                let tag_count = rng.below(6) as usize;
                for _ in 0..tag_count {
                    let name = NAMES[rng.below(NAMES.len() as u64) as usize];
                    let value = VALUES[rng.below(VALUES.len() as u64) as usize];
                    tags.push((name, value));
                    if rng.below(3) == 0 {
                        tags.push((name, value));
                    }
                }
                SegmentDoc {
                    object_key,
                    block_height,
                    position,
                    kind,
                    id: id_from(index, rng.next()),
                    tags,
                }
            })
            .collect()
    }

    fn build_test_index(rng: &mut Rng) -> Result<(tempfile::TempDir, TagIndex, Vec<SegmentDoc>)> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        let segments = [
            (
                SegmentTier::Base,
                StorageTier::Hot,
                generate_docs(rng, 1_100, 0, 5, 45),
            ),
            (
                SegmentTier::Delta,
                StorageTier::Cold,
                generate_docs(rng, 250, 1_100, 0, 20),
            ),
            (
                SegmentTier::Delta,
                StorageTier::Hot,
                generate_docs(rng, 250, 1_350, 10, 50),
            ),
        ];
        let mut all_docs = Vec::new();
        for (tier, storage, docs) in segments {
            let id = manifest.allocate_segment_id()?;
            all_docs.extend(docs.iter().cloned());
            let meta = write_segment(&paths, id, tier, storage, docs)?;
            manifest.segments.push(meta);
        }
        manifest.watermark_object_key = 5_000;
        manifest.stable_height = 50;
        manifest.save(&paths)?;
        let index = TagIndex::open(paths)?;
        Ok((dir, index, all_docs))
    }

    fn placement_of(matched: &TagMatch) -> PlacementKey {
        PlacementKey {
            block_height: matched.block_height,
            position: matched.position,
            kind: matched.kind,
            id: matched.id,
        }
    }

    fn assert_unique_ordered(matches: &[TagMatch], sort: TagSortOrder) {
        for pair in matches.windows(2) {
            let ordering = placement_of(&pair[0]).cmp(&placement_of(&pair[1]));
            match sort {
                TagSortOrder::HeightAsc => {
                    assert_eq!(
                        ordering,
                        Ordering::Less,
                        "results must be strictly ascending"
                    )
                }
                TagSortOrder::HeightDesc => {
                    assert_eq!(
                        ordering,
                        Ordering::Greater,
                        "results must be strictly descending"
                    )
                }
            }
        }
    }

    fn oracle(docs: &[SegmentDoc], query: &TagQuery) -> Vec<TagMatch> {
        if query.limit == 0 || query.groups.iter().any(|group| group.pairs.is_empty()) {
            return Vec::new();
        }
        if let (Some(min), Some(max)) = (query.block_min, query.block_max)
            && min > max
        {
            return Vec::new();
        }
        let cursor = query.cursor.map(PlacementKey::from);
        let mut matched: Vec<&SegmentDoc> = docs
            .iter()
            .filter(|doc| {
                let placement = doc.placement();
                if query
                    .block_min
                    .is_some_and(|min| placement.block_height < min)
                {
                    return false;
                }
                if query
                    .block_max
                    .is_some_and(|max| placement.block_height > max)
                {
                    return false;
                }
                if let Some(cursor) = cursor {
                    match query.sort {
                        TagSortOrder::HeightAsc if placement <= cursor => return false,
                        TagSortOrder::HeightDesc if placement >= cursor => return false,
                        _ => {}
                    }
                }
                query
                    .groups
                    .iter()
                    .all(|group| group.pairs.iter().any(|pair| doc.tags.contains(pair)))
            })
            .collect();
        matched.sort_by_key(|doc| doc.placement());
        if query.sort == TagSortOrder::HeightDesc {
            matched.reverse();
        }
        let mut results = Vec::new();
        let mut last: Option<PlacementKey> = None;
        for doc in matched {
            let placement = doc.placement();
            if last == Some(placement) {
                continue;
            }
            last = Some(placement);
            results.push(TagMatch {
                object_key: doc.object_key,
                block_height: doc.block_height,
                position: doc.position,
                kind: doc.kind,
                id: doc.id,
            });
            if results.len() >= query.limit {
                break;
            }
        }
        results
    }

    fn base_query(groups: Vec<TagFilterGroup>, sort: TagSortOrder) -> TagQuery {
        TagQuery {
            groups,
            block_min: None,
            block_max: None,
            sort,
            cursor: None,
            limit: usize::MAX,
        }
    }

    #[test]
    fn fresh_index_returns_empty() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let index = TagIndex::open(paths)?;
        assert!(index.manifest().segments.is_empty());
        assert!(
            index
                .query(&base_query(Vec::new(), TagSortOrder::HeightDesc))?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn bloom_pruning_skips_cold_segment_without_opening_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        let id = manifest.allocate_segment_id()?;
        let docs = vec![
            SegmentDoc {
                object_key: 1,
                block_height: 10,
                position: 0,
                kind: 0,
                id: [1; 32],
                tags: vec![(1, 10), (2, 20)],
            },
            SegmentDoc {
                object_key: 2,
                block_height: 11,
                position: 0,
                kind: 0,
                id: [2; 32],
                tags: vec![(1, 10)],
            },
        ];
        let meta = write_segment(&paths, id, SegmentTier::Base, StorageTier::Cold, docs)?;
        manifest.segments.push(meta.clone());
        manifest.save(&paths)?;
        let index = TagIndex::open(paths.clone())?;

        let probe = SegmentReader::open(&paths, &meta)?;
        assert!(probe.might_contain_term(1, 10));
        assert!(probe.might_contain_term(2, 20));
        let absent = (0..10_000i64)
            .map(|value| (value * 13 + 7, value * 29 + 5))
            .find(|&(name_key, value_key)| !probe.might_contain_term(name_key, value_key))
            .expect("bloom filter must prune absent terms");

        for path in [
            paths.docs_path(id, StorageTier::Cold),
            paths.terms_path(id, StorageTier::Cold),
            paths.post_path(id, StorageTier::Cold),
        ] {
            fs::remove_file(path)?;
        }

        let absent_query = base_query(
            vec![TagFilterGroup {
                pairs: vec![absent],
            }],
            TagSortOrder::HeightDesc,
        );
        assert!(index.query(&absent_query)?.is_empty());

        let impossible_and = base_query(
            vec![
                TagFilterGroup {
                    pairs: vec![(1, 10)],
                },
                TagFilterGroup {
                    pairs: vec![absent],
                },
            ],
            TagSortOrder::HeightDesc,
        );
        assert!(index.query(&impossible_and)?.is_empty());

        let present_query = base_query(
            vec![TagFilterGroup {
                pairs: vec![(1, 10)],
            }],
            TagSortOrder::HeightDesc,
        );
        assert!(index.query(&present_query).is_err());
        Ok(())
    }

    #[test]
    fn oracle_randomized_queries() -> Result<()> {
        let mut rng = Rng::new(0x5EED_1234);
        let (_dir, index, all_docs) = build_test_index(&mut rng)?;
        assert_eq!(all_docs.len(), 1_600);
        assert_eq!(index.manifest().segments.len(), 3);

        let all_asc = index.query(&base_query(Vec::new(), TagSortOrder::HeightAsc))?;
        assert_eq!(all_asc.len(), all_docs.len());
        assert_eq!(
            all_asc,
            oracle(&all_docs, &base_query(Vec::new(), TagSortOrder::HeightAsc))
        );
        assert_unique_ordered(&all_asc, TagSortOrder::HeightAsc);

        // Empty groups match everything, an empty group matches nothing.
        assert!(
            index
                .query(&base_query(
                    vec![TagFilterGroup { pairs: vec![] }],
                    TagSortOrder::HeightAsc
                ))?
                .is_empty()
        );
        let no_groups = TagQuery {
            groups: Vec::new(),
            block_min: Some(0),
            block_max: Some(10),
            sort: TagSortOrder::HeightDesc,
            cursor: None,
            limit: usize::MAX,
        };
        let old = index.query(&no_groups)?;
        assert_eq!(old, oracle(&all_docs, &no_groups));
        assert!(!old.is_empty());
        assert!(old.iter().any(|matched| {
            all_docs[1_100..1_350]
                .iter()
                .any(|doc| doc.id == matched.id)
        }));

        // Multi-tag AND, multi-value OR, and duplicate query pairs.
        let and_query = base_query(
            vec![
                TagFilterGroup {
                    pairs: vec![(1, 10)],
                },
                TagFilterGroup {
                    pairs: vec![(2, 11)],
                },
            ],
            TagSortOrder::HeightDesc,
        );
        assert_eq!(index.query(&and_query)?, oracle(&all_docs, &and_query));

        let or_query = base_query(
            vec![TagFilterGroup {
                pairs: vec![(1, 10), (1, 11), (1, 12), (1, 10)],
            }],
            TagSortOrder::HeightAsc,
        );
        let or_results = index.query(&or_query)?;
        assert!(!or_results.is_empty());
        assert_eq!(or_results, oracle(&all_docs, &or_query));
        assert_unique_ordered(&or_results, TagSortOrder::HeightAsc);

        for _ in 0..300 {
            let group_count = rng.below(4) as usize;
            let mut groups = Vec::with_capacity(group_count);
            for _ in 0..group_count {
                let pair_count = rng.below(4) as usize;
                let mut pairs = Vec::with_capacity(pair_count);
                for _ in 0..pair_count {
                    if rng.below(10) == 0 {
                        pairs.push(ABSENT_PAIRS[rng.below(ABSENT_PAIRS.len() as u64) as usize]);
                    } else {
                        pairs.push((
                            NAMES[rng.below(NAMES.len() as u64) as usize],
                            VALUES[rng.below(VALUES.len() as u64) as usize],
                        ));
                    }
                }
                if !pairs.is_empty() && rng.below(5) == 0 {
                    let duplicate = pairs[rng.below(pairs.len() as u64) as usize];
                    pairs.push(duplicate);
                }
                groups.push(TagFilterGroup { pairs });
            }
            let block_min = if rng.below(3) == 0 {
                None
            } else {
                Some(rng.below(56) as i64 - 2)
            };
            let block_max = if rng.below(3) == 0 {
                None
            } else {
                Some(rng.below(56) as i64 - 2)
            };
            let sort = if rng.below(2) == 0 {
                TagSortOrder::HeightAsc
            } else {
                TagSortOrder::HeightDesc
            };
            let cursor = if rng.below(3) == 0 {
                None
            } else {
                let doc = &all_docs[rng.below(all_docs.len() as u64) as usize];
                Some(TagCursor {
                    block_height: doc.block_height,
                    position: doc.position,
                    kind: doc.kind,
                    id: doc.id,
                })
            };
            let limit = match rng.below(4) {
                0 => 0,
                1 => 3,
                2 => 17,
                _ => usize::MAX,
            };
            let query = TagQuery {
                groups,
                block_min,
                block_max,
                sort,
                cursor,
                limit,
            };
            let actual = index.query(&query)?;
            let expected = oracle(&all_docs, &query);
            assert_eq!(actual, expected, "query mismatch: {query:?}");
            assert!(actual.len() <= limit);
            assert_unique_ordered(&actual, sort);
        }
        Ok(())
    }

    #[test]
    fn pagination_matches_full_scan() -> Result<()> {
        let mut rng = Rng::new(0xC0FFEE_4321);
        let (_dir, index, all_docs) = build_test_index(&mut rng)?;

        let mut queries = Vec::new();
        for sort in [TagSortOrder::HeightAsc, TagSortOrder::HeightDesc] {
            queries.push(base_query(
                vec![TagFilterGroup {
                    pairs: vec![(1, 10)],
                }],
                sort,
            ));
            queries.push(TagQuery {
                groups: vec![TagFilterGroup {
                    pairs: vec![(2, 11), (2, 12)],
                }],
                block_min: Some(3),
                block_max: Some(20),
                sort,
                cursor: None,
                limit: usize::MAX,
            });
            queries.push(TagQuery {
                groups: vec![
                    TagFilterGroup {
                        pairs: vec![(3, 13)],
                    },
                    TagFilterGroup {
                        pairs: vec![(4, 14), (4, 15)],
                    },
                ],
                block_min: None,
                block_max: None,
                sort,
                cursor: None,
                limit: usize::MAX,
            });
            queries.push(TagQuery {
                groups: Vec::new(),
                block_min: Some(5),
                block_max: Some(25),
                sort,
                cursor: None,
                limit: usize::MAX,
            });
        }

        for query in queries {
            let full = index.query(&query)?;
            assert_eq!(full, oracle(&all_docs, &query));
            for page_size in [1usize, 7] {
                let mut collected = Vec::new();
                let mut cursor = None;
                let mut pages = 0usize;
                loop {
                    let page_query = TagQuery {
                        cursor,
                        limit: page_size,
                        ..query.clone()
                    };
                    let page = index.query(&page_query)?;
                    assert!(page.len() <= page_size);
                    pages += 1;
                    assert!(pages <= full.len() + 2, "pagination did not terminate");
                    if page.is_empty() {
                        break;
                    }
                    let start = collected.len();
                    assert_eq!(
                        page.as_slice(),
                        &full[start..start + page.len()],
                        "page mismatch for {query:?} page_size {page_size}"
                    );
                    let last = page.last().context("non-empty page")?;
                    cursor = Some(TagCursor {
                        block_height: last.block_height,
                        position: last.position,
                        kind: last.kind,
                        id: last.id,
                    });
                    collected.extend(page);
                }
                assert_eq!(collected, full);
            }

            if full.len() > 14 {
                let cursor_match = &full[13];
                let cursor_query = TagQuery {
                    cursor: Some(TagCursor {
                        block_height: cursor_match.block_height,
                        position: cursor_match.position,
                        kind: cursor_match.kind,
                        id: cursor_match.id,
                    }),
                    limit: usize::MAX,
                    ..query.clone()
                };
                assert_eq!(index.query(&cursor_query)?, &full[14..]);
            }
        }
        Ok(())
    }
}
