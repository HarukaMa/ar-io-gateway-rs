use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result, ensure};

use super::{
    PlacementKey, SegmentDoc, SegmentMeta, SegmentReader, SegmentTier, StorageTier,
    TagIndexManifest, TagIndexPaths, sha256_digest, write_atomic, write_segment,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompactionReport {
    pub input_segments: usize,
    pub merged_docs: usize,
    pub duplicate_docs: usize,
    pub written_segments: usize,
    pub demoted_segments: usize,
    pub promoted_segments: usize,
    pub removed_files: usize,
}

struct RetierMove {
    id: u64,
    from: StorageTier,
    to: StorageTier,
}

pub fn compact_segments(
    paths: &TagIndexPaths,
    manifest: &mut TagIndexManifest,
    max_docs_per_segment: usize,
    hot_segments: usize,
) -> Result<CompactionReport> {
    ensure!(
        max_docs_per_segment > 0,
        "tag index segment max docs must be positive"
    );
    manifest.validate()?;

    let mut merge_ids: HashSet<u64> = manifest
        .segments
        .iter()
        .filter(|segment| segment.tier == SegmentTier::Delta)
        .map(|segment| segment.id)
        .collect();
    let mut range: Option<(i64, i64)> = None;
    for segment in manifest
        .segments
        .iter()
        .filter(|segment| segment.tier == SegmentTier::Delta && segment.doc_count > 0)
    {
        range = Some(match range {
            Some((low, high)) => (
                low.min(segment.min_block_height),
                high.max(segment.max_block_height),
            ),
            None => (segment.min_block_height, segment.max_block_height),
        });
    }
    if let Some((mut low, mut high)) = range {
        loop {
            let mut expanded = false;
            let candidates: Vec<SegmentMeta> = manifest
                .segments
                .iter()
                .filter(|segment| {
                    segment.tier == SegmentTier::Base
                        && !merge_ids.contains(&segment.id)
                        && segment.doc_count > 0
                        && segment.max_block_height >= low
                        && segment.min_block_height <= high
                })
                .cloned()
                .collect();
            for segment in candidates {
                merge_ids.insert(segment.id);
                low = low.min(segment.min_block_height);
                high = high.max(segment.max_block_height);
                expanded = true;
            }
            if !expanded {
                break;
            }
        }
    }

    let mut selected: Vec<SegmentMeta> = manifest
        .segments
        .iter()
        .filter(|segment| merge_ids.contains(&segment.id))
        .cloned()
        .collect();
    selected.sort_by_key(|segment| segment.id);

    let mut by_placement: BTreeMap<PlacementKey, (u64, SegmentDoc)> = BTreeMap::new();
    let mut duplicate_docs = 0usize;
    for segment in &selected {
        let reader = SegmentReader::open(paths, segment)?;
        for doc in reader.read_all_docs_with_tags()? {
            let placement = doc.placement();
            match by_placement.entry(placement) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((segment.id, doc));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    duplicate_docs += 1;
                    if segment.id >= slot.get().0 {
                        slot.insert((segment.id, doc));
                    }
                }
            }
        }
    }

    let mut entries: Vec<(u64, SegmentDoc)> = by_placement.into_values().collect();
    entries.sort_by(|(left_segment, left), (right_segment, right)| {
        left.object_key
            .cmp(&right.object_key)
            .then_with(|| right_segment.cmp(left_segment))
            .then_with(|| left.placement().cmp(&right.placement()))
    });
    let mut merged_docs: Vec<SegmentDoc> = Vec::with_capacity(entries.len());
    let mut previous_key: Option<i64> = None;
    for (_, doc) in entries {
        if previous_key == Some(doc.object_key) {
            duplicate_docs += 1;
            continue;
        }
        previous_key = Some(doc.object_key);
        merged_docs.push(doc);
    }
    merged_docs.sort_by_key(SegmentDoc::placement);
    let merged_doc_count = merged_docs.len();

    let mut new_metas = Vec::new();
    let mut remaining = merged_docs.into_iter();
    loop {
        let chunk: Vec<SegmentDoc> = remaining.by_ref().take(max_docs_per_segment).collect();
        if chunk.is_empty() {
            break;
        }
        let id = manifest.allocate_segment_id()?;
        let meta = write_segment(paths, id, SegmentTier::Base, StorageTier::Hot, chunk)?;
        new_metas.push(meta);
    }

    let merged_inputs = !merge_ids.is_empty();
    manifest
        .segments
        .retain(|segment| !merge_ids.contains(&segment.id));
    manifest.segments.extend(new_metas.iter().cloned());

    let moves = modify_tiers(paths, manifest, hot_segments)?;
    let mut report = CompactionReport {
        input_segments: selected.len(),
        merged_docs: merged_doc_count,
        duplicate_docs,
        written_segments: new_metas.len(),
        demoted_segments: moves
            .iter()
            .filter(|movement| movement.to == StorageTier::Cold)
            .count(),
        promoted_segments: moves
            .iter()
            .filter(|movement| movement.to == StorageTier::Hot)
            .count(),
        removed_files: 0,
    };
    if !merged_inputs && moves.is_empty() {
        return Ok(report);
    }
    manifest.save(paths)?;

    for segment in &selected {
        report.removed_files += remove_replaced_segment_files(paths, segment.id)?;
    }
    report.removed_files += remove_retiered_old_copies(paths, &moves)?;
    Ok(report)
}

pub(super) fn enforce_hot_budget(
    paths: &TagIndexPaths,
    manifest: &mut TagIndexManifest,
    hot_segments: usize,
) -> Result<CompactionReport> {
    manifest.validate()?;
    let moves = modify_tiers(paths, manifest, hot_segments)?;
    if moves.is_empty() {
        return Ok(CompactionReport::default());
    }
    manifest.save(paths)?;
    let removed_files = remove_retiered_old_copies(paths, &moves)?;
    let demoted_segments = moves
        .iter()
        .filter(|movement| movement.to == StorageTier::Cold)
        .count();
    let promoted_segments = moves
        .iter()
        .filter(|movement| movement.to == StorageTier::Hot)
        .count();
    Ok(CompactionReport {
        demoted_segments,
        promoted_segments,
        removed_files,
        ..CompactionReport::default()
    })
}

fn modify_tiers(
    paths: &TagIndexPaths,
    manifest: &mut TagIndexManifest,
    hot_segments: usize,
) -> Result<Vec<RetierMove>> {
    let mut ordered: Vec<&SegmentMeta> = manifest.segments.iter().collect();
    ordered.sort_by(|left, right| {
        right
            .max_block_height
            .cmp(&left.max_block_height)
            .then_with(|| right.min_block_height.cmp(&left.min_block_height))
            .then_with(|| right.id.cmp(&left.id))
    });
    let hot_ids: HashSet<u64> = ordered
        .into_iter()
        .take(hot_segments)
        .map(|segment| segment.id)
        .collect();
    let mut moves = Vec::new();
    for segment in &mut manifest.segments {
        let target = if hot_ids.contains(&segment.id) {
            StorageTier::Hot
        } else {
            StorageTier::Cold
        };
        if segment.storage != target {
            copy_segment_data(paths, segment, target)?;
            let from = segment.storage;
            segment.storage = target;
            moves.push(RetierMove {
                id: segment.id,
                from,
                to: target,
            });
        }
    }
    Ok(moves)
}

fn copy_segment_data(
    paths: &TagIndexPaths,
    segment: &SegmentMeta,
    target: StorageTier,
) -> Result<()> {
    if segment.storage == target {
        return Ok(());
    }
    let files = [
        (
            paths.docs_path(segment.id, segment.storage),
            paths.docs_path(segment.id, target),
            segment.docs_sha256,
        ),
        (
            paths.terms_path(segment.id, segment.storage),
            paths.terms_path(segment.id, target),
            segment.terms_sha256,
        ),
        (
            paths.post_path(segment.id, segment.storage),
            paths.post_path(segment.id, target),
            segment.post_sha256,
        ),
    ];
    for (source, destination, expected_sha256) in files {
        let bytes =
            fs::read(&source).with_context(|| format!("cannot read {}", source.display()))?;
        ensure!(
            sha256_digest(&bytes) == expected_sha256,
            "checksum mismatch for {}",
            source.display()
        );
        write_atomic(&destination, &bytes)?;
    }
    Ok(())
}

fn remove_retiered_old_copies(paths: &TagIndexPaths, moves: &[RetierMove]) -> Result<usize> {
    let mut removed = 0;
    for movement in moves {
        for path in [
            paths.docs_path(movement.id, movement.from),
            paths.terms_path(movement.id, movement.from),
            paths.post_path(movement.id, movement.from),
        ] {
            if remove_file_if_exists(&path)? {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn remove_replaced_segment_files(paths: &TagIndexPaths, id: u64) -> Result<usize> {
    let mut removed = 0;
    if remove_file_if_exists(&paths.bloom_path(id))? {
        removed += 1;
    }
    for storage in [StorageTier::Hot, StorageTier::Cold] {
        for path in [
            paths.docs_path(id, storage),
            paths.terms_path(id, storage),
            paths.post_path(id, storage),
        ] {
            if remove_file_if_exists(&path)? {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag_index::{
        TagCursor, TagFilterGroup, TagIndex, TagQuery, TagSortOrder, write_segment,
    };

    fn id_from(seed: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&seed.to_le_bytes());
        for (index, byte) in id.iter_mut().enumerate() {
            *byte ^= (index as u8).wrapping_mul(29);
        }
        id
    }

    fn doc(
        object_key: i64,
        block_height: i64,
        position: i32,
        kind: i16,
        seed: u64,
        tags: Vec<(i64, i64)>,
    ) -> SegmentDoc {
        SegmentDoc {
            object_key,
            block_height,
            position,
            kind,
            id: id_from(seed),
            tags,
        }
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

    fn cursor_from(matched: &crate::tag_index::TagMatch) -> TagCursor {
        TagCursor {
            block_height: matched.block_height,
            position: matched.position,
            kind: matched.kind,
            id: matched.id,
        }
    }

    fn assert_storage_layout(paths: &TagIndexPaths, manifest: &TagIndexManifest) -> Result<()> {
        for segment in &manifest.segments {
            assert!(
                paths.bloom_path(segment.id).exists(),
                "missing bloom for segment {}",
                segment.id
            );
            let hot = [
                paths.docs_path(segment.id, StorageTier::Hot),
                paths.terms_path(segment.id, StorageTier::Hot),
                paths.post_path(segment.id, StorageTier::Hot),
            ];
            let cold = [
                paths.docs_path(segment.id, StorageTier::Cold),
                paths.terms_path(segment.id, StorageTier::Cold),
                paths.post_path(segment.id, StorageTier::Cold),
            ];
            match segment.storage {
                StorageTier::Hot => {
                    for path in &hot {
                        assert!(path.exists(), "missing hot file {}", path.display());
                    }
                    for path in &cold {
                        assert!(!path.exists(), "unexpected cold file {}", path.display());
                    }
                }
                StorageTier::Cold => {
                    for path in &cold {
                        assert!(path.exists(), "missing cold file {}", path.display());
                    }
                    for path in &hot {
                        assert!(!path.exists(), "unexpected hot file {}", path.display());
                    }
                }
            }
        }
        for entry in fs::read_dir(&paths.hdd_dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".bloom"), "cold bloom found: {name}");
        }
        Ok(())
    }

    fn assert_segment_removed(paths: &TagIndexPaths, id: u64) {
        assert!(!paths.bloom_path(id).exists());
        for storage in [StorageTier::Hot, StorageTier::Cold] {
            assert!(!paths.docs_path(id, storage).exists());
            assert!(!paths.terms_path(id, storage).exists());
            assert!(!paths.post_path(id, storage).exists());
        }
    }

    #[test]
    fn compaction_merges_deltas_and_preserves_queries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;

        let base_one = vec![
            doc(1, 1, 0, 0, 1, vec![(1, 10)]),
            doc(2, 2, 0, 0, 2, vec![(1, 10), (2, 20)]),
            doc(3, 3, 1, 0, 3, vec![(2, 20)]),
        ];
        let base_two = vec![
            doc(10, 8, 0, 0, 10, vec![(1, 10)]),
            doc(11, 9, 0, 1, 11, vec![(3, 30)]),
            doc(12, 10, 0, 0, 12, vec![(1, 10), (2, 20)]),
        ];
        let delta_one = vec![
            doc(2, 2, 0, 0, 2, vec![(1, 10), (2, 20)]),
            doc(4, 4, 0, 0, 4, vec![(1, 10)]),
            doc(5, 4, 1, 0, 5, vec![(2, 20), (3, 30)]),
        ];
        let delta_two = vec![
            doc(11, 9, 0, 1, 11, vec![(3, 30)]),
            doc(13, 11, 0, 0, 13, vec![(1, 10)]),
            doc(14, 11, 1, 0, 14, vec![(3, 30)]),
        ];
        for (tier, docs) in [
            (SegmentTier::Base, base_one),
            (SegmentTier::Base, base_two),
            (SegmentTier::Delta, delta_one),
            (SegmentTier::Delta, delta_two),
        ] {
            let id = manifest.allocate_segment_id()?;
            let meta = write_segment(&paths, id, tier, StorageTier::Hot, docs)?;
            manifest.segments.push(meta);
        }
        manifest.watermark_object_key = 14;
        manifest.stable_height = 11;
        manifest.save(&paths)?;

        let before_index = TagIndex::open(paths.clone())?;
        let first_page_query = TagQuery {
            ..base_query(Vec::new(), TagSortOrder::HeightDesc)
        };
        let mut first_page_query = first_page_query;
        first_page_query.limit = 2;
        let first_page = before_index.query(&first_page_query)?;
        let cursor = cursor_from(first_page.last().expect("first page"));
        let mut cursor_query = base_query(Vec::new(), TagSortOrder::HeightDesc);
        cursor_query.cursor = Some(cursor);
        cursor_query.limit = 4;

        let queries = vec![
            base_query(Vec::new(), TagSortOrder::HeightDesc),
            base_query(
                vec![TagFilterGroup {
                    pairs: vec![(1, 10)],
                }],
                TagSortOrder::HeightAsc,
            ),
            TagQuery {
                groups: vec![
                    TagFilterGroup {
                        pairs: vec![(1, 10)],
                    },
                    TagFilterGroup {
                        pairs: vec![(2, 20)],
                    },
                ],
                block_min: Some(2),
                block_max: Some(11),
                sort: TagSortOrder::HeightDesc,
                cursor: None,
                limit: 3,
            },
            cursor_query,
            base_query(
                vec![TagFilterGroup {
                    pairs: vec![(3, 30)],
                }],
                TagSortOrder::HeightDesc,
            ),
        ];
        let expected: Vec<Vec<crate::tag_index::TagMatch>> = queries
            .iter()
            .map(|query| before_index.query(query))
            .collect::<Result<_>>()?;
        drop(before_index);

        let report = compact_segments(&paths, &mut manifest, 3, 1)?;
        assert_eq!(report.input_segments, 4);
        assert_eq!(report.merged_docs, 10);
        assert_eq!(report.duplicate_docs, 2);
        assert_eq!(report.written_segments, 4);
        assert_eq!(report.demoted_segments, 3);
        assert_eq!(report.promoted_segments, 0);

        assert!(
            manifest
                .segments
                .iter()
                .all(|s| s.tier == SegmentTier::Base)
        );
        let mut heights: Vec<(i64, i64)> = manifest
            .segments
            .iter()
            .map(|segment| (segment.min_block_height, segment.max_block_height))
            .collect();
        heights.sort_unstable();
        for pair in heights.windows(2) {
            assert!(
                pair[0].1 <= pair[1].1,
                "base segments are not height-ordered"
            );
        }
        let hot_count = manifest
            .segments
            .iter()
            .filter(|segment| segment.storage == StorageTier::Hot)
            .count();
        assert_eq!(hot_count, 1);
        let newest = manifest
            .segments
            .iter()
            .max_by_key(|segment| segment.max_block_height)
            .expect("segments");
        assert_eq!(newest.storage, StorageTier::Hot);

        for id in 0..4u64 {
            assert_segment_removed(&paths, id);
        }
        assert_storage_layout(&paths, &manifest)?;

        let reloaded = TagIndexManifest::load_or_init(&paths)?;
        assert_eq!(reloaded, manifest);
        let after_index = TagIndex::open(paths.clone())?;
        for (query, expected) in queries.iter().zip(expected) {
            assert_eq!(after_index.query(query)?, expected);
        }
        Ok(())
    }

    #[test]
    fn compaction_deduplicates_object_keys_and_placements() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        let segments = [
            (
                SegmentTier::Base,
                vec![
                    doc(1, 5, 0, 0, 1, vec![(1, 10)]),
                    doc(3, 6, 0, 0, 3, vec![(2, 20)]),
                ],
            ),
            (
                SegmentTier::Delta,
                vec![
                    doc(2, 5, 0, 0, 1, vec![(1, 10)]),
                    doc(3, 7, 0, 0, 4, vec![(2, 20)]),
                ],
            ),
        ];
        for (tier, docs) in segments {
            let id = manifest.allocate_segment_id()?;
            manifest
                .segments
                .push(write_segment(&paths, id, tier, StorageTier::Hot, docs)?);
        }
        manifest.save(&paths)?;

        let report = compact_segments(&paths, &mut manifest, 10, 4)?;
        assert_eq!(report.duplicate_docs, 2);
        let mut object_keys = HashSet::new();
        let mut placements = std::collections::BTreeSet::new();
        let mut total = 0usize;
        for segment in &manifest.segments {
            let reader = SegmentReader::open(&paths, segment)?;
            for doc in reader.read_all_docs_with_tags()? {
                total += 1;
                assert!(object_keys.insert(doc.object_key), "duplicate object_key");
                assert!(placements.insert(doc.placement()), "duplicate placement");
            }
        }
        assert_eq!(total, 2);
        Ok(())
    }

    #[test]
    fn demotes_hot_segments_and_preserves_queries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd"));
        let mut manifest = TagIndexManifest::load_or_init(&paths)?;
        let segments = [
            vec![
                doc(1, 1, 0, 0, 1, vec![(1, 10)]),
                doc(2, 2, 0, 0, 2, vec![(2, 20)]),
            ],
            vec![
                doc(3, 5, 0, 0, 3, vec![(1, 10), (2, 20)]),
                doc(4, 6, 0, 0, 4, vec![(2, 20)]),
            ],
            vec![
                doc(5, 9, 0, 0, 5, vec![(1, 10)]),
                doc(6, 10, 0, 0, 6, vec![(1, 10), (2, 20)]),
            ],
        ];
        for docs in segments {
            let id = manifest.allocate_segment_id()?;
            manifest.segments.push(write_segment(
                &paths,
                id,
                SegmentTier::Base,
                StorageTier::Hot,
                docs,
            )?);
        }
        manifest.save(&paths)?;

        let queries = vec![
            base_query(Vec::new(), TagSortOrder::HeightDesc),
            base_query(
                vec![TagFilterGroup {
                    pairs: vec![(1, 10)],
                }],
                TagSortOrder::HeightAsc,
            ),
            base_query(
                vec![TagFilterGroup {
                    pairs: vec![(2, 20)],
                }],
                TagSortOrder::HeightDesc,
            ),
        ];
        let before_index = TagIndex::open(paths.clone())?;
        let expected: Vec<Vec<crate::tag_index::TagMatch>> = queries
            .iter()
            .map(|query| before_index.query(query))
            .collect::<Result<_>>()?;
        drop(before_index);

        let report = compact_segments(&paths, &mut manifest, 10, 1)?;
        assert_eq!(report.input_segments, 0);
        assert_eq!(report.written_segments, 0);
        assert_eq!(report.demoted_segments, 2);
        assert_eq!(report.removed_files, 6);
        let hot: Vec<u64> = manifest
            .segments
            .iter()
            .filter(|segment| segment.storage == StorageTier::Hot)
            .map(|segment| segment.id)
            .collect();
        assert_eq!(hot, vec![2]);
        let newest = manifest
            .segments
            .iter()
            .max_by_key(|segment| segment.max_block_height)
            .expect("segments");
        assert_eq!(newest.id, 2);
        assert_eq!(newest.storage, StorageTier::Hot);
        assert_storage_layout(&paths, &manifest)?;
        assert_eq!(TagIndexManifest::load_or_init(&paths)?, manifest);

        let after_index = TagIndex::open(paths.clone())?;
        for (query, expected) in queries.iter().zip(&expected) {
            assert_eq!(&after_index.query(query)?, expected);
        }
        drop(after_index);

        let promoted = compact_segments(&paths, &mut manifest, 10, 2)?;
        assert_eq!(promoted.demoted_segments, 0);
        assert_eq!(promoted.promoted_segments, 1);
        assert_storage_layout(&paths, &manifest)?;
        let hot: Vec<u64> = manifest
            .segments
            .iter()
            .filter(|segment| segment.storage == StorageTier::Hot)
            .map(|segment| segment.id)
            .collect();
        assert_eq!(hot.len(), 2);
        let after_promotion = TagIndex::open(paths.clone())?;
        for (query, expected) in queries.iter().zip(&expected) {
            assert_eq!(&after_promotion.query(query)?, expected);
        }
        Ok(())
    }
}
