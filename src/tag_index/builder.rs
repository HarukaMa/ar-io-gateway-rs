use anyhow::{Context, Result, ensure};
use tokio_postgres::Client;

use super::{
    SegmentDoc, SegmentTier, StorageTier, TagIndexManifest, TagIndexPaths,
    compact::compact_segments, compact::enforce_hot_budget, write_segment,
};

const DEFAULT_BATCH_SIZE: usize = 16_384;
const BATCH_SIZE_MIN: usize = 256;
const BATCH_SIZE_MAX: usize = 262_144;
const DEFAULT_SEGMENT_MAX_DOCS: usize = 2_000_000;
const SEGMENT_MAX_DOCS_MIN: usize = 100;
const SEGMENT_MAX_DOCS_MAX: usize = 50_000_000;
const DEFAULT_HOT_SEGMENTS: usize = 4;
const HOT_SEGMENTS_MAX: usize = 1_000;
const DEFAULT_DELTA_COMPACT_THRESHOLD: usize = 8;
const DELTA_COMPACT_THRESHOLD_MIN: usize = 2;
const DELTA_COMPACT_THRESHOLD_MAX: usize = 256;

const STABLE_HEIGHT_SQL: &str = "
    SELECT coalesce((SELECT CASE WHEN s.imported_through IS NULL THEN 0
            ELSE LEAST(s.checkpoint_height, s.imported_through) END
        FROM public.block_index_state s WHERE s.singleton), 0)";

const HIGH_OBJECT_KEY_SQL: &str = "
    SELECT coalesce(max(p.object_key), 0)
    FROM public.canonical_placements p
    JOIN public.objects o ON o.key = p.object_key
    JOIN public.canonical_blocks c ON c.height = p.block_height
    JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
    WHERE p.block_height <= $1 AND o.metadata_complete AND b.timestamp IS NOT NULL";

const BATCH_SQL: &str = "
    SELECT p.object_key, p.block_height, p.position, p.kind, p.id, t.refs
    FROM public.canonical_placements p
    JOIN public.objects o ON o.key = p.object_key
    JOIN public.canonical_blocks c ON c.height = p.block_height
    JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
    LEFT JOIN public.object_tags t ON t.object_key = p.object_key
    WHERE p.object_key > $1 AND p.object_key <= $2
      AND p.block_height <= $3
      AND o.metadata_complete
      AND b.timestamp IS NOT NULL
    ORDER BY p.object_key
    LIMIT $4";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagIndexBuildConfig {
    pub paths: TagIndexPaths,
    pub batch_size: usize,
    pub segment_max_docs: usize,
    pub hot_segments: usize,
    pub delta_compact_threshold: usize,
}

impl TagIndexBuildConfig {
    pub fn from_env() -> Result<Self> {
        let ssd_dir = std::env::var("AR_IO_TAG_INDEX_SSD_DIR").ok();
        let hdd_dir = std::env::var("AR_IO_TAG_INDEX_HDD_DIR").ok();
        let batch_size = std::env::var("AR_IO_TAG_INDEX_BATCH_SIZE").ok();
        let segment_max_docs = std::env::var("AR_IO_TAG_INDEX_SEGMENT_MAX_DOCS").ok();
        let hot_segments = std::env::var("AR_IO_TAG_INDEX_HOT_SEGMENTS").ok();
        let delta_compact_threshold = std::env::var("AR_IO_TAG_INDEX_DELTA_COMPACT_THRESHOLD").ok();
        Self::parse(
            ssd_dir.as_deref(),
            hdd_dir.as_deref(),
            batch_size.as_deref(),
            segment_max_docs.as_deref(),
            hot_segments.as_deref(),
            delta_compact_threshold.as_deref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        ssd_dir: Option<&str>,
        hdd_dir: Option<&str>,
        batch_size: Option<&str>,
        segment_max_docs: Option<&str>,
        hot_segments: Option<&str>,
        delta_compact_threshold: Option<&str>,
    ) -> Result<Self> {
        let ssd_dir = ssd_dir
            .filter(|value| !value.is_empty())
            .context("AR_IO_TAG_INDEX_SSD_DIR is required")?;
        let hdd_dir = hdd_dir.filter(|value| !value.is_empty()).unwrap_or(ssd_dir);
        Ok(Self {
            paths: TagIndexPaths::new(ssd_dir, hdd_dir),
            batch_size: parse_bounded(
                "AR_IO_TAG_INDEX_BATCH_SIZE",
                batch_size,
                DEFAULT_BATCH_SIZE,
                BATCH_SIZE_MIN,
                BATCH_SIZE_MAX,
            )?,
            segment_max_docs: parse_bounded(
                "AR_IO_TAG_INDEX_SEGMENT_MAX_DOCS",
                segment_max_docs,
                DEFAULT_SEGMENT_MAX_DOCS,
                SEGMENT_MAX_DOCS_MIN,
                SEGMENT_MAX_DOCS_MAX,
            )?,
            hot_segments: parse_bounded(
                "AR_IO_TAG_INDEX_HOT_SEGMENTS",
                hot_segments,
                DEFAULT_HOT_SEGMENTS,
                0,
                HOT_SEGMENTS_MAX,
            )?,
            delta_compact_threshold: parse_bounded(
                "AR_IO_TAG_INDEX_DELTA_COMPACT_THRESHOLD",
                delta_compact_threshold,
                DEFAULT_DELTA_COMPACT_THRESHOLD,
                DELTA_COMPACT_THRESHOLD_MIN,
                DELTA_COMPACT_THRESHOLD_MAX,
            )?,
        })
    }
}

fn parse_bounded(
    name: &str,
    raw: Option<&str>,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> Result<usize> {
    let value = match raw {
        Some(raw) => raw
            .parse::<usize>()
            .with_context(|| format!("invalid {name}"))?,
        None => default,
    };
    ensure!(
        (minimum..=maximum).contains(&value),
        "{name} must be between {minimum} and {maximum}"
    );
    Ok(value)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TagIndexBuildReport {
    pub initial_build: bool,
    pub stable_height: i64,
    pub high_object_key: i64,
    pub watermark_object_key: i64,
    pub scanned_rows: u64,
    pub indexed_docs: u64,
    pub skipped_untagged: u64,
    pub written_segments: usize,
    pub compactions: usize,
    pub compacted_segments: usize,
    pub compaction_written_segments: usize,
    pub demoted_segments: usize,
    pub promoted_segments: usize,
}

pub fn decode_tag_refs(bytes: &[u8]) -> Result<Vec<(i64, i64)>> {
    ensure!(
        bytes.len() % 16 == 0,
        "packed tag refs length {} is not a multiple of 16",
        bytes.len()
    );
    let mut tags = Vec::with_capacity(bytes.len() / 16);
    for pair in bytes.chunks_exact(16) {
        let name_key = i64::from_be_bytes(pair[0..8].try_into().expect("name key slice"));
        let value_key = i64::from_be_bytes(pair[8..16].try_into().expect("value key slice"));
        tags.push((name_key, value_key));
    }
    Ok(tags)
}

pub async fn build_or_catch_up_tag_index(
    client: &Client,
    config: &TagIndexBuildConfig,
) -> Result<TagIndexBuildReport> {
    ensure!(
        config.batch_size > 0,
        "tag index batch size must be positive"
    );
    ensure!(
        config.segment_max_docs > 0,
        "tag index segment max docs must be positive"
    );
    ensure!(
        config.delta_compact_threshold > 0,
        "tag index delta compact threshold must be positive"
    );
    let paths = &config.paths;
    let mut manifest = TagIndexManifest::load_or_init(paths)?;
    let stable_height = query_stable_height(client).await?;
    let high = query_high_object_key(client, stable_height).await?;
    let initial_build = !manifest
        .segments
        .iter()
        .any(|segment| segment.tier == SegmentTier::Base);
    let mut report = TagIndexBuildReport {
        initial_build,
        stable_height,
        high_object_key: high,
        watermark_object_key: manifest.watermark_object_key,
        ..TagIndexBuildReport::default()
    };

    let batch_limit = i64::try_from(config.batch_size).context("tag index batch size overflow")?;
    let mut cursor = manifest.watermark_object_key;
    let mut buffer: Vec<SegmentDoc> = Vec::new();
    if high > cursor {
        loop {
            let rows = client
                .query(BATCH_SQL, &[&cursor, &high, &stable_height, &batch_limit])
                .await?;
            if rows.is_empty() {
                break;
            }
            let full_batch = rows.len() == config.batch_size;
            for row in &rows {
                let object_key: i64 = row.try_get(0)?;
                cursor = object_key;
                report.scanned_rows += 1;
                let refs: Option<Vec<u8>> = row.try_get(5)?;
                let tags = match refs {
                    Some(bytes) => decode_tag_refs(&bytes)?,
                    None => Vec::new(),
                };
                if tags.is_empty() {
                    report.skipped_untagged += 1;
                    continue;
                }
                let block_height: i64 = row.try_get(1)?;
                let position: i32 = row.try_get(2)?;
                let kind: i16 = row.try_get(3)?;
                let raw_id: Vec<u8> = row.try_get(4)?;
                let id: [u8; 32] = raw_id
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid canonical placement id length"))?;
                buffer.push(SegmentDoc {
                    object_key,
                    block_height,
                    position,
                    kind,
                    id,
                    tags,
                });
                report.indexed_docs += 1;
                if buffer.len() >= config.segment_max_docs {
                    flush_segment(
                        paths,
                        &mut manifest,
                        &mut buffer,
                        initial_build,
                        cursor,
                        stable_height,
                    )?;
                    report.written_segments += 1;
                    maintain_index(paths, &mut manifest, config, &mut report)?;
                }
            }
            if !full_batch {
                break;
            }
        }
    }
    if !buffer.is_empty() {
        flush_segment(
            paths,
            &mut manifest,
            &mut buffer,
            initial_build,
            cursor,
            stable_height,
        )?;
        report.written_segments += 1;
    }

    let mut dirty = false;
    let target_watermark = manifest.watermark_object_key.max(high).max(cursor);
    if target_watermark > manifest.watermark_object_key {
        manifest.watermark_object_key = target_watermark;
        dirty = true;
    }
    if manifest.stable_height != stable_height {
        manifest.stable_height = stable_height;
        dirty = true;
    }
    if dirty {
        manifest.save(paths)?;
    }
    maintain_index(paths, &mut manifest, config, &mut report)?;
    report.watermark_object_key = manifest.watermark_object_key;
    Ok(report)
}

impl crate::database::BlockStore {
    pub async fn build_tag_index(
        &self,
        config: &TagIndexBuildConfig,
    ) -> Result<TagIndexBuildReport> {
        build_or_catch_up_tag_index(self.client(), config).await
    }
}

async fn query_stable_height(client: &Client) -> Result<i64> {
    Ok(client.query_one(STABLE_HEIGHT_SQL, &[]).await?.get(0))
}

async fn query_high_object_key(client: &Client, stable_height: i64) -> Result<i64> {
    Ok(client
        .query_one(HIGH_OBJECT_KEY_SQL, &[&stable_height])
        .await?
        .get(0))
}

fn flush_segment(
    paths: &TagIndexPaths,
    manifest: &mut TagIndexManifest,
    buffer: &mut Vec<SegmentDoc>,
    initial_build: bool,
    watermark: i64,
    stable_height: i64,
) -> Result<()> {
    if buffer.is_empty() {
        return Ok(());
    }
    let tier = if initial_build {
        SegmentTier::Base
    } else {
        SegmentTier::Delta
    };
    let id = manifest.allocate_segment_id()?;
    let docs = std::mem::take(buffer);
    let meta = write_segment(paths, id, tier, StorageTier::Hot, docs)?;
    manifest.segments.push(meta);
    manifest.watermark_object_key = manifest.watermark_object_key.max(watermark);
    manifest.stable_height = stable_height;
    manifest.save(paths)?;
    Ok(())
}

fn maintain_index(
    paths: &TagIndexPaths,
    manifest: &mut TagIndexManifest,
    config: &TagIndexBuildConfig,
    report: &mut TagIndexBuildReport,
) -> Result<()> {
    let delta_count = manifest
        .segments
        .iter()
        .filter(|segment| segment.tier == SegmentTier::Delta)
        .count();
    if delta_count >= config.delta_compact_threshold {
        let result = compact_segments(
            paths,
            manifest,
            config.segment_max_docs,
            config.hot_segments,
        )?;
        report.compactions += 1;
        report.compacted_segments += result.input_segments;
        report.compaction_written_segments += result.written_segments;
        report.demoted_segments += result.demoted_segments;
        report.promoted_segments += result.promoted_segments;
    } else {
        let result = enforce_hot_budget(paths, manifest, config.hot_segments)?;
        report.demoted_segments += result.demoted_segments;
        report.promoted_segments += result.promoted_segments;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::database::BlockStore;
    use crate::tag_index::{TagCursor, TagFilterGroup, TagIndex, TagMatch, TagQuery, TagSortOrder};

    #[test]
    fn config_parses_defaults_bounds_and_overrides() -> Result<()> {
        let defaults = TagIndexBuildConfig::parse(Some("ssd-dir"), None, None, None, None, None)?;
        assert_eq!(defaults.paths, TagIndexPaths::new("ssd-dir", "ssd-dir"));
        assert_eq!(defaults.batch_size, 16_384);
        assert_eq!(defaults.segment_max_docs, 2_000_000);
        assert_eq!(defaults.hot_segments, 4);
        assert_eq!(defaults.delta_compact_threshold, 8);

        let low = TagIndexBuildConfig::parse(
            Some("ssd-dir"),
            Some(""),
            Some("256"),
            Some("100"),
            Some("0"),
            Some("2"),
        )?;
        assert_eq!(low.paths, TagIndexPaths::new("ssd-dir", "ssd-dir"));
        assert_eq!(low.batch_size, 256);
        assert_eq!(low.segment_max_docs, 100);
        assert_eq!(low.hot_segments, 0);
        assert_eq!(low.delta_compact_threshold, 2);

        let high = TagIndexBuildConfig::parse(
            Some("ssd-dir"),
            Some("hdd-dir"),
            Some("262144"),
            Some("50000000"),
            Some("1000"),
            Some("256"),
        )?;
        assert_eq!(high.paths, TagIndexPaths::new("ssd-dir", "hdd-dir"));
        assert_eq!(high.batch_size, 262_144);
        assert_eq!(high.segment_max_docs, 50_000_000);
        assert_eq!(high.hot_segments, 1_000);
        assert_eq!(high.delta_compact_threshold, 256);
        Ok(())
    }

    #[test]
    fn config_rejects_missing_or_invalid_values() {
        let cases: [(
            Option<&str>,
            Option<&str>,
            Option<&str>,
            Option<&str>,
            Option<&str>,
            Option<&str>,
            &str,
        ); 13] = [
            (
                None,
                None,
                None,
                None,
                None,
                None,
                "AR_IO_TAG_INDEX_SSD_DIR",
            ),
            (
                Some(""),
                None,
                None,
                None,
                None,
                None,
                "AR_IO_TAG_INDEX_SSD_DIR",
            ),
            (
                Some("ssd"),
                None,
                Some("255"),
                None,
                None,
                None,
                "AR_IO_TAG_INDEX_BATCH_SIZE",
            ),
            (
                Some("ssd"),
                None,
                Some("262145"),
                None,
                None,
                None,
                "AR_IO_TAG_INDEX_BATCH_SIZE",
            ),
            (
                Some("ssd"),
                None,
                Some("abc"),
                None,
                None,
                None,
                "AR_IO_TAG_INDEX_BATCH_SIZE",
            ),
            (
                Some("ssd"),
                None,
                None,
                Some("99"),
                None,
                None,
                "AR_IO_TAG_INDEX_SEGMENT_MAX_DOCS",
            ),
            (
                Some("ssd"),
                None,
                None,
                Some("50000001"),
                None,
                None,
                "AR_IO_TAG_INDEX_SEGMENT_MAX_DOCS",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                Some("-1"),
                None,
                "AR_IO_TAG_INDEX_HOT_SEGMENTS",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                Some("1001"),
                None,
                "AR_IO_TAG_INDEX_HOT_SEGMENTS",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                Some("abc"),
                None,
                "AR_IO_TAG_INDEX_HOT_SEGMENTS",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                None,
                Some("1"),
                "AR_IO_TAG_INDEX_DELTA_COMPACT_THRESHOLD",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                None,
                Some("257"),
                "AR_IO_TAG_INDEX_DELTA_COMPACT_THRESHOLD",
            ),
            (
                Some("ssd"),
                None,
                None,
                None,
                None,
                Some("abc"),
                "AR_IO_TAG_INDEX_DELTA_COMPACT_THRESHOLD",
            ),
        ];
        for (ssd, hdd, batch, segment, hot, delta, needle) in cases {
            let error = TagIndexBuildConfig::parse(ssd, hdd, batch, segment, hot, delta)
                .expect_err("invalid config accepted");
            assert!(
                error.to_string().contains(needle),
                "missing {needle} in {error:#}"
            );
        }
    }

    #[test]
    fn decodes_packed_tag_refs_and_rejects_truncation() -> Result<()> {
        let pairs = [(1i64, 2i64), (3, -4), (i64::MAX, i64::MIN)];
        let mut bytes = Vec::new();
        for (name_key, value_key) in pairs {
            bytes.extend_from_slice(&name_key.to_be_bytes());
            bytes.extend_from_slice(&value_key.to_be_bytes());
        }
        assert_eq!(decode_tag_refs(&bytes)?, pairs);
        assert!(decode_tag_refs(&[])? == Vec::new());

        let truncated = &bytes[..bytes.len() - 1];
        assert!(decode_tag_refs(truncated).is_err());
        assert!(decode_tag_refs(&bytes[..15]).is_err());
        assert!(decode_tag_refs(&[0u8; 17]).is_err());
        Ok(())
    }

    fn encode_refs(pairs: &[(i64, i64)]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(pairs.len() * 16);
        for (name_key, value_key) in pairs {
            bytes.extend_from_slice(&name_key.to_be_bytes());
            bytes.extend_from_slice(&value_key.to_be_bytes());
        }
        bytes
    }

    async fn connect_test_db() -> Result<BlockStore> {
        let url = std::env::var("DATABASE_URL")?;
        let mut store = BlockStore::connect(&url).await?;
        let database: String = store
            .client()
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires dedicated ar_io_rust_test database"
        );
        store.migrate().await?;
        Ok(store)
    }

    async fn insert_block(
        client: &tokio_postgres::Client,
        height: i64,
        nonce: &[u8; 16],
        marker: u8,
    ) -> Result<Vec<u8>> {
        let digest = crate::sha256(&[nonce, &[marker], b"tag-index-block"]);
        let hash = [digest.as_slice(), &digest[..16]].concat();
        client
            .execute(
                "INSERT INTO public.blocks(height,hash,previous_hash,tx_root,weave_size,timestamp)
                 VALUES($1,$2,$2,''::bytea,0,1700000000)",
                &[&height, &hash],
            )
            .await?;
        client
            .execute(
                "INSERT INTO public.canonical_blocks(height,block_hash,metadata_complete)
                 VALUES($1,$2,true)",
                &[&height, &hash],
            )
            .await?;
        Ok(hash)
    }

    async fn insert_dictionary(
        client: &tokio_postgres::Client,
        table: &str,
        bytes: &[u8],
    ) -> Result<i64> {
        let sql = format!("INSERT INTO public.{table}(value) VALUES($1) RETURNING key");
        Ok(client.query_one(&sql, &[&bytes]).await?.get(0))
    }

    async fn insert_object(
        client: &tokio_postgres::Client,
        id: &[u8],
        kind: i16,
        owner: &[u8],
        recipient: &[u8],
    ) -> Result<i64> {
        let key: i64 = client
            .query_one(
                "INSERT INTO public.objects(id,kind,metadata_complete,signature,anchor,owner_address,target,data_size,content_type,signature_type,quantity,reward,indexed_at)
                 VALUES($1,$2,true,$1,''::bytea,$3,$4,123,'text/plain',1,1234567890123,1,1000000)
                 RETURNING key",
                &[&id, &kind, &owner, &recipient],
            )
            .await?
            .get(0);
        Ok(key)
    }

    async fn insert_placement(
        client: &tokio_postgres::Client,
        object_key: i64,
        block_height: i64,
        position: i32,
        kind: i16,
        id: &[u8],
    ) -> Result<()> {
        client
            .execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id)
                 VALUES($1,$2,$3,$4,$5)",
                &[&object_key, &block_height, &position, &kind, &id],
            )
            .await?;
        Ok(())
    }

    async fn insert_object_tags(
        client: &tokio_postgres::Client,
        object_key: i64,
        pairs: &[(i64, i64)],
    ) -> Result<()> {
        client
            .execute(
                "INSERT INTO public.object_tags(object_key,refs) VALUES($1,$2)",
                &[&object_key, &encode_refs(pairs)],
            )
            .await?;
        Ok(())
    }

    async fn set_finalized_height(
        client: &tokio_postgres::Client,
        height: i64,
        checkpoint_hash: &[u8],
    ) -> Result<()> {
        client
            .execute(
                "INSERT INTO public.block_index_state
                    (singleton,start_height,imported_through,checkpoint_height,checkpoint_hash,source)
                 VALUES(true,0,$1,$1,$2,'tag-index-test')
                 ON CONFLICT(singleton) DO UPDATE SET
                    start_height=0,
                    imported_through=EXCLUDED.imported_through,
                    checkpoint_height=EXCLUDED.checkpoint_height,
                    checkpoint_hash=EXCLUDED.checkpoint_hash,
                    source=EXCLUDED.source",
                &[&height, &checkpoint_hash],
            )
            .await?;
        Ok(())
    }

    async fn expected_matches(
        client: &tokio_postgres::Client,
        query: &TagQuery,
    ) -> Result<Vec<TagMatch>> {
        let mut sql = String::from(
            "SELECT p.object_key,p.block_height,p.position,p.kind,p.id
             FROM public.canonical_placements p
             JOIN public.objects o ON o.key=p.object_key
             WHERE o.metadata_complete
               AND (SELECT b.timestamp IS NOT NULL
                    FROM public.canonical_blocks c JOIN public.blocks b
                      ON b.height=c.height AND b.hash=c.block_hash
                    WHERE c.height=p.block_height) IS TRUE",
        );
        if let Some(min) = query.block_min {
            sql.push_str(&format!(" AND p.block_height>={min}"));
        }
        if let Some(max) = query.block_max {
            sql.push_str(&format!(" AND p.block_height<={max}"));
        }
        for group in &query.groups {
            let clauses: Vec<String> = group
                .pairs
                .iter()
                .map(|(name_key, value_key)| {
                    format!("(t.name_key={name_key} AND t.value_key={value_key})")
                })
                .collect();
            if clauses.is_empty() {
                return Ok(Vec::new());
            }
            sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM public.read_object_tags(p.object_key) t WHERE {})",
                clauses.join(" OR ")
            ));
        }
        if let Some(cursor) = query.cursor {
            let comparison = match query.sort {
                TagSortOrder::HeightAsc => ">",
                TagSortOrder::HeightDesc => "<",
            };
            let hex: String = cursor.id.iter().map(|byte| format!("{byte:02x}")).collect();
            sql.push_str(&format!(
                " AND (p.block_height,p.position,p.kind,p.id) {comparison} ({},{},{},decode('{hex}','hex'))",
                cursor.block_height, cursor.position, cursor.kind
            ));
        }
        let direction = match query.sort {
            TagSortOrder::HeightAsc => "ASC",
            TagSortOrder::HeightDesc => "DESC",
        };
        sql.push_str(&format!(
            " ORDER BY p.block_height {direction},p.position {direction},p.kind {direction},p.id {direction} LIMIT {}",
            query.limit.min(i64::MAX as usize)
        ));
        client
            .query(&sql, &[])
            .await?
            .into_iter()
            .map(|row| {
                let id: Vec<u8> = row.try_get(4)?;
                let id: [u8; 32] = id
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid placement id length"))?;
                Ok(TagMatch {
                    object_key: row.try_get(0)?,
                    block_height: row.try_get(1)?,
                    position: row.try_get(2)?,
                    kind: row.try_get(3)?,
                    id,
                })
            })
            .collect()
    }

    #[tokio::test]
    #[ignore = "requires migrated ar_io_rust_test; run serially"]
    async fn builds_catches_up_compacts_and_queries_against_postgres() -> Result<()> {
        let store = connect_test_db().await?;
        let client = store.client();
        client
            .batch_execute("DELETE FROM public.canonical_placements")
            .await?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
            .to_le_bytes();
        let owner = crate::sha256(&[&nonce, b"tag-index-owner"]).to_vec();
        let public_key = [owner.clone(), owner.clone()].concat();
        client
            .execute(
                "INSERT INTO public.owners(address,public_key) VALUES($1,$2)",
                &[&owner, &public_key],
            )
            .await?;
        let recipient = crate::sha256(&[&nonce, b"tag-index-recipient"]).to_vec();

        let suffix = u128::from_le_bytes(nonce).to_string();
        let app_name = format!("app-{suffix}");
        let shape_name = format!("shape-{suffix}");
        let app_name_key = insert_dictionary(client, "tag_names", app_name.as_bytes()).await?;
        let shape_name_key = insert_dictionary(client, "tag_names", shape_name.as_bytes()).await?;
        let red = format!("red-{suffix}");
        let blue = format!("blue-{suffix}");
        let circle = format!("circle-{suffix}");
        let square = format!("square-{suffix}");
        let red_key = insert_dictionary(client, "tag_values", red.as_bytes()).await?;
        let blue_key = insert_dictionary(client, "tag_values", blue.as_bytes()).await?;
        let circle_key = insert_dictionary(client, "tag_values", circle.as_bytes()).await?;
        let square_key = insert_dictionary(client, "tag_values", square.as_bytes()).await?;

        let base_height: i64 = client
            .query_one(
                "SELECT coalesce(max(height),0)+10 FROM public.canonical_blocks",
                &[],
            )
            .await?
            .get(0);
        let mut hashes = Vec::new();
        for marker in 0..5u8 {
            hashes
                .push(insert_block(client, base_height + i64::from(marker), &nonce, marker).await?);
        }
        set_finalized_height(client, base_height + 2, &hashes[2]).await?;

        for index in 0..6u8 {
            let id = crate::sha256(&[&nonce, &[index], b"initial-object"]).to_vec();
            let kind = if index == 2 || index == 3 { 1 } else { 0 };
            let key = insert_object(client, &id, kind, &owner, &recipient).await?;
            let color = if index % 2 == 0 {
                (app_name_key, red_key)
            } else {
                (app_name_key, blue_key)
            };
            let shape = if index % 3 == 0 {
                (shape_name_key, circle_key)
            } else {
                (shape_name_key, square_key)
            };
            let mut tags = vec![color, shape];
            if index == 0 {
                tags.push(color);
            }
            insert_object_tags(client, key, &tags).await?;
            insert_placement(
                client,
                key,
                base_height + i64::from(index % 3),
                i32::from(index / 3),
                kind,
                &id,
            )
            .await?;
        }

        let dir = tempfile::tempdir()?;
        let config = TagIndexBuildConfig {
            paths: TagIndexPaths::new(dir.path().join("ssd"), dir.path().join("hdd")),
            batch_size: 4,
            segment_max_docs: 3,
            hot_segments: 1,
            delta_compact_threshold: 2,
        };
        let initial = store.build_tag_index(&config).await?;
        assert!(initial.initial_build);
        assert_eq!(initial.stable_height, base_height + 2);
        assert_eq!(initial.scanned_rows, 6);
        assert_eq!(initial.indexed_docs, 6);
        assert_eq!(initial.skipped_untagged, 0);
        assert_eq!(initial.written_segments, 2);
        assert_eq!(initial.compactions, 0);
        assert_eq!(initial.watermark_object_key, initial.high_object_key);

        let manifest = TagIndexManifest::load_or_init(&config.paths)?;
        assert_eq!(manifest.segments.len(), 2);
        assert!(
            manifest
                .segments
                .iter()
                .all(|segment| segment.tier == SegmentTier::Base)
        );
        assert_eq!(manifest.watermark_object_key, initial.high_object_key);

        for index in 0..3u8 {
            let id = crate::sha256(&[&nonce, &[index], b"late-object"]).to_vec();
            let key = insert_object(client, &id, 0, &owner, &recipient).await?;
            insert_object_tags(
                client,
                key,
                &[(app_name_key, red_key), (shape_name_key, square_key)],
            )
            .await?;
            insert_placement(client, key, base_height + 3, i32::from(index), 0, &id).await?;
        }
        let untagged_id = crate::sha256(&[&nonce, &[9], b"untagged-object"]).to_vec();
        let untagged_key = insert_object(client, &untagged_id, 0, &owner, &recipient).await?;
        insert_placement(client, untagged_key, base_height + 3, 3, 0, &untagged_id).await?;
        set_finalized_height(client, base_height + 3, &hashes[3]).await?;

        let stage_one = store.build_tag_index(&config).await?;
        assert!(!stage_one.initial_build);
        assert_eq!(stage_one.stable_height, base_height + 3);
        assert_eq!(stage_one.scanned_rows, 4);
        assert_eq!(stage_one.indexed_docs, 3);
        assert_eq!(stage_one.skipped_untagged, 1);
        assert_eq!(stage_one.written_segments, 1);
        assert_eq!(stage_one.compactions, 0);
        assert_eq!(stage_one.watermark_object_key, stage_one.high_object_key);
        let manifest = TagIndexManifest::load_or_init(&config.paths)?;
        assert_eq!(manifest.segments.len(), 3);
        assert_eq!(
            manifest
                .segments
                .iter()
                .filter(|segment| segment.tier == SegmentTier::Delta)
                .count(),
            1
        );
        assert_eq!(manifest.watermark_object_key, stage_one.high_object_key);

        for index in 0..3u8 {
            let id = crate::sha256(&[&nonce, &[index], b"final-object"]).to_vec();
            let key = insert_object(client, &id, 0, &owner, &recipient).await?;
            insert_object_tags(
                client,
                key,
                &[(app_name_key, blue_key), (shape_name_key, circle_key)],
            )
            .await?;
            insert_placement(client, key, base_height + 4, i32::from(index), 0, &id).await?;
        }
        set_finalized_height(client, base_height + 4, &hashes[4]).await?;

        let stage_two = store.build_tag_index(&config).await?;
        assert!(!stage_two.initial_build);
        assert_eq!(stage_two.stable_height, base_height + 4);
        assert_eq!(stage_two.scanned_rows, 3);
        assert_eq!(stage_two.indexed_docs, 3);
        assert_eq!(stage_two.skipped_untagged, 0);
        assert_eq!(stage_two.written_segments, 1);
        assert_eq!(stage_two.compactions, 1);
        assert_eq!(stage_two.compacted_segments, 2);
        assert_eq!(stage_two.compaction_written_segments, 2);
        assert_eq!(stage_two.watermark_object_key, stage_two.high_object_key);

        let manifest = TagIndexManifest::load_or_init(&config.paths)?;
        assert!(
            manifest
                .segments
                .iter()
                .all(|segment| segment.tier == SegmentTier::Base)
        );
        assert_eq!(manifest.segments.len(), 4);
        assert_eq!(
            manifest
                .segments
                .iter()
                .filter(|segment| segment.storage == StorageTier::Hot)
                .count(),
            1
        );
        let newest = manifest
            .segments
            .iter()
            .max_by_key(|segment| segment.max_block_height)
            .expect("segments");
        assert_eq!(newest.storage, StorageTier::Hot);
        assert_eq!(manifest.watermark_object_key, stage_two.high_object_key);

        let present_ids: HashSet<u64> = manifest.segments.iter().map(|s| s.id).collect();
        for id in 0..6u64 {
            if present_ids.contains(&id) {
                continue;
            }
            assert!(!config.paths.bloom_path(id).exists(), "stale bloom {id}");
            for storage in [StorageTier::Hot, StorageTier::Cold] {
                assert!(!config.paths.docs_path(id, storage).exists());
                assert!(!config.paths.terms_path(id, storage).exists());
                assert!(!config.paths.post_path(id, storage).exists());
            }
        }
        for segment in &manifest.segments {
            assert!(config.paths.bloom_path(segment.id).exists());
            for (path_hot, path_cold) in [
                (
                    config.paths.docs_path(segment.id, StorageTier::Hot),
                    config.paths.docs_path(segment.id, StorageTier::Cold),
                ),
                (
                    config.paths.terms_path(segment.id, StorageTier::Hot),
                    config.paths.terms_path(segment.id, StorageTier::Cold),
                ),
                (
                    config.paths.post_path(segment.id, StorageTier::Hot),
                    config.paths.post_path(segment.id, StorageTier::Cold),
                ),
            ] {
                match segment.storage {
                    StorageTier::Hot => {
                        assert!(path_hot.exists());
                        assert!(!path_cold.exists());
                    }
                    StorageTier::Cold => {
                        assert!(path_cold.exists());
                        assert!(!path_hot.exists());
                    }
                }
            }
        }

        let index = TagIndex::open(config.paths.clone())?;
        let queries = vec![
            TagQuery {
                groups: vec![TagFilterGroup {
                    pairs: vec![(app_name_key, red_key), (app_name_key, blue_key)],
                }],
                block_min: None,
                block_max: None,
                sort: TagSortOrder::HeightDesc,
                cursor: None,
                limit: 100,
            },
            TagQuery {
                groups: vec![
                    TagFilterGroup {
                        pairs: vec![(app_name_key, red_key)],
                    },
                    TagFilterGroup {
                        pairs: vec![(shape_name_key, circle_key), (shape_name_key, square_key)],
                    },
                ],
                block_min: Some(base_height),
                block_max: Some(base_height + 4),
                sort: TagSortOrder::HeightAsc,
                cursor: None,
                limit: 100,
            },
            TagQuery {
                groups: vec![TagFilterGroup {
                    pairs: vec![(shape_name_key, square_key)],
                }],
                block_min: Some(base_height + 1),
                block_max: Some(base_height + 4),
                sort: TagSortOrder::HeightDesc,
                cursor: None,
                limit: 4,
            },
        ];
        for query in &queries {
            let expected = expected_matches(client, query).await?;
            assert!(!expected.is_empty());
            assert_eq!(index.query(query)?, expected);
        }

        let first_query = TagQuery {
            groups: vec![TagFilterGroup {
                pairs: vec![(app_name_key, red_key), (app_name_key, blue_key)],
            }],
            block_min: Some(base_height + 1),
            block_max: Some(base_height + 4),
            sort: TagSortOrder::HeightDesc,
            cursor: None,
            limit: 3,
        };
        let first_page = index.query(&first_query)?;
        assert_eq!(first_page, expected_matches(client, &first_query).await?);
        let cursor = first_page.last().expect("first page");
        let cursor_query = TagQuery {
            groups: first_query.groups.clone(),
            block_min: first_query.block_min,
            block_max: first_query.block_max,
            sort: TagSortOrder::HeightDesc,
            cursor: Some(TagCursor {
                block_height: cursor.block_height,
                position: cursor.position,
                kind: cursor.kind,
                id: cursor.id,
            }),
            limit: 4,
        };
        assert_eq!(
            index.query(&cursor_query)?,
            expected_matches(client, &cursor_query).await?
        );
        Ok(())
    }
}
