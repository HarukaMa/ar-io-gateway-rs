pub(crate) mod graphql;
mod packed_tags;
mod tag_cache;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{sync::OnceCell, task::JoinHandle, time::timeout};
use tokio_postgres::{
    Client, Config, IsolationLevel, NoTls, Row, Statement, Transaction, config::Host, types::ToSql,
};

pub(crate) use tag_cache::TagCacheStats;
use tag_cache::{Dictionary, TagDictionaryCache};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MIGRATIONS: &[(&str, &str)] = &[
    (
        "001_block_index",
        include_str!("../migrations/001_block_index.sql"),
    ),
    (
        "002_metadata",
        include_str!("../migrations/002_metadata.sql"),
    ),
    ("003_bundles", include_str!("../migrations/003_bundles.sql")),
    (
        "004_content_cache",
        include_str!("../migrations/004_content_cache.sql"),
    ),
    (
        "005_cache_cleanup",
        include_str!("../migrations/005_cache_cleanup.sql"),
    ),
    (
        "006_chain_reorg",
        include_str!("../migrations/006_chain_reorg.sql"),
    ),
    (
        "007_pending_transactions",
        include_str!("../migrations/007_pending_transactions.sql"),
    ),
    (
        "008_json_bundles",
        include_str!("../migrations/008_json_bundles.sql"),
    ),
    (
        "009_status_totals",
        include_str!("../migrations/009_status_totals.sql"),
    ),
    (
        "010_bundle_totals",
        include_str!("../migrations/010_bundle_totals.sql"),
    ),
    (
        "011_bundle_scan_cursor",
        include_str!("../migrations/011_bundle_scan_cursor.sql"),
    ),
    (
        "012_tag_digest_expressions",
        include_str!("../migrations/012_tag_digest_expressions.sql"),
    ),
    (
        "013_bundle_tag_casing",
        include_str!("../migrations/013_bundle_tag_casing.sql"),
    ),
    (
        "014_bundle_classification_jit",
        include_str!("../migrations/014_bundle_classification_jit.sql"),
    ),
    (
        "015_bundle_scan_directions",
        include_str!("../migrations/015_bundle_scan_directions.sql"),
    ),
    (
        "016_chunk_cache",
        include_str!("../migrations/016_chunk_cache.sql"),
    ),
    (
        "017_bundle_flag_candidates",
        include_str!("../migrations/017_bundle_flag_candidates.sql"),
    ),
    (
        "018_content_blocklist",
        include_str!("../migrations/018_content_blocklist.sql"),
    ),
    (
        "019_object_id_prefix",
        include_str!("../migrations/019_object_id_prefix.sql"),
    ),
    (
        "020_bundle_flags_object_local",
        include_str!("../migrations/020_bundle_flags_object_local.sql"),
    ),
    (
        "021_tag_value_prefix",
        include_str!("../migrations/021_tag_value_prefix.sql"),
    ),
    (
        "022_graphql_filters",
        include_str!("../migrations/022_graphql_filters.sql"),
    ),
    (
        "023_packed_tags",
        include_str!("../migrations/023_packed_tags.sql"),
    ),
    (
        "024_graphql_index_state",
        include_str!("../migrations/024_graphql_index_state.sql"),
    ),
    (
        "025_tag_ref_validation",
        include_str!("../migrations/025_tag_ref_validation.sql"),
    ),
    (
        "026_inline_tag_ref_decode",
        include_str!("../migrations/026_inline_tag_ref_decode.sql"),
    ),
    (
        "027_set_based_object_id_check",
        include_str!("../migrations/027_set_based_object_id_check.sql"),
    ),
    (
        "028_append_only_objects",
        include_str!("../migrations/028_append_only_objects.sql"),
    ),
    (
        "029_graphql_prepare_cursor",
        include_str!("../migrations/029_graphql_prepare_cursor.sql"),
    ),
    (
        "030_owners_public_key_index",
        include_str!("../migrations/030_owners_public_key_index.sql"),
    ),
];
const METADATA_BATCH_SIZE: usize = 256;
pub(crate) const MAX_BUNDLE_BATCH_SIZE: usize = 4096;
const GRAPHQL_PREPARE_BATCH_SIZE_DEFAULT: i64 = 16_384;
const GRAPHQL_PREPARE_BATCH_SIZE_MAX: i64 = 262_144;
const GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_DEFAULT: i64 = 2_048;
const GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MIN: i64 = 64;
const GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MAX: i64 = 65_536;
const GRAPHQL_PREPARE_PARALLEL_WORKERS_DEFAULT: i64 = 2;
const GRAPHQL_PREPARE_PARALLEL_WORKERS_MAX: i64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GraphqlPrepareSettings {
    batch_size: i64,
    maintenance_work_mem_mb: i64,
    parallel_workers: i64,
}

impl GraphqlPrepareSettings {
    fn parse(
        batch_size: Option<&str>,
        maintenance_work_mem_mb: Option<&str>,
        parallel_workers: Option<&str>,
    ) -> Result<Self> {
        let settings = Self {
            batch_size: batch_size
                .map(|value| value.parse::<i64>())
                .transpose()
                .context("invalid AR_IO_GRAPHQL_PREPARE_BATCH_SIZE")?
                .unwrap_or(GRAPHQL_PREPARE_BATCH_SIZE_DEFAULT),
            maintenance_work_mem_mb: maintenance_work_mem_mb
                .map(|value| value.parse::<i64>())
                .transpose()
                .context("invalid AR_IO_GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB")?
                .unwrap_or(GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_DEFAULT),
            parallel_workers: parallel_workers
                .map(|value| value.parse::<i64>())
                .transpose()
                .context("invalid AR_IO_GRAPHQL_PREPARE_PARALLEL_WORKERS")?
                .unwrap_or(GRAPHQL_PREPARE_PARALLEL_WORKERS_DEFAULT),
        };
        ensure!(
            (1..=GRAPHQL_PREPARE_BATCH_SIZE_MAX).contains(&settings.batch_size),
            "AR_IO_GRAPHQL_PREPARE_BATCH_SIZE must be between 1 and {GRAPHQL_PREPARE_BATCH_SIZE_MAX}"
        );
        ensure!(
            (GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MIN
                ..=GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MAX)
                .contains(&settings.maintenance_work_mem_mb),
            "AR_IO_GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB must be between \
             {GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MIN} and \
             {GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB_MAX}"
        );
        ensure!(
            (0..=GRAPHQL_PREPARE_PARALLEL_WORKERS_MAX).contains(&settings.parallel_workers),
            "AR_IO_GRAPHQL_PREPARE_PARALLEL_WORKERS must be between 0 and \
             {GRAPHQL_PREPARE_PARALLEL_WORKERS_MAX}"
        );
        Ok(settings)
    }

    fn from_env() -> Result<Self> {
        let batch_size = std::env::var("AR_IO_GRAPHQL_PREPARE_BATCH_SIZE").ok();
        let maintenance_work_mem_mb =
            std::env::var("AR_IO_GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB").ok();
        let parallel_workers = std::env::var("AR_IO_GRAPHQL_PREPARE_PARALLEL_WORKERS").ok();
        Self::parse(
            batch_size.as_deref(),
            maintenance_work_mem_mb.as_deref(),
            parallel_workers.as_deref(),
        )
    }
}
const ROW_BATCH_SIZE: usize = 1_000;

const TAG_LOCK_LIMIT: usize = 2048;
const LOCK_BUNDLE_ROOTS: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended(encode(id, 'hex'), 1))
    FROM (SELECT id FROM unnest($1::bytea[]) AS roots(id) ORDER BY id) ordered";
const LOCK_OBJECT_IDS: &str =
    "SELECT pg_advisory_xact_lock((prefix >> 32)::integer,prefix::bit(32)::integer)
    FROM (
        SELECT DISTINCT public.object_id_prefix(incoming.id) AS prefix
        FROM unnest($1::bytea[]) AS incoming(id)
        WHERE NOT EXISTS (
            SELECT 1 FROM public.objects o
            WHERE public.object_id_prefix(o.id)=public.object_id_prefix(incoming.id)
              AND o.id=incoming.id AND o.metadata_complete
        ) ORDER BY prefix
    ) pending";

static BUNDLE_OVERLAP: LazyLock<String> = LazyLock::new(|| {
    // item_path_unique + item_path_bounds guarantee (root_key, parent_path, item_offset) is unique.
    // Strict < / > with matching container_children ordering (including parent_path NULLS FIRST/LAST
    // for the IS NULL partition, since Postgres does not treat IS NULL as constant for ORDER BY)
    // lets both probes use a single-row Index Scan / Index Only Scan with zero sorting.
    let neighbors = |parent: &str, partition: &str, desc_order: &str, asc_order: &str| {
        format!(
            "SELECT n.key FROM inserted n WHERE {partition} AND (
            n.item_offset < (SELECT s.item_offset + s.item_size FROM public.item_locations s
                WHERE s.root_key=n.root_key AND {parent} AND s.item_offset < n.item_offset
                ORDER BY {desc_order} LIMIT 1)
            OR n.item_offset+n.item_size > (SELECT s.item_offset FROM public.item_locations s
                WHERE s.root_key=n.root_key AND {parent} AND s.item_offset > n.item_offset
                ORDER BY {asc_order} LIMIT 1))"
        )
    };
    // Both probes include this transaction's other inserts. Old adjacent pairs did not change.
    format!(
        "WITH inserted AS MATERIALIZED (
            SELECT key,root_key,parent_path,item_offset,item_size FROM public.item_locations
            WHERE root_key=$1 AND key=ANY($2::bigint[]))
        {} UNION ALL {} LIMIT 1",
        neighbors(
            "s.parent_path IS NULL",
            "n.parent_path IS NULL",
            "s.parent_path DESC NULLS FIRST,s.item_offset DESC",
            "s.parent_path ASC NULLS LAST,s.item_offset ASC",
        ),
        neighbors(
            "s.parent_path=n.parent_path",
            "n.parent_path IS NOT NULL",
            "s.item_offset DESC",
            "s.item_offset ASC",
        )
    )
});

#[cfg(test)]
const BUNDLE_TAGS: &str = "
    WITH bundle_tags AS MATERIALIZED (
        SELECT fn.key AS format_name, fv.key AS format_value,
               vn.key AS version_name, vv.key AS version_value, formats.json
        FROM (VALUES ('binary', '2.0.0', false), ('json', '1.0.0', true))
            AS formats(format, version, json)
        JOIN public.tag_names fn ON translate(encode(fn.value,'escape'),
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='bundle-format'
        JOIN public.tag_values fv ON public.object_id_prefix(sha256(fv.value))=
            public.object_id_prefix(sha256(convert_to(formats.format, 'UTF8')))
            AND fv.value=convert_to(formats.format, 'UTF8')
        JOIN public.tag_names vn ON translate(encode(vn.value,'escape'),
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='bundle-version'
        JOIN public.tag_values vv ON public.object_id_prefix(sha256(vv.value))=
            public.object_id_prefix(sha256(convert_to(formats.version, 'UTF8')))
            AND vv.value=convert_to(formats.version, 'UTF8')
    )";

#[cfg(test)]
const BUNDLE_CANDIDATES: &str = "
    , matched_bundles AS MATERIALIZED (
        SELECT p.object_key, criteria.json FROM public.object_tags p
        CROSS JOIN LATERAL public.decode_tag_refs(p.refs) f CROSS JOIN bundle_tags criteria
        WHERE f.name_key=criteria.format_name AND f.value_key=criteria.format_value
        INTERSECT
        SELECT p.object_key, criteria.json FROM public.object_tags p
        CROSS JOIN LATERAL public.decode_tag_refs(p.refs) v CROSS JOIN bundle_tags criteria
        WHERE v.name_key=criteria.version_name AND v.value_key=criteria.version_value
    ), bundle_candidates AS MATERIALIZED (
        SELECT object_key, bool_or(json) AS json FROM matched_bundles
        GROUP BY object_key HAVING count(*)=1
    )";

const CANONICAL_BUNDLES: &str = "
    SELECT o.id, p.block_height, o.data_size::text, coalesce(progress.complete, false), candidates.json, o.key,
           p.position, progress.complete
    FROM bundle_candidates candidates
    JOIN public.objects o ON o.key=candidates.object_key
    JOIN public.canonical_placements p ON p.object_key=o.key
    LEFT JOIN public.bundle_progress progress ON progress.root_key=o.key
    WHERE o.kind=0 AND o.metadata_complete AND EXISTS (
        SELECT 1 FROM public.block_index_state s
        JOIN public.canonical_blocks c
          ON c.height > s.start_height AND c.height <= s.imported_through
        JOIN public.block_transactions bt ON bt.block_hash=c.block_hash
        JOIN public.blocks b ON b.hash=c.block_hash AND b.height=c.height
        WHERE s.singleton AND c.height=p.block_height AND bt.position=p.position
          AND bt.object_key=o.key AND b.timestamp IS NOT NULL)";

const BUNDLE_FORMAT_FLAGS: &str = "
    SELECT object_key,
        bool_or(name='bundle-format' AND value='binary'::bytea)
            AND bool_or(name='bundle-version' AND value='2.0.0'::bytea) AS is_binary,
        bool_or(name='bundle-format' AND value='json'::bytea)
            AND bool_or(name='bundle-version' AND value='1.0.0'::bytea) AS is_json
    FROM requested_tags GROUP BY object_key";

fn bundle_flag(tags: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let (mut binary_format, mut binary_version) = (false, false);
    let (mut json_format, mut json_version) = (false, false);
    for (name, value) in tags {
        if name.eq_ignore_ascii_case(b"bundle-format") {
            binary_format |= value == b"binary";
            json_format |= value == b"json";
        } else if name.eq_ignore_ascii_case(b"bundle-version") {
            binary_version |= value == b"2.0.0";
            json_version |= value == b"1.0.0";
        }
    }
    (binary_format && binary_version) != (json_format && json_version)
}

fn bundle_lookup_sql() -> String {
    format!(
        "WITH requested_tags AS MATERIALIZED (
            SELECT requested.key AS object_key,
                translate(encode(n.value,'escape'),
                    'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz') AS name,
                v.value
            FROM public.objects requested
            JOIN LATERAL public.read_object_tags(requested.key) t ON true
            JOIN public.tag_names n ON n.key=t.name_key
            JOIN public.tag_values v ON v.key=t.value_key
            WHERE public.object_id_prefix(requested.id)=public.object_id_prefix($1) AND requested.id=$1
        ), formats AS (
            {BUNDLE_FORMAT_FLAGS}
        ), bundle_candidates AS (
            SELECT object_key,is_json AS json FROM formats WHERE is_binary<>is_json
        ) {CANONICAL_BUNDLES} AND o.id=$1"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub hash: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBlock {
    pub height: u64,
    pub hash: Vec<u8>,
    pub previous_hash: Option<Vec<u8>>,
    pub tx_root: Vec<u8>,
    pub weave_size: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportState {
    pub start_height: u64,
    pub imported_through: Option<u64>,
    pub checkpoint: Checkpoint,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ObjectMetadata {
    pub(crate) id: Vec<u8>,
    pub(crate) kind: i16,
    pub(crate) signature: Vec<u8>,
    pub(crate) anchor: Vec<u8>,
    pub(crate) owner_address: Vec<u8>,
    pub(crate) owner_public_key: Vec<u8>,
    pub(crate) target: Vec<u8>,
    pub(crate) data_size: u128,
    pub(crate) content_type: Option<String>,
    pub(crate) content_encoding: Option<String>,
    pub(crate) signature_type: i16,
    pub(crate) format: Option<i16>,
    pub(crate) quantity: Option<String>,
    pub(crate) reward: Option<String>,
    pub(crate) denomination: Option<u32>,
    pub(crate) data_root: Option<Vec<u8>>,
    pub(crate) tags: Vec<(Vec<u8>, Vec<u8>)>,
}

impl ObjectMetadata {
    pub(crate) fn heap_bytes(&self) -> usize {
        let mut bytes = 0usize;
        for value in [
            &self.id,
            &self.signature,
            &self.anchor,
            &self.owner_address,
            &self.owner_public_key,
            &self.target,
        ] {
            bytes = bytes.saturating_add(value.capacity());
        }
        for value in [
            &self.content_type,
            &self.content_encoding,
            &self.quantity,
            &self.reward,
        ]
        .into_iter()
        .flatten()
        {
            bytes = bytes.saturating_add(value.capacity());
        }
        bytes = bytes.saturating_add(self.data_root.as_ref().map_or(0, Vec::capacity));
        bytes =
            bytes.saturating_add(self.tags.capacity() * std::mem::size_of::<(Vec<u8>, Vec<u8>)>());
        for (name, value) in &self.tags {
            bytes = bytes
                .saturating_add(name.capacity())
                .saturating_add(value.capacity());
        }
        bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BundleLocation {
    pub(crate) id: Vec<u8>,
    pub(crate) parent_id: Vec<u8>,
    pub(crate) path: Vec<u128>,
    pub(crate) item_offset: u128,
    pub(crate) item_size: u128,
    pub(crate) data_offset: u128,
    pub(crate) json: bool,
}

#[derive(Debug)]
pub(crate) struct IndexedBundle {
    pub(crate) root_id: Vec<u8>,
    pub(crate) data_size: u128,
    pub(crate) content_type: Option<String>,
    pub(crate) locations: Vec<BundleLocation>,
}

pub(super) struct TransactionWeave {
    pub(super) start: u64,
    pub(super) size: u64,
    pub(super) content_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BundleCursor {
    pub(crate) height: i64,
    pub(crate) position: i32,
    pub(crate) kind: i16,
    pub(crate) id: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BundleScan {
    pub(crate) boundary: i64,
    pub(crate) live: Option<BundleCursor>,
    pub(crate) backfill: Option<BundleCursor>,
}

impl BundleScan {
    pub(crate) fn rewind_live(&mut self, stable: i64) {
        if let Some(cursor) = &mut self.live
            && cursor.height > stable
        {
            cursor.height = stable;
            cursor.position = i32::MAX;
            cursor.kind = 1;
            cursor.id.fill(u8::MAX);
        }
    }
}

pub(crate) struct BundlePage {
    pub(crate) roots: Vec<(Vec<u8>, u64, u128)>,
    pub(crate) after: Option<BundleCursor>,
    pub(crate) live_scanned_height: Option<u64>,
}

#[derive(Clone)]
pub(crate) struct CachedChunk {
    pub(crate) hash: [u8; 32],
    pub(crate) start: u128,
    pub(crate) end: u128,
    pub(crate) data_path: Vec<u8>,
    pub(crate) tx_path: Vec<u8>,
    pub(crate) source_host: String,
}

type TagMappings = [BTreeMap<Vec<u8>, i64>; 2];

#[derive(Debug)]
pub(crate) struct ResolvedBatchTags {
    keys: TagMappings,
    source: Weak<TagDictionaryCache>,
    generation: u64,
    used_cache: bool,
}

#[derive(Debug)]
struct TagMismatch(&'static str);

impl std::fmt::Display for TagMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TagMismatch {}

impl ResolvedBatchTags {
    fn invalidate_on_error(&self, cache: &TagDictionaryCache, result: &Result<()>) -> bool {
        let Err(error) = result else { return false };
        let retry = self.used_cache
            && error.chain().any(|cause| {
                cause.is::<TagMismatch>()
                    || cause
                        .downcast_ref::<tokio_postgres::Error>()
                        .and_then(|error| error.code())
                        == Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
            });
        if retry {
            cache.invalidate_if_generation(self.generation);
        }
        retry
    }
}

#[derive(Clone, Copy)]
struct TagEntry<'a> {
    dictionary: Dictionary,
    bytes: &'a [u8],
    digest: [u8; 32],
}

type PendingTags<'a> = BTreeMap<i64, Vec<TagEntry<'a>>>;

#[derive(Clone, Copy)]
struct WrittenObject {
    key: i64,
    is_new: bool,
}

type WrittenObjects = BTreeMap<Vec<u8>, WrittenObject>;

struct Occurrence<'a> {
    location: &'a BundleLocation,
    object: WrittenObject,
    parent_key: i64,
    path: String,
}

type Params<'a> = &'a [&'a (dyn ToSql + Sync)];

#[derive(Default)]
struct WriteStatements(HashMap<&'static str, Statement>);

struct BatchSql<'a, 'c> {
    tx: &'a Transaction<'c>,
    statements: &'a mut WriteStatements,
}

impl WriteStatements {
    fn on<'a, 'c>(&'a mut self, tx: &'a Transaction<'c>) -> BatchSql<'a, 'c> {
        BatchSql {
            tx,
            statements: self,
        }
    }
}

impl BatchSql<'_, '_> {
    async fn prepare(&mut self, sql: &'static str) -> Result<Statement> {
        if let Some(statement) = self.statements.0.get(sql) {
            return Ok(statement.clone());
        }
        let statement = self.tx.prepare(sql).await?;
        self.statements.0.insert(sql, statement.clone());
        Ok(statement)
    }

    async fn query(&mut self, sql: &'static str, params: Params<'_>) -> Result<Vec<Row>> {
        let statement = self.prepare(sql).await?;
        Ok(self.tx.query(&statement, params).await?)
    }

    async fn query_opt(&mut self, sql: &'static str, params: Params<'_>) -> Result<Option<Row>> {
        let statement = self.prepare(sql).await?;
        Ok(self.tx.query_opt(&statement, params).await?)
    }

    async fn execute(&mut self, sql: &'static str, params: Params<'_>) -> Result<u64> {
        let statement = self.prepare(sql).await?;
        Ok(self.tx.execute(&statement, params).await?)
    }
}

pub struct BlockStore {
    client: Client,
    driver: JoinHandle<()>,
    connection_config: Config,
    // Connections can open before the cache schema is migrated.
    cached_chunk_statement: OnceCell<tokio_postgres::Statement>,
    tag_cache: Arc<TagDictionaryCache>,
    write_statements: WriteStatements,
}

impl Drop for BlockStore {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl BlockStore {
    pub(crate) async fn blocking_reason(
        &self,
        kind: &str,
        value: &str,
        hash: Option<&str>,
    ) -> Result<Option<String>> {
        let row = timeout(
            Duration::from_secs(3),
            self.client.query_opt(
                "SELECT coalesce(reason, '') FROM public.content_blocklist
                 WHERE (kind=$1 AND value=$2) OR (kind='hash' AND value=$3)
                 ORDER BY kind='hash' LIMIT 1",
                &[&kind, &value, &hash],
            ),
        )
        .await
        .context("blocking policy lookup timed out")??;
        row.map(|row| row.try_get(0))
            .transpose()
            .map_err(Into::into)
    }

    pub(crate) async fn register_cache_blob(&self, hash: &[u8; 32], size: usize) -> Result<()> {
        let stored = self
            .client
            .execute(
                "INSERT INTO public.cache_blobs AS b(hash,size,last_access)
             VALUES($1,$2,extract(epoch FROM clock_timestamp())::bigint)
             ON CONFLICT(hash) DO UPDATE SET last_access=EXCLUDED.last_access
             WHERE b.size=EXCLUDED.size",
                &[&hash.as_slice(), &i64::try_from(size)?],
            )
            .await?;
        ensure!(stored == 1, "conflicting cached blob size");
        Ok(())
    }

    pub(crate) async fn cached_chunk(
        &self,
        offset: u128,
        geometry: crate::BlockGeometry,
    ) -> Result<Option<CachedChunk>> {
        // Tuple bounds favor the primary index in generic plans.
        // Scalar bounds allow a direct offset seek within that index.
        let statement = self.cached_chunk_statement.get_or_try_init(|| self.client.prepare(
            "WITH candidates AS MATERIALIZED (
                 SELECT r.block_hash,r.tx_start,r.hash,r.start_offset,r.end_offset,r.data_path,r.source_host
                 FROM public.blocks b
                 JOIN public.cache_chunks r ON r.block_hash=b.hash
                 WHERE b.tx_root=$2 AND b.weave_size=$3::text::numeric
                   AND (r.block_hash,r.start_offset) > (b.hash,$1::text::numeric-262144)
                   AND (r.block_hash,r.start_offset) <= (b.hash,$1::text::numeric)
                   AND r.start_offset > $1::text::numeric-262144
                   AND r.start_offset <= $1::text::numeric
                   AND r.end_offset > $1::text::numeric
             )
             SELECT r.hash,r.start_offset::text,r.end_offset::text,r.data_path,t.tx_path,r.source_host
             FROM candidates r
             JOIN public.cache_transactions t USING(block_hash,tx_start)
             JOIN public.canonical_blocks c ON c.height=t.block_height AND c.block_hash=t.block_hash
             JOIN public.canonical_blocks pc ON pc.height=c.height-1
             JOIN public.blocks pb ON pb.hash=pc.block_hash
             WHERE pb.weave_size=$4::text::numeric
             ORDER BY r.start_offset DESC LIMIT 1",
        )).await?;
        self.client
            .query_opt(
                statement,
                &[
                    &offset.to_string(),
                    &geometry.tx_root.as_slice(),
                    &geometry.block_weave_size.to_string(),
                    &geometry.previous_weave_size.to_string(),
                ],
            )
            .await?
            .map(|row| {
                let hash: Vec<u8> = row.try_get(0)?;
                Ok(CachedChunk {
                    hash: hash
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid cached chunk hash"))?,
                    start: row.try_get::<_, String>(1)?.parse()?,
                    end: row.try_get::<_, String>(2)?.parse()?,
                    data_path: row.try_get(3)?,
                    tx_path: row.try_get(4)?,
                    source_host: row.try_get(5)?,
                })
            })
            .transpose()
    }

    pub(crate) async fn cache_chunk(
        &self,
        block: &IndexBlock,
        proof: &crate::ProvenChunk,
        source_host: &str,
    ) -> Result<()> {
        let start = proof
            .first_offset
            .checked_add(proof.data.start)
            .context("chunk offset overflow")?;
        let end = proof
            .first_offset
            .checked_add(proof.data.end)
            .context("chunk end overflow")?;
        let inserted = self.client.execute(
            "WITH anchor AS MATERIALIZED (
                SELECT height,block_hash FROM public.canonical_blocks
                WHERE height=$1 AND block_hash=$2 FOR SHARE
             ), placement AS (
                INSERT INTO public.cache_transactions AS t
                    (block_height,block_hash,tx_start,tx_end,tx_path)
                SELECT height,block_hash,$3::text::numeric,$4::text::numeric,$5 FROM anchor
                ON CONFLICT(block_hash,tx_start) DO UPDATE SET tx_start=t.tx_start
                WHERE t.tx_end=EXCLUDED.tx_end AND t.tx_path=EXCLUDED.tx_path
                RETURNING block_hash,tx_start
             )
             INSERT INTO public.cache_chunks AS r(block_hash,tx_start,start_offset,end_offset,hash,data_path,source_host)
             SELECT block_hash,tx_start,$7::text::numeric,$8::text::numeric,$9,$10,$6 FROM placement
             ON CONFLICT(block_hash,start_offset,end_offset,hash) DO UPDATE SET source_host=EXCLUDED.source_host
             WHERE r.tx_start=EXCLUDED.tx_start AND r.data_path=EXCLUDED.data_path",
            &[&sql_height(block.height)?, &block.hash, &proof.first_offset.to_string(),
              &proof.transaction.end_offset.to_string(), &proof.tx_path.as_ref(), &source_host,
              &start.to_string(), &end.to_string(), &proof.data.data_hash.as_slice(), &proof.data_path.as_ref()],
        ).await?;
        ensure!(inserted <= 1, "invalid chunk publication result");
        Ok(())
    }

    pub(crate) async fn forget_cached_chunk(&self, hash: &[u8; 32], start: u128) -> Result<()> {
        self.client
            .execute(
                "DELETE FROM public.cache_chunks WHERE hash=$1 AND start_offset=$2::text::numeric",
                &[&hash.as_slice(), &start.to_string()],
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn touch_cache_blobs(&self, hashes: &[[u8; 32]]) -> Result<()> {
        ensure!(hashes.len() <= 4096, "cache touch batch exceeds bound");
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|hash| hash.to_vec()).collect();
        self.client.execute(
            "UPDATE public.cache_blobs SET last_access=extract(epoch FROM clock_timestamp())::bigint
             WHERE hash=ANY($1) AND last_access < extract(epoch FROM clock_timestamp())::bigint-60",
            &[&hashes],
        ).await?;
        Ok(())
    }

    pub(crate) async fn cache_victims(&self) -> Result<Vec<([u8; 32], u64)>> {
        self.client
            .query(
                "SELECT hash,size FROM public.cache_blobs ORDER BY last_access,hash LIMIT 512",
                &[],
            )
            .await?
            .iter()
            .map(|row| {
                let hash: Vec<u8> = row.try_get(0)?;
                Ok((
                    hash.try_into()
                        .map_err(|_| anyhow::anyhow!("invalid cached blob hash"))?,
                    u64::try_from(row.try_get::<_, i64>(1)?)?,
                ))
            })
            .collect()
    }

    pub async fn connect(url: &str) -> Result<Self> {
        let config = local_config(url)?;
        let tag_cache = Arc::new(TagDictionaryCache::from_env()?);
        let (client, connection) = timeout(CONNECT_TIMEOUT, config.connect(NoTls))
            .await
            .context("PostgreSQL connection timed out")?
            .context("failed to connect to PostgreSQL")?;
        let driver = tokio::spawn(async move {
            // Connection errors are also returned by the client's pending requests.
            let _ = connection.await;
        });
        Ok(Self {
            client,
            driver,
            connection_config: config,
            cached_chunk_statement: OnceCell::new(),
            tag_cache,
            write_statements: WriteStatements::default(),
        })
    }

    pub(crate) async fn reconnect(&self) -> Result<Self> {
        let (client, connection) = timeout(CONNECT_TIMEOUT, self.connection_config.connect(NoTls))
            .await
            .context("PostgreSQL connection timed out")??;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            client,
            driver,
            connection_config: self.connection_config.clone(),
            cached_chunk_statement: OnceCell::new(),
            tag_cache: Arc::clone(&self.tag_cache),
            write_statements: WriteStatements::default(),
        })
    }

    pub(crate) fn tag_cache_stats(&self) -> TagCacheStats {
        self.tag_cache.stats()
    }

    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    pub(crate) async fn cache_maintenance_connection(&self) -> Result<Self> {
        let store = self.reconnect().await?;
        store
            .client
            .batch_execute("SET statement_timeout='3s'; SET lock_timeout='500ms'")
            .await?;
        Ok(store)
    }

    pub(crate) async fn cache_publication_barrier(&self) -> Result<()> {
        self.client.batch_execute("SELECT 1").await?;
        Ok(())
    }

    pub(crate) async fn remove_cache_mappings(&self, hashes: &[[u8; 32]]) -> Result<u64> {
        ensure!(
            hashes.len() <= 512,
            "cache eviction batch exceeds 512 blobs"
        );
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|hash| hash.to_vec()).collect();
        self.client
            .execute(
                "DELETE FROM public.cache_transactions t
             WHERE EXISTS (SELECT 1 FROM public.cache_chunks c
                 WHERE c.block_hash=t.block_hash AND c.tx_start=t.tx_start AND c.hash=ANY($1))
               AND NOT EXISTS (SELECT 1 FROM public.cache_chunks c
                 WHERE c.block_hash=t.block_hash AND c.tx_start=t.tx_start AND NOT c.hash=ANY($1))",
                &[&hashes],
            )
            .await?;
        Ok(self
            .client
            .execute(
                "DELETE FROM public.cache_blobs WHERE hash=ANY($1)",
                &[&hashes],
            )
            .await?)
    }

    pub(crate) async fn bundle_discovery_reader(&self) -> Result<Self> {
        let reader = self.reconnect().await?;
        reader
            .client
            .batch_execute(
                "SET default_transaction_read_only=on;
             SET statement_timeout='120s';
             SET max_parallel_workers_per_gather=0;",
            )
            .await?;
        Ok(reader)
    }

    pub(super) async fn offset_reader(&self) -> Result<Self> {
        let reader = self.reconnect().await?;
        reader
            .client
            .batch_execute(
                "SET default_transaction_read_only=on; SET statement_timeout='400ms';
             SET lock_timeout='100ms'; SET max_parallel_workers_per_gather=0",
            )
            .await?;
        Ok(reader)
    }

    async fn status_query(&self, sql: &str) -> Result<serde_json::Value> {
        let mut config = self.connection_config.clone();
        config.options(
            "-c default_transaction_read_only=on -c statement_timeout=3000 \
            -c lock_timeout=1000 -c search_path=pg_catalog,public",
        );
        let (client, connection) = timeout(CONNECT_TIMEOUT, config.connect(NoTls)).await??;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let row = client.query_one(sql, &[]).await?;
        Ok(serde_json::from_str(row.get::<_, &str>(0))?)
    }

    const STATUS_PROGRESS: &str = "
        WITH progress AS (
            SELECT height AS pending FROM public.canonical_blocks
            WHERE NOT metadata_complete ORDER BY height LIMIT 1
        ), pending AS (
            SELECT count(DISTINCT p.id) AS transactions,
                min(p.block_height) AS metadata_pending
            FROM public.pending_block_transactions p
            JOIN public.canonical_blocks c
              ON c.height=p.block_height AND c.block_hash=p.block_hash
            JOIN public.block_index_state s
              ON s.singleton AND c.height>=s.start_height AND c.height<=s.imported_through
        ), totals AS (
            SELECT coalesce(sum(transactions),0) AS transactions, coalesce(sum(items),0) AS items
            FROM public.status_totals
        )
        SELECT json_build_object(
            'chain', (SELECT json_build_object(
                'start_height',s.start_height,'anchor_height',s.imported_through,
                'checkpoint_height',s.checkpoint_height,
                'metadata_height',CASE WHEN least(p.pending,t.metadata_pending)<=s.start_height THEN NULL
                    ELSE coalesce(least(p.pending,t.metadata_pending)-1,s.imported_through) END,
                'first_pending_height',least(p.pending,t.metadata_pending)
            ) FROM public.block_index_state s LEFT JOIN progress p ON true CROSS JOIN pending t WHERE singleton),
            'transactions',(SELECT json_build_object(
                'complete',t.transactions,'pending',p.transactions) FROM totals t CROSS JOIN pending p),
            'bundles',(SELECT json_build_object(
                'items',t.items,
                'scan',(SELECT json_build_object(
                    'boundary_height',s.bundle_scan_boundary,
                    'live_height',CASE WHEN s.bundle_scan_boundary IS NOT NULL
                        THEN coalesce(s.bundle_cursor_height,s.bundle_scan_boundary) END,
                    'backfill_height',coalesce(s.bundle_backfill_height,s.bundle_scan_boundary)
                ) FROM public.block_index_state s WHERE singleton)
            ) FROM totals t CROSS JOIN pending p)
        )::text";

    pub(crate) async fn indexing_progress(&self) -> Result<serde_json::Value> {
        self.status_query(Self::STATUS_PROGRESS).await
    }

    const BUNDLE_TOTALS: &str = "
        WITH totals AS (
            SELECT coalesce(sum(t.roots) FILTER (WHERE t.height>s.start_height AND t.height<=s.imported_through),0) AS roots,
                coalesce(sum(t.bytes) FILTER (WHERE t.height>s.start_height AND t.height<=s.imported_through),0) AS bytes,
                coalesce(sum(t.completed) FILTER (WHERE t.height>s.start_height AND t.height<=s.imported_through),0) AS completed,
                coalesce(sum(t.completed_bytes) FILTER (WHERE t.height>s.start_height AND t.height<=s.imported_through),0) AS completed_bytes,
                coalesce(sum(t.nested),0) AS nested
            FROM public.bundle_totals t LEFT JOIN public.block_index_state s ON s.singleton
        )
        SELECT json_build_object('discovered_roots',roots,'complete_roots',completed,
            'discovered_bytes',bytes::text,'completed_bytes',completed_bytes::text,
            'pending_roots',roots-completed,'pending_bytes',(bytes-completed_bytes)::text,
            'nested_bundles',nested)::text FROM totals";

    pub(crate) async fn indexing_totals(&self) -> Result<serde_json::Value> {
        self.status_query(Self::BUNDLE_TOTALS).await
    }

    pub async fn migrate(&mut self) -> Result<()> {
        self.migrate_schema(true).await
    }

    async fn migrate_schema(&mut self, activate_graphql: bool) -> Result<()> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        transaction
            .batch_execute("SET LOCAL statement_timeout=0; SET LOCAL lock_timeout=0")
            .await?;
        transaction
            .query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended('ar-io-gateway:block-index:migrate', 0))",
                &[],
            )
            .await?;
        let installed: bool = transaction
            .query_one(
                "SELECT to_regclass('public.ar_io_schema_migrations') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        let applied = if installed {
            let versions = transaction
                .query(
                    "SELECT version, name FROM public.ar_io_schema_migrations
                     ORDER BY version LIMIT $1",
                    &[&i64::try_from(MIGRATIONS.len() + 1)?],
                )
                .await?;
            ensure!(
                !versions.is_empty() && versions.len() <= MIGRATIONS.len(),
                "unsupported block-index schema version"
            );
            for (index, version) in versions.iter().enumerate() {
                ensure!(
                    version.try_get::<_, i32>(0)? == i32::try_from(index + 1)?
                        && version.try_get::<_, String>(1)? == MIGRATIONS[index].0,
                    "unsupported or mismatched block-index schema version"
                );
            }
            versions.len()
        } else {
            0
        };
        // Preparation stages readiness while the previous serving schema stays active.
        let readiness_staged: bool = transaction
            .query_one(
                "SELECT to_regclass('public.graphql_index_state') IS NOT NULL",
                &[],
            )
            .await?
            .get(0);
        if !readiness_staged {
            transaction
                .batch_execute(include_str!("../migrations/024_graphql_index_state.sql"))
                .await?;
        }
        for (name, migration) in &MIGRATIONS[applied..] {
            if *name == "022_graphql_filters" {
                let staged: bool = transaction
                    .query_one(
                        "SELECT to_regprocedure('public.set_placement_filters()') IS NOT NULL",
                        &[],
                    )
                    .await?
                    .get(0);
                if !staged {
                    transaction.batch_execute(migration).await?;
                }
                if activate_graphql {
                    transaction.execute(
                        "INSERT INTO public.ar_io_schema_migrations(version,name) VALUES(22,'022_graphql_filters')", &[],
                    ).await?;
                }
                continue;
            }
            if *name == "023_packed_tags" {
                if !activate_graphql {
                    break;
                }
                let staged: bool = transaction
                    .query_one(
                        "SELECT to_regclass('public.packed_tag_preparation') IS NOT NULL",
                        &[],
                    )
                    .await?
                    .get(0);
                if !staged {
                    let populated: bool = transaction
                        .query_one("SELECT EXISTS(SELECT 1 FROM public.object_tags)", &[])
                        .await?
                        .get(0);
                    ensure!(
                        !populated,
                        "run ar-io-gateway prepare-packed-tags before serving this database"
                    );
                    transaction.batch_execute(packed_tags::PREPARE).await?;
                }
            }
            if *name == "024_graphql_index_state" {
                if !activate_graphql {
                    break;
                }
                transaction
                    .execute(
                        "INSERT INTO public.ar_io_schema_migrations(version,name)
                         VALUES(24,'024_graphql_index_state')",
                        &[],
                    )
                    .await?;
                continue;
            }
            // Plain CREATE statements reject pre-existing, unversioned tables atomically.
            transaction
                .batch_execute(migration)
                .await
                .with_context(|| {
                    format!(
                        "migration {name} failed, existing unversioned tables cannot be adopted"
                    )
                })?;
        }
        transaction.commit().await?;
        Ok(())
    }

    const GRAPHQL_INDEXES_READY: &str = "SELECT
         coalesce((SELECT ready FROM public.graphql_index_state WHERE singleton),false)
         AND (SELECT count(*)=2 FROM pg_index
            WHERE indisvalid AND indrelid='public.canonical_placements'::regclass
            AND indexrelid IN (to_regclass('public.placement_owner_order'),
                               to_regclass('public.placement_recipient_order')))
         AND (SELECT count(*)=2 FROM pg_trigger WHERE tgenabled='O'
            AND ((tgrelid='public.canonical_placements'::regclass AND tgname='placement_filters')
              OR (tgrelid='public.objects'::regclass AND tgname='completed_placement_filters')))";

    pub async fn require_graphql_indexes(&self) -> Result<()> {
        let ready: bool = self
            .client
            .query_one(Self::GRAPHQL_INDEXES_READY, &[])
            .await?
            .get(0);
        ensure!(
            ready,
            "run ar-io-gateway prepare-graphql-index before serving this database"
        );
        Ok(())
    }

    pub async fn pause_graphql_index_maintenance(&mut self) -> Result<()> {
        let transaction = self.client.transaction().await?;
        transaction
            .batch_execute("SET LOCAL lock_timeout='1s'")
            .await?;
        let locked: bool = transaction.query_one(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('ar-io-gateway:graphql-index',0))",
            &[],
        ).await?.get(0);
        ensure!(
            locked,
            "stop GraphQL preparation before pausing maintenance"
        );
        transaction
            .execute(
                "UPDATE public.graphql_index_state SET ready=false, backfill_after=0 WHERE singleton",
                &[],
            )
            .await?;
        for (table, name) in [
            ("canonical_placements", "placement_filters"),
            ("objects", "completed_placement_filters"),
        ] {
            let enabled: bool = transaction
                .query_one(
                    "SELECT tgenabled<>'D' FROM pg_trigger
                 WHERE tgrelid=to_regclass($1) AND tgname=$2",
                    &[&format!("public.{table}"), &name],
                )
                .await?
                .get(0);
            if enabled {
                transaction
                    .batch_execute(&format!(
                        "ALTER TABLE public.{table} DISABLE TRIGGER {name}"
                    ))
                    .await?;
            }
        }
        transaction.commit().await?;
        Ok(())
    }

    pub async fn prepare_graphql_indexes(&mut self) -> Result<()> {
        let settings = GraphqlPrepareSettings::from_env()?;
        self.migrate_schema(false).await?;
        let locked: bool = self
            .client
            .query_one(
                "SELECT pg_try_advisory_lock(hashtextextended('ar-io-gateway:graphql-index',0))",
                &[],
            )
            .await?
            .get(0);
        ensure!(locked, "GraphQL index preparation is already running");
        self.client
            .batch_execute(&format!(
                "SET application_name='ar-io-graphql-index-prepare';
                 SET statement_timeout=0; SET transaction_timeout=0; SET lock_timeout='1s';
                 SET max_parallel_workers_per_gather=0; SET work_mem='64MB';
                 SET max_parallel_maintenance_workers={}; SET maintenance_work_mem='{}MB'",
                settings.parallel_workers, settings.maintenance_work_mem_mb
            ))
            .await?;
        let transaction = self.client.transaction().await?;
        let state = transaction
            .query_one(
                "SELECT ready, backfill_after, (SELECT count(*)=2 FROM pg_trigger
                     WHERE tgenabled='O'
                       AND ((tgrelid='public.canonical_placements'::regclass AND tgname='placement_filters')
                         OR (tgrelid='public.objects'::regclass AND tgname='completed_placement_filters')))
                 FROM public.graphql_index_state WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        let ready: bool = state.get(0);
        let persisted_after: i64 = state.get(1);
        let triggers_ready: bool = state.get(2);
        let resume_after = if triggers_ready && !ready {
            persisted_after
        } else {
            0
        };
        transaction
            .execute(
                "UPDATE public.graphql_index_state SET ready=false, backfill_after=$1 WHERE singleton",
                &[&resume_after],
            )
            .await?;
        if !triggers_ready {
            transaction
                .batch_execute(
                    "ALTER TABLE public.canonical_placements ENABLE TRIGGER placement_filters;
                     ALTER TABLE public.objects ENABLE TRIGGER completed_placement_filters",
                )
                .await?;
        }
        transaction.commit().await?;
        let tablespace: String = self.client.query_one(
            "SELECT quote_ident(t.spcname) FROM pg_class c
             JOIN pg_database d ON d.datname=current_database()
             JOIN pg_tablespace t ON t.oid=CASE WHEN c.reltablespace=0 THEN d.dattablespace ELSE c.reltablespace END
             WHERE c.oid='public.canonical_placements'::regclass", &[],
        ).await?.get(0);
        let high: i64 = self
            .client
            .query_one(
                "SELECT coalesce(max(object_key),0) FROM public.canonical_placements",
                &[],
            )
            .await?
            .get(0);
        const BACKFILL: &str = "
            WITH batch AS MATERIALIZED (
                SELECT object_key, id FROM public.canonical_placements
                WHERE object_key>$1 AND object_key<=$2
                ORDER BY object_key LIMIT $3
            ),
            locked AS MATERIALIZED (
                SELECT p.object_key FROM batch b
                JOIN public.canonical_placements p ON p.object_key=b.object_key
                ORDER BY b.id, p.object_key
                FOR UPDATE OF p
            ),
            updated AS (
                UPDATE public.canonical_placements p
                SET owner_filter=CASE WHEN o.metadata_complete THEN public.graphql_filter(o.owner_address) END,
                    recipient_filter=CASE WHEN o.metadata_complete AND o.target<>''::bytea
                        THEN public.graphql_filter(o.target) END
                FROM locked l JOIN public.objects o ON o.key=l.object_key
                WHERE p.object_key=l.object_key
                AND ROW(p.owner_filter,p.recipient_filter) IS DISTINCT FROM ROW(
                    CASE WHEN o.metadata_complete THEN public.graphql_filter(o.owner_address) END,
                    CASE WHEN o.metadata_complete AND o.target<>''::bytea
                        THEN public.graphql_filter(o.target) END)
                RETURNING 1
            )
            SELECT (SELECT max(object_key) FROM batch) AS last_key,
                   (SELECT count(*) FROM updated) AS updated_count";
        let mut after = resume_after;
        let mut updated_total = 0_u64;
        let started = tokio::time::Instant::now();
        let mut reported = started;
        loop {
            let transaction = self.client.transaction().await?;
            let row = transaction
                .query_one(BACKFILL, &[&after, &high, &settings.batch_size])
                .await?;
            let last: Option<i64> = row.get(0);
            let updated: i64 = row.get(1);
            let Some(last) = last else {
                transaction.commit().await?;
                break;
            };
            transaction
                .execute(
                    "UPDATE public.graphql_index_state SET backfill_after=$1 WHERE singleton",
                    &[&last],
                )
                .await?;
            transaction.commit().await?;
            after = last;
            updated_total += u64::try_from(updated)?;
            if reported.elapsed() >= Duration::from_secs(5) || after == high {
                eprintln!(
                    "GraphQL filter backfill: key {after}/{high}, batch {}, updated {updated_total}, elapsed {}s",
                    settings.batch_size,
                    started.elapsed().as_secs()
                );
                reported = tokio::time::Instant::now();
            }
        }
        for (name, column) in [
            ("placement_owner_order", "owner_filter"),
            ("placement_recipient_order", "recipient_filter"),
        ] {
            let valid: Option<bool> = self
                .client
                .query_opt(
                    "SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass($1)",
                    &[&format!("public.{name}")],
                )
                .await?
                .map(|row| row.get(0));
            if valid == Some(true) {
                continue;
            }
            ensure!(
                valid.is_none(),
                "index {name} is invalid; inspect the interrupted build before retrying"
            );
            eprintln!("Building {name}");
            self.client.batch_execute(&format!(
                "CREATE INDEX CONCURRENTLY {name} ON public.canonical_placements
                 ({column},block_height,position,kind,id) TABLESPACE {tablespace} WHERE {column} IS NOT NULL"
            )).await?;
        }
        self.client
            .batch_execute("ANALYZE public.canonical_placements")
            .await?;
        let transaction = self.client.transaction().await?;
        transaction
            .execute(
                "UPDATE public.graphql_index_state SET ready=true, backfill_after=0 WHERE singleton",
                &[],
            )
            .await?;
        let ready: bool = transaction
            .query_one(Self::GRAPHQL_INDEXES_READY, &[])
            .await?
            .get(0);
        ensure!(
            ready,
            "GraphQL helper maintenance or indexes became unavailable"
        );
        transaction.commit().await?;
        self.client
            .batch_execute(
                "SELECT pg_advisory_unlock(hashtextextended('ar-io-gateway:graphql-index',0))",
            )
            .await?;
        eprintln!(
            "GraphQL indexes are ready; retain the old object indexes until serving cutover is verified"
        );
        Ok(())
    }

    pub(crate) async fn require_bundle_schema(&self) -> Result<()> {
        let installed: bool = self
            .client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM public.ar_io_schema_migrations
                    WHERE version = 21 AND name = '021_tag_value_prefix')
                    AND to_regclass('public.bundle_progress') IS NOT NULL
                    AND to_regclass('public.item_locations') IS NOT NULL
                    AND to_regclass('public.canonical_placements') IS NOT NULL
                    AND to_regclass('public.bundle_totals') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        ensure!(
            installed,
            "bundle indexing requires schema migration 021_tag_value_prefix"
        );
        Ok(())
    }

    pub(crate) async fn require_content_cache(&self) -> Result<()> {
        let installed: bool = self
            .client
            .query_one(
                "SELECT to_regclass('public.cache_chunks') IS NOT NULL
                AND to_regclass('public.cache_objects') IS NOT NULL
                AND to_regclass('public.cache_blobs_access') IS NOT NULL
                AND EXISTS (SELECT 1 FROM public.ar_io_schema_migrations
                    WHERE version=16 AND name='016_chunk_cache')",
                &[],
            )
            .await?
            .get(0);
        ensure!(
            installed,
            "disk cache requires schema migration 016_chunk_cache"
        );
        Ok(())
    }
    pub(crate) async fn referenced_cache_blobs(
        &self,
        hashes: &[[u8; 32]],
    ) -> Result<HashSet<[u8; 32]>> {
        ensure!(hashes.len() <= 512, "cache cleanup batch exceeds 512 blobs");
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|hash| hash.to_vec()).collect();
        self.client
            .query(
                "SELECT hash FROM public.cache_blobs WHERE hash=ANY($1)",
                &[&hashes],
            )
            .await?
            .iter()
            .map(|row| {
                let hash: Vec<u8> = row.get(0);
                hash.try_into()
                    .map_err(|_| anyhow::anyhow!("invalid cached blob hash"))
            })
            .collect()
    }

    pub(crate) async fn diagnostic_object(&self, id: &[u8; 32]) -> Result<serde_json::Value> {
        let installed: bool = self
            .client
            .query_one("SELECT to_regclass('public.objects') IS NOT NULL", &[])
            .await?
            .get(0);
        if !installed {
            return Ok(serde_json::json!({"state": "schema_unavailable"}));
        }
        let rows = self
            .client
            .query(
                "SELECT kind, metadata_complete FROM public.objects
                 WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=$1 ORDER BY kind",
                &[&id.as_slice()],
            )
            .await?;
        let objects: Vec<_> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "kind": if row.get::<_, i16>(0) == 0 { "transaction" } else { "item" },
                    "metadata_complete": row.get::<_, bool>(1),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "state": if objects.is_empty() { "absent" } else { "present" },
            "objects": objects,
        }))
    }

    pub(crate) async fn inspect_bundle(
        &self,
        id: &[u8; 32],
        start: usize,
    ) -> Result<Option<serde_json::Value>> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use serde_json::json;
        self.client.batch_execute(
            "SET default_transaction_read_only=on; SET statement_timeout='3s'; SET lock_timeout='500ms'"
        ).await?;
        let installed: bool = self
            .client
            .query_one(
                "SELECT to_regclass('public.item_locations') IS NOT NULL",
                &[],
            )
            .await?
            .get(0);
        if !installed {
            return Ok(None);
        }
        let Some(parent) = self
            .client
            .query_opt(
                "SELECT key, kind FROM public.objects
                 WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=$1 AND metadata_complete",
                &[&id.as_slice()],
            )
            .await?
        else {
            return Ok(None);
        };
        let key: i64 = parent.get(0);
        let tags = self
            .client
            .query(
                "SELECT n.value,v.value FROM public.read_object_tags($1) t
             JOIN public.tag_names n ON n.key=t.name_key
             JOIN public.tag_values v ON v.key=t.value_key
             ORDER BY t.ordinal",
                &[&key],
            )
            .await?;
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = tags.iter().map(|r| (r.get(0), r.get(1))).collect();
        let format = crate::BundleFormat::from_pairs(
            pairs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        )
        .ok();
        if format.is_none() {
            let row = self.client.query_one(
                "SELECT o.data_size::text,o.signature_type,owner.public_key,o.target,o.anchor,o.signature
                 FROM public.objects o LEFT JOIN public.owners owner ON owner.address=o.owner_address
                 WHERE o.key=$1", &[&key],
            ).await?;
            let location = self
                .client
                .query_opt(
                    "SELECT parent.id,l.item_offset::text,l.item_size::text,l.data_offset::text
                 FROM public.item_locations l JOIN public.objects parent ON parent.key=l.parent_key
                 WHERE l.object_key=$1 ORDER BY l.root_key,l.path LIMIT 1",
                    &[&key],
                )
                .await?;
            let mut item = json!({
                "id": URL_SAFE_NO_PAD.encode(id), "source": "indexed",
                "data_size": row.get::<_,String>(0), "signature_type": row.get::<_,i16>(1),
                "owner": URL_SAFE_NO_PAD.encode(row.get::<_,Option<Vec<u8>>>(2).unwrap_or_default()),
                "target": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(3)),
                "anchor": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(4)),
                "signature": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(5)),
                "tags": crate::bundle_inspection::tags_json(pairs.into_iter()),
            });
            if let Some(location) = location {
                item["parent_id"] = json!(URL_SAFE_NO_PAD.encode(location.get::<_, Vec<u8>>(0)));
                item["item_offset"] = json!(location.get::<_, String>(1));
                item["item_size"] = json!(location.get::<_, String>(2));
                item["data_offset"] = json!(location.get::<_, String>(3));
            }
            return Ok(Some(
                json!({"id": URL_SAFE_NO_PAD.encode(id), "source": "indexed",
                "kind": "item", "items": [item], "has_more": false}),
            ));
        }
        let (root, path): (i64, Option<String>) = if parent.get::<_, i16>(1) == 0 {
            (key, None)
        } else {
            let Some(location) = self
                .client
                .query_opt(
                    "SELECT root_key,path::text FROM public.item_locations
                 WHERE object_key=$1 ORDER BY root_key,path LIMIT 1",
                    &[&key],
                )
                .await?
            else {
                return Ok(None);
            };
            (location.get(0), Some(location.get(1)))
        };
        let complete = self
            .client
            .query_opt(
                "SELECT complete FROM public.bundle_progress WHERE root_key=$1",
                &[&root],
            )
            .await?
            .is_some_and(|r| r.get::<_, bool>(0));
        // Match the child index's predicate and ordering, including its nullable parent key.
        let parent_filter = if path.is_some() {
            "l.parent_path=$2::text::numeric[]"
        } else {
            "l.parent_path IS NULL AND $2::text IS NULL"
        };
        // Locations are committed only after their object metadata is complete.
        let counts = self
            .client
            .query_one(
                "SELECT count(*) FILTER (
                 WHERE cardinality(l.path)=coalesce(cardinality($2::text::numeric[]),0)+1),count(*)
             FROM public.item_locations l
             WHERE l.root_key=$1 AND ($2::text IS NULL OR (
                 cardinality(l.path)>cardinality($2::text::numeric[])
                 AND l.path[1:cardinality($2::text::numeric[])]=$2::text::numeric[]))",
                &[&root, &path],
            )
            .await?;
        let indexed_children: i64 = counts.get(0);
        let indexed_descendants = counts.get::<_, i64>(1) - indexed_children;
        let rows = self.client.query(
            &format!("SELECT o.key,o.id,l.item_offset::text,l.item_size::text,l.data_offset::text,
                    o.data_size::text,o.signature_type,owner.public_key,o.target,o.anchor,o.signature,l.json
             FROM public.item_locations l JOIN public.objects o ON o.key=l.object_key
             LEFT JOIN public.owners owner ON owner.address=o.owner_address
             WHERE l.root_key=$1 AND {parent_filter}
               AND o.metadata_complete
             ORDER BY l.parent_path,l.item_offset LIMIT $3 OFFSET $4"),
            &[&root,&path,&((crate::bundle_inspection::PAGE_SIZE + 1) as i64),&(start as i64)],
        ).await?;
        let mut items = Vec::new();
        for (index, row) in rows
            .iter()
            .take(crate::bundle_inspection::PAGE_SIZE)
            .enumerate()
        {
            let object: i64 = row.get(0);
            let tags = self
                .client
                .query(
                    "SELECT n.value,v.value FROM public.read_object_tags($1) t
                 JOIN public.tag_names n ON n.key=t.name_key
                 JOIN public.tag_values v ON v.key=t.value_key
                 ORDER BY t.ordinal",
                    &[&object],
                )
                .await?;
            let pairs: Vec<(Vec<u8>, Vec<u8>)> =
                tags.iter().map(|r| (r.get(0), r.get(1))).collect();
            let nested = crate::BundleFormat::from_pairs(
                pairs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
            .is_ok();
            items.push(json!({
                "index": start+index, "id": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(1)),
                "item_offset": row.get::<_,String>(2), "item_size": row.get::<_,String>(3),
                "data_offset": row.get::<_,String>(4), "data_size": row.get::<_,String>(5),
                "signature_type": row.get::<_,i16>(6),
                "owner": URL_SAFE_NO_PAD.encode(row.get::<_,Option<Vec<u8>>>(7).unwrap_or_default()),
                "target": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(8)),
                "anchor": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(9)),
                "signature": URL_SAFE_NO_PAD.encode(row.get::<_,Vec<u8>>(10)),
                "json": row.get::<_,bool>(11), "bundle": nested,
                "source": "indexed", "tags": crate::bundle_inspection::tags_json(pairs.into_iter()),
            }));
        }
        Ok(Some(json!({
            "id": URL_SAFE_NO_PAD.encode(id), "source": "indexed", "complete": complete,
            "format": if format == Some(crate::BundleFormat::Binary) { "binary" } else { "json" },
            "total": complete.then_some(indexed_children),
            "indexed_children": indexed_children, "indexed_descendants": indexed_descendants,
            "start": start, "has_more": rows.len() > crate::bundle_inspection::PAGE_SIZE, "items": items,
        })))
    }

    // An empty query waits behind earlier commands on this connection. Its
    // elapsed time also includes transport and scheduling, so it is an upper bound.
    pub(crate) async fn round_trip(&self) -> Result<()> {
        self.client.simple_query("").await?;
        Ok(())
    }

    pub(crate) async fn profile_round_trip(&self) {
        if crate::profiling::current().is_some_and(|p| p.is_http()) {
            let _ =
                crate::profiling::measure(crate::profiling::Stage::DbRoundTrip, self.round_trip())
                    .await;
        }
    }

    pub(crate) async fn cached_content(&self, id: &[u8; 32]) -> Result<Option<(String, Vec<u8>)>> {
        self.client
            .query_opt(
                "SELECT cached.metadata, cached.block_hash FROM public.cache_objects cached
             JOIN public.canonical_blocks c
               ON c.height=cached.block_height AND c.block_hash=cached.block_hash
             JOIN public.block_index_state s
               ON s.singleton AND c.height>s.start_height AND c.height<=s.imported_through
             WHERE cached.id=$1",
                &[&id.as_slice()],
            )
            .await?
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .transpose()
    }

    pub(crate) async fn cache_content(
        &self,
        id: &[u8; 32],
        height: u64,
        block_hash: &[u8],
        metadata: &str,
        inline_hash: Option<&[u8]>,
        limits: (usize, usize),
    ) -> Result<bool> {
        ensure!(block_hash.len() == 48, "cache block hash must be 48 bytes");
        ensure!(metadata.len() <= 1_048_576, "cache metadata exceeds 1 MiB");
        if limits.0 == 0 || metadata.len() > limits.1 {
            return Ok(false);
        }
        let row = self.client.query_one(
            "WITH anchor AS MATERIALIZED (
                SELECT c.height,c.block_hash FROM public.canonical_blocks c
                JOIN public.block_index_state s ON s.singleton
                  AND c.height>s.start_height AND c.height<=s.imported_through
                WHERE c.height=$2 AND c.block_hash=$3 FOR SHARE OF c
             ), pruned AS MATERIALIZED (
                SELECT public.prune_cache_objects($1,$6,$7) AS removed WHERE EXISTS(SELECT 1 FROM anchor)
             ), admitted AS (
                INSERT INTO public.cache_objects AS stored
                    (id,block_height,block_hash,metadata,inline_hash)
                SELECT $1,height,block_hash,$4,$5 FROM anchor
                WHERE (SELECT removed FROM pruned)>=0
                ON CONFLICT (id) DO UPDATE SET last_access=EXCLUDED.last_access
                WHERE (stored.block_height,stored.block_hash,stored.metadata,stored.inline_hash)
                    IS NOT DISTINCT FROM
                    (EXCLUDED.block_height,EXCLUDED.block_hash,EXCLUDED.metadata,EXCLUDED.inline_hash)
                RETURNING id
             ) SELECT EXISTS(SELECT 1 FROM anchor),EXISTS(SELECT 1 FROM admitted)",
            &[&id.as_slice(), &sql_height(height)?, &block_hash, &metadata, &inline_hash,
              &i64::try_from(limits.0-1)?, &i64::try_from(limits.1-metadata.len())?],
        ).await?;
        let anchor: bool = row.get(0);
        let admitted: bool = row.get(1);
        ensure!(
            !anchor || admitted,
            "conflicting immutable cached content descriptor"
        );
        Ok(anchor && admitted)
    }

    pub(crate) async fn trim_cache_objects(&self, limits: (usize, usize)) -> Result<()> {
        self.client
            .query_one(
                "SELECT public.prune_cache_objects(NULL,$1,$2)",
                &[&i64::try_from(limits.0)?, &i64::try_from(limits.1)?],
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn touch_cache_objects(&self, ids: &[[u8; 32]]) -> Result<()> {
        ensure!(ids.len() <= 4096, "descriptor touch batch exceeds bound");
        let ids: Vec<Vec<u8>> = ids.iter().map(|id| id.to_vec()).collect();
        self.client.execute(
            "UPDATE public.cache_objects SET last_access=extract(epoch FROM clock_timestamp())::bigint
             WHERE id=ANY($1) AND last_access < extract(epoch FROM clock_timestamp())::bigint-60",
            &[&ids],
        ).await?;
        Ok(())
    }

    pub(crate) async fn cached_range_complete(
        &self,
        block: &[u8],
        tx_start: u128,
        start: u128,
        end: u128,
    ) -> Result<bool> {
        if start == end {
            return Ok(true);
        }
        Ok(self.client.query_one(
            "WITH ranges AS (
                SELECT start_offset,end_offset,max(end_offset) OVER(
                    ORDER BY start_offset,end_offset ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous_end
                FROM public.cache_chunks
                WHERE block_hash=$1 AND tx_start=$2::text::numeric
                  AND start_offset<$4::text::numeric AND end_offset>$3::text::numeric
             ) SELECT coalesce(min(start_offset)<=$3::text::numeric AND max(end_offset)>=$4::text::numeric
                 AND bool_and(start_offset<=coalesce(previous_end,$3::text::numeric)),false) FROM ranges",
            &[&block, &tx_start.to_string(), &start.to_string(), &end.to_string()],
        ).await?.get(0))
    }

    pub async fn state(&self) -> Result<Option<ImportState>> {
        self.client
            .query_opt(
                "SELECT start_height, imported_through, checkpoint_height, checkpoint_hash, source
                 FROM public.block_index_state WHERE singleton",
                &[],
            )
            .await?
            .as_ref()
            .map(state_from_row)
            .transpose()
    }

    pub(crate) async fn canonical_hash(&self, height: u64) -> Result<Option<Vec<u8>>> {
        self.client
            .query_opt(
                "SELECT block_hash FROM public.canonical_blocks WHERE height=$1",
                &[&sql_height(height)?],
            )
            .await?
            .map(|row| row.try_get(0).map_err(Into::into))
            .transpose()
    }

    pub(crate) async fn stable_canonical_hash(&self, height: u64) -> Result<Option<Vec<u8>>> {
        self.client
            .query_opt(
                "SELECT c.block_hash FROM public.canonical_blocks c
                 JOIN public.block_index_state s
                   ON s.singleton AND c.height <= s.checkpoint_height
                     AND c.height <= s.imported_through
                 WHERE c.height=$1",
                &[&sql_height(height)?],
            )
            .await?
            .map(|row| row.try_get(0).map_err(Into::into))
            .transpose()
    }

    pub(crate) async fn rewind(
        &mut self,
        ancestor: u64,
        checkpoint: &Checkpoint,
        source: &str,
    ) -> Result<()> {
        let transaction = self.client.transaction().await?;
        let state = state_from_row(&transaction.query_one(
            "SELECT start_height, imported_through, checkpoint_height, checkpoint_hash, source
             FROM public.block_index_state WHERE singleton FOR UPDATE", &[],
        ).await?)?;
        validate_pin(&state, checkpoint, source)?;
        ensure!(
            ancestor >= checkpoint.height,
            "reorg crosses protected checkpoint"
        );
        ensure!(
            state
                .imported_through
                .is_some_and(|height| ancestor <= height),
            "invalid reorg ancestor"
        );
        let height = sql_height(ancestor)?;
        transaction
            .execute(
                "UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                &[&height],
            )
            .await?;
        transaction
            .execute(
                "DELETE FROM public.canonical_blocks WHERE height>$1",
                &[&height],
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    pub(crate) async fn advance_checkpoint(
        &self,
        previous: &Checkpoint,
        next: &Checkpoint,
        source: &str,
    ) -> Result<()> {
        ensure!(next.height > previous.height, "checkpoint must advance");
        ensure!(next.hash.len() == 48, "checkpoint hash must be 48 bytes");
        let changed = self
            .client
            .execute(
                "UPDATE public.block_index_state
             SET checkpoint_height = $1, checkpoint_hash = $2
             WHERE singleton AND checkpoint_height = $3 AND checkpoint_hash = $4
               AND source = $5",
                &[
                    &sql_height(next.height)?,
                    &next.hash,
                    &sql_height(previous.height)?,
                    &previous.hash,
                    &source,
                ],
            )
            .await?;
        ensure!(changed == 1, "stored checkpoint or trusted source changed");
        Ok(())
    }

    /// The caller includes the requested interval's predecessor in start_height.
    pub async fn initialize(
        &mut self,
        start_height: u64,
        checkpoint: &Checkpoint,
        source: &str,
    ) -> Result<ImportState> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let start = sql_height(start_height)?;
        let checkpoint_height = sql_height(checkpoint.height)?;
        ensure!(
            start_height <= checkpoint.height,
            "start exceeds checkpoint"
        );
        ensure!(
            checkpoint.hash.len() == 48,
            "checkpoint hash must be 48 bytes"
        );
        ensure!(
            !source.is_empty() && !source.contains('\0'),
            "invalid block-index source"
        );
        transaction
            .execute(
                "INSERT INTO public.block_index_state
                     (start_height, checkpoint_height, checkpoint_hash, source)
                 VALUES ($1, $2, $3, $4) ON CONFLICT (singleton) DO NOTHING",
                &[&start, &checkpoint_height, &checkpoint.hash, &source],
            )
            .await?;
        let state = state_from_row(
            &transaction
                .query_one(
                    "SELECT start_height, imported_through, checkpoint_height, checkpoint_hash, source
                     FROM public.block_index_state WHERE singleton FOR UPDATE",
                    &[],
                )
                .await?,
        )?;
        ensure!(
            state.start_height == start_height,
            "block-index start height changed"
        );
        validate_pin(&state, checkpoint, source)?;
        transaction.commit().await?;
        Ok(state)
    }

    pub async fn commit_batch(
        &mut self,
        blocks: &[IndexBlock],
        checkpoint: &Checkpoint,
        source: &str,
    ) -> Result<()> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let state = state_from_row(
            &transaction
                .query_opt(
                    "SELECT start_height, imported_through, checkpoint_height, checkpoint_hash, source
                     FROM public.block_index_state WHERE singleton FOR NO KEY UPDATE",
                    &[],
                )
                .await?
                .context("block index is not initialized")?,
        )?;
        validate_pin(&state, checkpoint, source)?;
        let predecessor = match state.imported_through {
            Some(height) => Some(block_from_row(
                &transaction
                    .query_one(
                        "SELECT b.height, b.hash, b.previous_hash, b.tx_root, b.weave_size::text
                         FROM public.canonical_blocks c
                         JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
                         WHERE c.height = $1",
                        &[&sql_height(height)?],
                    )
                    .await
                    .context("stored block-index predecessor is missing")?,
                0,
            )?),
            None => None,
        };
        validate_batch(blocks, &state, predecessor.as_ref())?;
        let mut heights = Vec::with_capacity(blocks.len());
        let mut hashes = Vec::with_capacity(blocks.len());
        let mut previous_hashes = Vec::with_capacity(blocks.len());
        let mut roots = Vec::with_capacity(blocks.len());
        let mut weave_sizes = Vec::with_capacity(blocks.len());
        for block in blocks {
            heights.push(sql_height(block.height)?);
            hashes.push(block.hash.as_slice());
            previous_hashes.push(block.previous_hash.as_deref());
            roots.push(block.tx_root.as_slice());
            weave_sizes.push(block.weave_size.to_string());
        }
        let parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
            &[&heights, &hashes, &previous_hashes, &roots, &weave_sizes];
        transaction
            .execute(
                "INSERT INTO public.blocks (height, hash, previous_hash, tx_root, weave_size)
                 SELECT height, hash, previous_hash, tx_root, weave_size::public.uint128
                 FROM unnest($1::bigint[], $2::bytea[], $3::bytea[], $4::bytea[], $5::text[])
                      AS incoming(height, hash, previous_hash, tx_root, weave_size)
                 ON CONFLICT (hash) DO NOTHING",
                parameters,
            )
            .await?;
        let conflict = transaction
            .query_opt(
                "SELECT incoming.height
                 FROM unnest($1::bigint[], $2::bytea[], $3::bytea[], $4::bytea[], $5::text[])
                      AS incoming(height, hash, previous_hash, tx_root, weave_size)
                 JOIN public.blocks b ON b.hash = incoming.hash
                 WHERE ROW(b.height, b.previous_hash, b.tx_root, b.weave_size)
                     IS DISTINCT FROM
                       ROW(incoming.height, incoming.previous_hash, incoming.tx_root,
                           incoming.weave_size::numeric)
                 LIMIT 1",
                parameters,
            )
            .await?;
        if let Some(row) = conflict {
            anyhow::bail!(
                "conflicting immutable block at height {}",
                row.get::<_, i64>(0)
            );
        }
        transaction
            .execute(
                "INSERT INTO public.canonical_blocks (height, block_hash)
                 SELECT * FROM unnest($1::bigint[], $2::bytea[])",
                &[&heights, &hashes],
            )
            .await
            .context("conflicting canonical block in batch")?;
        let through = sql_height(blocks.last().context("empty block-index batch")?.height)?;
        transaction
            .execute(
                "UPDATE public.block_index_state SET imported_through = $1 WHERE singleton",
                &[&through],
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    pub(crate) async fn pending_metadata_blocks(
        &self,
        start: u64,
        end: u64,
        limit: usize,
    ) -> Result<Vec<IndexBlock>> {
        ensure!(start <= end, "metadata range is reversed");
        ensure!(
            (1..=METADATA_BATCH_SIZE).contains(&limit),
            "metadata query limit must be between 1 and 256"
        );
        self.client
            .query(
                "SELECT b.height, b.hash, b.previous_hash, b.tx_root, b.weave_size::text
                 FROM public.block_index_state s
                 JOIN public.canonical_blocks c
                   ON c.height >= s.start_height AND c.height <= s.imported_through
                 JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
                 WHERE s.singleton AND c.height BETWEEN $1 AND $2 AND NOT c.metadata_complete
                 ORDER BY c.height LIMIT $3",
                &[
                    &sql_height(start)?,
                    &sql_height(end)?,
                    &i64::try_from(limit)?,
                ],
            )
            .await?
            .iter()
            .map(|row| block_from_row(row, 0))
            .collect()
    }

    pub(crate) async fn record_block_metadata(
        &mut self,
        block: &IndexBlock,
        timestamp: u64,
        transaction_ids: &[Vec<u8>],
    ) -> Result<()> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        Self::write_block_metadata(&transaction, block, timestamp, transaction_ids).await?;
        transaction.commit().await?;
        Ok(())
    }

    pub(crate) async fn record_bundle_root(
        &mut self,
        block: &IndexBlock,
        timestamp: u64,
        transaction_ids: &[Vec<u8>],
        object: &ObjectMetadata,
        source: &str,
    ) -> Result<()> {
        ensure!(
            object.kind == 0 && transaction_ids.contains(&object.id),
            "bundle root is absent from authenticated block membership"
        );
        let objects = std::slice::from_ref(object);
        let mut tags = self.intern_tags_owned(objects).await?;
        loop {
            let result = self
                .write_bundle_root(
                    block,
                    timestamp,
                    transaction_ids,
                    source,
                    objects,
                    &tags.keys,
                )
                .await;
            if !tags.invalidate_on_error(&self.tag_cache, &result) {
                return result;
            }
            tags = self.intern_tags(objects, false).await?;
        }
    }

    async fn write_bundle_root(
        &mut self,
        block: &IndexBlock,
        timestamp: u64,
        transaction_ids: &[Vec<u8>],
        source: &str,
        objects: &[ObjectMetadata],
        tags: &TagMappings,
    ) -> Result<()> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let stored_source: String = transaction
            .query_opt(
                "SELECT source FROM public.block_index_state WHERE singleton",
                &[],
            )
            .await?
            .context("block index is not initialized")?
            .try_get(0)?;
        ensure!(
            stored_source == source,
            "trusted node source does not match stored import"
        );
        Self::write_block_metadata(&transaction, block, timestamp, transaction_ids).await?;
        Self::write_objects_with_keys(&mut self.write_statements.on(&transaction), objects, tags)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn write_block_metadata(
        transaction: &Transaction<'_>,
        block: &IndexBlock,
        timestamp: u64,
        transaction_ids: &[Vec<u8>],
    ) -> Result<()> {
        let height = sql_height(block.height)?;
        transaction
            .query_opt(
                "SELECT singleton FROM public.block_index_state
                 WHERE singleton AND checkpoint_height<$1 FOR KEY SHARE",
                &[&height],
            )
            .await?;
        let timestamp = i64::try_from(timestamp).context("timestamp exceeds PostgreSQL bigint")?;
        let count = i32::try_from(transaction_ids.len()).context("too many block transactions")?;
        ensure!(
            transaction_ids.iter().all(|id| id.len() == 32),
            "transaction ID must be 32 bytes"
        );
        let row = transaction
            .query_opt(
                "SELECT b.height, b.hash, b.previous_hash, b.tx_root, b.weave_size::text, b.timestamp
                 FROM public.block_index_state s
                 JOIN public.canonical_blocks c
                   ON c.height >= s.start_height AND c.height <= s.imported_through
                 JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
                 WHERE s.singleton AND c.height = $1 FOR UPDATE OF b",
                &[&height],
            )
            .await?
            .context("metadata block is outside the imported canonical index")?;
        ensure!(
            block_from_row(&row, 0)? == *block,
            "metadata block conflicts with the imported canonical index"
        );
        let stored_timestamp: Option<i64> = row.try_get(5)?;
        ensure!(
            stored_timestamp.is_none_or(|stored| stored == timestamp),
            "conflicting immutable block timestamp"
        );
        let mut identities: Vec<_> = transaction_ids.iter().map(Vec::as_slice).collect();
        identities.sort_unstable();
        identities.dedup();
        if stored_timestamp.is_none() {
            for ids in identities.chunks(ROW_BATCH_SIZE) {
                Self::lock_bundle_roots(transaction, ids).await?;
            }
            Self::lock_object_ids(transaction, &identities).await?;
            for (batch, ids) in transaction_ids.chunks(ROW_BATCH_SIZE).enumerate() {
                let ids: Vec<_> = ids.iter().map(Vec::as_slice).collect();
                let offset = i64::try_from(batch * ROW_BATCH_SIZE)?;
                transaction
                    .execute(
                        "INSERT INTO public.block_transactions (block_hash, position, object_key)
                         SELECT $1, ($3 + incoming.ordinality - 1)::integer, o.key
                         FROM unnest($2::bytea[]) WITH ORDINALITY AS incoming(id, ordinality)
                         JOIN public.objects o ON public.object_id_prefix(o.id)=public.object_id_prefix(incoming.id)
                           AND o.id=incoming.id AND o.kind=0 AND o.metadata_complete
                         ON CONFLICT (block_hash, position) DO NOTHING",
                        &[&block.hash, &ids, &offset],
                    )
                    .await?;
                transaction
                    .execute(
                        "INSERT INTO public.pending_block_transactions
                             (block_hash, block_height, position, id)
                         SELECT $1, $4, ($3 + incoming.ordinality - 1)::integer, incoming.id
                         FROM unnest($2::bytea[]) WITH ORDINALITY AS incoming(id, ordinality)
                         WHERE NOT EXISTS (
                             SELECT 1 FROM public.objects o
                             WHERE public.object_id_prefix(o.id)=public.object_id_prefix(incoming.id)
                               AND o.id=incoming.id
                         )
                         ORDER BY incoming.id
                         ON CONFLICT (block_hash, position) DO NOTHING",
                        &[&block.hash, &ids, &offset, &height],
                    )
                    .await?;
            }
        }
        for (batch, ids) in transaction_ids.chunks(ROW_BATCH_SIZE).enumerate() {
            let ids: Vec<_> = ids.iter().map(Vec::as_slice).collect();
            let offset = i64::try_from(batch * ROW_BATCH_SIZE)?;
            let conflict = transaction
                .query_opt(
                    "SELECT incoming.ordinality
                     FROM unnest($2::bytea[]) WITH ORDINALITY AS incoming(id, ordinality)
                     LEFT JOIN public.block_transactions bt
                       ON bt.block_hash = $1 AND bt.position = $3 + incoming.ordinality - 1
                     LEFT JOIN public.objects o ON o.key = bt.object_key
                     LEFT JOIN public.pending_block_transactions p
                       ON p.block_hash = $1 AND p.position = $3 + incoming.ordinality - 1
                     WHERE NOT (
                         (bt.object_key IS NOT NULL AND p.id IS NULL
                          AND o.id=incoming.id AND o.kind=0::smallint AND o.metadata_complete)
                         OR (bt.object_key IS NULL AND p.id=incoming.id)
                     )
                     LIMIT 1",
                    &[&block.hash, &ids, &offset],
                )
                .await?;
            ensure!(conflict.is_none(), "conflicting immutable block membership");
        }
        let stored_count: i64 = transaction
            .query_one(
                "SELECT (SELECT count(*) FROM public.block_transactions WHERE block_hash = $1)
                      + (SELECT count(*) FROM public.pending_block_transactions WHERE block_hash = $1)",
                &[&block.hash],
            )
            .await?
            .try_get(0)?;
        ensure!(
            stored_count == i64::from(count),
            "conflicting immutable block membership count"
        );
        {
            for ids in identities.chunks(ROW_BATCH_SIZE) {
                transaction
                    .execute(
                        "INSERT INTO public.canonical_placements AS placement
                            (object_key, block_height, position, kind, id)
                         SELECT o.key, $3, min(bt.position), o.kind, o.id
                         FROM public.objects o
                         JOIN public.block_transactions bt ON bt.object_key = o.key
                         WHERE bt.block_hash = $1 AND o.id = ANY($2::bytea[])
                         GROUP BY o.key ORDER BY o.id
                         ON CONFLICT (object_key) DO UPDATE
                         SET block_height = EXCLUDED.block_height, position = EXCLUDED.position,
                             kind = EXCLUDED.kind, id = EXCLUDED.id
                         WHERE ROW(EXCLUDED.block_height, EXCLUDED.position)
                             < ROW(placement.block_height, placement.position)",
                        &[&block.hash, &ids, &height],
                    )
                    .await?;
            }
            transaction
                .execute(
                    "UPDATE public.blocks SET timestamp = $2 WHERE hash = $1",
                    &[&block.hash, &timestamp],
                )
                .await?;
            // A root can first be observed in a later block, then gain an earlier placement.
            let has_children: bool = transaction
                .query_one(
                    "SELECT EXISTS (
                         SELECT 1 FROM public.block_transactions bt
                         JOIN public.item_locations l ON l.root_key=bt.object_key
                         WHERE bt.block_hash=$1
                     )",
                    &[&block.hash],
                )
                .await?
                .try_get(0)?;
            let mut after = 0_i64;
            if has_children {
                loop {
                    let keys = transaction
                        .query(
                            "WITH candidates AS MATERIALIZED (
                         SELECT l.object_key
                         FROM public.block_transactions bt
                         JOIN public.item_locations l ON l.root_key=bt.object_key
                         WHERE bt.block_hash=$1 AND l.object_key>$2
                     )
                     SELECT DISTINCT object_key FROM candidates
                     ORDER BY object_key LIMIT 256",
                            &[&block.hash, &after],
                        )
                        .await?
                        .iter()
                        .map(|row| row.try_get(0))
                        .collect::<std::result::Result<Vec<i64>, _>>()?;
                    let Some(&last) = keys.last() else {
                        break;
                    };
                    Self::refresh_item_placements(transaction, &keys).await?;
                    after = last;
                }
            }
        }
        transaction.execute(
            "UPDATE public.canonical_blocks SET metadata_complete=true WHERE height=$1 AND block_hash=$2",
            &[&height, &block.hash],
        ).await?;
        Ok(())
    }

    pub(crate) async fn pending_transactions(
        &self,
        start: u64,
        end: u64,
        limit: usize,
        excluded_heights: &[u64],
    ) -> Result<Vec<(Vec<u8>, u64)>> {
        ensure!(start <= end, "metadata range is reversed");
        ensure!(
            (1..=METADATA_BATCH_SIZE).contains(&limit),
            "metadata query limit must be between 1 and 256"
        );
        let excluded_heights = excluded_heights
            .iter()
            .copied()
            .map(sql_height)
            .collect::<Result<Vec<_>>>()?;
        // Keep LIMIT from driving a full scan when no transactions are pending.
        self.client
            .query(
                "WITH pending AS MATERIALIZED (
                     SELECT p.id, c.height AS block_height, p.position
                     FROM public.pending_block_transactions p
                     JOIN public.canonical_blocks c
                       ON c.height = p.block_height AND c.block_hash = p.block_hash
                     JOIN public.block_index_state s
                       ON s.singleton AND c.height >= s.start_height AND c.height <= s.imported_through
                 ), earliest AS MATERIALIZED (
                     SELECT DISTINCT ON (id) id, block_height, position
                     FROM pending
                     ORDER BY id, block_height, position
                 ), candidates AS MATERIALIZED (
                     SELECT e.id, e.block_height, e.position
                     FROM earliest e
                     WHERE NOT (e.block_height = ANY($4::bigint[]))
                       AND EXISTS (
                           SELECT 1 FROM pending r
                           WHERE r.id = e.id AND r.block_height BETWEEN $1 AND $2
                       )
                     ORDER BY e.block_height, e.position, e.id
                 )
                 SELECT id, block_height FROM candidates LIMIT $3",
                &[
                    &sql_height(start)?,
                    &sql_height(end)?,
                    &i64::try_from(limit)?,
                    &excluded_heights,
                ],
            )
            .await?
            .iter()
            .map(|row| Ok((row.try_get(0)?, u64::try_from(row.try_get::<_, i64>(1)?)?)))
            .collect()
    }

    pub(crate) async fn bundle_scan_cursor(&self) -> Result<Option<BundleScan>> {
        self.client
            .query_opt(
                "SELECT bundle_scan_boundary,
                    bundle_cursor_height,bundle_cursor_position,bundle_cursor_kind,bundle_cursor_id,
                    bundle_backfill_height,bundle_backfill_position,bundle_backfill_kind,bundle_backfill_id
                 FROM public.block_index_state WHERE singleton AND bundle_scan_boundary IS NOT NULL",
                &[],
            )
            .await?
            .map(|row| {
                let cursor = |offset| -> Result<Option<BundleCursor>> {
                    Ok(row.try_get::<_, Option<i64>>(offset)?.map(|height| BundleCursor {
                        height,
                        position: row.get(offset + 1),
                        kind: row.get(offset + 2),
                        id: row.get(offset + 3),
                    }))
                };
                Ok(BundleScan {
                    boundary: row.try_get(0)?,
                    live: cursor(1)?,
                    backfill: cursor(5)?,
                })
            })
            .transpose()
    }

    pub(crate) async fn save_bundle_scan_cursor(&self, scan: Option<&BundleScan>) -> Result<()> {
        let live = scan.and_then(|scan| scan.live.as_ref());
        let backfill = scan.and_then(|scan| scan.backfill.as_ref());
        let updated = self.client.execute(
            "UPDATE public.block_index_state
             SET bundle_scan_boundary=$1,
                 bundle_cursor_height=$2,bundle_cursor_position=$3,bundle_cursor_kind=$4,bundle_cursor_id=$5,
                 bundle_backfill_height=$6,bundle_backfill_position=$7,bundle_backfill_kind=$8,bundle_backfill_id=$9
             WHERE singleton",
            &[&scan.map(|scan| scan.boundary),
              &live.map(|c| c.height), &live.map(|c| c.position),
              &live.map(|c| c.kind), &live.map(|c| c.id.as_slice()),
              &backfill.map(|c| c.height), &backfill.map(|c| c.position),
              &backfill.map(|c| c.kind), &backfill.map(|c| c.id.as_slice())],
        ).await?;
        ensure!(
            updated == 1,
            "bundle scan progress requires an initialized block index"
        );
        Ok(())
    }

    pub(crate) async fn pending_bundles_after(
        &self,
        after: Option<&BundleCursor>,
        range: Option<(u64, u64)>,
        descending: bool,
    ) -> Result<BundlePage> {
        ensure!(
            after.is_none_or(|c| c.id.len() == 32
                && c.height >= 0
                && c.position >= 0
                && matches!(c.kind, 0 | 1)),
            "invalid bundle scan cursor"
        );
        ensure!(
            range.is_none_or(|(start, end)| start <= end),
            "bundle range is reversed"
        );
        let start = range.map(|(start, _)| sql_height(start)).transpose()?;
        let end = range.map(|(_, end)| sql_height(end)).transpose()?;
        // Limit each canonical block before advancing; nested items never drive this scan.
        // bundle_totals counts the same roots, so fully completed heights skip the per-tx walk.
        // A per-height filter keeps the ordered block scan so LIMIT stops early in dense spans.
        const FORWARD: &str =
            "SELECT roots.id,c.height AS block_height,roots.position,0::smallint AS kind,roots.data_size
             FROM public.canonical_blocks c
             JOIN public.blocks b ON b.hash=c.block_hash AND b.height=c.height AND b.timestamp IS NOT NULL
             CROSS JOIN LATERAL (
                 SELECT p.id,bt.position,o.data_size::text AS data_size
                 FROM public.block_transactions bt
                 JOIN LATERAL (SELECT o.data_size FROM public.objects o
                     WHERE o.key=bt.object_key AND o.kind=0 AND o.metadata_complete AND o.is_bundle LIMIT 1) o ON true
                 JOIN LATERAL (SELECT p.id FROM public.canonical_placements p
                     WHERE p.object_key=bt.object_key AND p.block_height=c.height
                         AND p.position=bt.position AND p.kind=0 LIMIT 1) p ON true
                 WHERE bt.block_hash=c.block_hash
                     AND ($1::bigint IS NULL OR (c.height,bt.position,0::smallint,p.id)>($1,$2::integer,$3::smallint,$4::bytea))
                     AND (SELECT true FROM public.bundle_progress bp
                         WHERE bp.root_key=bt.object_key AND bp.complete LIMIT 1) IS NOT TRUE
                 ORDER BY bt.position LIMIT 64
             ) roots
             WHERE c.height>(SELECT start_height FROM public.block_index_state WHERE singleton)
                 AND c.height<=(SELECT imported_through FROM public.block_index_state WHERE singleton)
                 AND ($1::bigint IS NULL OR c.height >= $1)
                 AND ($5::bigint IS NULL OR c.height BETWEEN $5 AND $6)
                 AND (SELECT sum(t.roots)>sum(t.completed) FROM public.bundle_totals t
                     WHERE t.height=c.height)
             ORDER BY c.height,roots.position LIMIT 64";
        static REVERSE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            FORWARD
                .replace(")>(", ")<(")
                .replace("c.height >= $1", "c.height <= $1")
                .replace(
                    "ORDER BY bt.position LIMIT",
                    "ORDER BY bt.position DESC LIMIT",
                )
                .replace(
                    "ORDER BY c.height,roots.position LIMIT",
                    "ORDER BY c.height DESC,roots.position DESC LIMIT",
                )
        });
        let rows = self
            .client
            .query(
                if descending {
                    REVERSE.as_str()
                } else {
                    FORWARD
                },
                &[
                    &after.map(|c| c.height),
                    &after.map(|c| c.position),
                    &after.map(|c| c.kind),
                    &after.map(|c| c.id.as_slice()),
                    &start,
                    &end,
                ],
            )
            .await?;
        let after = rows
            .last()
            .map(|row| {
                Ok::<_, anyhow::Error>(BundleCursor {
                    height: row.try_get(1)?,
                    position: row.try_get(2)?,
                    kind: row.try_get(3)?,
                    id: row.try_get(0)?,
                })
            })
            .transpose()?;
        let roots = rows
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get(0)?,
                    u64::try_from(row.try_get::<_, i64>(1)?)?,
                    row.try_get::<_, String>(4)?.parse()?,
                ))
            })
            .collect::<Result<_>>()?;
        Ok(BundlePage {
            roots,
            after,
            live_scanned_height: None,
        })
    }

    pub(crate) async fn metadata_height(&self) -> Result<Option<u64>> {
        let Some(state) = self.state().await? else {
            return Ok(None);
        };
        let Some(through) = state.imported_through else {
            return Ok(None);
        };
        let blocks = self
            .pending_metadata_blocks(state.start_height, through, 1)
            .await?;
        let transactions = self
            .pending_transactions(state.start_height, through, 1, &[])
            .await?;
        let pending = blocks
            .first()
            .map(|block| block.height)
            .into_iter()
            .chain(transactions.first().map(|(_, height)| *height))
            .min();
        Ok(match pending {
            Some(height) if height <= state.start_height => None,
            Some(height) => Some(height - 1),
            None => Some(through),
        })
    }

    pub(crate) async fn pending_bundle_scan(
        &self,
        scan: &BundleScan,
        start: u64,
    ) -> Result<(BundlePage, bool)> {
        // Bound each page so long runs of completed roots cannot outlast the statement timeout.
        const SPAN: u64 = 1_000;
        let boundary = u64::try_from(scan.boundary)?;
        let metadata = self.metadata_height().await?.unwrap_or(0);
        let mut live_scanned_height = None;
        if boundary < metadata && start <= metadata {
            let low = start.max(boundary + 1);
            let from = match &scan.live {
                Some(cursor) => u64::try_from(cursor.height)?.max(low),
                None => low,
            };
            let high = metadata.min(from.saturating_add(SPAN - 1));
            let mut live = self
                .pending_bundles_after(scan.live.as_ref(), Some((low, high)), false)
                .await?;
            if live.after.is_none() && high < metadata {
                live.after = Some(BundleCursor {
                    height: i64::try_from(high)?,
                    position: i32::MAX,
                    kind: 1,
                    id: vec![u8::MAX; 32],
                });
            }
            if let Some(after) = &live.after {
                live.live_scanned_height = Some(u64::try_from(after.height)?);
                return Ok((live, false));
            }
            live_scanned_height = Some(metadata);
        }
        let end = boundary.min(metadata);
        if start > end {
            return Ok((
                BundlePage {
                    roots: Vec::new(),
                    after: None,
                    live_scanned_height,
                },
                true,
            ));
        }
        let top = match &scan.backfill {
            Some(cursor) => u64::try_from(cursor.height)?.min(end),
            None => end,
        };
        let low = start.max(top.saturating_sub(SPAN - 1));
        let mut page = self
            .pending_bundles_after(scan.backfill.as_ref(), Some((low, end)), true)
            .await?;
        if page.after.is_none() && low > start {
            page.after = Some(BundleCursor {
                height: i64::try_from(low)?,
                position: 0,
                kind: 0,
                id: vec![0; 32],
            });
        }
        page.live_scanned_height = live_scanned_height;
        Ok((page, true))
    }

    pub(crate) async fn bundle_status(
        &self,
        id: &[u8],
    ) -> Result<Option<(u64, u128, bool, crate::BundleFormat)>> {
        ensure!(id.len() == 32, "bundle root ID must be 32 bytes");
        self.client
            .query_opt(&bundle_lookup_sql(), &[&id])
            .await?
            .map(|row| {
                Ok((
                    u64::try_from(row.try_get::<_, i64>(1)?)?,
                    row.try_get::<_, String>(2)?.parse()?,
                    row.try_get(3)?,
                    if row.try_get(4)? {
                        crate::BundleFormat::Json
                    } else {
                        crate::BundleFormat::Binary
                    },
                ))
            })
            .transpose()
    }

    pub(crate) async fn bundle_data_root(&self, id: &[u8]) -> Result<Option<Vec<u8>>> {
        self.client
            .query_one(
                "SELECT data_root FROM public.objects
                 WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=$1
                   AND kind=0 AND metadata_complete",
                &[&id],
            )
            .await?
            .try_get(0)
            .map_err(Into::into)
    }

    pub(crate) async fn bundle_complete(&self, id: &[u8]) -> Result<bool> {
        Ok(self
            .bundle_status(id)
            .await?
            .is_some_and(|(_, _, complete, _)| complete))
    }

    #[cfg(test)]
    pub(crate) async fn commit_bundle_batch(
        &mut self,
        root_id: &[u8],
        objects: &[ObjectMetadata],
        locations: &[BundleLocation],
        complete: bool,
    ) -> Result<()> {
        self.commit_bundle_batch_with_tags(root_id, objects, locations, complete, None)
            .await
    }

    pub(crate) async fn commit_bundle_batch_with_tags(
        &mut self,
        root_id: &[u8],
        objects: &[ObjectMetadata],
        locations: &[BundleLocation],
        complete: bool,
        pre_interned: Option<ResolvedBatchTags>,
    ) -> Result<()> {
        ensure!(root_id.len() == 32, "bundle root ID must be 32 bytes");
        ensure!(
            locations.len() <= MAX_BUNDLE_BATCH_SIZE && objects.len() <= MAX_BUNDLE_BATCH_SIZE,
            "bundle batch exceeds {MAX_BUNDLE_BATCH_SIZE} occurrences or objects"
        );
        let mut locations: Vec<_> = locations.iter().collect();
        locations.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        ensure!(
            locations
                .windows(2)
                .all(|pair| pair[0].path != pair[1].path),
            "duplicate bundle path in batch"
        );
        let metadata: std::collections::BTreeMap<_, _> = objects
            .iter()
            .map(|object| (object.id.as_slice(), object))
            .collect();
        let located: HashSet<&[u8]> = locations
            .iter()
            .map(|location| location.id.as_slice())
            .collect();
        for object in objects {
            ensure!(
                object.kind == 1
                    && object.id != root_id
                    && object.format.is_none()
                    && object.quantity.is_none()
                    && object.reward.is_none()
                    && object.denomination.is_none()
                    && object.data_root.is_none(),
                "bundle metadata must describe data items"
            );
            ensure!(
                located.contains(object.id.as_slice()),
                "bundle metadata has no occurrence"
            );
        }
        for location in &locations {
            ensure!(
                location.id.len() == 32 && location.parent_id.len() == 32,
                "bundle item and parent IDs must be 32 bytes"
            );
            let object = metadata
                .get(location.id.as_slice())
                .context("bundle occurrence lacks metadata")?;
            ensure!(
                (1..=crate::MAX_BUNDLE_DEPTH).contains(&location.path.len())
                    && location.path.last() == Some(&location.item_offset)
                    && location.item_offset > 0
                    && (location.json || location.item_offset >= 96)
                    && location.data_offset > 0
                    && location
                        .item_size
                        .checked_sub(location.data_offset)
                        .is_some_and(|remaining| if location.json {
                            object.data_size <= remaining
                        } else {
                            object.data_size == remaining
                        }),
                "invalid bundle item path, offsets or size"
            );
            ensure!(
                (location.path.len() == 1) == (location.parent_id == root_id),
                "bundle occurrence has an invalid parent"
            );
        }
        let mut tags = match pre_interned {
            Some(mut tags)
                if tags.source.ptr_eq(&Arc::downgrade(&self.tag_cache))
                    && tags.generation == self.tag_cache.generation() =>
            {
                // A committed lookahead result may also have gone stale while queued.
                tags.used_cache = tags.keys.iter().any(|map| !map.is_empty());
                tags
            }
            Some(_) => self.intern_tags(objects, false).await?,
            None => self.intern_tags_owned(objects).await?,
        };
        loop {
            let result = self
                .write_bundle_batch(root_id, objects, &locations, complete, &tags.keys)
                .await;
            if !tags.invalidate_on_error(&self.tag_cache, &result) {
                return result;
            }
            tags = self.intern_tags(objects, false).await?;
        }
    }

    async fn write_bundle_batch(
        &mut self,
        root_id: &[u8],
        objects: &[ObjectMetadata],
        locations: &[&BundleLocation],
        complete: bool,
        tags: &TagMappings,
    ) -> Result<()> {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let mut sql = self.write_statements.on(&transaction);
        let (root_key, height, position, was_complete) =
            crate::profiling::measure(crate::profiling::Stage::MetadataAdmission, async {
                transaction.batch_execute("SET LOCAL statement_timeout='60s'").await?;
                // Stable placements cannot be rewound. Otherwise acquire the chain guard before the root lock.
                sql.query_opt("SELECT s.singleton FROM public.block_index_state s
                    WHERE s.singleton AND NOT EXISTS (
                        SELECT 1 FROM public.objects o JOIN public.canonical_placements p ON p.object_key=o.key
                        WHERE public.object_id_prefix(o.id)=public.object_id_prefix($1) AND o.id=$1
                          AND p.block_height<=s.checkpoint_height)
                    FOR KEY SHARE OF s", &[&root_id]).await?;
                let roots: &[&[u8]] = &[root_id];
                sql.query(LOCK_BUNDLE_ROOTS, &[&roots]).await?;
                // Read both canonical membership and progress after waiting. Pin the exact placement for new items.
                static ROOT: LazyLock<String> = LazyLock::new(|| bundle_lookup_sql() + " FOR SHARE OF p");
                let root = sql.query_opt(&ROOT, &[&root_id]).await?
                    .context("bundle root lacks completed canonical metadata")?;
                let root_key: i64 = root.try_get(5)?;
                let root_size: u128 = root.try_get::<_, String>(2)?.parse()?;
                let root_json: bool = root.try_get(4)?;
                for location in locations {
                    if location.path.len() == 1 {
                        ensure!(
                            location.json == root_json
                                && location
                                    .item_offset
                                    .checked_add(location.item_size)
                                    .is_some_and(|end| end <= root_size),
                            "bundle occurrence format or root bounds differ"
                        );
                    }
                }
                let progress: Option<bool> = root.try_get(7)?;
                let initially_complete = complete && locations.is_empty();
                if progress.is_none() {
                    sql.execute("INSERT INTO public.bundle_progress (root_key,complete) VALUES ($1,$2)",
                        &[&root_key, &initially_complete]).await?;
                }
                Ok((root_key, root.try_get::<_, i64>(1)?, root.try_get::<_, i32>(6)?,
                    progress.unwrap_or(initially_complete)))
            }).await?;
        if !locations.is_empty() {
            let keys = Self::write_objects_with_keys(&mut sql, objects, tags).await?;
            crate::profiling::measure(
                crate::profiling::Stage::BundlePlacement,
                Self::write_occurrences(
                    &mut sql,
                    root_id,
                    root_key,
                    height,
                    position,
                    was_complete,
                    &keys,
                    locations,
                ),
            )
            .await?;
        }
        if complete && !was_complete {
            let updated = sql.execute("UPDATE public.bundle_progress SET complete=true WHERE root_key=$1 AND NOT complete",
                &[&root_key]).await?;
            ensure!(updated == 1, "bundle progress changed during ingestion");
        }
        crate::profiling::measure(crate::profiling::Stage::MetadataCommit, async {
            transaction.commit().await?;
            Ok(())
        })
        .await
    }

    async fn query_occurrences(
        sql: &mut BatchSql<'_, '_>,
        statement: &'static str,
        root_key: i64,
        rows: &[&Occurrence<'_>],
    ) -> Result<Vec<Row>> {
        let objects: Vec<_> = rows.iter().map(|row| row.object.key).collect();
        let parents: Vec<_> = rows.iter().map(|row| row.parent_key).collect();
        let paths: Vec<_> = rows.iter().map(|row| row.path.as_str()).collect();
        let offsets: Vec<_> = rows
            .iter()
            .map(|row| row.location.item_offset.to_string())
            .collect();
        let sizes: Vec<_> = rows
            .iter()
            .map(|row| row.location.item_size.to_string())
            .collect();
        let data: Vec<_> = rows
            .iter()
            .map(|row| row.location.data_offset.to_string())
            .collect();
        let json: Vec<_> = rows.iter().map(|row| row.location.json).collect();
        sql.query(
            statement,
            &[
                &root_key, &objects, &parents, &paths, &offsets, &sizes, &data, &json,
            ],
        )
        .await
    }

    async fn write_occurrences(
        sql: &mut BatchSql<'_, '_>,
        root_id: &[u8],
        root_key: i64,
        height: i64,
        position: i32,
        was_complete: bool,
        keys: &WrittenObjects,
        locations: &[&BundleLocation],
    ) -> Result<()> {
        let missing_parents: BTreeSet<_> = locations
            .iter()
            .map(|location| location.parent_id.as_slice())
            .filter(|&id| id != root_id && !keys.contains_key(id))
            .collect();
        let mut parents = HashMap::new();
        if !missing_parents.is_empty() {
            let ids: Vec<_> = missing_parents.into_iter().collect();
            for row in sql.query("SELECT o.id,o.key FROM unnest($1::bytea[]) requested(id)
                    JOIN public.objects o ON public.object_id_prefix(o.id)=public.object_id_prefix(requested.id)
                      AND o.id=requested.id AND o.metadata_complete", &[&ids]).await? {
                parents.insert(row.try_get::<_, Vec<u8>>(0)?, row.try_get::<_, i64>(1)?);
            }
        }
        let rows = locations
            .iter()
            .map(|&location| {
                let parent_key = if location.parent_id == root_id {
                    root_key
                } else if let Some(parent) = keys.get(&location.parent_id) {
                    parent.key
                } else {
                    *parents
                        .get(&location.parent_id)
                        .context("missing bundle parent")?
                };
                Ok(Occurrence {
                    location,
                    object: *keys
                        .get(&location.id)
                        .context("bundle occurrence lacks verified object")?,
                    parent_key,
                    path: format!(
                        "{{{}}}",
                        location
                            .path
                            .iter()
                            .map(u128::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        const INPUT: &str = "unnest($2::bigint[], $3::bigint[], $4::text[], $5::text[],
            $6::text[], $7::text[], $8::boolean[]) AS incoming(
            object_key, parent_key, path, item_offset, item_size, data_offset, json)";
        static INSERT: LazyLock<String> = LazyLock::new(|| {
            format!(
                "INSERT INTO public.item_locations
                (object_key, parent_key, root_key, path, item_offset, item_size, data_offset, json)
             SELECT object_key, parent_key, $1, path::numeric[], item_offset::public.uint128,
                    item_size::public.uint128, data_offset::public.uint128, json
             FROM {INPUT} ORDER BY path::numeric[]
             ON CONFLICT (root_key,path) DO NOTHING RETURNING key,object_key,path::text"
            )
        });
        static MATCH: LazyLock<String> = LazyLock::new(|| {
            format!(
            "SELECT l.key FROM {INPUT}
             JOIN public.item_locations l ON l.root_key=$1 AND l.path=incoming.path::numeric[]
             WHERE ROW(l.object_key,l.parent_key,l.item_offset,l.item_size,l.data_offset,l.json)
                IS NOT DISTINCT FROM ROW(incoming.object_key,incoming.parent_key,incoming.item_offset::numeric,
                    incoming.item_size::numeric,incoming.data_offset::numeric,incoming.json)"
        )
        });
        let all: Vec<_> = rows.iter().collect();
        let inserted = Self::query_occurrences(sql, &INSERT, root_key, &all).await?;
        ensure!(
            !was_complete || inserted.is_empty(),
            "completed bundle cannot acquire new occurrences"
        );
        let mut inserted_paths = HashMap::with_capacity(inserted.len());
        let mut new_locations = Vec::with_capacity(inserted.len());
        for row in inserted {
            let key: i64 = row.try_get(0)?;
            new_locations.push(key);
            inserted_paths.insert(
                row.try_get::<_, String>(2)?,
                (key, row.try_get::<_, i64>(1)?),
            );
        }
        let mut first_inserted = HashMap::new();
        let mut existing = Vec::new();
        // The input is already sorted by numeric path, not its wire representation.
        for row in all {
            if let Some(&(location_key, object_key)) = inserted_paths.get(&row.path) {
                ensure!(
                    object_key == row.object.key,
                    "conflicting inserted bundle occurrence"
                );
                first_inserted.entry(object_key).or_insert(location_key);
            } else {
                existing.push(row);
            }
        }
        if !existing.is_empty() {
            let matched = Self::query_occurrences(sql, &MATCH, root_key, &existing).await?;
            ensure!(
                matched.len() == existing.len(),
                "conflicting immutable bundle occurrence or missing parent"
            );
        }
        let nested: Vec<_> = rows
            .iter()
            .filter(|row| row.location.path.len() > 1)
            .map(|row| row.path.as_str())
            .collect();
        if !nested.is_empty() {
            static ANCESTRY: LazyLock<String> = LazyLock::new(|| {
                format!(
                    "WITH selected_locations AS MATERIALIZED (
                 SELECT l.key,l.parent_key,l.root_key,l.parent_path,l.item_offset,l.item_size,l.json
                 FROM unnest($2::text[]) incoming(path)
                 JOIN public.item_locations l ON l.root_key=$1 AND l.path=incoming.path::numeric[]
             ), requested_tags AS MATERIALIZED (
                 SELECT parents.parent_key AS object_key,
                     translate(encode(n.value,'escape'),
                         'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz') AS name,
                     v.value
                 FROM (SELECT DISTINCT parent_key FROM selected_locations) parents
                 JOIN LATERAL public.read_object_tags(parents.parent_key) t ON true
                 JOIN public.tag_names n ON n.key=t.name_key
                 JOIN public.tag_values v ON v.key=t.value_key
             ), formats AS ({BUNDLE_FORMAT_FLAGS})
             SELECT l.key FROM selected_locations l
             LEFT JOIN public.item_locations p ON p.root_key=l.root_key AND p.path=l.parent_path
             JOIN public.objects requested ON requested.key=l.parent_key
             LEFT JOIN formats format ON format.object_key=l.parent_key
             WHERE (
                 NOT coalesce(format.is_binary<>format.is_json,false)
                 OR format.is_json IS DISTINCT FROM l.json OR NOT requested.metadata_complete
                 OR (l.parent_path IS NOT NULL AND p.object_key IS DISTINCT FROM l.parent_key)
                 OR l.item_offset + l.item_size > requested.data_size)
             LIMIT 1"
                )
            });
            let conflict = sql.query_opt(&ANCESTRY, &[&root_key, &nested]).await?;
            ensure!(
                conflict.is_none(),
                "invalid nested bundle parent, format or offsets"
            );
        }
        if !new_locations.is_empty() {
            let conflict = sql
                .query_opt(&BUNDLE_OVERLAP, &[&root_key, &new_locations])
                .await?;
            ensure!(conflict.is_none(), "overlapping bundle siblings");
        }
        Self::write_bundle_placements(sql, keys, &first_inserted, height, position).await
    }

    async fn write_bundle_placements(
        sql: &mut BatchSql<'_, '_>,
        objects: &WrittenObjects,
        first_inserted: &HashMap<i64, i64>,
        height: i64,
        position: i32,
    ) -> Result<()> {
        const INPUT: &str = "requested AS MATERIALIZED (
            SELECT * FROM unnest($1::bigint[], $2::bytea[], $3::bigint[], $6::boolean[])
                r(object_key,id,inserted_key,is_new))";
        const DIRECT: &str =
            "SELECT object_key,id,$4::bigint AS height,$5::integer AS position,inserted_key AS key
            FROM requested WHERE is_new";
        // Match the schema's placement-filter trigger and backfill: lock all object keys in full ID order.
        const UPSERT: &str = "INSERT INTO public.canonical_placements AS stored
                (object_key,block_height,position,location_key,kind,id)
             SELECT object_key,height,position,key,1,id FROM candidates ORDER BY id,object_key
             ON CONFLICT (object_key) DO UPDATE SET block_height=EXCLUDED.block_height,
                 position=EXCLUDED.position, location_key=EXCLUDED.location_key,
                 kind=EXCLUDED.kind, id=EXCLUDED.id
             WHERE ROW(EXCLUDED.block_height, EXCLUDED.position,
                       (SELECT path FROM public.item_locations WHERE key=EXCLUDED.location_key))
                 < ROW(stored.block_height, stored.position,
                       (SELECT path FROM public.item_locations WHERE key=stored.location_key))";
        static NEW: LazyLock<String> =
            LazyLock::new(|| format!("WITH {INPUT}, candidates AS ({DIRECT}) {UPSERT}"));
        // ON CONFLICT locks its target even when the UPDATE predicate is false.
        // A replay with the exact canonical winner needs no placement write or lock.
        static MIXED: LazyLock<String> = LazyLock::new(|| {
            format!(
            "WITH {INPUT}, old AS MATERIALIZED (
                 SELECT object_key,id,inserted_key IS NOT NULL AS changed FROM requested WHERE NOT is_new),
             roots AS MATERIALIZED (
                 SELECT DISTINCT l.root_key FROM public.item_locations l JOIN old USING(object_key)
             ), chain AS MATERIALIZED (
                 SELECT roots.root_key,cb.height,bt.position FROM roots
                 JOIN public.block_transactions bt ON bt.object_key=roots.root_key
                 JOIN public.blocks b ON b.hash=bt.block_hash AND b.timestamp IS NOT NULL
                 JOIN public.canonical_blocks cb ON cb.height=b.height AND cb.block_hash=b.hash
                 JOIN public.block_index_state s
                   ON s.singleton AND cb.height>s.start_height AND cb.height<=s.imported_through
             ), earliest AS (
                 SELECT DISTINCT ON (l.object_key) l.object_key,old.id,chain.height,chain.position,l.key,old.changed
                 FROM old JOIN public.item_locations l USING(object_key) JOIN chain USING(root_key)
                 ORDER BY l.object_key,chain.height,chain.position,l.path
             ), candidates AS (
                 SELECT e.object_key,e.id,e.height,e.position,e.key FROM earliest e
                 WHERE e.changed OR NOT EXISTS (
                     SELECT 1 FROM public.canonical_placements p WHERE p.object_key=e.object_key
                       AND p.block_height=e.height AND p.position=e.position AND p.location_key=e.key
                       AND p.kind=1 AND p.id=e.id)
                 UNION ALL {DIRECT}
             ) {UPSERT}"
        )
        });
        let mut keys = Vec::with_capacity(objects.len());
        let mut ids = Vec::with_capacity(objects.len());
        let mut locations = Vec::with_capacity(objects.len());
        let mut is_new = Vec::with_capacity(objects.len());
        for (id, object) in objects {
            keys.push(object.key);
            ids.push(id.as_slice());
            let inserted = first_inserted.get(&object.key).copied();
            ensure!(
                !object.is_new || inserted.is_some(),
                "new object has no inserted occurrence"
            );
            locations.push(inserted);
            is_new.push(object.is_new);
        }
        let statement = if is_new.iter().all(|&inserted| inserted) {
            &*NEW
        } else {
            &*MIXED
        };
        sql.execute(
            statement,
            &[&keys, &ids, &locations, &height, &position, &is_new],
        )
        .await?;
        Ok(())
    }

    #[cfg(test)]
    async fn refresh_bundle_placements(
        transaction: &Transaction<'_>,
        keys: &[i64],
        locations: &[i64],
    ) -> Result<()> {
        let mut objects = WrittenObjects::new();
        let mut first_inserted = HashMap::new();
        for row in transaction.query("WITH inserted AS (
                    SELECT DISTINCT ON(object_key) object_key,key FROM public.item_locations
                    WHERE key=ANY($2::bigint[]) ORDER BY object_key,path)
                SELECT o.id,o.key,i.key FROM public.objects o LEFT JOIN inserted i ON i.object_key=o.key
                WHERE o.key=ANY($1::bigint[]) OR i.key IS NOT NULL", &[&keys, &locations]).await? {
            let key = row.try_get(1)?;
            objects.insert(row.try_get(0)?, WrittenObject { key, is_new: false });
            if let Some(location) = row.try_get::<_, Option<i64>>(2)? {
                first_inserted.insert(key, location);
            }
        }
        Self::write_bundle_placements(
            &mut WriteStatements::default().on(transaction),
            &objects,
            &first_inserted,
            0,
            0,
        )
        .await
    }

    async fn refresh_item_placements(transaction: &Transaction<'_>, keys: &[i64]) -> Result<()> {
        transaction.execute(
            "INSERT INTO public.canonical_placements AS stored
                (object_key, block_height, position, location_key, kind, id)
             SELECT candidate.object_key, candidate.height, candidate.position, candidate.key, o.kind, o.id
             FROM (
                 SELECT DISTINCT ON (l.object_key) l.object_key, cb.height, bt.position, l.key
                 FROM public.item_locations l
                 JOIN public.block_transactions bt ON bt.object_key=l.root_key
                 JOIN public.blocks b ON b.hash=bt.block_hash AND b.timestamp IS NOT NULL
                 JOIN public.canonical_blocks cb ON cb.height=b.height AND cb.block_hash=b.hash
                 JOIN public.block_index_state s
                   ON s.singleton AND cb.height > s.start_height AND cb.height <= s.imported_through
                 WHERE l.object_key=ANY($1::bigint[])
                 ORDER BY l.object_key, cb.height, bt.position, l.path
             ) candidate JOIN public.objects o ON o.key=candidate.object_key
             ORDER BY o.id
             ON CONFLICT (object_key) DO UPDATE SET block_height=EXCLUDED.block_height,
                 position=EXCLUDED.position, location_key=EXCLUDED.location_key,
                 kind=EXCLUDED.kind, id=EXCLUDED.id
             WHERE ROW(EXCLUDED.block_height, EXCLUDED.position,
                       (SELECT path FROM public.item_locations WHERE key=EXCLUDED.location_key))
                 < ROW(stored.block_height, stored.position,
                       (SELECT path FROM public.item_locations WHERE key=stored.location_key))",
            &[&keys],
        ).await?;
        Ok(())
    }

    async fn lock_bundle_roots(transaction: &Transaction<'_>, ids: &[&[u8]]) -> Result<()> {
        // Serialize root membership changes with indexing, including roots with no progress row yet.
        transaction.query(LOCK_BUNDLE_ROOTS, &[&ids]).await?;
        Ok(())
    }

    async fn lock_object_ids(transaction: &Transaction<'_>, ids: &[&[u8]]) -> Result<()> {
        // A separate statement gives waiting writers a fresh snapshot before checking full IDs.
        transaction.query(LOCK_OBJECT_IDS, &[&ids]).await?;
        Ok(())
    }

    pub(crate) async fn bundle_location(&self, id: &[u8]) -> Result<Option<IndexedBundle>> {
        ensure!(id.len() == 32, "bundle item ID must be 32 bytes");
        let installed: bool = self
            .client
            .query_one(
                "SELECT to_regclass('public.item_locations') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        if !installed {
            return Ok(None);
        }
        // Read current membership, not just the cached placement, so stale hints fail closed.
        let rows = self.client.query(
            "WITH selected AS (
                SELECT l.*, root.id AS root_id, root.data_size AS root_size, o.data_size AS target_size
                FROM public.objects o
                JOIN public.item_locations l ON l.object_key=o.key
                JOIN public.objects root ON root.key=l.root_key AND root.kind=0 AND root.metadata_complete
                JOIN public.block_transactions bt ON bt.object_key=l.root_key
                JOIN public.blocks b ON b.hash=bt.block_hash AND b.timestamp IS NOT NULL
                JOIN public.canonical_blocks cb ON cb.height=b.height AND cb.block_hash=b.hash
                JOIN public.block_index_state s
                  ON s.singleton AND cb.height > s.start_height AND cb.height <= s.imported_through
                WHERE public.object_id_prefix(o.id)=public.object_id_prefix($1)
                  AND o.id=$1 AND o.kind=1 AND o.metadata_complete
                ORDER BY cb.height, bt.position, l.path LIMIT 1
             )
             SELECT o.id, parent.id, array_to_json(l.path)::text, l.item_offset::text,
                l.item_size::text, l.data_offset::text, l.json,
                selected.root_id, selected.root_size::text, selected.target_size::text,
                o.content_type, o.data_size::text
             FROM selected
             CROSS JOIN LATERAL generate_subscripts(selected.path, 1) AS depth(n)
             JOIN public.item_locations l ON l.root_key=selected.root_key
                AND l.path=selected.path[1:depth.n]
             JOIN public.objects o ON o.key=l.object_key AND o.kind=1 AND o.metadata_complete
             JOIN public.objects parent ON parent.key=l.parent_key AND parent.metadata_complete
             ORDER BY depth.n",
            &[&id],
        ).await?;
        let Some(first) = rows.first() else {
            return Ok(None);
        };
        let root_id: Vec<u8> = first.try_get(7)?;
        let root_size: u128 = first.try_get::<_, String>(8)?.parse()?;
        let data_size: u128 = first.try_get::<_, String>(9)?.parse()?;
        let content_type = rows
            .last()
            .context("missing stored bundle target")?
            .try_get(10)?;
        let mut locations: Vec<BundleLocation> = Vec::with_capacity(rows.len());
        let mut payload_size = root_size;
        for row in rows {
            let location = BundleLocation {
                id: row.try_get(0)?,
                parent_id: row.try_get(1)?,
                path: serde_json::from_str(&row.try_get::<_, String>(2)?)?,
                item_offset: row.try_get::<_, String>(3)?.parse()?,
                item_size: row.try_get::<_, String>(4)?.parse()?,
                data_offset: row.try_get::<_, String>(5)?.parse()?,
                json: row.try_get(6)?,
            };
            let decoded_size: u128 = row.try_get::<_, String>(11)?.parse()?;
            let (parent_id, parent_path) = match locations.last() {
                Some(parent) => (parent.id.as_slice(), parent.path.as_slice()),
                None => (root_id.as_slice(), &[][..]),
            };
            ensure!(
                location.parent_id == parent_id
                    && location.path.len() == locations.len() + 1
                    && location.path.len() <= crate::MAX_BUNDLE_DEPTH
                    && location.path[..location.path.len() - 1] == *parent_path
                    && location.path.last() == Some(&location.item_offset)
                    && location.item_offset > 0
                    && (location.json || location.item_offset >= 96)
                    && location.data_offset > 0
                    && location
                        .item_size
                        .checked_sub(location.data_offset)
                        .is_some_and(|remaining| if location.json {
                            decoded_size <= remaining
                        } else {
                            decoded_size == remaining
                        })
                    && location
                        .item_offset
                        .checked_add(location.item_size)
                        .is_some_and(|end| end <= payload_size),
                "invalid stored bundle parent path, offsets or size"
            );
            payload_size = decoded_size;
            locations.push(location);
        }
        let target = locations.last().context("missing stored bundle target")?;
        ensure!(
            target.id == id && payload_size == data_size,
            "invalid stored bundle target identity or size"
        );
        Ok(Some(IndexedBundle {
            root_id,
            data_size,
            content_type,
            locations,
        }))
    }

    /// Canonical block height and hash of an indexed L1 transaction.
    pub(crate) async fn transaction_placement(&self, id: &[u8]) -> Result<Option<(u64, Vec<u8>)>> {
        ensure!(id.len() == 32, "transaction ID must be 32 bytes");
        let Some(row) = self
            .client
            .query_opt(
                "SELECT cb.height, cb.block_hash
                 FROM public.objects o
                 JOIN public.canonical_placements p ON p.object_key=o.key AND p.kind=0
                 JOIN public.canonical_blocks cb ON cb.height=p.block_height
                 JOIN public.block_transactions bt ON bt.block_hash=cb.block_hash
                   AND bt.position=p.position AND bt.object_key=o.key
                 JOIN public.block_index_state s
                   ON s.singleton AND cb.height > s.start_height AND cb.height <= s.imported_through
                 WHERE public.object_id_prefix(o.id)=public.object_id_prefix($1)
                   AND o.id=$1 AND o.kind=0 AND o.metadata_complete",
                &[&id],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some((
            u64::try_from(row.try_get::<_, i64>(0)?)?,
            row.try_get(1)?,
        )))
    }

    pub(super) async fn stable_transaction_weave(
        &self,
        id: &[u8; 32],
    ) -> Result<Option<TransactionWeave>> {
        let id = id.as_slice();
        let Some(row) = self
            .client
            .query_opt(
                "SELECT b.height,b.hash,previous.weave_size::text,b.weave_size::text,tx.content_type
                 FROM public.objects tx
                 JOIN public.canonical_placements placement ON placement.object_key=tx.key AND placement.kind=0
                 JOIN public.canonical_blocks c ON c.height=placement.block_height
                 JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash AND b.timestamp IS NOT NULL
                 JOIN public.block_transactions bt
                   ON bt.block_hash=b.hash AND bt.position=placement.position AND bt.object_key=tx.key
                 JOIN public.canonical_blocks p ON p.height=b.height-1 AND p.block_hash=b.previous_hash
                 JOIN public.blocks previous ON previous.height=p.height AND previous.hash=p.block_hash
                 JOIN public.block_index_state s ON s.singleton AND b.height>s.start_height
                   AND b.height<=s.imported_through AND b.height<=s.checkpoint_height
                 WHERE public.object_id_prefix(tx.id)=public.object_id_prefix($1)
                   AND tx.id=$1 AND tx.kind=0 AND tx.metadata_complete AND tx.data_size>0",
                &[&id],
            )
            .await?
        else {
            return Ok(None);
        };
        // Complete, stable block membership and transaction metadata cannot change.
        let height = u64::try_from(row.try_get::<_, i64>(0)?)?;
        let hash: Vec<u8> = row.try_get(1)?;
        let previous: u128 = row.try_get::<_, String>(2)?.parse()?;
        let weave: u128 = row.try_get::<_, String>(3)?.parse()?;
        let Some(sizes) = self.block_transaction_sizes(&hash).await? else {
            return Ok(None);
        };
        let block_size = sizes.iter().try_fold(0u128, |sum, (_, _, size)| {
            let size = if height >= super::FORK_2_5_HEIGHT {
                size.div_ceil(super::MAX_CHUNK_SIZE)
                    .checked_mul(super::MAX_CHUNK_SIZE)?
            } else {
                *size
            };
            sum.checked_add(size)
        });
        if block_size.is_none() || block_size != weave.checked_sub(previous) {
            return Ok(None);
        }
        let Some((size, end)) = super::transactions::transaction_end_offset(height, sizes, id)?
        else {
            return Ok(None);
        };
        let Some(start) = previous
            .checked_add(end)
            .filter(|&end| end <= weave && u64::try_from(end).is_ok())
            .and_then(|end| end.checked_sub(size.checked_sub(1)?))
            .filter(|&start| start > previous)
        else {
            return Ok(None);
        };
        Ok(Some(TransactionWeave {
            start: u64::try_from(start)?,
            size: u64::try_from(size)?,
            content_type: row.try_get(4)?,
        }))
    }

    /// Check completeness while reading sizes, avoiding a second pass over every member.
    pub(crate) async fn block_transaction_sizes(
        &self,
        block_hash: &[u8],
    ) -> Result<Option<Vec<(Vec<u8>, Option<i16>, u128)>>> {
        let rows = self
            .client
            .query(
                "SELECT id, format, data_size, complete FROM (
                     SELECT bt.position, o.id, o.format, o.data_size::text AS data_size,
                            o.kind=0 AND o.metadata_complete AS complete
                     FROM public.block_transactions bt
                     JOIN public.objects o ON o.key=bt.object_key
                     WHERE bt.block_hash=$1
                     UNION ALL
                     SELECT p.position, p.id, NULL::smallint, NULL::text, false
                     FROM public.pending_block_transactions p
                     WHERE p.block_hash=$1
                 ) rows ORDER BY position",
                &[&block_hash],
            )
            .await?;
        let mut sizes = Vec::with_capacity(rows.len());
        for row in rows {
            if !row.try_get::<_, bool>(3)? {
                return Ok(None);
            }
            sizes.push((
                row.try_get(0)?,
                row.try_get(1)?,
                row.try_get::<_, String>(2)?.parse()?,
            ));
        }
        Ok(Some(sizes))
    }

    pub(crate) async fn record_objects(&mut self, objects: &[ObjectMetadata]) -> Result<()> {
        let mut tags = self.intern_tags_owned(objects).await?;
        loop {
            let result = self.write_transaction_objects(objects, &tags.keys).await;
            if !tags.invalidate_on_error(&self.tag_cache, &result) {
                return result;
            }
            tags = self.intern_tags(objects, false).await?;
        }
    }

    async fn write_transaction_objects(
        &mut self,
        objects: &[ObjectMetadata],
        tags: &TagMappings,
    ) -> Result<()> {
        let ids: Vec<_> = objects.iter().map(|object| object.id.as_slice()).collect();
        let transaction = crate::profiling::measure(
            crate::profiling::Stage::MetadataAdmission,
            async {
        let transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        // Stable placements cannot be removed by a reorg. Guard only unknown or unstable membership.
        self.write_statements.on(&transaction)
            .query_opt(
                "SELECT s.singleton FROM public.block_index_state s
                 WHERE s.singleton AND EXISTS (
                     SELECT 1 FROM unnest($1::bytea[]) AS incoming(id)
                     LEFT JOIN public.objects o ON public.object_id_prefix(o.id)=public.object_id_prefix(incoming.id)
                       AND o.id=incoming.id
                     LEFT JOIN public.canonical_placements p ON p.object_key=o.key
                     WHERE p.block_height IS NULL OR p.block_height>s.checkpoint_height
                 ) FOR KEY SHARE OF s",
                &[&ids],
            )
            .await?;
                Ok(transaction)
            },
        )
        .await?;
        Self::write_objects_with_keys(&mut self.write_statements.on(&transaction), objects, tags)
            .await?;
        crate::profiling::measure(crate::profiling::Stage::MetadataCommit, async {
            transaction.commit().await?;
            Ok(())
        })
        .await
    }

    #[cfg(test)]
    async fn write_objects(
        transaction: &Transaction<'_>,
        objects: &[ObjectMetadata],
    ) -> Result<Vec<i64>> {
        let mut statements = WriteStatements::default();
        let mut sql = statements.on(transaction);
        let mut mappings = TagMappings::default();
        let mut missing = PendingTags::new();
        for (dictionary, entries) in
            Dictionary::BOTH
                .into_iter()
                .zip(Self::tag_inputs(objects, None, 0, &mut mappings))
        {
            Self::lookup_dictionary(&mut sql, dictionary, &entries, &mut mappings, &mut missing)
                .await?;
        }
        Self::resolve_tags(
            &mut sql,
            &missing.into_iter().collect::<Vec<_>>(),
            &mut mappings,
        )
        .await?;
        Ok(Self::write_objects_with_keys(&mut sql, objects, &mappings)
            .await?
            .into_values()
            .map(|object| object.key)
            .collect())
    }

    async fn query_object_rows(
        sql: &mut BatchSql<'_, '_>,
        statement: &'static str,
        objects: &[&ObjectMetadata],
    ) -> Result<Vec<Row>> {
        let ids: Vec<_> = objects.iter().map(|object| object.id.as_slice()).collect();
        let kinds: Vec<_> = objects.iter().map(|object| object.kind).collect();
        let signatures: Vec<_> = objects
            .iter()
            .map(|object| object.signature.as_slice())
            .collect();
        let anchors: Vec<_> = objects
            .iter()
            .map(|object| object.anchor.as_slice())
            .collect();
        let owner_addresses: Vec<_> = objects
            .iter()
            .map(|object| object.owner_address.as_slice())
            .collect();
        let targets: Vec<_> = objects
            .iter()
            .map(|object| object.target.as_slice())
            .collect();
        let data_sizes: Vec<_> = objects
            .iter()
            .map(|object| object.data_size.to_string())
            .collect();
        let content_types: Vec<_> = objects
            .iter()
            .map(|object| object.content_type.as_deref())
            .collect();
        let content_encodings: Vec<_> = objects
            .iter()
            .map(|object| object.content_encoding.as_deref())
            .collect();
        let signature_types: Vec<_> = objects.iter().map(|object| object.signature_type).collect();
        let formats: Vec<_> = objects.iter().map(|object| object.format).collect();
        let quantities: Vec<_> = objects
            .iter()
            .map(|object| object.quantity.as_deref())
            .collect();
        let rewards: Vec<_> = objects
            .iter()
            .map(|object| object.reward.as_deref())
            .collect();
        let denominations: Vec<_> = objects
            .iter()
            .map(|object| object.denomination.map(i64::from))
            .collect();
        let data_roots: Vec<_> = objects
            .iter()
            .map(|object| object.data_root.as_deref())
            .collect();
        let is_bundles: Vec<_> = objects
            .iter()
            .map(|object| bundle_flag(&object.tags))
            .collect();
        let parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[
            &ids,
            &kinds,
            &signatures,
            &anchors,
            &owner_addresses,
            &targets,
            &data_sizes,
            &content_types,
            &content_encodings,
            &signature_types,
            &formats,
            &quantities,
            &rewards,
            &denominations,
            &data_roots,
            &is_bundles,
        ];
        sql.query(statement, parameters).await
    }

    async fn write_objects_with_keys(
        sql: &mut BatchSql<'_, '_>,
        objects: &[ObjectMetadata],
        tags: &TagMappings,
    ) -> Result<WrittenObjects> {
        ensure!(
            objects.len() <= MAX_BUNDLE_BATCH_SIZE,
            "metadata batch exceeds {MAX_BUNDLE_BATCH_SIZE} objects"
        );
        if objects.is_empty() {
            return Ok(WrittenObjects::new());
        }
        let (objects, written, keys) = crate::profiling::measure(
            crate::profiling::Stage::MetadataObjects,
            async {
        let mut objects: Vec<_> = objects.iter().collect();
        objects.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        for pair in objects.windows(2) {
            ensure!(
                pair[0].id != pair[1].id || pair[0] == pair[1],
                "conflicting immutable object in metadata batch"
            );
        }
        objects.dedup_by(|a, b| a.id == b.id);
        let mut owners = std::collections::BTreeMap::new();
        for object in &objects {
            ensure!(object.id.len() == 32, "object ID must be 32 bytes");
            ensure!(matches!(object.kind, 0 | 1), "invalid object kind");
            i32::try_from(object.tags.len()).context("too many object tags")?;
            if let Some(previous) = owners.insert(
                object.owner_address.as_slice(),
                object.owner_public_key.as_slice(),
            ) {
                ensure!(
                    previous == object.owner_public_key.as_slice(),
                    "conflicting immutable owner in metadata batch"
                );
            }
        }
        let ids: Vec<_> = objects.iter().map(|object| object.id.as_slice()).collect();
        sql.query(LOCK_OBJECT_IDS, &[&ids]).await?;
        let addresses: Vec<_> = owners.keys().copied().collect();
        let public_keys: Vec<_> = owners.values().copied().collect();
        sql
            .execute(
                "INSERT INTO public.owners AS stored (address, public_key)
                 SELECT * FROM unnest($1::bytea[], $2::bytea[]) AS incoming(address, public_key)
                 WHERE NOT EXISTS (
                     SELECT 1 FROM public.owners existing
                     WHERE existing.address=incoming.address AND existing.public_key IS NOT NULL
                 )
                 ORDER BY address
                 ON CONFLICT (address) DO UPDATE SET public_key = EXCLUDED.public_key
                 WHERE stored.public_key IS NULL",
                &[&addresses, &public_keys],
            )
            .await?;
        let conflict = sql
            .query_opt(
                "SELECT incoming.address
                 FROM unnest($1::bytea[], $2::bytea[]) AS incoming(address, public_key)
                 JOIN public.owners stored ON stored.address = incoming.address
                 WHERE stored.public_key IS DISTINCT FROM incoming.public_key LIMIT 1",
                &[&addresses, &public_keys],
            )
            .await?;
        ensure!(conflict.is_none(), "conflicting immutable owner public key");

        const INPUT: &str = "unnest(
            $1::bytea[], $2::smallint[], $3::bytea[], $4::bytea[], $5::bytea[], $6::bytea[],
            $7::text[], $8::text[], $9::text[], $10::smallint[], $11::smallint[],
            $12::text[], $13::text[], $14::bigint[], $15::bytea[], $16::boolean[]
        ) AS incoming(
            id, kind, signature, anchor, owner_address, target, data_size,
            content_type, content_encoding, signature_type, format, quantity,
            reward, denomination, data_root, is_bundle
        )";
        static WRITE: LazyLock<String> = LazyLock::new(|| format!(
                    "INSERT INTO public.objects
                        (id, kind, signature, anchor, owner_address, target, data_size,
                         content_type, content_encoding, signature_type, format, quantity,
                         reward, denomination, data_root, metadata_complete, indexed_at, is_bundle)
                     SELECT id, kind, signature, anchor, owner_address, target, data_size::public.uint128,
                            content_type, content_encoding, signature_type, format, quantity::numeric,
                            reward::numeric, denomination, data_root, true,
                            extract(epoch FROM statement_timestamp())::bigint, is_bundle
                     FROM {INPUT}
                     WHERE NOT EXISTS (
                         SELECT 1 FROM public.objects existing
                         WHERE public.object_id_prefix(existing.id)=public.object_id_prefix(incoming.id)
                           AND existing.id=incoming.id
                     )
                     ORDER BY id
                     RETURNING key,id"
        ));
        static MATCH: LazyLock<String> = LazyLock::new(|| format!(
                    "SELECT stored.key,stored.id FROM {INPUT}
                     JOIN public.objects stored ON public.object_id_prefix(stored.id)=public.object_id_prefix(incoming.id)
                       AND stored.id=incoming.id
                     WHERE stored.metadata_complete AND
                         ROW(stored.kind, stored.signature, stored.anchor, stored.owner_address,
                             stored.target, stored.data_size, stored.content_type, stored.content_encoding,
                             stored.signature_type, stored.format, stored.quantity, stored.reward,
                             stored.denomination, stored.data_root)
                         IS NOT DISTINCT FROM
                         ROW(incoming.kind, incoming.signature, incoming.anchor, incoming.owner_address,
                             incoming.target, incoming.data_size::numeric, incoming.content_type,
                             incoming.content_encoding, incoming.signature_type, incoming.format,
                             incoming.quantity::numeric, incoming.reward::numeric,
                             incoming.denomination, incoming.data_root)"
        ));
        let mut keys = WrittenObjects::new();
        let mut written = HashSet::new();
        for row in Self::query_object_rows(sql, &WRITE, &objects).await? {
            let key: i64 = row.try_get(0)?;
            written.insert(key);
            keys.insert(row.try_get(1)?, WrittenObject { key, is_new: true });
        }
        let existing: Vec<_> = objects.iter().copied().filter(|object| !keys.contains_key(&object.id)).collect();
        if !existing.is_empty() {
            let matched = Self::query_object_rows(sql, &MATCH, &existing).await?;
            ensure!(matched.len() == existing.len(), "conflicting immutable object metadata");
            for row in matched {
                keys.insert(row.try_get(1)?, WrittenObject { key: row.try_get(0)?, is_new: false });
            }
        }
        ensure!(keys.len() == objects.len(), "conflicting immutable object metadata");
        Self::complete_pending_transactions(sql, &objects).await?;
                Ok((objects, written, keys))
            },
        )
        .await?;

        let dictionary_keys = tags.each_ref().map(|map| {
            map.iter()
                .map(|(bytes, &key)| (bytes.as_slice(), key))
                .collect::<BTreeMap<_, _>>()
        });
        crate::profiling::measure(crate::profiling::Stage::TagWrite, async {
            let mut checked = [HashSet::new(), HashSet::new()];
            for batch in objects.chunks(METADATA_BATCH_SIZE) {
                let object_keys: Vec<_> = batch.iter().map(|object|
                    keys.get(&object.id).map(|stored| stored.key).context("missing verified object key"))
                    .collect::<Result<_>>()?;
                let written_keys: Vec<_> = object_keys.iter().copied().filter(|key| written.contains(key)).collect();
                let refs = batch.iter()
                    .map(|object| packed_tags::pack_refs(object, &dictionary_keys))
                    .collect::<Result<Vec<_>>>()?;
                crate::profiling::measure(crate::profiling::Stage::TagInsert, async {
                    if !written_keys.is_empty() && refs.iter().any(|bytes| !bytes.is_empty()) {
                        sql.execute(
                        "INSERT INTO public.object_tags(object_key,refs)
                         SELECT * FROM unnest($1::bigint[],$2::bytea[]) incoming(object_key,refs)
                         WHERE object_key=ANY($3::bigint[]) AND octet_length(refs)>0
                         ON CONFLICT(object_key) DO NOTHING",
                        &[&object_keys, &refs, &written_keys],
                        ).await.context("writing packed object tags")?;
                    }
                    Ok(())
                }).await?;
                crate::profiling::measure(crate::profiling::Stage::TagCompare, async {
                    // The trigger checks key existence, not raw bytes at a reused key after a reset.
                    // Check each distinct mapping once, under the fact transaction's object_tags lock.
                    let mut raw = [Vec::new(), Vec::new()];
                    let mut ids = [Vec::new(), Vec::new()];
                    for (name, value) in batch.iter().flat_map(|object| &object.tags) {
                        for (index, bytes) in [name.as_slice(), value.as_slice()].into_iter().enumerate() {
                            if checked[index].insert(bytes) {
                                raw[index].push(bytes);
                                ids[index].push(dictionary_keys[index][bytes]);
                            }
                        }
                    }
                    let conflict = sql.query_opt(
                        "SELECT false FROM unnest($1::bigint[],$2::bytea[]) incoming(object_key,refs)
                         LEFT JOIN public.object_tags stored USING(object_key)
                         WHERE incoming.refs IS DISTINCT FROM coalesce(stored.refs,''::bytea)
                         UNION ALL
                         SELECT true FROM unnest($3::bigint[],$4::bytea[]) k(key,value)
                         LEFT JOIN public.tag_names n USING(key) WHERE n.value IS DISTINCT FROM k.value
                         UNION ALL
                         SELECT true FROM unnest($5::bigint[],$6::bytea[]) k(key,value)
                         LEFT JOIN public.tag_values v USING(key) WHERE v.value IS DISTINCT FROM k.value
                         LIMIT 1",
                        &[&object_keys, &refs, &ids[0], &raw[0], &ids[1], &raw[1]],
                    ).await?;
                    if let Some(row) = conflict {
                        return Err(TagMismatch(if row.try_get(0)? { "conflicting tag dictionary mapping" }
                            else { "conflicting immutable ordered tags" }).into());
                    }
                    Ok(())
                }).await?;
            }
            Ok(())
        }).await?;
        Ok(keys)
    }

    async fn complete_pending_transactions(
        sql: &mut BatchSql<'_, '_>,
        objects: &[&ObjectMetadata],
    ) -> Result<()> {
        let all_ids: Vec<_> = objects.iter().map(|object| object.id.as_slice()).collect();
        let conflict = sql
            .query_opt(
                "SELECT 1 FROM public.pending_block_transactions p
                 JOIN public.objects o ON public.object_id_prefix(o.id)=public.object_id_prefix(p.id)
                   AND o.id=p.id
                 WHERE p.id = ANY($1::bytea[]) AND o.kind<>0 LIMIT 1",
                &[&all_ids],
            )
            .await?;
        ensure!(conflict.is_none(), "conflicting immutable object metadata");
        let ids: Vec<_> = all_ids
            .iter()
            .zip(objects)
            .filter(|(_, object)| object.kind == 0)
            .map(|(id, _)| *id)
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        sql.execute(
            "WITH pending AS MATERIALIZED (
                 SELECT p.id,p.block_hash,p.position
                 FROM public.pending_block_transactions p
                 WHERE p.id = ANY($1::bytea[])
             ), inserted AS (
                 INSERT INTO public.block_transactions (block_hash, position, object_key)
                 SELECT p.block_hash, p.position, o.key
                 FROM pending p
                 JOIN public.objects o ON public.object_id_prefix(o.id)=public.object_id_prefix(p.id)
                   AND o.id=p.id AND o.kind=0 AND o.metadata_complete
                 RETURNING block_hash, position
             )
             DELETE FROM public.pending_block_transactions p
             USING pending
             WHERE p.block_hash=pending.block_hash AND p.position=pending.position",
            &[&ids],
        )
        .await?;
        sql.execute(
            "WITH target AS MATERIALIZED (
                 SELECT o.key, o.id
                 FROM unnest($1::bytea[]) AS incoming(id)
                 JOIN public.objects o
                   ON public.object_id_prefix(o.id)=public.object_id_prefix(incoming.id)
                  AND o.id=incoming.id
                 WHERE o.kind=0 AND o.metadata_complete
             ), winners AS (
                 SELECT DISTINCT ON (t.key) t.key, t.id, c.height AS block_height, bt.position
                 FROM target t
                 JOIN public.block_transactions bt ON bt.object_key=t.key
                 JOIN public.blocks b ON b.hash=bt.block_hash
                 JOIN public.canonical_blocks c ON c.height=b.height AND c.block_hash=b.hash
                 ORDER BY t.key, c.height, bt.position
             ), changed AS (
                 SELECT w.key, w.id, w.block_height, w.position
                 FROM winners w
                 LEFT JOIN public.canonical_placements p ON p.object_key=w.key
                 WHERE p.object_key IS NULL
                    OR ROW(w.block_height, w.position) < ROW(p.block_height, p.position)
             )
             INSERT INTO public.canonical_placements AS placement
                (object_key, block_height, position, kind, id)
             SELECT key, block_height, position, 0::smallint, id
             FROM changed ORDER BY id, key
             ON CONFLICT (object_key) DO UPDATE SET block_height=EXCLUDED.block_height,
                 position=EXCLUDED.position, kind=EXCLUDED.kind, id=EXCLUDED.id
             WHERE ROW(EXCLUDED.block_height, EXCLUDED.position)
                 < ROW(placement.block_height, placement.position)",
            &[&ids],
        )
        .await?;
        Ok(())
    }

    fn tag_inputs<'a>(
        objects: &'a [ObjectMetadata],
        cache: Option<&TagDictionaryCache>,
        generation: u64,
        keys: &mut TagMappings,
    ) -> [Vec<TagEntry<'a>>; 2] {
        Dictionary::BOTH.map(|dictionary| {
            let distinct: BTreeSet<_> = objects
                .iter()
                .flat_map(|object| &object.tags)
                .map(|(name, value)| match dictionary {
                    Dictionary::Name => name.as_slice(),
                    Dictionary::Value => value.as_slice(),
                })
                .collect();
            distinct
                .into_iter()
                .filter_map(|bytes| {
                    if let Some(key) =
                        cache.and_then(|cache| cache.get(generation, dictionary, bytes))
                    {
                        keys[dictionary as usize].insert(bytes.to_vec(), key);
                        None
                    } else {
                        Some(TagEntry {
                            dictionary,
                            bytes,
                            digest: <sha2::Sha256 as sha2::Digest>::digest(bytes).into(),
                        })
                    }
                })
                .collect()
        })
    }

    async fn lookup_dictionary<'a>(
        sql: &mut BatchSql<'_, '_>,
        dictionary: Dictionary,
        entries: &[TagEntry<'a>],
        found: &mut TagMappings,
        missing: &mut PendingTags<'a>,
    ) -> Result<()> {
        let lookup = match dictionary {
            Dictionary::Value => "SELECT key,ordinality,lock_key FROM public.lookup_tag_values($1,$2)",
            Dictionary::Name => "WITH candidates AS MATERIALIZED (
                    SELECT key,sha256(value) AS digest,value FROM public.tag_names
                    WHERE sha256(value)=ANY($1::bytea[])
                )
                SELECT stored.key,incoming.ordinality,
                       CASE WHEN stored.key IS NULL
                            THEN hashtextextended(encode(incoming.digest,'hex'),0) END
                FROM unnest($1::bytea[],$2::bytea[]) WITH ORDINALITY AS incoming(digest,value,ordinality)
                LEFT JOIN candidates stored ON stored.digest=incoming.digest AND stored.value=incoming.value",
        };
        for batch in entries.chunks(ROW_BATCH_SIZE) {
            let digests: Vec<_> = batch.iter().map(|entry| entry.digest.as_slice()).collect();
            let values: Vec<_> = batch.iter().map(|entry| entry.bytes).collect();
            let rows = sql.query(lookup, &[&digests, &values]).await?;
            ensure!(
                rows.len() == batch.len(),
                "tag dictionary lookup is incomplete"
            );
            for row in rows {
                let index = usize::try_from(row.try_get::<_, i64>(1)? - 1)?;
                let entry = batch.get(index).context("invalid tag dictionary ordinal")?;
                if let Some(key) = row.try_get::<_, Option<i64>>(0)? {
                    found[dictionary as usize].insert(entry.bytes.to_vec(), key);
                } else {
                    missing.entry(row.try_get(2)?).or_default().push(*entry);
                }
            }
        }
        Ok(())
    }

    async fn resolve_tags(
        sql: &mut BatchSql<'_, '_>,
        missing: &[(i64, Vec<TagEntry<'_>>)],
        found: &mut TagMappings,
    ) -> Result<()> {
        if missing.is_empty() {
            return Ok(());
        }
        ensure!(
            missing.len() <= TAG_LOCK_LIMIT,
            "tag dictionary lock batch exceeds bound"
        );
        crate::profiling::measure(crate::profiling::Stage::DictionaryLocks, async {
            let locks: Vec<_> = missing.iter().map(|(key, _)| *key).collect();
            sql.query(
                "SELECT pg_advisory_xact_lock(lock_key)
                FROM (SELECT lock_key FROM unnest($1::bigint[]) AS locks(lock_key)
                      ORDER BY lock_key) ordered",
                &[&locks],
            )
            .await?;
            Ok(())
        })
        .await?;
        crate::profiling::measure(crate::profiling::Stage::DictionaryWrite, async {
            for dictionary in Dictionary::BOTH {
                let insert = match dictionary {
                    Dictionary::Name => "INSERT INTO public.tag_names (value)
                        SELECT value FROM unnest($1::bytea[], $2::bytea[]) incoming(digest,value)
                        WHERE NOT EXISTS (SELECT 1 FROM public.tag_names stored
                            WHERE sha256(stored.value)=incoming.digest AND stored.value=incoming.value)
                        RETURNING key,value",
                    Dictionary::Value => "INSERT INTO public.tag_values (value)
                        SELECT value FROM unnest($1::bytea[], $2::bytea[]) incoming(digest,value)
                        WHERE NOT EXISTS (SELECT 1 FROM public.tag_values stored
                            WHERE public.object_id_prefix(sha256(stored.value))=public.object_id_prefix(incoming.digest)
                              AND stored.value=incoming.value)
                        RETURNING key,value",
                };
                let entries: Vec<_> = missing.iter().flat_map(|(_, entries)| entries.iter().copied())
                    .filter(|entry| entry.dictionary == dictionary).collect();
                for batch in entries.chunks(ROW_BATCH_SIZE) {
                    let digests: Vec<_> = batch.iter().map(|entry| entry.digest.as_slice()).collect();
                    let values: Vec<_> = batch.iter().map(|entry| entry.bytes).collect();
                    for row in sql.query(insert, &[&digests, &values]).await? {
                        found[dictionary as usize].insert(row.try_get(1)?, row.try_get(0)?);
                    }
                    let raced: Vec<_> = batch.iter().copied().filter(|entry|
                        !found[dictionary as usize].contains_key(entry.bytes)).collect();
                    if !raced.is_empty() {
                        let mut absent = PendingTags::new();
                        Self::lookup_dictionary(sql, dictionary, &raced, found, &mut absent).await?;
                        ensure!(absent.is_empty(), "tag dictionary lookup is incomplete");
                    }
                }
            }
            Ok(())
        }).await
    }

    pub(crate) async fn intern_tags_owned(
        &mut self,
        objects: &[ObjectMetadata],
    ) -> Result<ResolvedBatchTags> {
        self.intern_tags(objects, true).await
    }

    async fn intern_tags(
        &mut self,
        objects: &[ObjectMetadata],
        use_cache: bool,
    ) -> Result<ResolvedBatchTags> {
        ensure!(
            objects.len() <= MAX_BUNDLE_BATCH_SIZE,
            "metadata batch exceeds {MAX_BUNDLE_BATCH_SIZE} objects"
        );
        let mut resolved = ResolvedBatchTags {
            keys: Default::default(),
            source: Arc::downgrade(&self.tag_cache),
            generation: self.tag_cache.generation(),
            used_cache: false,
        };
        let inputs = Self::tag_inputs(
            objects,
            use_cache.then_some(self.tag_cache.as_ref()),
            resolved.generation,
            &mut resolved.keys,
        );
        resolved.used_cache = resolved.keys.iter().any(|map| !map.is_empty());
        if inputs.iter().all(Vec::is_empty) {
            return Ok(resolved);
        }
        let mut tx = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        let mut found = TagMappings::default();
        let pending = crate::profiling::measure(crate::profiling::Stage::DictionaryLookup, async {
            let mut missing = PendingTags::new();
            let mut sql = self.write_statements.on(&tx);
            for (dictionary, entries) in Dictionary::BOTH.into_iter().zip(&inputs) {
                Self::lookup_dictionary(&mut sql, dictionary, entries, &mut found, &mut missing)
                    .await?;
            }
            Ok(missing)
        })
        .await?;
        let mut pending = pending.into_iter().peekable();
        loop {
            let locks: Vec<_> = pending.by_ref().take(TAG_LOCK_LIMIT).collect();
            Self::resolve_tags(&mut self.write_statements.on(&tx), &locks, &mut found).await?;
            tx.commit().await?;
            // Even DB hits belong to an MVCC snapshot. Never publish from an unfinished transaction.
            for dictionary in Dictionary::BOTH {
                for (bytes, key) in std::mem::take(&mut found[dictionary as usize]) {
                    self.tag_cache
                        .insert_committed(resolved.generation, dictionary, &bytes, key);
                    resolved.keys[dictionary as usize].insert(bytes, key);
                }
            }
            if pending.peek().is_none() {
                return Ok(resolved);
            }
            tx = self
                .client
                .build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()
                .await?;
        }
    }

    pub async fn block_pair(&self, height: u64) -> Result<Option<(IndexBlock, IndexBlock)>> {
        if height == 0 {
            return Ok(None);
        }
        let row = self
            .client
            .query_opt(
                "SELECT p.height, p.hash, p.previous_hash, p.tx_root, p.weave_size::text,
                        b.height, b.hash, b.previous_hash, b.tx_root, b.weave_size::text
                 FROM public.block_index_state s
                 JOIN public.canonical_blocks c
                   ON c.height > s.start_height AND c.height <= s.imported_through
                 JOIN public.blocks b ON b.height = c.height AND b.hash = c.block_hash
                 JOIN public.canonical_blocks pc ON pc.height = c.height - 1
                 JOIN public.blocks p ON p.height = pc.height AND p.hash = pc.block_hash
                 WHERE s.singleton AND c.height = $1
                   AND b.previous_hash = p.hash AND b.weave_size >= p.weave_size",
                &[&sql_height(height)?],
            )
            .await?;
        row.as_ref().map(pair_from_row).transpose()
    }

    pub async fn block_for_offset(&self, offset: u128) -> Result<Option<(IndexBlock, IndexBlock)>> {
        if offset == 0 {
            return Ok(None);
        }
        // Keep canonical checks inside the lateral lookup so LIMIT can walk blocks_weave in order.
        let row = self
            .client
            .query_opt(
                "SELECT p.height, p.hash, p.previous_hash, p.tx_root, p.weave_size::text,
                        b.height, b.hash, b.previous_hash, b.tx_root, b.weave_size::text
                 FROM public.blocks b
                 JOIN LATERAL (
                     SELECT p.height,p.hash,p.previous_hash,p.tx_root,p.weave_size
                     FROM public.block_index_state s
                     JOIN public.canonical_blocks c ON c.height=b.height AND c.block_hash=b.hash
                     JOIN public.canonical_blocks pc ON pc.height=c.height-1
                     JOIN public.blocks p ON p.height=pc.height AND p.hash=pc.block_hash
                     WHERE s.singleton AND c.height>s.start_height AND c.height<=s.imported_through
                       AND b.previous_hash=p.hash AND p.weave_size<$1::text::numeric
                     OFFSET 0
                 ) p ON true
                 WHERE b.weave_size >= $1::text::numeric
                 ORDER BY b.weave_size, b.height LIMIT 1",
                &[&offset.to_string()],
            )
            .await?;
        row.as_ref().map(pair_from_row).transpose()
    }

    // Omits ambiguous matches, such as identical data uploaded twice in one block.
    pub async fn chunk_transaction_id(
        &self,
        block_hash: &[u8],
        data_root: &[u8; 32],
        data_size: u128,
    ) -> Result<Option<Vec<u8>>> {
        let rows = self
            .client
            .query(
                "SELECT o.id FROM public.block_transactions bt
                 JOIN public.objects o ON o.key=bt.object_key
                 WHERE bt.block_hash=$1 AND o.kind=0 AND o.metadata_complete
                   AND o.data_root=$2 AND o.data_size=$3::text::numeric
                 LIMIT 2",
                &[&block_hash, &data_root.as_slice(), &data_size.to_string()],
            )
            .await?;
        Ok((rows.len() == 1).then(|| rows[0].get(0)))
    }
}

fn local_config(url: &str) -> Result<Config> {
    let mut config: Config = url
        .parse()
        .context("invalid PostgreSQL connection string")?;
    ensure!(
        config.get_hosts().len() <= 1 && config.get_hostaddrs().len() <= 1,
        "block storage requires one local PostgreSQL endpoint"
    );
    ensure!(
        !config.get_hosts().is_empty() || !config.get_hostaddrs().is_empty(),
        "PostgreSQL requires an explicit loopback host or Unix socket"
    );
    for address in config.get_hostaddrs() {
        ensure!(
            address.is_loopback(),
            "unencrypted PostgreSQL requires a loopback address"
        );
    }
    let address = match config.get_hosts().first() {
        Some(Host::Tcp(host)) => {
            let address: IpAddr = if host.eq_ignore_ascii_case("localhost") {
                IpAddr::from([127, 0, 0, 1])
            } else {
                host.parse()
                    .context("unencrypted PostgreSQL requires a loopback host")?
            };
            ensure!(
                address.is_loopback(),
                "unencrypted PostgreSQL requires a loopback host"
            );
            Some(address)
        }
        #[cfg(unix)]
        Some(Host::Unix(_)) => None,
        None => None,
    };
    if config.get_hostaddrs().is_empty() {
        if let Some(address) = address {
            // Pin localhost to a loopback address without relying on DNS configuration.
            config.hostaddr(address);
        }
    }
    config.connect_timeout(CONNECT_TIMEOUT);
    config.options(
        "-c statement_timeout=15000 -c lock_timeout=5000 \
         -c idle_in_transaction_session_timeout=30000 -c search_path=pg_catalog,public",
    );
    Ok(config)
}

fn sql_height(height: u64) -> Result<i64> {
    i64::try_from(height).context("block height exceeds PostgreSQL bigint")
}

fn validate_pin(state: &ImportState, checkpoint: &Checkpoint, source: &str) -> Result<()> {
    ensure!(
        state.checkpoint == *checkpoint,
        "block-index checkpoint changed"
    );
    ensure!(state.source == source, "block-index source changed");
    Ok(())
}

fn validate_batch<'a>(
    blocks: &'a [IndexBlock],
    state: &ImportState,
    mut predecessor: Option<&'a IndexBlock>,
) -> Result<()> {
    ensure!(
        !blocks.is_empty() && blocks.len() <= 256,
        "block-index batch must contain 1 to 256 blocks"
    );
    ensure!(
        predecessor.map(|block| block.height) == state.imported_through,
        "stored block-index predecessor does not match cursor"
    );
    let first_height = match state.imported_through {
        Some(height) => height.checked_add(1).context("block height overflow")?,
        None => state.start_height,
    };
    for (index, block) in blocks.iter().enumerate() {
        sql_height(block.height)?;
        ensure!(
            Some(block.height) == first_height.checked_add(index as u64),
            "block-index batch is not contiguous at height {}",
            block.height
        );
        ensure!(
            block.height
                <= state
                    .checkpoint
                    .height
                    .saturating_add(crate::CONSENSUS_DEPTH),
            "block exceeds tracked consensus window"
        );
        ensure!(block.hash.len() == 48, "block hash must be 48 bytes");
        ensure!(
            block
                .previous_hash
                .as_ref()
                .is_none_or(|hash| hash.len() == 48),
            "previous block hash must be 48 bytes"
        );
        ensure!(
            matches!(block.tx_root.len(), 0 | 32),
            "transaction root must be empty or 32 bytes"
        );
        if block.height == state.checkpoint.height {
            ensure!(
                block.hash == state.checkpoint.hash,
                "block conflicts with pinned checkpoint"
            );
        }
        if let Some(previous) = predecessor {
            ensure!(
                block.previous_hash.as_deref() == Some(previous.hash.as_slice()),
                "block-index predecessor hash mismatch at height {}",
                block.height
            );
            ensure!(
                block.weave_size >= previous.weave_size,
                "block-index weave size decreased"
            );
        }
        predecessor = Some(block);
    }
    Ok(())
}

fn state_from_row(row: &Row) -> Result<ImportState> {
    Ok(ImportState {
        start_height: u64::try_from(row.try_get::<_, i64>(0)?)?,
        imported_through: row
            .try_get::<_, Option<i64>>(1)?
            .map(u64::try_from)
            .transpose()?,
        checkpoint: Checkpoint {
            height: u64::try_from(row.try_get::<_, i64>(2)?)?,
            hash: row.try_get(3)?,
        },
        source: row.try_get(4)?,
    })
}

fn block_from_row(row: &Row, offset: usize) -> Result<IndexBlock> {
    Ok(IndexBlock {
        height: u64::try_from(row.try_get::<_, i64>(offset)?)?,
        hash: row.try_get(offset + 1)?,
        previous_hash: row.try_get(offset + 2)?,
        tx_root: row.try_get(offset + 3)?,
        weave_size: row
            .try_get::<_, String>(offset + 4)?
            .parse()
            .context("invalid stored uint128 weave size")?,
    })
}

fn pair_from_row(row: &Row) -> Result<(IndexBlock, IndexBlock)> {
    Ok((block_from_row(row, 0)?, block_from_row(row, 5)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphql_prepare_settings_use_defaults_and_accept_bounds() {
        assert_eq!(
            GraphqlPrepareSettings::parse(None, None, None).unwrap(),
            GraphqlPrepareSettings {
                batch_size: 16_384,
                maintenance_work_mem_mb: 2_048,
                parallel_workers: 2,
            }
        );
        assert_eq!(
            GraphqlPrepareSettings::parse(Some("1"), Some("64"), Some("0")).unwrap(),
            GraphqlPrepareSettings {
                batch_size: 1,
                maintenance_work_mem_mb: 64,
                parallel_workers: 0,
            }
        );
        assert_eq!(
            GraphqlPrepareSettings::parse(Some("262144"), Some("65536"), Some("16")).unwrap(),
            GraphqlPrepareSettings {
                batch_size: 262_144,
                maintenance_work_mem_mb: 65_536,
                parallel_workers: 16,
            }
        );
    }

    #[test]
    fn graphql_prepare_settings_reject_invalid_values() {
        for value in ["0", "262145", "-1", "abc"] {
            let error = GraphqlPrepareSettings::parse(Some(value), None, None).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("AR_IO_GRAPHQL_PREPARE_BATCH_SIZE"),
                "{error}"
            );
        }
        for value in ["63", "65537", "-1", "abc"] {
            let error = GraphqlPrepareSettings::parse(None, Some(value), None).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("AR_IO_GRAPHQL_PREPARE_MAINTENANCE_WORK_MEM_MB"),
                "{error}"
            );
        }
        for value in ["17", "-1", "abc"] {
            let error = GraphqlPrepareSettings::parse(None, None, Some(value)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("AR_IO_GRAPHQL_PREPARE_PARALLEL_WORKERS"),
                "{error}"
            );
        }
    }

    #[test]
    fn bundle_flag_matches_sql_tag_pair_semantics() {
        let tag = |name: &[u8], value: &[u8]| (name.to_vec(), value.to_vec());
        assert!(bundle_flag(&[
            tag(b"Bundle-Format", b"binary"),
            tag(b"bundle-version", b"2.0.0"),
        ]));
        assert!(bundle_flag(&[
            tag(b"bundle-format", b"json"),
            tag(b"Bundle-Version", b"1.0.0")
        ]));
        assert!(!bundle_flag(&[
            tag(b"bundle-format", b"binary"),
            tag(b"bundle-version", b"2.0.0"),
            tag(b"bundle-format", b"json"),
            tag(b"bundle-version", b"1.0.0"),
        ]));
        assert!(!bundle_flag(&[tag(b"bundle-format", b"binary")]));
        assert!(!bundle_flag(&[
            tag(b"bundle-format", b"binary"),
            tag(b"bundle-version", b"1.0.0"),
        ]));
        assert!(bundle_flag(&[
            tag(b"bundle-format", b"binary"),
            tag(b"bundle-version", b"2.0.0"),
            tag(b"bundle-format", b"binary"),
        ]));
    }

    #[test]
    fn wrapped_tag_conflict_retries_only_cache_dependent_writes() {
        let cache = Arc::new(TagDictionaryCache::new(1 << 20));
        let mut tags = ResolvedBatchTags {
            keys: TagMappings::default(),
            source: Arc::downgrade(&cache),
            generation: cache.generation(),
            used_cache: true,
        };
        assert!(!tags.invalidate_on_error(&cache, &Err(anyhow::anyhow!("unrelated conflict"))));
        let mismatch =
            Err(anyhow::Error::new(TagMismatch("ordered tags differ")).context("writing metadata"));
        assert!(tags.invalidate_on_error(&cache, &mismatch));
        tags.used_cache = false;
        assert!(!tags.invalidate_on_error(&cache, &mismatch));
        assert_eq!(cache.stats().invalidations, 1);
    }

    async fn tag_test_store() -> Result<BlockStore> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.tag_cache = Arc::new(TagDictionaryCache::new(8 << 20));
        Ok(store)
    }

    fn test_tag_object(run: i64, label: &[u8]) -> ObjectMetadata {
        let id = crate::sha256(&[b"database-batch-test", &run.to_be_bytes(), label]).to_vec();
        ObjectMetadata {
            id,
            kind: 1,
            signature: vec![1],
            anchor: Vec::new(),
            owner_address: crate::sha256(&[b"database-batch-owner", &run.to_be_bytes()]).to_vec(),
            owner_public_key: vec![2],
            target: Vec::new(),
            data_size: 16,
            content_type: None,
            content_encoding: None,
            signature_type: 1,
            format: None,
            quantity: None,
            reward: None,
            denomination: None,
            data_root: None,
            tags: vec![(
                b"database-batch-test".to_vec(),
                [run.to_be_bytes().as_slice(), label].concat(),
            )],
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires schema 27 in ar_io_rust_test; leaves unreferenced test dictionary entries"]
    async fn parallel_tag_interns_publish_only_committed_exact_mappings() -> Result<()> {
        let mut first = tag_test_store().await?;
        let mut second = first.reconnect().await?;
        let mut independent = tag_test_store().await?;
        assert!(Arc::ptr_eq(&first.tag_cache, &second.tag_cache));
        assert!(!Arc::ptr_eq(&first.tag_cache, &independent.tag_cache));
        let run: i64 = first
            .client
            .query_one("SELECT txid_current()", &[])
            .await?
            .get(0);
        let mut left = test_tag_object(run, b"left");
        let mut right = test_tag_object(run, b"right");
        let shared = [run.to_be_bytes().as_slice(), b"shared\0tag"].concat();
        let pair = (shared.clone(), shared.clone());
        left.tags.extend([pair.clone(), pair.clone()]);
        right.tags.insert(0, pair);
        let (a, b) = tokio::try_join!(
            first.intern_tags_owned(std::slice::from_ref(&left)),
            second.intern_tags_owned(std::slice::from_ref(&right))
        )?;
        for (index, table) in ["tag_names", "tag_values"].into_iter().enumerate() {
            assert_eq!(a.keys[index].get(&shared), b.keys[index].get(&shared));
            let row = independent
                .client
                .query_one(
                    &format!("SELECT key FROM public.{table} WHERE value=$1"),
                    &[&shared],
                )
                .await?;
            assert_eq!(a.keys[index][&shared], row.get::<_, i64>(0));
        }
        let before = first.tag_cache_stats();
        let again = second
            .intern_tags_owned(std::slice::from_ref(&left))
            .await?;
        assert!(again.used_cache);
        assert_eq!(again.keys, a.keys);
        assert_eq!(first.tag_cache_stats().hits - before.hits, 4);
        let own = independent
            .intern_tags_owned(std::slice::from_ref(&left))
            .await?;
        assert!(!own.used_cache);
        assert_eq!(own.keys, a.keys);
        let mut offline = first.reconnect().await?;
        offline.driver.abort();
        let _ = (&mut offline.driver).await;
        assert!(offline.client.is_closed());
        assert_eq!(
            offline
                .intern_tags_owned(std::slice::from_ref(&left))
                .await?
                .keys,
            a.keys
        );
        left.tags.clear();
        assert!(
            offline
                .intern_tags_owned(&[left])
                .await?
                .keys
                .iter()
                .all(BTreeMap::is_empty)
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires schema 27 in ar_io_rust_test; reuses a fixed dictionary fixture"]
    async fn tag_lock_budget_splits_across_both_dictionaries() -> Result<()> {
        let mut store = tag_test_store().await?;
        let mut object = test_tag_object(0, b"split");
        object.tags = (0..TAG_LOCK_LIMIT / 2 + 8)
            .map(|n| {
                (
                    format!("ar-io-tag-lock-limit:name:{n}").into_bytes(),
                    format!("ar-io-tag-lock-limit:value:{n}").into_bytes(),
                )
            })
            .collect();
        let tags = store.intern_tags_owned(&[object]).await?;
        let [names, values] = tags
            .keys
            .each_ref()
            .map(|map| map.values().copied().collect::<Vec<_>>());
        let counts: Vec<i64> = store
            .client
            .query(
                "SELECT count(*) FROM (
                SELECT xmin FROM public.tag_names WHERE key=ANY($1)
                UNION ALL SELECT xmin FROM public.tag_values WHERE key=ANY($2)
            ) written GROUP BY xmin::text",
                &[&names, &values],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert!(counts.len() >= 2);
        assert!(counts.iter().all(|&n| n <= TAG_LOCK_LIMIT as i64));
        assert_eq!(
            counts.iter().sum::<i64>(),
            (names.len() + values.len()) as i64
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; uses only connection-local intervals"]
    async fn incremental_neighbors_match_the_full_window_for_new_siblings() -> Result<()> {
        let store = tag_test_store().await?;
        store.client.batch_execute("CREATE TEMP TABLE intervals (
              root_key bigint, key bigint, parent_path numeric[], item_offset bigint, item_size bigint);
            CREATE INDEX ON intervals (root_key,parent_path,item_offset)").await?;
        let incremental = BUNDLE_OVERLAP.replace("public.item_locations", "pg_temp.intervals");
        let full = "SELECT key FROM (SELECT key,item_offset,lag(item_offset+item_size)
                       OVER (PARTITION BY parent_path ORDER BY item_offset,key) AS previous_end
                     FROM pg_temp.intervals WHERE root_key=$1) siblings
                    WHERE item_offset<previous_end LIMIT 1";
        let nested = Some("{20}");
        // Each case starts with two valid, nonempty siblings in each partition.
        let cases = [
            (vec![(None, 40, 5), (None, 30, 10), (nested, 30, 15)], false),
            (vec![(None, 19, 2)], true),
            (vec![(None, 25, 1)], true),
            (vec![(nested, 19, 2)], true),
            (vec![(nested, 25, 1)], true),
            (vec![(nested, 44, 3), (nested, 40, 5)], true),
            (vec![(None, 41, 2), (None, 40, 2)], true),
            (vec![(None, 45, 1), (None, 46, 3)], false),
            (vec![(nested, 45, 2), (nested, 46, 1)], true),
            (vec![(None, 30, 1), (nested, 44, 5), (None, 44, 5)], false),
        ];
        for (case, (rows, expected)) in cases.into_iter().enumerate() {
            let root = case as i64 + 1;
            store
                .client
                .execute(
                    "INSERT INTO pg_temp.intervals VALUES
                ($1,1,NULL,60,10),($1,2,NULL,20,10),($1,3,'{20}',60,10),($1,4,'{20}',20,10)",
                    &[&root],
                )
                .await?;
            let mut inserted = Vec::new();
            for (i, (parent, start, size)) in rows.into_iter().enumerate() {
                let key = i as i64 + 5;
                inserted.push(key);
                store
                    .client
                    .execute(
                        "INSERT INTO pg_temp.intervals VALUES($1,$2,$3::text::numeric[],$4,$5)",
                        &[&root, &key, &parent, &i64::from(start), &i64::from(size)],
                    )
                    .await?;
            }
            assert_eq!(
                store.client.query_opt(full, &[&root]).await?.is_some(),
                expected,
                "window case {case}"
            );
            assert_eq!(
                store
                    .client
                    .query_opt(&incremental, &[&root, &inserted])
                    .await?
                    .is_some(),
                expected,
                "incremental case {case}"
            );
        }
        let plan: String = store
            .client
            .query(
                &format!("EXPLAIN {}", *BUNDLE_OVERLAP),
                &[&1i64, &vec![1i64, 2, 3]],
            )
            .await?
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan.contains("Sort"),
            "BUNDLE_OVERLAP must use container_children without sorting:\n{plan}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a canonical block in ar_io_rust_test; run serially; preserves fixture on failure"]
    async fn bundle_batches_recover_stale_tags_and_preserve_earliest_placement_and_totals()
    -> Result<()> {
        fn occurrence(object: &ObjectMetadata, root: &[u8], offset: u128) -> BundleLocation {
            BundleLocation {
                id: object.id.clone(),
                parent_id: root.to_vec(),
                path: vec![offset],
                item_offset: offset,
                item_size: object.data_size + 4,
                data_offset: 4,
                json: false,
            }
        }
        async fn totals(store: &BlockStore, height: i64) -> Result<Vec<i64>> {
            Ok(store
                .client
                .query_one(
                    "SELECT ARRAY[coalesce(sum(roots),0)::bigint,coalesce(sum(bytes),0)::bigint,
                coalesce(sum(completed),0)::bigint,coalesce(sum(completed_bytes),0)::bigint]
                FROM public.bundle_totals WHERE height=$1",
                    &[&height],
                )
                .await?
                .try_get(0)?)
        }
        async fn progress(store: &BlockStore, root: i64) -> Result<(bool, String)> {
            let row = store
                .client
                .query_one(
                    "SELECT complete,xmin::text FROM public.bundle_progress WHERE root_key=$1",
                    &[&root],
                )
                .await?;
            Ok((row.try_get(0)?, row.try_get(1)?))
        }
        async fn placed(
            store: &BlockStore,
            object: &ObjectMetadata,
            root: i64,
            position: i32,
            path: &str,
        ) -> Result<()> {
            let row = store.client.query_one("SELECT l.root_key,p.position,l.path::text
                FROM public.canonical_placements p JOIN public.item_locations l ON l.key=p.location_key
                WHERE p.id=$1 AND p.kind=1", &[&object.id]).await?;
            assert_eq!(
                (
                    row.get::<_, i64>(0),
                    row.get::<_, i32>(1),
                    row.get::<_, &str>(2)
                ),
                (root, position, path)
            );
            Ok(())
        }
        async fn check_tags(store: &BlockStore, object: &ObjectMetadata) -> Result<()> {
            let rows = store.client.query("SELECT n.value,v.value FROM public.objects o
                CROSS JOIN LATERAL public.read_object_tags(o.key) t
                JOIN public.tag_names n ON n.key=t.name_key JOIN public.tag_values v ON v.key=t.value_key
                WHERE public.object_id_prefix(o.id)=public.object_id_prefix($1) AND o.id=$1 ORDER BY t.ordinal",
                &[&object.id]).await?;
            assert_eq!(
                rows.iter()
                    .map(|row| (row.get::<_, Vec<u8>>(0), row.get::<_, Vec<u8>>(1)))
                    .collect::<Vec<_>>(),
                object.tags
            );
            Ok(())
        }

        let mut store = tag_test_store().await?;
        let actor = store.reconnect().await?;
        let block = store.client.query_one("SELECT c.height,b.hash,txid_current(),
                (SELECT coalesce(max(position),-1) FROM public.block_transactions WHERE block_hash=b.hash)
            FROM public.block_index_state s JOIN public.canonical_blocks c
              ON c.height>s.start_height AND c.height<=s.imported_through
            JOIN public.blocks b ON b.hash=c.block_hash AND b.timestamp IS NOT NULL
            WHERE s.singleton ORDER BY c.height LIMIT 1", &[]).await?;
        let height: i64 = block.try_get(0)?;
        let hash: Vec<u8> = block.try_get(1)?;
        let run: i64 = block.try_get(2)?;
        let first_position = block
            .try_get::<_, i32>(3)?
            .checked_add(1)
            .context("fixture position overflow")?;
        let baseline = totals(&store, height).await?;
        let mut a = test_tag_object(run, b"deleted");
        a.tags.push(a.tags[0].clone());
        let b = test_tag_object(run, b"reused");
        let roots = [b"early".as_slice(), b"late", b"empty"].map(|label| {
            let mut root = test_tag_object(run, label);
            root.kind = 0;
            root.data_size = 4096;
            root.format = Some(2);
            root.tags = vec![
                (b"Bundle-Format".to_vec(), b"binary".to_vec()),
                (b"Bundle-Version".to_vec(), b"2.0.0".to_vec()),
            ];
            root
        });
        let setup = store.client.transaction().await?;
        let fixture_ids: Vec<_> = roots
            .iter()
            .chain([&a, &b])
            .map(|obj| obj.id.as_slice())
            .collect();
        let count: i64 = setup
            .query_one(
                "SELECT count(*) FROM public.objects WHERE id=ANY($1::bytea[])",
                &[&fixture_ids],
            )
            .await?
            .get(0);
        assert_eq!(count, 0);
        assert!(
            setup
                .query_opt(
                    "SELECT 1 FROM public.owners WHERE address=$1",
                    &[&a.owner_address]
                )
                .await?
                .is_none()
        );
        let mut root_keys = Vec::new();
        for (i, root) in roots.iter().enumerate() {
            let position = first_position
                .checked_add(i as i32)
                .context("fixture position overflow")?;
            let key = BlockStore::write_objects(&setup, std::slice::from_ref(root)).await?[0];
            setup.execute("INSERT INTO public.block_transactions(block_hash,position,object_key) VALUES ($1,$2,$3)",
                &[&hash, &position, &key]).await?;
            setup.execute("INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id)
                VALUES ($1,$2,$3,0,$4)", &[&key, &height, &position, &root.id]).await?;
            root_keys.push(key);
        }
        setup.commit().await?;
        let early = roots[0].id.as_slice();
        let late = roots[1].id.as_slice();

        // The old numeric key is now absent. validate_tag_refs must abort the first fact transaction.
        let old = store
            .intern_tags_owned(std::slice::from_ref(&a))
            .await?
            .keys[1][&a.tags[0].1];
        assert_eq!(
            actor
                .client
                .execute(
                    "DELETE FROM public.tag_values WHERE key=$1 AND value=$2",
                    &[&old, &a.tags[0].1]
                )
                .await?,
            1
        );
        store
            .commit_bundle_batch(
                late,
                std::slice::from_ref(&a),
                &[occurrence(&a, late, 512), occurrence(&a, late, 160)],
                false,
            )
            .await?;
        assert_eq!(store.tag_cache_stats().invalidations, 1);
        check_tags(&store, &a).await?;
        placed(&store, &a, root_keys[1], first_position + 1, "{160}").await?;
        let first_progress = progress(&store, root_keys[1]).await?;
        assert!(!first_progress.0);

        // This time the numeric key still exists but its bytes changed while a lookahead batch waited.
        let both = [a.clone(), b.clone()];
        let lookahead = store.intern_tags_owned(&both).await?;
        let old = lookahead.keys[1][&b.tags[0].1];
        let wrong = [b.tags[0].1.as_slice(), b"wrong"].concat();
        assert_eq!(
            actor
                .client
                .execute(
                    "UPDATE public.tag_values SET value=$2 WHERE key=$1 AND value=$3",
                    &[&old, &wrong, &b.tags[0].1]
                )
                .await?,
            1
        );
        store
            .commit_bundle_batch_with_tags(
                late,
                &both,
                &[occurrence(&a, late, 512), occurrence(&b, late, 180)],
                false,
                Some(lookahead),
            )
            .await?;
        assert_eq!(store.tag_cache_stats().invalidations, 2);
        check_tags(&store, &b).await?;
        assert_eq!(progress(&store, root_keys[1]).await?, first_progress);
        placed(&store, &b, root_keys[1], first_position + 1, "{180}").await?;

        store
            .commit_bundle_batch(
                early,
                std::slice::from_ref(&a),
                &[occurrence(&a, early, 256)],
                true,
            )
            .await?;
        placed(&store, &a, root_keys[0], first_position, "{256}").await?;
        store
            .commit_bundle_batch(
                late,
                std::slice::from_ref(&a),
                &[occurrence(&a, late, 96)],
                false,
            )
            .await?;
        placed(&store, &a, root_keys[0], first_position, "{256}").await?;
        assert_eq!(progress(&store, root_keys[1]).await?, first_progress);
        assert_eq!(
            totals(&store, height).await?,
            [
                baseline[0] + 3,
                baseline[1] + 3 * 4096,
                baseline[2] + 1,
                baseline[3] + 4096
            ]
        );

        store.commit_bundle_batch(late, &[], &[], true).await?;
        let finished = progress(&store, root_keys[1]).await?;
        assert!(finished.0 && finished.1 != first_progress.1);
        store.commit_bundle_batch(late, &[], &[], true).await?;
        assert_eq!(progress(&store, root_keys[1]).await?, finished);
        store
            .commit_bundle_batch(&roots[2].id, &[], &[], true)
            .await?;
        assert!(progress(&store, root_keys[2]).await?.0);
        assert_eq!(
            totals(&store, height).await?,
            [
                baseline[0] + 3,
                baseline[1] + 3 * 4096,
                baseline[2] + 3,
                baseline[3] + 3 * 4096
            ]
        );
        let rejected = store
            .commit_bundle_batch(
                late,
                std::slice::from_ref(&a),
                &[occurrence(&a, late, 768)],
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(
            rejected.to_string(),
            "completed bundle cannot acquire new occurrences"
        );
        assert!(
            actor
                .client
                .query_opt(
                    "SELECT 1 FROM public.item_locations WHERE root_key=$1 AND path='{768}'",
                    &[&root_keys[1]]
                )
                .await?
                .is_none()
        );

        // All checks passed. Remove only the rows identified as absent before fixture setup.
        let cleanup = store.client.transaction().await?;
        let keys: Vec<i64> = cleanup
            .query(
                "SELECT key FROM public.objects WHERE id=ANY($1::bytea[])",
                &[&fixture_ids],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(keys.len(), fixture_ids.len());
        cleanup
            .execute(
                "DELETE FROM public.bundle_progress WHERE root_key=ANY($1)",
                &[&root_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.canonical_placements WHERE object_key=ANY($1)",
                &[&keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.item_locations WHERE root_key=ANY($1)",
                &[&root_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.block_transactions WHERE block_hash=$1 AND object_key=ANY($2)",
                &[&hash, &root_keys],
            )
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.object_tags WHERE object_key=ANY($1)",
                &[&keys],
            )
            .await?;
        cleanup
            .execute("DELETE FROM public.objects WHERE key=ANY($1)", &[&keys])
            .await?;
        cleanup
            .execute(
                "DELETE FROM public.owners WHERE address=$1",
                &[&a.owner_address],
            )
            .await?;
        cleanup.commit().await?;
        assert_eq!(totals(&store, height).await?, baseline);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared ar_io_rust_test; run serially, changes index readiness"]
    async fn graphql_helpers_can_pause_without_blocking_schema_migrations() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.require_graphql_indexes().await?;
        store.pause_graphql_index_maintenance().await?;
        ensure!(
            store.require_graphql_indexes().await.is_err(),
            "disabled maintenance accepted"
        );
        store.client.batch_execute(
            "ALTER INDEX public.placement_owner_order RENAME TO placement_owner_order_pause_test"
        ).await?;
        let migrated = store.migrate().await;
        let ready = store.require_graphql_indexes().await;
        store.client.batch_execute(
            "ALTER INDEX public.placement_owner_order_pause_test RENAME TO placement_owner_order"
        ).await?;
        migrated?;
        ensure!(ready.is_err(), "missing helper index accepted");
        store.prepare_graphql_indexes().await?;
        store.require_graphql_indexes().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires prepared ar_io_rust_test; run serially, interrupts helper preparation"]
    async fn interrupted_graphql_resume_keeps_existing_indexes_unready() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.require_graphql_indexes().await?;
        store.pause_graphql_index_maintenance().await?;
        let key: i64 = store.client.query_one(
            "SELECT p.object_key FROM public.canonical_placements p JOIN public.objects o ON o.key=p.object_key
             WHERE o.metadata_complete AND octet_length(o.owner_address)>0 ORDER BY p.object_key LIMIT 1", &[],
        ).await?.get(0);
        store
            .client
            .execute(
                "UPDATE public.canonical_placements SET owner_filter=NULL WHERE object_key=$1",
                &[&key],
            )
            .await?;
        let mut blocker = store.reconnect().await?;
        let blocked = blocker.client.transaction().await?;
        blocked
            .query_one(
                "SELECT object_key FROM public.canonical_placements WHERE object_key=$1 FOR UPDATE",
                &[&key],
            )
            .await?;
        let mut actor = store.reconnect().await?;
        let pid: i32 = actor
            .client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        let cancel = actor.client.cancel_token();
        let worker = tokio::spawn(async move {
            let outcome = actor.prepare_graphql_indexes().await;
            (actor, outcome)
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let waiting: bool = store.client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')",
                    &[&pid],
                ).await?.get(0);
                if waiting { break; }
                tokio::task::yield_now().await;
            }
            Ok::<_,anyhow::Error>(())
        }).await.context("helper preparation did not reach the blocked backfill")??;
        let triggers: i64 = store
            .client
            .query_one(
                "SELECT count(*) FROM pg_trigger WHERE tgenabled='O'
             AND ((tgrelid='public.canonical_placements'::regclass AND tgname='placement_filters')
               OR (tgrelid='public.objects'::regclass AND tgname='completed_placement_filters'))",
                &[],
            )
            .await?
            .get(0);
        ensure!(
            triggers == 2,
            "preparation did not commit maintenance re-enablement"
        );
        let premature = store.require_graphql_indexes().await;
        cancel.cancel_query(NoTls).await?;
        let (actor, outcome) = worker.await?;
        ensure!(outcome.is_err(), "blocked preparation was not interrupted");
        actor
            .client
            .query_one(
                "SELECT pg_advisory_unlock(hashtextextended('ar-io-gateway:graphql-index',0))",
                &[],
            )
            .await?;
        blocked.commit().await?;
        premature.expect_err("stale helper fingerprints were accepted during resumption");
        ensure!(
            store.require_graphql_indexes().await.is_err(),
            "interrupted preparation became ready"
        );
        store.prepare_graphql_indexes().await?;
        store.require_graphql_indexes().await?;
        let restored: bool = store
            .client
            .query_one(
                "SELECT p.owner_filter=public.graphql_filter(o.owner_address)
             FROM public.canonical_placements p JOIN public.objects o ON o.key=p.object_key
             WHERE p.object_key=$1",
                &[&key],
            )
            .await?
            .get(0);
        ensure!(restored, "resumption skipped the stale fingerprint");
        Ok(())
    }

    async fn graphql_filters_match(store: &BlockStore, key: i64) -> Result<bool> {
        let row = store
            .client
            .query_one(
                "SELECT (p.owner_filter IS NOT DISTINCT FROM
                            CASE WHEN o.metadata_complete THEN public.graphql_filter(o.owner_address) END)
                        AND (p.recipient_filter IS NOT DISTINCT FROM
                            CASE WHEN o.metadata_complete AND o.target<>''::bytea
                                THEN public.graphql_filter(o.target) END)
                 FROM public.canonical_placements p JOIN public.objects o ON o.key=p.object_key
                 WHERE p.object_key=$1",
                &[&key],
            )
            .await?;
        Ok(row.get(0))
    }

    #[tokio::test]
    #[ignore = "requires prepared ar_io_rust_test; run serially, changes index readiness"]
    async fn graphql_prepare_resumes_from_cursor_and_pause_resets_it() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.migrate().await?;
        store.require_graphql_indexes().await?;
        let keys: Vec<i64> = store
            .client
            .query(
                "SELECT p.object_key FROM public.canonical_placements p
                 JOIN public.objects o ON o.key=p.object_key
                 WHERE o.metadata_complete ORDER BY p.object_key DESC LIMIT 2",
                &[],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        ensure!(
            keys.len() == 2,
            "requires two complete canonical placements"
        );
        let (resumed_after, stale_after) = (keys[1], keys[0]);
        store
            .client
            .execute(
                "UPDATE public.canonical_placements
                 SET owner_filter=NULL, recipient_filter=NULL
                 WHERE object_key=ANY($1)",
                &[&keys],
            )
            .await?;
        store
            .client
            .execute(
                "UPDATE public.graphql_index_state SET ready=false, backfill_after=$1 WHERE singleton",
                &[&resumed_after],
            )
            .await?;
        store.prepare_graphql_indexes().await?;
        let skipped: bool = store
            .client
            .query_one(
                "SELECT owner_filter IS NULL AND recipient_filter IS NULL
                 FROM public.canonical_placements WHERE object_key=$1",
                &[&resumed_after],
            )
            .await?
            .get(0);
        ensure!(
            skipped,
            "resumed backfill re-updated a row at or before its cursor"
        );
        ensure!(
            graphql_filters_match(&store, stale_after).await?,
            "single-statement backfill did not populate placement filters"
        );
        let row = store
            .client
            .query_one(
                "SELECT ready, backfill_after FROM public.graphql_index_state WHERE singleton",
                &[],
            )
            .await?;
        ensure!(
            row.get::<_, bool>(0) && row.get::<_, i64>(1) == 0,
            "completed preparation left a resumable cursor"
        );
        store
            .client
            .execute(
                "UPDATE public.graphql_index_state SET ready=false, backfill_after=$1 WHERE singleton",
                &[&resumed_after],
            )
            .await?;
        store.pause_graphql_index_maintenance().await?;
        let row = store
            .client
            .query_one(
                "SELECT ready, backfill_after FROM public.graphql_index_state WHERE singleton",
                &[],
            )
            .await?;
        ensure!(
            !row.get::<_, bool>(0) && row.get::<_, i64>(1) == 0,
            "pause did not reset the backfill cursor"
        );
        store.prepare_graphql_indexes().await?;
        ensure!(
            graphql_filters_match(&store, resumed_after).await?,
            "restarted backfill skipped rows before the reset cursor"
        );
        ensure!(
            graphql_filters_match(&store, stale_after).await?,
            "restarted backfill corrupted placement filters"
        );
        store.require_graphql_indexes().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially"]
    async fn tag_value_lookup_preserves_exact_matches_and_planner_scope() -> Result<()> {
        use sha2::{Digest, Sha256};

        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        transaction
            .batch_execute(
                "SET LOCAL enable_indexscan=on; SET LOCAL enable_indexonlyscan=on;
             SET LOCAL enable_bitmapscan=off",
            )
            .await?;
        let present = b"tag-value-prefix-regression-present".as_slice();
        let absent = b"tag-value-prefix-regression-absent".as_slice();
        let key: i64 = transaction
            .query_one(
                "INSERT INTO public.tag_values(value) VALUES($1) RETURNING key",
                &[&present],
            )
            .await?
            .get(0);
        let digest: [u8; 32] = Sha256::digest(present).into();
        let missing_digest: [u8; 32] = Sha256::digest(absent).into();
        let mut collision = digest;
        // Exercise a false candidate with the same indexed prefix.
        collision[8] ^= 1;
        let digests = vec![
            digest.as_slice(),
            collision.as_slice(),
            digest.as_slice(),
            missing_digest.as_slice(),
            digest.as_slice(),
        ];
        let values = vec![present, present, absent, absent, present];
        let rows = transaction
            .query(
                "SELECT key,ordinality FROM public.lookup_tag_values($1,$2) ORDER BY ordinality",
                &[&digests, &values],
            )
            .await?;
        let resolved = rows
            .iter()
            .map(|row| Ok((row.try_get::<_, Option<i64>>(0)?, row.try_get::<_, i64>(1)?)))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            resolved
                == vec![
                    (Some(key), 1),
                    (None, 2),
                    (None, 3),
                    (None, 4),
                    (Some(key), 5)
                ],
            "dictionary lookup lost exact matching, missing values, or ordinality"
        );
        let settings = transaction.query_one(
            "SELECT current_setting('enable_indexscan'),current_setting('enable_indexonlyscan'),
                    current_setting('enable_bitmapscan')", &[],
        ).await?;
        ensure!(
            settings.get::<_, String>(0) == "on"
                && settings.get::<_, String>(1) == "on"
                && settings.get::<_, String>(2) == "off",
            "dictionary lookup changed the caller's planner settings"
        );
        transaction.rollback().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially"]
    async fn object_prefix_collisions_preserve_identity_and_concurrent_completion() -> Result<()> {
        use sha2::{Digest, Sha256};

        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let first_id: [u8; 32] = Sha256::digest(b"object-prefix-regression").into();
        let mut second_id = first_id;
        second_id[31] ^= 1;
        let ids = vec![first_id.to_vec(), second_id.to_vec()];
        ensure!(
            !store
                .client
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM public.objects
                 WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=ANY($2))",
                    &[&first_id.as_slice(), &ids],
                )
                .await?
                .get::<_, bool>(0),
            "prefix regression fixture already exists"
        );
        let parent_id =
            crate::decode_fixed::<32>("z8dH98cY5MvVjBWm7DC6-NjuJOFMZxZeQjh_7hUuK54", "parent ID")?;
        let item = crate::verify_data_item(
            include_bytes!("../tests/fixtures/ao-unsigned-parent.bin")
                .to_vec()
                .into(),
            &parent_id,
        )
        .await?;
        let mut first = item.metadata(&first_id);
        first.tags.clear();
        let mut second = first.clone();
        second.id = second_id.to_vec();
        let owner_before = store
            .client
            .query_opt(
                "SELECT public_key FROM public.owners WHERE address=$1",
                &[&first.owner_address],
            )
            .await?;
        let mut writer = store.reconnect().await?;
        let transaction = writer.client.transaction().await?;
        let keys = BlockStore::write_objects(&transaction, std::slice::from_ref(&first)).await?;
        ensure!(keys.len() == 1, "initial object write failed");
        let first_key = keys[0];
        let mut concurrent = store.reconnect().await?;
        let objects = vec![first.clone(), second.clone()];
        let pending = concurrent.record_objects(&objects);
        tokio::pin!(pending);
        ensure!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut pending)
                .await
                .is_err(),
            "concurrent writer bypassed the uncommitted prefix"
        );
        transaction.commit().await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), pending).await??;
        let rows = store.client.query(
            "SELECT id,key,metadata_complete FROM public.objects
             WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=ANY($2) ORDER BY id",
            &[&first_id.as_slice(), &ids],
        ).await?;
        ensure!(
            rows.len() == 2,
            "colliding prefixes lost or duplicated an identity"
        );
        for row in &rows {
            ensure!(
                row.get::<_, bool>(2),
                "concurrent metadata completion was lost"
            );
            if row.get::<_, Vec<u8>>(0) == first.id {
                ensure!(
                    row.get::<_, i64>(1) == first_key,
                    "concurrent replay replaced the key"
                );
            }
        }
        let mut conflict = first.clone();
        conflict.data_size += 1;
        ensure!(
            store.record_objects(&[conflict]).await.is_err(),
            "immutable conflict accepted"
        );
        store.record_objects(&objects).await?;
        let transaction = store.client.transaction().await?;
        transaction.batch_execute("SAVEPOINT duplicate").await?;
        let error = transaction
            .execute(
                "INSERT INTO public.objects(id,kind) VALUES($1,$2)",
                &[&first.id, &first.kind],
            )
            .await
            .expect_err("duplicate ID accepted");
        ensure!(
            error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
            "duplicate ID did not report a uniqueness violation"
        );
        transaction
            .batch_execute("ROLLBACK TO SAVEPOINT duplicate")
            .await?;
        transaction
            .batch_execute("SAVEPOINT duplicate_update")
            .await?;
        let error = transaction
            .execute(
                "UPDATE public.objects SET id=$1 WHERE key=$2",
                &[&second.id, &first_key],
            )
            .await
            .expect_err("duplicate ID update accepted");
        ensure!(
            error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
            "duplicate ID update did not report a uniqueness violation"
        );
        transaction
            .batch_execute("ROLLBACK TO SAVEPOINT duplicate_update")
            .await?;
        transaction.rollback().await?;
        // Duplicates within one statement are visible to the statement-level check.
        let mut fresh_id = first_id;
        fresh_id[0] ^= 0xff;
        let error = store
            .client
            .execute(
                "INSERT INTO public.objects(id,kind) VALUES($1,$2),($1,$2)",
                &[&fresh_id.as_slice(), &first.kind],
            )
            .await
            .expect_err("duplicate IDs in one statement accepted");
        ensure!(
            error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
            "same-statement duplicate did not report a uniqueness violation"
        );
        // Writers that skip the explicit prefix locks still serialize on the trigger.
        let mut racer = store.reconnect().await?;
        let leader = store.client.transaction().await?;
        leader
            .execute(
                "INSERT INTO public.objects(id,kind) VALUES($1,$2)",
                &[&fresh_id.as_slice(), &first.kind],
            )
            .await?;
        let follower = racer.client.transaction().await?;
        let fresh = fresh_id.as_slice();
        let parameters: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&fresh, &first.kind];
        let error = {
            let racing = follower.execute(
                "INSERT INTO public.objects(id,kind) VALUES($1,$2)",
                &parameters,
            );
            tokio::pin!(racing);
            ensure!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut racing)
                    .await
                    .is_err(),
                "concurrent insert bypassed the prefix lock"
            );
            leader.commit().await?;
            tokio::time::timeout(std::time::Duration::from_secs(5), racing)
                .await?
                .expect_err("concurrent duplicate ID accepted")
        };
        ensure!(
            error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
            "concurrent duplicate did not report a uniqueness violation"
        );
        follower.rollback().await?;
        store
            .client
            .execute(
                "DELETE FROM public.objects
                 WHERE public.object_id_prefix(id)=public.object_id_prefix($1) AND id=$1",
                &[&fresh_id.as_slice()],
            )
            .await?;
        let transaction = store.client.transaction().await?;
        let keys: Vec<i64> = rows.iter().map(|row| row.get(1)).collect();
        transaction
            .execute("DELETE FROM public.objects WHERE key=ANY($1)", &[&keys])
            .await?;
        if let Some(owner) = owner_before {
            let public_key: Option<Vec<u8>> = owner.get(0);
            transaction
                .execute(
                    "UPDATE public.owners SET public_key=$2 WHERE address=$1",
                    &[&first.owner_address, &public_key],
                )
                .await?;
        } else {
            transaction
                .execute(
                    "DELETE FROM public.owners WHERE address=$1
                 AND NOT EXISTS(SELECT 1 FROM public.objects WHERE owner_address=$1)",
                    &[&first.owner_address],
                )
                .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; fixture writes are rolled back"]
    async fn unsigned_ao_metadata_has_no_signer() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let parent_id =
            crate::decode_fixed::<32>("z8dH98cY5MvVjBWm7DC6-NjuJOFMZxZeQjh_7hUuK54", "parent ID")?;
        let parent = crate::verify_data_item(
            include_bytes!("../tests/fixtures/ao-unsigned-parent.bin")
                .to_vec()
                .into(),
            &parent_id,
        )
        .await?;
        let id =
            crate::decode_fixed::<32>("ZY3X3fBheZtdR9-kgnOMoyHP4QBiWE91DEC5SCOFGFg", "child ID")?;
        let (item, _) = crate::verify_bundle_item(
            parent.data,
            crate::BundleFormat::Binary,
            &id,
            Some(160),
            None,
        )
        .await?;
        let transaction = store.client.transaction().await?;
        BlockStore::write_objects(&transaction, &[item.metadata(&id)]).await?;
        let row = transaction
            .query_one(
                "SELECT o.metadata_complete AND o.signature=''::bytea
                    AND o.owner_address=''::bytea AND w.public_key=''::bytea
             FROM public.objects o JOIN public.owners w ON w.address=o.owner_address
             WHERE o.id=$1",
                &[&id.as_slice()],
            )
            .await?;
        ensure!(
            row.get::<_, bool>(0),
            "unsigned metadata acquired a signer or signature"
        );
        transaction.rollback().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a canonical bundle in ar_io_rust_test; tag changes are rolled back"]
    async fn bundle_lookup_preserves_format_tag_semantics() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.client.batch_execute("BEGIN").await?;
        let result = async {
            let row = store.client.query_one(
                "SELECT o.id,o.key FROM public.objects o
                 JOIN public.canonical_placements p ON p.object_key=o.key
                 WHERE o.kind=0 AND o.is_bundle AND o.metadata_complete LIMIT 1", &[],
            ).await?;
            let id: Vec<u8> = row.get(0);
            let key: i64 = row.get(1);
            ensure!(store.bundle_status(&id).await?.is_some(), "fixture lacks canonical membership");
            let cases: &[(&[(&[u8], &[u8])], Option<bool>)] = &[
                (&[(b"bundle-format", b"binary"), (b"BUNDLE-FORMAT", b"binary"),
                   (b"Bundle-Version", b"2.0.0"), (b"bundle-version", b"2.0.0"),
                   (b"\xff", b"\xfe")], Some(false)),
                (&[(b"BuNdLe-FoRmAt", b"json"), (b"bundle-version", b"1.0.0")], Some(true)),
                (&[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0"),
                   (b"Bundle-Format", b"json"), (b"Bundle-Version", b"1.0.0")], None),
                (&[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"1.0.0")], None),
                (&[], None),
            ];
            for (tags, expected_json) in cases {
                store.client.execute("DELETE FROM public.object_tags WHERE object_key=$1", &[&key]).await?;
                let recognized: bool = store.client.query_one(
                    "SELECT is_bundle FROM public.objects WHERE key=$1", &[&key],
                ).await?.get(0);
                ensure!(!recognized, "bundle flag survived removal of all tags");
                for (name, value) in *tags {
                    let mut keys = [0_i64; 2];
                    for (index, (table, bytes)) in [("tag_names", name), ("tag_values", value)].into_iter().enumerate() {
                        let row = store.client.query_one(&format!(
                            "WITH inserted AS (
                                 INSERT INTO public.{table}(value) SELECT $1::bytea
                                 WHERE NOT EXISTS (SELECT 1 FROM public.{table} WHERE value=$1)
                                 RETURNING key
                             ) SELECT key FROM inserted UNION ALL
                               SELECT key FROM public.{table} WHERE value=$1 LIMIT 1"
                        ), &[bytes]).await?;
                        keys[index] = row.get(0);
                    }
                    store.client.execute(
                        "INSERT INTO public.object_tags(object_key,refs) VALUES($1,int8send($2::bigint)||int8send($3::bigint))
                         ON CONFLICT(object_key) DO UPDATE SET refs=object_tags.refs||EXCLUDED.refs",
                        &[&key, &keys[0], &keys[1]],
                    ).await?;
                }
                let actual = store.bundle_status(&id).await?
                    .map(|(_, _, _, format)| matches!(format, crate::BundleFormat::Json));
                ensure!(actual == *expected_json, "bundle format differed for tags {tags:?}");
                let recognized: bool = store.client.query_one(
                    "SELECT is_bundle FROM public.objects WHERE key=$1", &[&key],
                ).await?.get(0);
                ensure!(recognized == expected_json.is_some(), "bundle flag differed for tags {tags:?}");
            }
            Ok(())
        }.await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires indexed bundles in ar_io_rust_test; run serially"]
    async fn bundle_inspection_counts_preserve_subtrees_and_partial_progress() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.client.batch_execute("BEGIN").await?;
        let sources = store
            .client
            .query(
                "SELECT DISTINCT ON (kind) kind,key FROM public.objects
             WHERE metadata_complete AND (kind=0 AND is_bundle OR kind=1 AND NOT is_bundle)
             ORDER BY kind,key",
                &[],
            )
            .await?;
        ensure!(sources.len() == 2, "requires a bundle and an indexed item");
        let root_source: i64 = sources[0].get(1);
        let item_source: i64 = sources[1].get(1);
        let ids = [
            crate::sha256(&[b"inspection-count-root"]),
            crate::sha256(&[b"inspection-count-nested-a"]),
            crate::sha256(&[b"inspection-count-nested-b"]),
            crate::sha256(&[b"inspection-count-leaf"]),
        ];
        let mut keys = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            let source = if index == 0 { root_source } else { item_source };
            let row = store.client.query_one(
                "INSERT INTO public.objects OVERRIDING SYSTEM VALUE
                 SELECT copy.* FROM public.objects o
                 CROSS JOIN LATERAL jsonb_populate_record(NULL::public.objects,to_jsonb(o) ||
                     jsonb_build_object('key',nextval(pg_get_serial_sequence('public.objects','key')),
                         'id',$1::bytea)) copy
                 WHERE o.key=$2 RETURNING key",
                &[&id.as_slice(),&source],
            ).await?;
            keys.push(row.get::<_, i64>(0));
        }
        store
            .client
            .execute(
                "INSERT INTO public.object_tags
             SELECT k,t.refs FROM unnest($1::bigint[]) k
             CROSS JOIN public.object_tags t WHERE t.object_key=$2",
                &[&&keys[..3], &root_source],
            )
            .await?;
        store
            .client
            .execute(
                "INSERT INTO public.item_locations
                 (object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
             VALUES ($2,$1,$1,'{96}',96,10,1),($4,$1,$1,'{196}',196,10,1),
                    ($3,$1,$1,'{296}',296,10,1),($4,$2,$1,'{96,96}',96,10,1),
                    ($3,$2,$1,'{96,196}',196,10,1),($4,$3,$1,'{96,196,96}',96,10,1),
                    ($4,$3,$1,'{296,96}',96,10,1)",
                &[&keys[0], &keys[1], &keys[2], &keys[3]],
            )
            .await?;
        store
            .client
            .execute(
                "INSERT INTO public.bundle_progress(root_key,complete) VALUES($1,true)",
                &[&keys[0]],
            )
            .await?;
        let root = store
            .inspect_bundle(&ids[0], 0)
            .await?
            .context("root inspection missing")?;
        ensure!(
            root["total"] == 3 && root["indexed_children"] == 3 && root["indexed_descendants"] == 4,
            "root counts lost occurrences or mixed direct and nested items"
        );
        let nested = store
            .inspect_bundle(&ids[1], 0)
            .await?
            .context("nested inspection missing")?;
        ensure!(
            nested["total"] == 2
                && nested["indexed_children"] == 2
                && nested["indexed_descendants"] == 1,
            "nested counts included sibling subtrees or the container itself"
        );
        let repeated = store
            .inspect_bundle(&ids[2], 0)
            .await?
            .context("repeated bundle inspection missing")?;
        ensure!(
            repeated["total"] == 1 && repeated["indexed_descendants"] == 0,
            "inspection combined separate occurrences of the same bundle"
        );
        let later_page = store
            .inspect_bundle(&ids[0], 25)
            .await?
            .context("later page missing")?;
        ensure!(
            later_page["total"] == 3 && later_page["indexed_descendants"] == 4,
            "counts changed with pagination"
        );
        store
            .client
            .execute(
                "UPDATE public.bundle_progress SET complete=false WHERE root_key=$1",
                &[&keys[0]],
            )
            .await?;
        store
            .client
            .execute(
                "DELETE FROM public.item_locations WHERE root_key=$1 AND path[1]=296",
                &[&keys[0]],
            )
            .await?;
        let partial = store
            .inspect_bundle(&ids[0], 0)
            .await?
            .context("partial inspection missing")?;
        ensure!(
            partial["total"].is_null()
                && partial["indexed_children"] == 2
                && partial["indexed_descendants"] == 3,
            "partial counts claimed a total or lost indexed progress"
        );
        store
            .client
            .execute(
                "DELETE FROM public.item_locations WHERE root_key=$1",
                &[&keys[0]],
            )
            .await?;
        let empty = store
            .inspect_bundle(&ids[0], 0)
            .await?
            .context("empty partial inspection missing")?;
        ensure!(
            empty["source"] == "indexed"
                && empty["total"].is_null()
                && empty["indexed_children"] == 0
                && empty["indexed_descendants"] == 0,
            "empty partial bundle lost its indexed progress"
        );
        store
            .client
            .execute(
                "UPDATE public.bundle_progress SET complete=true WHERE root_key=$1",
                &[&keys[0]],
            )
            .await?;
        let complete_empty = store
            .inspect_bundle(&ids[0], 0)
            .await?
            .context("empty complete inspection missing")?;
        ensure!(
            complete_empty["total"] == 0 && complete_empty["indexed_descendants"] == 0,
            "completed empty bundle did not report zero items"
        );
        store.client.batch_execute("ROLLBACK").await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; cursor migration and fixture changes are rolled back"]
    async fn bundle_scan_resume_and_wrap_preserve_incomplete_roots() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store
            .client
            .batch_execute("BEGIN; SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='15s'")
            .await?;
        let result = async {
            let version: i32 = store
                .client
                .query_one(
                    "SELECT max(version) FROM public.ar_io_schema_migrations",
                    &[],
                )
                .await?
                .get(0);
            ensure!(
                version == MIGRATIONS.len() as i32,
                "requires the current test schema"
            );
            store
                .client
                .execute(
                    "UPDATE public.bundle_progress SET complete=false WHERE root_key=(
                    SELECT p.object_key FROM public.canonical_placements p
                    JOIN public.objects o ON o.key=p.object_key
                    JOIN public.block_index_state s ON s.singleton
                    WHERE p.kind=0 AND o.is_bundle AND o.metadata_complete
                      AND p.block_height>s.start_height AND p.block_height<=s.imported_through
                    ORDER BY p.block_height,p.position,p.id LIMIT 1)",
                    &[],
                )
                .await?;
            let page = store.pending_bundles_after(None, None, false).await?;
            let first = page
                .roots
                .first()
                .context("test requires a canonical bundle root")?
                .0
                .clone();
            let scan = BundleScan {
                boundary: 0,
                live: page.after,
                backfill: None,
            };
            store.save_bundle_scan_cursor(Some(&scan)).await?;
            let saved = store
                .bundle_scan_cursor()
                .await?
                .context("missing saved scan")?;
            let resumed = store
                .pending_bundles_after(saved.live.as_ref(), None, false)
                .await?;
            ensure!(
                resumed.roots.iter().all(|root| root.0 != first),
                "restart retried an earlier incomplete root"
            );
            store.save_bundle_scan_cursor(None).await?;
            let saved = store.bundle_scan_cursor().await?;
            let wrapped = store
                .pending_bundles_after(
                    saved.as_ref().and_then(|scan| scan.live.as_ref()),
                    None,
                    false,
                )
                .await?;
            ensure!(
                wrapped.roots.iter().any(|root| root.0 == first),
                "wraparound lost an incomplete root"
            );
            Ok(())
        }
        .await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires schema 010 and a canonical bundle in ar_io_rust_test; all changes roll back"]
    async fn status_totals_follow_metadata_placement_and_reorg() -> Result<()> {
        async fn consistent(client: &impl tokio_postgres::GenericClient) -> Result<()> {
            let snapshot: serde_json::Value = serde_json::from_str(
                client
                    .query_one(BlockStore::STATUS_PROGRESS, &[])
                    .await?
                    .get(0),
            )?;
            let expected: Vec<i64> = client
                .query_one(
                    "SELECT ARRAY[
                    (SELECT count(*) FROM public.canonical_placements WHERE kind=0),
                    (SELECT count(DISTINCT p.id) FROM public.pending_block_transactions p
                     JOIN public.canonical_blocks c ON c.height=p.block_height AND c.block_hash=p.block_hash
                     JOIN public.block_index_state s ON s.singleton
                       AND c.height>=s.start_height AND c.height<=s.imported_through),
                    (SELECT count(*) FROM public.canonical_placements WHERE kind=1)]",
                    &[],
                )
                .await?
                .get(0);
            ensure!(
                serde_json::json!([
                    snapshot["transactions"]["complete"],
                    snapshot["transactions"]["pending"],
                    snapshot["bundles"]["items"]
                ]) == serde_json::json!(expected),
                "incremental status differs from canonical counts"
            );
            let bundles: serde_json::Value = serde_json::from_str(
                client
                    .query_one(BlockStore::BUNDLE_TOTALS, &[])
                    .await?
                    .get(0),
            )?;
            let expected_bundles: serde_json::Value = serde_json::from_str(
                client.query_one(&format!(
                    "{BUNDLE_TAGS} {BUNDLE_CANDIDATES}, matched AS (
                        SELECT DISTINCT object_key FROM bundle_candidates
                    ), placed AS (
                        SELECT p.kind,p.block_height,o.data_size,coalesce(bp.complete,false) AS complete
                        FROM matched k JOIN public.objects o ON o.key=k.object_key AND o.metadata_complete
                        JOIN public.canonical_placements p ON p.object_key=o.key
                        LEFT JOIN public.bundle_progress bp ON bp.root_key=o.key
                    ), classified AS (
                        SELECT p.*,(p.kind=0 AND p.block_height>s.start_height
                            AND p.block_height<=s.imported_through) AS root
                        FROM placed p LEFT JOIN public.block_index_state s ON s.singleton
                    )
                    SELECT json_build_object(
                        'discovered_roots',count(*) FILTER (WHERE root),
                        'complete_roots',count(*) FILTER (WHERE root AND complete),
                        'discovered_bytes',coalesce(sum(data_size) FILTER (WHERE root),0)::text,
                        'completed_bytes',coalesce(sum(data_size) FILTER (WHERE root AND complete),0)::text,
                        'pending_roots',count(*) FILTER (WHERE root AND NOT complete),
                        'pending_bytes',coalesce(sum(data_size) FILTER (WHERE root AND NOT complete),0)::text,
                        'nested_bundles',count(*) FILTER (WHERE kind=1)
                    )::text FROM classified"
                ), &[]).await?.get(0)
            )?;
            ensure!(
                bundles == expected_bundles,
                "bundle counters differ from canonical tagged objects"
            );
            Ok(())
        }
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        consistent(&transaction).await?;
        let fixture = transaction
            .query_one(
                "SELECT p.object_key,p.block_height FROM public.canonical_placements p
             JOIN public.objects o ON o.key=p.object_key
             JOIN public.block_index_state s ON s.singleton
             WHERE p.kind=0 AND o.metadata_complete AND o.is_bundle AND p.block_height<>s.imported_through
             ORDER BY p.block_height LIMIT 1",
                &[],
            )
            .await?;
        let key: i64 = fixture.get(0);
        let height: i64 = fixture.get(1);
        transaction
            .execute(
                "CREATE TEMP TABLE saved_status_placement ON COMMIT DROP AS
             SELECT * FROM public.canonical_placements WHERE object_key=$1",
                &[&key],
            )
            .await?;
        transaction
            .execute(
                "CREATE TEMP TABLE saved_bundle_tags ON COMMIT DROP AS
             SELECT * FROM public.object_tags WHERE object_key=$1",
                &[&key],
            )
            .await?;
        for sql in [
            "UPDATE public.objects SET metadata_complete=false WHERE key=$1",
            "UPDATE public.objects SET metadata_complete=false WHERE key=$1",
            "UPDATE public.objects SET metadata_complete=true WHERE key=$1",
            "UPDATE public.bundle_progress SET complete=false WHERE root_key=$1",
            "UPDATE public.bundle_progress SET complete=true WHERE root_key=$1",
            "DELETE FROM public.bundle_progress WHERE root_key=$1",
            "INSERT INTO public.bundle_progress(root_key,complete) VALUES($1,true)",
            "DELETE FROM public.object_tags WHERE object_key=$1",
            "INSERT INTO public.object_tags SELECT * FROM saved_bundle_tags WHERE object_key=$1",
            "UPDATE public.canonical_placements SET block_height=(
                SELECT min(height) FROM public.canonical_blocks) WHERE object_key=$1",
            "DELETE FROM public.canonical_placements WHERE object_key=$1",
            "INSERT INTO public.canonical_placements SELECT * FROM saved_status_placement WHERE object_key=$1",
            "INSERT INTO public.canonical_placements SELECT * FROM saved_status_placement WHERE object_key=$1
                ON CONFLICT (object_key) DO UPDATE SET position=EXCLUDED.position",
        ] {
            transaction.execute(sql, &[&key]).await?;
            consistent(&transaction).await.with_context(|| format!("after {sql}"))?;
        }
        transaction.batch_execute("SAVEPOINT coverage").await?;
        transaction
            .batch_execute(
                "UPDATE public.block_index_state SET imported_through=NULL WHERE singleton",
            )
            .await?;
        consistent(&transaction).await?;
        transaction
            .batch_execute("ROLLBACK TO SAVEPOINT coverage")
            .await?;
        transaction
            .execute(
                "DELETE FROM public.canonical_blocks WHERE height=$1",
                &[&height],
            )
            .await?;
        consistent(&transaction).await?;
        transaction.rollback().await?;
        consistent(&store.client).await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a completed range in ar_io_rust_test; read-only"]
    async fn completed_metadata_import_terminates() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store
            .client
            .batch_execute("SET default_transaction_read_only=on; SET statement_timeout='3s'")
            .await?;
        store
            .connection_config
            .options("-c default_transaction_read_only=on -c statement_timeout=3000");
        let row = store.client.query_one(
            "SELECT s.source, c.height FROM public.block_index_state s
             JOIN public.canonical_blocks c ON c.height BETWEEN s.start_height AND s.imported_through
             WHERE s.singleton AND c.metadata_complete AND NOT EXISTS (
                 SELECT 1 FROM public.block_transactions bt
                 JOIN public.objects o ON o.key=bt.object_key
                 WHERE bt.block_hash=c.block_hash AND NOT o.metadata_complete
             ) ORDER BY c.height LIMIT 1", &[],
        ).await?;
        let source: String = row.get(0);
        let height = u64::try_from(row.get::<_, i64>(1))?;
        let gateway = crate::Gateway::new(crate::Config::new(
            &source,
            &source,
            vec![source.clone()],
            Duration::from_secs(3),
            1,
            1024 * 1024,
        )?)?;
        let result = timeout(
            Duration::from_secs(5),
            crate::indexer::import_metadata(&gateway, &mut store, height, height),
        )
        .await??;
        ensure!(
            result.imported_blocks == 0 && result.imported_transactions == 0,
            "completed range was reimported"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires indexed bundle children in ar_io_rust_test"]
    async fn block_metadata_replay_restores_child_placements() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        transaction
            .batch_execute("SET LOCAL plan_cache_mode=force_generic_plan")
            .await?;
        let row = transaction
            .query_one(
                "SELECT b.height,b.hash,b.previous_hash,b.tx_root,b.weave_size::text,b.timestamp
             FROM public.canonical_blocks c JOIN public.blocks b ON b.hash=c.block_hash
             WHERE EXISTS (
                 SELECT 1 FROM public.block_transactions bt
                 JOIN public.item_locations l ON l.root_key=bt.object_key
                 WHERE bt.block_hash=b.hash
             ) ORDER BY b.height LIMIT 1",
                &[],
            )
            .await?;
        let block = block_from_row(&row, 0)?;
        let timestamp = u64::try_from(row.try_get::<_, i64>(5)?)?;
        let ids: Vec<Vec<u8>> = transaction
            .query(
                "SELECT o.id FROM public.block_transactions bt
             JOIN public.objects o ON o.key=bt.object_key
             WHERE bt.block_hash=$1 ORDER BY bt.position",
                &[&block.hash],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        transaction
            .execute(
                "CREATE TEMP TABLE saved_child_placements ON COMMIT DROP AS
             SELECT p.* FROM public.canonical_placements p WHERE p.object_key IN (
                 SELECT l.object_key FROM public.block_transactions bt
                 JOIN public.item_locations l ON l.root_key=bt.object_key
                 WHERE bt.block_hash=$1
             )",
                &[&block.hash],
            )
            .await?;
        let removed = transaction
            .execute(
                "DELETE FROM public.canonical_placements p USING saved_child_placements saved
             WHERE p.object_key=saved.object_key",
                &[],
            )
            .await?;
        ensure!(
            removed > 256,
            "requires enough indexed children to exercise repair pagination"
        );
        BlockStore::write_block_metadata(&transaction, &block, timestamp, &ids).await?;
        let restored: bool = transaction
            .query_one(
                "SELECT NOT EXISTS (
                 SELECT * FROM saved_child_placements
                 EXCEPT SELECT * FROM public.canonical_placements
             )",
                &[],
            )
            .await?
            .get(0);
        ensure!(
            restored,
            "block replay did not restore the original child placements"
        );
        transaction.rollback().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; fixture changes are rolled back"]
    async fn pending_transactions_preserve_membership_range_and_order() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store
            .client
            .batch_execute(
                "BEGIN; SET LOCAL statement_timeout = '3s'; SET LOCAL lock_timeout = '1s'",
            )
            .await?;
        let result: Result<()> = async {
            let original_imported: Option<i64> = store
                .client
                .query_one(
                    "SELECT imported_through FROM public.block_index_state WHERE singleton",
                    &[],
                )
                .await?
                .get(0);
            let base: i64 = store
                .client
                .query_one(
                    "SELECT coalesce(max(height),0)+1000 FROM public.canonical_blocks",
                    &[],
                )
                .await?
                .get(0);
            let next = base + 1;
            let make_hash = |label: &[u8], height: i64| {
                let mut hash = crate::sha256(&[label, &height.to_be_bytes()]).to_vec();
                hash.extend_from_slice(&[0; 16]);
                hash
            };
            let hash1 = make_hash(b"pending-order-1", base);
            let hash2 = make_hash(b"pending-order-2", next);
            for (height, hash) in [(base, &hash1), (next, &hash2)] {
                store
                    .client
                    .execute(
                        "INSERT INTO public.blocks(height,hash,tx_root,weave_size,timestamp)
                         VALUES($1,$2,''::bytea,0,1)",
                        &[&height, hash],
                    )
                    .await?;
                store
                    .client
                    .execute(
                        "INSERT INTO public.canonical_blocks(height,block_hash,metadata_complete)
                         VALUES($1,$2,true)",
                        &[&height, hash],
                    )
                    .await?;
            }
            store
                .client
                .execute(
                    "UPDATE public.block_index_state
                     SET imported_through=$1, checkpoint_height=greatest(checkpoint_height,$1)
                     WHERE singleton",
                    &[&next],
                )
                .await?;
            let make_id = |label: &[u8]| crate::sha256(&[b"pending-order", label]).to_vec();
            let id_a = make_id(b"a");
            let id_b = make_id(b"b");
            let id_c = make_id(b"c");
            for (height, hash, position, id) in [
                (base, &hash1, 0_i32, &id_a),
                (base, &hash1, 1_i32, &id_b),
                (next, &hash2, 0_i32, &id_c),
                (next, &hash2, 1_i32, &id_a),
            ] {
                store
                    .client
                    .execute(
                        "INSERT INTO public.pending_block_transactions
                             (block_hash,block_height,position,id)
                         VALUES($1,$2,$3,$4)",
                        &[hash, &height, &position, id],
                    )
                    .await?;
            }
            let expected = vec![
                (id_a.clone(), base as u64),
                (id_b.clone(), base as u64),
                (id_c.clone(), next as u64),
            ];
            ensure!(
                store
                    .pending_transactions(base as u64, next as u64, 1, &[])
                    .await?
                    == expected[..1],
                "pending limit or chronology changed"
            );
            ensure!(
                store
                    .pending_transactions(base as u64, next as u64, 256, &[])
                    .await?
                    == expected,
                "pending canonical rows lost ordering or duplicated an ID"
            );
            ensure!(
                store
                    .pending_transactions(base as u64, next as u64, 256, &[base as u64])
                    .await?
                    == vec![(id_c.clone(), next as u64)],
                "in-flight earliest placement was selected again"
            );
            ensure!(
                store
                    .pending_transactions(next as u64, next as u64, 256, &[])
                    .await?
                    == vec![(id_a.clone(), base as u64), (id_c.clone(), next as u64)],
                "earlier occurrence was confused with range membership"
            );
            ensure!(
                store
                    .pending_transactions(next as u64, next as u64, 1, &[])
                    .await?
                    == vec![(id_a.clone(), base as u64)],
                "range candidate did not use the pending placement"
            );
            store
                .client
                .execute(
                    "DELETE FROM public.canonical_blocks WHERE height=$1",
                    &[&base],
                )
                .await?;
            ensure!(
                store
                    .pending_transactions(base as u64, next as u64, 256, &[])
                    .await?
                    == vec![(id_c.clone(), next as u64), (id_a.clone(), next as u64)],
                "rewind did not cascade pending block staging rows"
            );
            store
                .client
                .execute(
                    "UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                    &[&original_imported],
                )
                .await?;
            store
                .client
                .execute(
                    "DELETE FROM public.canonical_blocks WHERE height=$1",
                    &[&next],
                )
                .await?;
            ensure!(
                store
                    .pending_transactions(base as u64, next as u64, 256, &[])
                    .await?
                    .is_empty(),
                "empty pending range returned rows"
            );

            let fixture = store
                .client
                .query_one(
                    "SELECT c.height,c.block_hash FROM public.canonical_blocks c
                     JOIN public.block_index_state s ON s.singleton
                     WHERE c.height BETWEEN s.start_height AND s.imported_through
                       AND EXISTS (
                           SELECT 1 FROM public.block_transactions bt
                           JOIN public.objects o ON o.key=bt.object_key
                           WHERE bt.block_hash=c.block_hash AND o.kind=0 AND o.metadata_complete
                       )
                     ORDER BY c.height LIMIT 1",
                    &[],
                )
                .await?;
            let height: i64 = fixture.get(0);
            let hash: Vec<u8> = fixture.get(1);
            ensure!(
                store.block_transaction_sizes(&hash).await?.is_some(),
                "complete block lost its offset geometry"
            );
            let pending_id = crate::sha256(&[b"pending-order", b"size"]).to_vec();
            store
                .client
                .execute(
                    "INSERT INTO public.pending_block_transactions
                         (block_hash,block_height,position,id)
                     VALUES($1,$2,(SELECT coalesce(max(position),-1)+1
                         FROM public.pending_block_transactions WHERE block_hash=$1),$3)",
                    &[&hash, &height, &pending_id],
                )
                .await?;
            ensure!(
                store.block_transaction_sizes(&hash).await?.is_none(),
                "pending members were silently dropped from offset geometry"
            );
            store
                .client
                .execute(
                    "DELETE FROM public.pending_block_transactions WHERE block_hash=$1 AND id=$2",
                    &[&hash, &pending_id],
                )
                .await?;
            ensure!(
                store.block_transaction_sizes(&hash).await?.is_some(),
                "completed block lost offset geometry after pending staging"
            );
            Ok(())
        }
        .await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test"]
    async fn serving_publication_and_chunk_header_queries_are_isolated() -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use futures_util::FutureExt;

        let store = Arc::new(BlockStore::connect(&std::env::var("DATABASE_URL")?).await?);
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let mut base = crate::cache_tests::gateway();
        base.block_store = Some(store.clone());
        let uncached = base.clone().with_serving_connections().await?;
        assert!(uncached.publication_store.is_none());
        drop(uncached);
        let directory = tempfile::tempdir()?;
        let gateway = base
            .with_disk_cache(directory.path().into(), 0)
            .await?
            .with_serving_connections()
            .await?;
        let publisher = gateway.cache_publisher().unwrap();
        let optional = gateway.chunk_tx_store.as_ref().unwrap();
        let settings = optional.client.query_one(
            "SELECT current_setting('statement_timeout'), current_setting('transaction_read_only')",
            &[],
        ).await?;
        assert_eq!(settings.get::<_, &str>(0), "400ms");
        assert_eq!(settings.get::<_, &str>(1), "on");

        // A stalled publisher must not hold up either reader.
        let slow = publisher.client.batch_execute("SELECT pg_sleep(1)");
        tokio::pin!(slow);
        assert!(slow.as_mut().now_or_never().is_none());
        tokio::select! {
            biased;
            result = &mut slow => anyhow::bail!("publisher completed before reads: {result:?}"),
            result = async { tokio::try_join!(store.round_trip(), optional.round_trip()) } => {
                result?;
            }
        }
        slow.await?;

        let chunk = crate::VerifiedChunk {
            bytes: crate::Content::from(vec![1]),
            chunk: String::new(),
            data_path: String::new(),
            tx_path: String::new(),
            data_root: URL_SAFE_NO_PAD.encode([1; 32]),
            data_size: 1,
            start_offset: 1,
            relative_start_offset: 0,
            read_offset: 1,
            tx_start_offset: 1,
            source_host: String::new(),
        };
        // Drop the first waiter with its query queued behind an in-flight command.
        let slow = optional.client.batch_execute("SELECT pg_sleep(0.25)");
        tokio::pin!(slow);
        assert!(slow.as_mut().now_or_never().is_none());
        assert!(gateway.chunk_tx_id(1, &chunk).now_or_never().is_none());
        tokio::task::yield_now().await;
        assert_eq!(gateway.chunk_tx_slot.available_permits(), 0);
        assert!(gateway.chunk_tx_id(1, &chunk).await?.is_none());
        assert_eq!(
            gateway.take_http_cache_stats().unwrap()["chunk_tx_id_busy"],
            1
        );
        slow.await?;
        let _slot = timeout(Duration::from_secs(2), gateway.chunk_tx_slot.acquire()).await??;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; fixture changes are rolled back"]
    async fn chunk_transaction_id_requires_one_matching_member() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store
            .client
            .batch_execute(
                "BEGIN; SET LOCAL statement_timeout = '10s'; SET LOCAL lock_timeout = '1s'",
            )
            .await?;
        let result: Result<()> = async {
            let row = store.client.query_one(
                "SELECT bt.block_hash, o.key, o.id, o.data_root, o.data_size::text
                 FROM public.canonical_blocks c
                 JOIN public.block_transactions bt ON bt.block_hash = c.block_hash
                 JOIN public.objects o ON o.key = bt.object_key
                 WHERE o.kind = 0 AND o.metadata_complete AND o.data_size > 0
                   AND octet_length(o.data_root) = 32
                 ORDER BY c.height, bt.position LIMIT 1", &[],
            ).await?;
            let hash: Vec<u8> = row.get(0);
            let key: i64 = row.get(1);
            let id: Vec<u8> = row.get(2);
            let root: [u8; 32] = row.get::<_, Vec<u8>>(3).try_into().unwrap();
            let size: u128 = row.get::<_, String>(4).parse()?;
            ensure!(store.chunk_transaction_id(&hash, &root, size).await? == Some(id),
                "unique member was not resolved");
            ensure!(store.chunk_transaction_id(&hash, &root, size + 1).await?.is_none(),
                "data size mismatch resolved a transaction");

            let twin = store.client.query_one(
                "INSERT INTO public.objects OVERRIDING SYSTEM VALUE
                 SELECT copy.* FROM public.objects o
                 CROSS JOIN LATERAL jsonb_populate_record(NULL::public.objects,to_jsonb(o) ||
                     jsonb_build_object('key',nextval(pg_get_serial_sequence('public.objects','key')),
                         'id',$1::bytea)) copy
                 WHERE o.key=$2 RETURNING key",
                &[&vec![0xa7u8; 32], &key],
            ).await?;
            store.client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key)
                 SELECT $1, max(position)+1, $2 FROM public.block_transactions WHERE block_hash=$1",
                &[&hash, &twin.get::<_, i64>(0)],
            ).await?;
            ensure!(store.chunk_transaction_id(&hash, &root, size).await?.is_none(),
                "ambiguous members resolved a transaction");
            Ok(())
        }.await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; uses only a connection-local temporary table"]
    async fn bundle_geometry_rejects_overlap_and_broken_ancestry() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.client.batch_execute(
            "CREATE TEMP TABLE geometry (LIKE public.item_locations INCLUDING ALL);
             ALTER TABLE geometry ADD FOREIGN KEY (root_key, parent_path) REFERENCES geometry(root_key, path);
             INSERT INTO geometry (key, object_key, parent_key, root_key, path, item_offset, item_size, data_offset)
             OVERRIDING SYSTEM VALUE VALUES
                (1,11,10,10,'{96}',96,100,1), (2,12,10,10,'{196}',196,10,1),
                (3,13,11,10,'{96,96}',96,100,1), (4,21,20,20,'{96}',96,100,1);"
        ).await?;
        let overlap = BUNDLE_OVERLAP.replace("public.item_locations", "pg_temp.geometry");
        assert!(
            store
                .client
                .query_opt(&overlap, &[&10i64, &vec![1i64, 2, 3]])
                .await?
                .is_none()
        );
        for (start, size) in [(97, 1), (195, 2)] {
            store.client.batch_execute(&format!(
                "INSERT INTO geometry (key,object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
                 OVERRIDING SYSTEM VALUE VALUES (5,99,10,10,'{{{start}}}',{start},{size},1)"
            )).await?;
            assert!(
                store
                    .client
                    .query_opt(&overlap, &[&10i64, &vec![5i64]])
                    .await?
                    .is_some()
            );
            store
                .client
                .batch_execute("DELETE FROM geometry WHERE key=5")
                .await?;
        }
        let duplicate = store.client.batch_execute(
            "INSERT INTO geometry (key,object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
             OVERRIDING SYSTEM VALUE VALUES (5,99,10,10,'{96}',96,1,1)"
        ).await.unwrap_err();
        assert_eq!(
            duplicate.code(),
            Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
        );
        let missing = store
            .client
            .batch_execute("UPDATE geometry SET path='{999,96}' WHERE key=3")
            .await
            .unwrap_err();
        assert_eq!(
            missing.code(),
            Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
        );
        store.client.batch_execute(
            "TRUNCATE geometry;
             INSERT INTO geometry (object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
             SELECT n+100, CASE WHEN n=1 THEN 10 ELSE n+99 END, 10, array_fill(96::numeric, ARRAY[n]),96,100,1
             FROM generate_series(1,32) n;"
        ).await?;
        let depth = store.client.batch_execute(
            "INSERT INTO geometry (object_key,parent_key,root_key,path,item_offset,item_size,data_offset)
             VALUES (133,132,10,array_fill(96::numeric,ARRAY[33]),96,100,1)"
        ).await.unwrap_err();
        assert_eq!(
            depth.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a canonical bundle root in ar_io_rust_test"]
    async fn scheduled_bundles_advance_past_pending_roots_and_recheck_coverage() -> Result<()> {
        async fn collect(
            store: &BlockStore,
            mut after: Option<BundleCursor>,
        ) -> Result<Vec<(Vec<u8>, u64, u128)>> {
            let mut roots = Vec::new();
            loop {
                let page = store
                    .pending_bundles_after(after.as_ref(), None, false)
                    .await?;
                ensure!(page.roots.len() <= 64, "discovery exceeded its root limit");
                roots.extend(page.roots);
                let Some(next) = page.after else {
                    return Ok(roots);
                };
                ensure!(
                    after.as_ref().is_none_or(|previous| next > *previous),
                    "discovery cursor did not advance"
                );
                after = Some(next);
            }
        }
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let reader = store.bundle_discovery_reader().await?;
        let error = reader
            .client
            .execute("DELETE FROM public.bundle_progress WHERE false", &[])
            .await
            .unwrap_err();
        ensure!(
            error.code() == Some(&tokio_postgres::error::SqlState::READ_ONLY_SQL_TRANSACTION),
            "bundle discovery connection allowed writes"
        );
        reader
            .pending_bundles_after(None, Some((0, 0)), false)
            .await?;
        store.client.batch_execute("BEGIN").await?;
        let result = async {
            let mut roots = store
                .client
                .query(&format!("{BUNDLE_TAGS} {BUNDLE_CANDIDATES} {CANONICAL_BUNDLES} ORDER BY o.id LIMIT 1"), &[])
                .await?
                .iter()
                .map(|row| {
                    Ok((
                        row.try_get::<_, Vec<u8>>(0)?,
                        u64::try_from(row.try_get::<_, i64>(1)?)?,
                        row.try_get::<_, String>(2)?.parse::<u128>()?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            ensure!(roots.len() == 1, "requires a canonical bundle root");
            // Cover pagination and long stretches of ineligible placements.
            let clones = store.client.query(
                "INSERT INTO public.objects OVERRIDING SYSTEM VALUE
                 SELECT copy.* FROM public.objects o CROSS JOIN generate_series(1,257) n
                 CROSS JOIN LATERAL jsonb_populate_record(NULL::public.objects, to_jsonb(o) ||
                    jsonb_build_object('key',nextval(pg_get_serial_sequence('public.objects','key')),
                        'id',decode(repeat('00',28),'hex') || int4send(n))
                 ) copy
                 WHERE o.id=$1 RETURNING key,id", &[&roots[0].0]
            ).await?;
            let keys: Vec<i64> = clones.iter().map(|row| row.get(0)).collect();
            store.client.execute(
                "INSERT INTO public.object_tags
                 SELECT k,t.refs FROM unnest($1::bigint[]) k
                 CROSS JOIN public.object_tags t JOIN public.objects o ON o.key=t.object_key
                 WHERE o.id=$2", &[&keys,&roots[0].0]
            ).await?;
            let height = i64::try_from(roots[0].1)?;
            store.client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key)
                 SELECT c.block_hash,(SELECT coalesce(max(position),-1)+1 FROM public.block_transactions
                    WHERE block_hash=c.block_hash)+k.n::integer-1,k.key
                 FROM unnest($1::bigint[]) WITH ORDINALITY k(key,n)
                 CROSS JOIN public.canonical_blocks c WHERE c.height=$2", &[&keys,&height]
            ).await?;
            store.client.execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id)
                 SELECT o.key,c.height,bt.position,o.kind,o.id FROM public.objects o
                 JOIN public.block_transactions bt ON bt.object_key=o.key
                 JOIN public.canonical_blocks c ON c.block_hash=bt.block_hash
                 WHERE o.key=ANY($1::bigint[])", &[&keys]
            ).await?;
            let size = roots[0].2;
            roots.extend(clones.iter().map(|row| (row.get(1),height as u64,size)));
            let ids: Vec<_> = roots.iter().map(|(id, _, _)| id.as_slice()).collect();
            store
                .client
                .execute(
                    "INSERT INTO public.bundle_progress (root_key, complete)
                     SELECT key, false FROM public.objects WHERE id=ANY($1::bytea[])
                     ON CONFLICT (root_key) DO UPDATE SET complete=false",
                    &[&ids],
                )
                .await?;
            ensure!(collect(&store, None).await? == roots, "chronological discovery lost or repeated a root");
            store.client.execute(
                "UPDATE public.canonical_blocks SET metadata_complete=true WHERE height<=$1",
                &[&height],
            ).await?;
            ensure!(store.metadata_height().await? == Some(height as u64), "metadata bound differs from the complete prefix");
            let mut scan = BundleScan { boundary: height, live: None, backfill: None };
            let (page, backfill) = store.pending_bundle_scan(&scan, 0).await?;
            ensure!(backfill, "initial scan did not start with historical bundles");
            let expected: Vec<_> = roots.iter().rev().cloned().collect();
            ensure!(page.roots == expected[..64], "backfill did not select newest bundles first");
            scan.backfill = page.after;
            store.save_bundle_scan_cursor(Some(&scan)).await?;
            let mut resumed = store.bundle_scan_cursor().await?.context("missing scan checkpoint")?;
            let mut reverse = page.roots;
            loop {
                let (page, backfill) = store.pending_bundle_scan(&resumed, 0).await?;
                ensure!(backfill, "historical scan changed lanes");
                reverse.extend(page.roots);
                if page.after.is_none() {
                    break;
                }
                resumed.backfill = page.after;
            }
            ensure!(reverse == expected, "reverse pagination skipped or repeated roots after restart");

            store.client.batch_execute("SAVEPOINT incoming_bundle").await?;
            let tip = store.client.query_one(
                "SELECT c.height,c.block_hash FROM public.canonical_blocks c
                 JOIN public.block_index_state s ON s.singleton
                 WHERE c.height>$1 AND c.height<=s.imported_through ORDER BY c.height LIMIT 1",
                &[&height],
            ).await?;
            let tip_height: i64 = tip.get(0);
            let tip_hash: Vec<u8> = tip.get(1);
            let incoming = keys.last().unwrap();
            store.client.execute(
                "UPDATE public.blocks SET timestamp=1 WHERE hash=$1", &[&tip_hash],
            ).await?;
            store.client.execute(
                "DELETE FROM public.block_transactions WHERE object_key=$1", &[incoming],
            ).await?;
            store.client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key) VALUES($1,0,$2)",
                &[&tip_hash,incoming],
            ).await?;
            store.client.execute(
                "UPDATE public.canonical_placements SET block_height=$1,position=0 WHERE object_key=$2",
                &[&tip_height,incoming],
            ).await?;
            store.client.execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton", &[&height],
            ).await?;
            let (waiting, backfill) = store.pending_bundle_scan(&scan, 0).await?;
            ensure!(backfill && waiting.roots == expected[64..128],
                "a bundle with incomplete block metadata bypassed the metadata bound");
            store.client.execute(
                "UPDATE public.canonical_blocks SET metadata_complete=true WHERE height=$1", &[&tip_height],
            ).await?;
            let pending_id = vec![0x5au8; 32];
            store.client.execute(
                "INSERT INTO public.pending_block_transactions(block_hash,block_height,position,id)
                 VALUES($1,$2,(SELECT coalesce(max(position),-1)+1 FROM public.pending_block_transactions
                    WHERE block_hash=$1),$3)",
                &[&tip_hash, &tip_height, &pending_id],
            ).await?;
            let (waiting, backfill) = store.pending_bundle_scan(&scan, 0).await?;
            ensure!(backfill && waiting.roots == expected[64..128],
                "a transaction metadata gap was skipped");
            ensure!(store.metadata_height().await? == Some(height as u64), "transaction metadata gap did not bound discovery");
            let status: serde_json::Value = serde_json::from_str(
                store.client.query_one(BlockStore::STATUS_PROGRESS, &[]).await?.get(0),
            )?;
            ensure!(status["chain"]["metadata_height"].as_u64() == Some(height as u64),
                "status metadata height ignored pending transactions");
            ensure!(status["transactions"]["pending"].as_u64() == Some(1),
                "status pending transaction count ignored staging rows");
            store.client.execute(
                "DELETE FROM public.pending_block_transactions WHERE block_hash=$1 AND id=$2",
                &[&tip_hash, &pending_id],
            ).await?;
            let (live, backfill) = store.pending_bundle_scan(&scan, 0).await?;
            ensure!(!backfill && live.roots == vec![(roots.last().unwrap().0.clone(),tip_height as u64,size)],
                "newly eligible bundle did not take priority over backfill");
            ensure!(live.live_scanned_height == Some(tip_height as u64),
                "live scan position did not advance above stable");
            scan.live = live.after;
            store.save_bundle_scan_cursor(Some(&scan)).await?;
            let resumed = store.bundle_scan_cursor().await?.context("missing dual checkpoint")?;
            let (page, backfill) = store.pending_bundle_scan(&resumed, 0).await?;
            ensure!(backfill && page.roots == expected[64..128],
                "restart repeated live work or lost the historical cursor");
            ensure!(page.live_scanned_height == Some(tip_height as u64),
                "empty live scan lost the checked metadata height");
            let replacement = keys[0];
            store.client.execute(
                "DELETE FROM public.block_transactions WHERE object_key=$1 OR object_key=$2",
                &[incoming, &replacement],
            ).await?;
            store.client.execute(
                "DELETE FROM public.canonical_placements WHERE object_key=$1", &[incoming],
            ).await?;
            store.client.execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key) VALUES($1,0,$2)",
                &[&tip_hash, &replacement],
            ).await?;
            store.client.execute(
                "UPDATE public.canonical_placements SET block_height=$1,position=0 WHERE object_key=$2",
                &[&tip_height, &replacement],
            ).await?;
            let mut replay_scan = resumed;
            replay_scan.rewind_live(height);
            let (replayed, backfill) = store.pending_bundle_scan(&replay_scan, 0).await?;
            ensure!(!backfill && replayed.roots == vec![(roots[1].0.clone(),tip_height as u64,size)],
                "replacement root below the old live cursor was skipped");
            ensure!(replayed.live_scanned_height == Some(tip_height as u64),
                "replayed live scan reported the restart checkpoint");
            ensure!(replay_scan.backfill == scan.backfill, "live rewind changed historical progress");
            store.client.batch_execute("ROLLBACK TO SAVEPOINT incoming_bundle").await?;
            let clone_start: i32 = store.client.query_one(
                "SELECT min(position) FROM public.block_transactions WHERE object_key=ANY($1::bigint[])",
                &[&keys],
            ).await?.get(0);
            let before_clones = BundleCursor { height, position: clone_start-1, kind: 1, id: vec![255;32] };
            let first = store.pending_bundles_after(Some(&before_clones), None, false).await?;
            ensure!(first.roots == roots[1..65], "first discovery page differs");
            ensure!(collect(&store, first.after).await? == roots[65..],
                "later discovery pages lost or repeated a root");
            let last = BundleCursor { height, position: clone_start+256, kind: 0, id: roots.last().unwrap().0.clone() };
            ensure!(collect(&store, Some(last)).await?.is_empty(),
                "discovery repeated its final cursor root");
            let outside = store.pending_bundles_after(None, Some((0,0)), false).await?;
            ensure!(outside.roots.is_empty() && outside.after.is_none(),
                "discovery ignored the height range");
            store.client.batch_execute("SAVEPOINT rejected_candidates").await?;
            store.client.execute(
                "DELETE FROM public.block_transactions bt USING public.objects o
                 WHERE bt.object_key=o.key AND o.id=ANY($1::bytea[])",
                &[&&ids[1..257]],
            ).await?;
            let skipped = store.pending_bundles_after(Some(&before_clones), None, false).await?;
            ensure!(skipped.roots == roots[257..],
                "discovery did not skip directly to later canonical roots");
            ensure!(collect(&store, skipped.after).await?.is_empty(),
                "discovery repeated the last eligible root");
            store.client.batch_execute("ROLLBACK TO SAVEPOINT rejected_candidates").await?;
            store
                .client
                .execute(
                    "UPDATE public.bundle_progress SET complete=true
                     WHERE root_key=(SELECT key FROM public.objects WHERE id=$1)",
                    &[&roots[0].0],
                )
                .await?;
            ensure!(
                store.bundle_complete(&roots[0].0).await?
                    && !collect(&store, None).await?.contains(&roots[0]),
                "a completed root remained eligible for scheduled retrieval"
            );
            store
                .client
                .execute(
                    "UPDATE public.block_index_state SET imported_through=NULL WHERE singleton",
                    &[],
                )
                .await?;
            ensure!(
                !store.bundle_complete(&roots[0].0).await?
                    && collect(&store, None).await?.is_empty(),
                "bundle completion or discovery survived loss of canonical coverage"
            );
            Ok(())
        }
        .await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires imported blocks in ar_io_rust_test"]
    async fn eviction_preserves_active_views_and_removes_shared_mappings() -> Result<()> {
        use crate::{
            content::Content,
            disk_cache::{DiskCache, EvictionCursor},
        };
        use sha2::{Digest, Sha256};

        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.client.batch_execute("BEGIN").await?;
        let result = async {
            let row = store
                .client
                .query_one(
                    "SELECT c.height, c.block_hash FROM public.canonical_blocks c
                 JOIN public.block_index_state s ON s.singleton
                 WHERE c.height > s.start_height AND c.height <= s.imported_through
                 ORDER BY c.height LIMIT 1",
                    &[],
                )
                .await?;
            let height = u64::try_from(row.get::<_, i64>(0))?;
            let block_hash: Vec<u8> = row.get(1);
            let directory = tempfile::tempdir()?;
            let cache = DiskCache::new(directory.path().into(), 0, 1024).await?;
            let mut hashes = Vec::new();
            let mut paths = Vec::new();
            for index in 0_u16..66 {
                let content = Content::from(index.to_le_bytes().to_vec());
                let hash: [u8; 32] = Sha256::digest(index.to_le_bytes()).into();
                drop(cache.store(&content, hash).await?.unwrap());
                store.register_cache_blob(&hash, 2).await?;
                store
                    .client
                    .execute(
                        "UPDATE public.cache_blobs SET last_access=$2 WHERE hash=$1",
                        &[&hash.as_slice(), &i64::from(index)],
                    )
                    .await?;
                let path = crate::disk_cache::blob_path(directory.path(), hash);
                hashes.push(hash);
                paths.push(path);
            }
            let metadata = serde_json::to_string(&serde_json::json!({"blob_hash": hashes[1]}))?;
            let ids: [[u8; 32]; 2] = [
                Sha256::digest(b"eviction-parent-regression").into(),
                Sha256::digest(b"eviction-child-regression").into(),
            ];
            for id in &ids {
                ensure!(
                    store.cached_content(id).await?.is_none(),
                    "fixture already exists"
                );
                ensure!(
                    store
                        .cache_content(
                            id,
                            height,
                            &block_hash,
                            &metadata,
                            Some(hashes[1].as_slice()),
                            (1024, 1_048_576),
                        )
                        .await?
                );
            }
            cache.touch(hashes[1]);
            cache.flush_touches(&store).await?;
            let ordered: Vec<_> = store
                .cache_victims()
                .await?
                .into_iter()
                .filter(|(hash, _)| hashes.contains(hash))
                .collect();
            ensure!(
                ordered.last().map(|(hash, _)| *hash) == Some(hashes[1]),
                "database recency did not protect the recently used blob"
            );
            let unregistered = crate::disk_cache::blob_path(directory.path(), [0; 32]);
            std::fs::create_dir_all(unregistered.parent().unwrap())?;
            std::fs::write(&unregistered, b"unregistered")?;
            drop(cache);
            let cache = DiskCache::new(directory.path().into(), u64::MAX, 1024).await?;
            let parent = cache.load(hashes[0], 2).await?.unwrap();
            let view = parent.slice(0..1)?;
            drop(parent);
            let mut cursor = EvictionCursor::default();
            cache.reclaim(&store, &store, &mut cursor).await?;
            ensure!(paths[0].exists(), "active parent was evicted");
            ensure!(paths[1..].iter().all(|path| !path.exists()));
            ensure!(
                std::fs::read(&unregistered)? == b"unregistered",
                "routine maintenance touched an unregistered file"
            );
            ensure!(view.read_all(1).await? == [0][..], "active view changed");
            for id in &ids {
                ensure!(
                    store.cached_content(id).await?.is_none(),
                    "shared mapping survived eviction"
                );
            }
            drop(view);
            cache.reclaim(&store, &store, &mut cursor).await?;
            ensure!(paths.iter().all(|path| !path.exists()));
            drop(cache);
            let cache = DiskCache::new(directory.path().into(), 0, 1024).await?;
            let content = Content::from(1_u16.to_le_bytes().to_vec());
            drop(cache.store(&content, hashes[1]).await?.unwrap());
            ensure!(cache.load(hashes[1], 2).await?.unwrap().read_all(2).await? == [1, 0][..]);
            Ok(())
        }
        .await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires migration 005 and imported blocks in ar_io_rust_test"]
    async fn content_cache_rejects_stale_anchors_and_conflicting_descriptors() -> Result<()> {
        use sha2::Digest;

        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        store.require_content_cache().await?;
        store.client.batch_execute("BEGIN").await?;
        let result = async {
            let row = store
                .client
                .query_one(
                    "SELECT c.height, c.block_hash FROM public.canonical_blocks c
                     JOIN public.block_index_state s
                       ON s.singleton AND c.height > s.start_height
                       AND c.height <= s.imported_through
                     ORDER BY c.height LIMIT 1 FOR UPDATE OF s",
                    &[],
                )
                .await?;
            let height = u64::try_from(row.try_get::<_, i64>(0)?)?;
            let hash: Vec<u8> = row.try_get(1)?;
            let id: [u8; 32] =
                sha2::Sha256::digest([b"content-cache-regression".as_slice(), &hash].concat())
                    .into();
            ensure!(
                store.cached_content(&id).await?.is_none(),
                "cache regression fixture already exists"
            );
            let blob_hash: [u8; 32] = sha2::Sha256::digest(b"cached").into();
            let metadata_json = serde_json::to_string(&serde_json::json!({
                "verified": "original", "blob_hash": blob_hash,
            }))?;
            let metadata = metadata_json.as_str();
            let mut wrong_hash = hash.clone();
            wrong_hash[0] ^= 1;
            ensure!(
                !store
                    .cache_content(&id, height, &wrong_hash, metadata, None, (1024, 1_048_576))
                    .await?,
                "mismatched block anchor was admitted"
            );
            ensure!(store.cached_content(&id).await?.is_none());
            ensure!(
                store
                    .cache_content(&id, height, &hash, metadata, None, (1024, 1_048_576))
                    .await?
            );
            ensure!(
                store
                    .cache_content(&id, height, &hash, metadata, None, (1024, 1_048_576))
                    .await?
            );
            ensure!(
                store
                    .cache_content(
                        &id,
                        height,
                        &hash,
                        r#"{"verified":"conflict"}"#,
                        None,
                        (1024, 1_048_576)
                    )
                    .await
                    .is_err(),
                "conflicting immutable descriptor was accepted"
            );
            ensure!(
                store
                    .cached_content(&id)
                    .await?
                    .map(|(text, _)| text)
                    .as_deref()
                    == Some(metadata)
            );
            store
                .client
                .execute(
                    "UPDATE public.block_index_state SET start_height = $1 WHERE singleton",
                    &[&sql_height(height)?],
                )
                .await?;
            ensure!(
                store.cached_content(&id).await?.is_none(),
                "cache hit survived loss of imported coverage"
            );
            ensure!(
                !store
                    .cache_content(&id, height, &hash, metadata, None, (1024, 1_048_576))
                    .await?,
                "uncovered block anchor was admitted"
            );
            let directory = tempfile::tempdir()?;
            let mut cache =
                crate::disk_cache::DiskCache::new(directory.path().to_path_buf(), 0, 1024).await?;
            let content = crate::content::Content::from(b"cached".to_vec());
            drop(cache.store(&content, blob_hash).await?.unwrap());
            store.register_cache_blob(&blob_hash, 6).await?;
            let orphan_paths: Vec<_> = (0..130)
                .map(|byte| {
                    let mut hash = [0xa7; 32];
                    hash[31] = byte;
                    if byte == 129 {
                        hash[0] = 0xa8;
                    }
                    crate::disk_cache::blob_path(directory.path(), hash)
                })
                .collect();
            for path in &orphan_paths {
                std::fs::create_dir_all(path.parent().unwrap())?;
                std::fs::write(path, b"abandoned")?;
            }
            let (pending, pending_path) = tempfile::Builder::new()
                .prefix(".pending-")
                .tempfile_in(orphan_paths[0].parent().unwrap())?
                .keep()?;
            drop(pending);
            let unrelated = directory.path().join("keep.txt");
            std::fs::write(&unrelated, b"unrelated")?;
            let subdirectory = directory.path().join(crate::hex(&[255; 32]));
            std::fs::create_dir(&subdirectory)?;
            std::fs::write(subdirectory.join("keep.txt"), b"nested")?;
            let active = cache.load(blob_hash, 6).await?.unwrap();
            ensure!(
                cache.cleanup(&store).await.is_err(),
                "cleanup accepted active readers"
            );
            drop(active);
            ensure!(
                cache.cleanup(&store).await? == 131,
                "incomplete cache cleanup"
            );
            ensure!(orphan_paths.iter().all(|path| !path.exists()) && !pending_path.exists());
            ensure!(std::fs::read(&unrelated)? == b"unrelated");
            ensure!(std::fs::read(subdirectory.join("keep.txt"))? == b"nested");
            ensure!(cache.load(blob_hash, 6).await?.unwrap().read_all(6).await? == b"cached"[..]);
            Ok(())
        }
        .await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires 257 indexed items in ar_io_rust_test; run serially"]
    async fn concurrent_bundle_placements_keep_global_lock_order() -> Result<()> {
        let url = std::env::var("DATABASE_URL")?;
        let mut store = BlockStore::connect(&url).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let rows = store
            .client
            .query(
                "SELECT p.object_key,p.location_key FROM public.canonical_placements p
             JOIN public.objects o ON o.key=p.object_key
             JOIN public.item_locations l ON l.key=p.location_key
             JOIN public.canonical_placements root ON root.object_key=l.root_key
             JOIN public.block_index_state s ON s.singleton
             WHERE p.kind=1 AND root.kind=0
               AND root.block_height>s.start_height AND root.block_height<=s.imported_through
             ORDER BY o.id LIMIT 257",
                &[],
            )
            .await?;
        ensure!(rows.len() == 257, "requires 257 indexed items");
        let expected: Vec<(i64, i64)> = rows.iter().map(|row| (row.get(0), row.get(1))).collect();
        let keys: Vec<i64> = expected.iter().map(|row| row.0).collect();
        let locations: Vec<i64> = expected.iter().map(|row| row.1).collect();
        let reversed: Vec<i64> = locations.iter().rev().copied().collect();
        let mut first = store.reconnect().await?;
        let mut second = store.reconnect().await?;
        let observer = store.reconnect().await?;
        let pids: Vec<i32> = vec![
            first
                .client
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0),
            second
                .client
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0),
        ];
        let barrier = store.client.transaction().await?;
        barrier
            .query_one(
                "SELECT object_key FROM public.canonical_placements WHERE object_key=$1 FOR UPDATE",
                &[&keys[128]],
            )
            .await?;
        let first_job = async {
            let transaction = first.client.transaction().await?;
            let result =
                BlockStore::refresh_bundle_placements(&transaction, &keys, &reversed).await;
            if let Err(error) = &result {
                eprintln!("reverse-order placement failed: {error:#}");
            }
            transaction.rollback().await?;
            result
        };
        let second_job = async {
            let transaction = second.client.transaction().await?;
            let result =
                BlockStore::refresh_bundle_placements(&transaction, &keys, &locations).await;
            if let Err(error) = &result {
                eprintln!("forward-order placement failed: {error:#}");
            }
            transaction.rollback().await?;
            result
        };
        let release = async {
            let waiting = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    observer
                        .client
                        .query_one("SELECT pg_stat_clear_snapshot()", &[])
                        .await?;
                    let waiting: i64 = observer
                        .client
                        .query_one(
                            "SELECT count(*) FROM pg_stat_activity
                         WHERE pid=ANY($1::integer[]) AND cardinality(pg_blocking_pids(pid))>0",
                            &[&pids],
                        )
                        .await?
                        .get(0);
                    if waiting == 2 {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .context("placement workers did not reach the lock barrier")?;
            if let Err(error) = &waiting {
                eprintln!("placement lock observation failed: {error:#}");
            }
            barrier.rollback().await?;
            waiting
        };
        let (first, second, released) = tokio::join!(first_job, second_job, release);
        released?;
        first?;
        second?;
        let actual: Vec<(i64, i64)> = observer
            .client
            .query(
                "SELECT p.object_key,p.location_key FROM public.canonical_placements p
             JOIN public.objects o ON o.key=p.object_key
             WHERE p.object_key=ANY($1::bigint[]) ORDER BY o.id",
                &[&keys],
            )
            .await?
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        ensure!(
            actual == expected,
            "concurrent placement changed canonical occurrences"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires 257 indexed items in ar_io_rust_test; run serially"]
    async fn bundle_placement_batches_preserve_unequal_inputs() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        let rows = transaction
            .query(
                "SELECT p.object_key,p.location_key FROM public.canonical_placements p
             JOIN public.item_locations l ON l.key=p.location_key
             JOIN public.canonical_placements root ON root.object_key=l.root_key
             JOIN public.block_index_state s ON s.singleton
             WHERE p.kind=1 AND root.kind=0
               AND root.block_height>s.start_height AND root.block_height<=s.imported_through
             ORDER BY p.object_key LIMIT 257",
                &[],
            )
            .await?;
        ensure!(rows.len() == 257, "requires 257 indexed items");
        let keys: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
        let mut locations: Vec<i64> = rows.iter().map(|row| row.get(1)).collect();
        locations.reverse();
        transaction
            .execute(
                "CREATE TEMP TABLE saved_batch_placements ON COMMIT DROP AS
             SELECT * FROM public.canonical_placements WHERE object_key=ANY($1::bigint[])",
                &[&keys],
            )
            .await?;
        transaction
            .execute(
                "DELETE FROM public.canonical_placements WHERE object_key=ANY($1::bigint[])",
                &[&keys],
            )
            .await?;
        let started = std::time::Instant::now();
        BlockStore::refresh_bundle_placements(&transaction, &keys, &locations[..129]).await?;
        eprintln!(
            "placement smoke: 257 keys / 129 locations in {:?}",
            started.elapsed()
        );
        let mismatch = "SELECT EXISTS (
            (SELECT * FROM saved_batch_placements
             EXCEPT SELECT * FROM public.canonical_placements)
            UNION ALL
            (SELECT * FROM public.canonical_placements WHERE object_key=ANY($1::bigint[])
             EXCEPT SELECT * FROM saved_batch_placements)
        )";
        ensure!(
            !transaction
                .query_one(mismatch, &[&keys])
                .await?
                .get::<_, bool>(0),
            "placement batching skipped keys or changed earliest occurrences"
        );
        transaction
            .execute(
                "UPDATE public.canonical_placements SET position=position+1
             WHERE object_key=ANY($1::bigint[])",
                &[&keys],
            )
            .await?;
        let started = std::time::Instant::now();
        BlockStore::refresh_bundle_placements(&transaction, &keys[..129], &locations).await?;
        eprintln!(
            "placement smoke: 129 keys / 257 locations in {:?}",
            started.elapsed()
        );
        ensure!(
            !transaction
                .query_one(mismatch, &[&keys])
                .await?
                .get::<_, bool>(0),
            "placement batching skipped locations or lost earlier placements"
        );
        transaction.rollback().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires indexed bundles in ar_io_rust_test"]
    async fn bundle_replay_and_conflicts_are_atomic() -> Result<()> {
        use sha2::Digest;
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let row = store
            .client
            .query_one(
                "SELECT o.id, o.signature, o.anchor, o.owner_address, w.public_key, o.target,
                o.data_size::text, o.content_type, o.content_encoding, o.signature_type, o.key,
                root.id, l.root_key, l.item_offset::text, l.item_size::text, l.data_offset::text
             FROM public.item_locations l
             JOIN public.objects o ON o.key=l.object_key AND o.metadata_complete
             JOIN public.owners w ON w.address=o.owner_address
             JOIN public.objects root ON root.key=l.root_key
             JOIN public.bundle_progress progress ON progress.root_key=l.root_key
             JOIN public.canonical_placements p ON p.object_key=root.key
             WHERE l.parent_path IS NULL AND NOT l.json AND o.data_size>0 AND l.data_offset>1
             ORDER BY l.key LIMIT 1",
                &[],
            )
            .await?;
        let key: i64 = row.try_get(10)?;
        let tags = store
            .client
            .query(
                "SELECT n.value, v.value FROM public.read_object_tags($1) t
             JOIN public.tag_names n ON n.key=t.name_key
             JOIN public.tag_values v ON v.key=t.value_key
             ORDER BY t.ordinal",
                &[&key],
            )
            .await?
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<Vec<_>>>()?;
        let mut object = ObjectMetadata {
            id: row.try_get(0)?,
            kind: 1,
            signature: row.try_get(1)?,
            anchor: row.try_get(2)?,
            owner_address: row.try_get(3)?,
            owner_public_key: row.try_get(4)?,
            target: row.try_get(5)?,
            data_size: row.try_get::<_, String>(6)?.parse()?,
            content_type: row.try_get(7)?,
            content_encoding: row.try_get(8)?,
            signature_type: row.try_get(9)?,
            format: None,
            quantity: None,
            reward: None,
            denomination: None,
            data_root: None,
            tags,
        };
        let root_id: Vec<u8> = row.try_get(11)?;
        let root_key: i64 = row.try_get(12)?;
        let item_offset = row.try_get::<_, String>(13)?.parse()?;
        let mut location = BundleLocation {
            id: object.id.clone(),
            parent_id: root_id.clone(),
            path: vec![item_offset],
            item_offset,
            item_size: row.try_get::<_, String>(14)?.parse()?,
            data_offset: row.try_get::<_, String>(15)?.parse()?,
            json: false,
        };
        // Dictionary entries are committed before the batch and may outlive a failed batch.
        let snapshot = "SELECT ARRAY[
            (SELECT count(*) FROM public.objects), (SELECT count(*) FROM public.owners),
            (SELECT count(*) FROM public.object_tags), (SELECT count(*) FROM public.item_locations),
            (SELECT count(*) FROM public.canonical_placements), (SELECT count(*) FROM public.bundle_progress)],
            (SELECT complete FROM public.bundle_progress WHERE root_key=$1)";
        let before = store.client.query_one(snapshot, &[&root_key]).await?;
        let mut checkpoint_writer = store.reconnect().await?;
        let checkpoint_update = checkpoint_writer.client.transaction().await?;
        checkpoint_update
            .query_one(
                "SELECT singleton FROM public.block_index_state WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        store
            .client
            .batch_execute("SET lock_timeout='500ms'")
            .await?;
        store
            .commit_bundle_batch(
                &root_id,
                std::slice::from_ref(&object),
                std::slice::from_ref(&location),
                false,
            )
            .await?;
        checkpoint_update.rollback().await?;
        store.client.batch_execute("RESET lock_timeout").await?;
        object.id = sha2::Sha256::digest([b"bundle-rollback-item".as_slice(), &object.id].concat())
            .to_vec();
        object.owner_address =
            sha2::Sha256::digest([b"bundle-rollback-owner".as_slice(), &object.id].concat())
                .to_vec();
        object.tags.push((
            [b"bundle-rollback-tag".as_slice(), &object.id].concat(),
            vec![0; 4096],
        ));
        location.id = object.id.clone();
        let mut new_occurrence = location.clone();
        new_occurrence.item_offset += 1;
        new_occurrence.path[0] += 1;
        new_occurrence.item_size -= 1;
        new_occurrence.data_offset -= 1;
        ensure!(
            store
                .commit_bundle_batch(&root_id, &[object], &[location, new_occurrence], true)
                .await
                .is_err(),
            "conflicting occurrence or completed bundle extension was accepted"
        );
        let after = store.client.query_one(snapshot, &[&root_key]).await?;
        ensure!(
            before.try_get::<_, Vec<i64>>(0)? == after.try_get::<_, Vec<i64>>(0)?
                && before.try_get::<_, bool>(1)? == after.try_get::<_, bool>(1)?,
            "failed bundle batch changed facts, tags, occurrences, placements, or progress"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially, temporarily changes checkpoint and coverage"]
    async fn bundle_rechecks_unstable_root_after_chain_change() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let original = store
            .state()
            .await?
            .context("requires an initialized index")?;
        let root = store
            .client
            .query_one(
                &format!(
                    "{BUNDLE_TAGS} {BUNDLE_CANDIDATES} {CANONICAL_BUNDLES}
                AND progress.complete ORDER BY p.block_height LIMIT 1"
                ),
                &[],
            )
            .await?;
        let root_id: Vec<u8> = root.try_get(0)?;
        let height: i64 = root.try_get(1)?;
        ensure!(
            height > original.start_height as i64 && height <= original.checkpoint.height as i64,
            "requires a stable bundle inside coverage"
        );
        let actor = store.reconnect().await?;
        let pid: i32 = store
            .client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        let actor_pid: i32 = actor
            .client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        let result = async {
            actor.client.execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&height],
            ).await?;
            actor.client.batch_execute(
                "BEGIN; SELECT singleton FROM public.block_index_state WHERE singleton FOR UPDATE"
            ).await?;
            store.client.batch_execute("SET lock_timeout='500ms'").await?;
            store.commit_bundle_batch(&root_id, &[], &[], false).await?;
            actor.client.batch_execute("ROLLBACK").await?;
            store.client.batch_execute("RESET lock_timeout").await?;

            actor.client.execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&(height - 1)],
            ).await?;
            actor.client.batch_execute("BEGIN").await?;
            actor.client.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),1))",
                &[&root_id],
            ).await?;
            let concurrent_progress = async {
                let outcome = async {
                    tokio::time::timeout(Duration::from_secs(3), async {
                        loop {
                            let blockers: Vec<i32> = actor.client.query_one(
                                "SELECT pg_blocking_pids($1)", &[&pid],
                            ).await?.get(0);
                            if blockers.contains(&actor_pid) {
                                return Ok::<_, anyhow::Error>(());
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }).await.context("bundle did not reach its root lock")??;
                    let mut progress = actor.reconnect().await?;
                    progress.client.batch_execute("SET lock_timeout='500ms'").await?;
                    let saved = progress.bundle_scan_cursor().await?;
                    progress.save_bundle_scan_cursor(saved.as_ref()).await
                        .context("ingestion blocked bundle checkpoint saving")?;
                    let previous = Checkpoint { height: (height - 1) as u64, hash: original.checkpoint.hash.clone() };
                    let next = Checkpoint { height: height as u64, hash: previous.hash.clone() };
                    progress.advance_checkpoint(&previous, &next, &original.source).await
                        .context("ingestion blocked stable checkpoint advancement")?;
                    let error = progress.commit_batch(&[], &next, &original.source).await
                        .expect_err("empty anchor batch was accepted");
                    ensure!(error.to_string() == "block-index batch must contain 1 to 256 blocks",
                        "anchor append could not reach validation during ingestion: {error:#}");
                    Ok::<_, anyhow::Error>(())
                }.await;
                actor.client.batch_execute("ROLLBACK").await?;
                outcome
            };
            let (written, advanced) = tokio::join!(
                store.commit_bundle_batch(&root_id, &[], &[], false),
                concurrent_progress,
            );
            advanced?;
            written?;
            actor.client.execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&(height - 1)],
            ).await?;
            actor.client.batch_execute(
                "BEGIN; SELECT singleton FROM public.block_index_state WHERE singleton FOR UPDATE"
            ).await?;
            let mut write = Box::pin(store.commit_bundle_batch(&root_id, &[], &[], false));
            let blocked = async {
                loop {
                    let blockers: Vec<i32> = actor.client.query_one(
                        "SELECT pg_blocking_pids($1)", &[&pid],
                    ).await?.get(0);
                    if blockers.contains(&actor_pid) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                result = &mut write => anyhow::bail!("unstable bundle bypassed the chain guard: {result:?}"),
                result = tokio::time::timeout(Duration::from_secs(3), blocked) => {
                    result.context("bundle did not wait for the chain guard")??;
                }
            }
            actor.client.execute(
                "UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                &[&(height - 1)],
            ).await?;
            actor.client.batch_execute("COMMIT").await?;
            let error = write.await.err().context("bundle accepted a root outside changed coverage")?;
            ensure!(error.to_string() == "bundle root lacks completed canonical metadata",
                "unexpected bundle failure: {error:#}");
            Ok::<_, anyhow::Error>(())
        }.await;
        actor.client.batch_execute("ROLLBACK").await?;
        actor.client.execute(
            "UPDATE public.block_index_state SET checkpoint_height=$1, imported_through=$2 WHERE singleton",
            &[&sql_height(original.checkpoint.height)?,
              &original.imported_through.map(sql_height).transpose()?],
        ).await?;
        ensure!(
            store.state().await? == Some(original),
            "test did not restore chain state"
        );
        result
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially, failed offset fixtures are preserved"]
    async fn offset_lookup_preserves_canonical_geometry() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let original = store
            .state()
            .await?
            .context("requires an initialized index")?;
        let base = 2_000_000_000_i64;
        let existing: bool = store
            .client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM public.blocks WHERE height BETWEEN $1 AND $2)",
                &[&base, &(base + 4)],
            )
            .await?
            .get(0);
        ensure!(
            !existing,
            "offset fixtures already exist; preserve and inspect them before rerunning"
        );
        eprintln!(
            "Offset fixtures use public.blocks/public.canonical_blocks heights {base}..{}. Original chain state: {original:?}",
            base + 4
        );
        let result =
            async {
                for (i, height, previous, size, canonical) in [
                    (200_u8, base, 199_u8, 100_u64, true),
                    (201, base + 1, 200, 200, true),
                    (202, base + 2, 201, 200, true),
                    (203, base + 3, 202, 300, true),
                    (204, base + 1, 200, 150, false),
                    (205, base + 4, 201, 400, true),
                ] {
                    let hash = vec![i; 48];
                    store.client.execute(
                    "INSERT INTO public.blocks (height,hash,previous_hash,tx_root,weave_size)
                     VALUES ($1,$2,$3,$4,$5::text::numeric)",
                    &[&height, &hash, &vec![previous; 48], &vec![0_u8; 32], &size.to_string()],
                ).await?;
                    if canonical {
                        store.client.execute(
                        "INSERT INTO public.canonical_blocks (height,block_hash) VALUES ($1,$2)",
                        &[&height, &hash],
                    ).await?;
                    }
                }
                store
                    .client
                    .execute(
                        "UPDATE public.block_index_state
                 SET start_height=$1,checkpoint_height=$2,imported_through=$3 WHERE singleton",
                        &[&base, &(base + 4), &(base + 3)],
                    )
                    .await?;
                for offset in [0, 100, 301] {
                    ensure!(
                        store.block_for_offset(offset).await?.is_none(),
                        "accepted offset outside coverage"
                    );
                }
                for (offset, previous, height) in [
                    (101, base, base + 1),
                    (150, base, base + 1),
                    (200, base, base + 1),
                    (201, base + 2, base + 3),
                    (300, base + 2, base + 3),
                ] {
                    let pair = store
                        .block_for_offset(offset)
                        .await?
                        .context("missing canonical offset")?;
                    ensure!(
                        (pair.0.height, pair.1.height) == (previous as u64, height as u64),
                        "offset lookup returned incorrect canonical geometry"
                    );
                }
                store
                    .client
                    .execute(
                        "UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                        &[&(base + 4)],
                    )
                    .await?;
                ensure!(
                    store.block_for_offset(301).await?.is_none(),
                    "accepted mismatched predecessor"
                );
                Ok::<_, anyhow::Error>(())
            }
            .await;
        result.context(
            "offset check failed; fixtures and current chain state remain in ar_io_rust_test",
        )?;
        store.client.batch_execute("BEGIN").await?;
        store
            .client
            .execute(
                "UPDATE public.block_index_state
             SET start_height=$1,checkpoint_height=$2,imported_through=$3 WHERE singleton",
                &[
                    &sql_height(original.start_height)?,
                    &sql_height(original.checkpoint.height)?,
                    &original.imported_through.map(sql_height).transpose()?,
                ],
            )
            .await?;
        store
            .client
            .execute(
                "DELETE FROM public.canonical_blocks WHERE height BETWEEN $1 AND $2",
                &[&base, &(base + 4)],
            )
            .await?;
        store
            .client
            .execute(
                "DELETE FROM public.blocks WHERE height BETWEEN $1 AND $2",
                &[&base, &(base + 4)],
            )
            .await?;
        store.client.batch_execute("COMMIT").await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires indexed transaction metadata in ar_io_rust_test"]
    async fn metadata_conflicts_roll_back_facts_and_ordered_tags() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let row = store
            .client
            .query_one(
                "SELECT o.id, o.kind, o.signature, o.anchor, o.owner_address, w.public_key,
                    o.target, o.data_size::text, o.content_type, o.content_encoding,
                    o.signature_type, o.format, o.quantity::text, o.reward::text,
                    o.denomination, o.data_root, o.key
             FROM public.objects o JOIN public.owners w ON w.address=o.owner_address
             WHERE o.metadata_complete AND o.kind=0
               AND EXISTS (SELECT 1 FROM public.canonical_placements p
                           JOIN public.block_index_state s ON s.singleton
                           WHERE p.object_key=o.key AND p.block_height<=s.checkpoint_height)
               AND EXISTS (SELECT 1 FROM public.object_tags t WHERE t.object_key=o.key)
             ORDER BY o.key LIMIT 1",
                &[],
            )
            .await?;
        let key: i64 = row.try_get(16)?;
        let tags = store
            .client
            .query(
                "SELECT n.value, v.value FROM public.read_object_tags($1) t
             JOIN public.tag_names n ON n.key=t.name_key
             JOIN public.tag_values v ON v.key=t.value_key
             ORDER BY t.ordinal",
                &[&key],
            )
            .await?
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<Vec<_>>>()?;
        let mut object = ObjectMetadata {
            id: row.try_get(0)?,
            kind: row.try_get(1)?,
            signature: row.try_get(2)?,
            anchor: row.try_get(3)?,
            owner_address: row.try_get(4)?,
            owner_public_key: row.try_get(5)?,
            target: row.try_get(6)?,
            data_size: row.try_get::<_, String>(7)?.parse()?,
            content_type: row.try_get(8)?,
            content_encoding: row.try_get(9)?,
            signature_type: row.try_get(10)?,
            format: row.try_get(11)?,
            quantity: row.try_get(12)?,
            reward: row.try_get(13)?,
            denomination: row
                .try_get::<_, Option<i64>>(14)?
                .map(u32::try_from)
                .transpose()?,
            data_root: row.try_get(15)?,
            tags,
        };
        // Dictionary entries are committed before the batch and may outlive a failed write.
        let counts = "SELECT ARRAY[
            (SELECT count(*) FROM public.objects), (SELECT count(*) FROM public.owners),
            (SELECT coalesce(sum(octet_length(refs)/16),0)::bigint FROM public.object_tags)]";
        let before: Vec<i64> = store.client.query_one(counts, &[]).await?.get(0);
        let mut other = store.reconnect().await?;
        let owner_lock = other.client.transaction().await?;
        owner_lock
            .query_one(
                "SELECT singleton FROM public.block_index_state WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        owner_lock
            .query_one(
                "SELECT address FROM public.owners WHERE address=$1 FOR NO KEY UPDATE",
                &[&object.owner_address],
            )
            .await?;
        let mut object_actor = store.reconnect().await?;
        let object_lock = object_actor.client.transaction().await?;
        object_lock
            .query_one(
                "SELECT key FROM public.objects WHERE id=$1 FOR NO KEY UPDATE",
                &[&object.id],
            )
            .await?;
        let (name, value) = &object.tags[0];
        let known_tags = vec![name.as_slice(), value.as_slice()];
        owner_lock
            .query(
                "SELECT pg_advisory_xact_lock(hashtextextended(encode(sha256(value), 'hex'), 0))
             FROM unnest($1::bytea[]) AS incoming(value)",
                &[&known_tags],
            )
            .await?;
        store
            .client
            .batch_execute("SET lock_timeout='250ms'")
            .await?;
        store.record_objects(std::slice::from_ref(&object)).await?;
        object_lock.rollback().await?;
        let block_row = store
            .client
            .query_one(
                "SELECT b.height,b.hash,b.previous_hash,b.tx_root,b.weave_size::text,b.timestamp
             FROM public.canonical_placements p
             JOIN public.canonical_blocks c ON c.height=p.block_height
             JOIN public.blocks b ON b.height=c.height AND b.hash=c.block_hash
             WHERE p.object_key=$1",
                &[&key],
            )
            .await?;
        let mut block = block_from_row(&block_row, 0)?;
        let timestamp = u64::try_from(block_row.try_get::<_, i64>(5)?)?;
        let transaction_ids: Vec<Vec<u8>> = store
            .client
            .query(
                "SELECT o.id FROM public.block_transactions bt
             JOIN public.objects o ON o.key=bt.object_key
             WHERE bt.block_hash=$1 ORDER BY bt.position",
                &[&block.hash],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        let state = store
            .state()
            .await?
            .context("requires an initialized index")?;
        store
            .record_block_metadata(&block, timestamp, &transaction_ids)
            .await?;
        store
            .record_bundle_root(&block, timestamp, &transaction_ids, &object, &state.source)
            .await?;
        block.height = state.checkpoint.height + 1;
        let unstable = store
            .record_block_metadata(&block, timestamp, &transaction_ids)
            .await
            .unwrap_err();
        assert_eq!(
            unstable
                .downcast_ref::<tokio_postgres::Error>()
                .and_then(|error| error.code()),
            Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE),
            "unstable block metadata must still wait for the chain guard"
        );
        let missing = format!(
            "dictionary-lock-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        )
        .into_bytes();
        owner_lock.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended(encode(sha256($1::bytea), 'hex'), 0))",
            &[&missing],
        ).await?;
        object.tags.push((missing.clone(), missing));
        let missing_error = store
            .record_objects(std::slice::from_ref(&object))
            .await
            .unwrap_err();
        assert_eq!(
            missing_error
                .downcast_ref::<tokio_postgres::Error>()
                .and_then(|error| error.code()),
            Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE),
            "missing dictionary entries must still wait for their insertion lock"
        );
        object.tags.pop();
        object.owner_public_key.push(0);
        let conflict = store
            .record_objects(std::slice::from_ref(&object))
            .await
            .unwrap_err();
        assert_eq!(
            conflict.to_string(),
            "conflicting immutable owner public key"
        );
        object.owner_public_key.pop();
        let original_size = object.data_size;
        object.data_size = original_size
            .checked_add(1)
            .context("fixture size overflow")?;
        ensure!(
            store
                .record_objects(std::slice::from_ref(&object))
                .await
                .is_err(),
            "conflicting immutable size was accepted"
        );
        object.data_size = original_size;
        object
            .tags
            .push((b"rollback-check".to_vec(), vec![0; 4096]));
        ensure!(
            store
                .record_objects(std::slice::from_ref(&object))
                .await
                .is_err(),
            "conflicting ordered tags were accepted"
        );
        object.tags.pop();
        store.record_objects(std::slice::from_ref(&object)).await?;
        owner_lock.rollback().await?;
        let transaction = store.client.transaction().await?;
        transaction
            .execute(
                "UPDATE public.owners SET public_key=NULL WHERE address=$1",
                &[&object.owner_address],
            )
            .await?;
        BlockStore::write_objects(&transaction, std::slice::from_ref(&object)).await?;
        let key: Vec<u8> = transaction
            .query_one(
                "SELECT public_key FROM public.owners WHERE address=$1",
                &[&object.owner_address],
            )
            .await?
            .get(0);
        assert_eq!(key, object.owner_public_key);
        transaction.rollback().await?;
        let after: Vec<i64> = store.client.query_one(counts, &[]).await?.get(0);
        ensure!(before == after, "failed metadata write left rows behind");
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL for an initialized test block index"]
    async fn checkpoint_advance_rejects_stale_writers_and_preserves_coverage() {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        store.client.batch_execute("BEGIN").await.unwrap();
        let original = store.state().await.unwrap().unwrap();
        let height = original.imported_through.unwrap();
        let hash = store.canonical_hash(height).await.unwrap().unwrap();
        store
            .client
            .execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&sql_height(height).unwrap()],
            )
            .await
            .unwrap();
        assert_eq!(
            store.stable_canonical_hash(height).await.unwrap(),
            Some(hash)
        );
        store
            .client
            .execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&sql_height(height - 1).unwrap()],
            )
            .await
            .unwrap();
        assert_eq!(store.stable_canonical_hash(height).await.unwrap(), None);
        store
            .client
            .execute(
                "UPDATE public.block_index_state SET checkpoint_height=$1 WHERE singleton",
                &[&sql_height(original.checkpoint.height).unwrap()],
            )
            .await
            .unwrap();
        let next = Checkpoint {
            height: original.checkpoint.height + 1,
            hash: vec![42; 48],
        };
        assert!(
            store
                .advance_checkpoint(&original.checkpoint, &next, "wrong-source")
                .await
                .is_err()
        );
        store
            .advance_checkpoint(&original.checkpoint, &next, &original.source)
            .await
            .unwrap();
        assert!(
            store
                .advance_checkpoint(&original.checkpoint, &next, &original.source)
                .await
                .is_err()
        );
        assert!(
            store
                .advance_checkpoint(&next, &original.checkpoint, &original.source)
                .await
                .is_err()
        );
        let changed = store.state().await.unwrap().unwrap();
        assert_eq!(changed.checkpoint, next);
        assert_eq!(changed.imported_through, original.imported_through);
        assert_eq!(changed.start_height, original.start_height);
        store.client.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(store.state().await.unwrap(), Some(original));
    }

    #[test]
    fn resumed_batches_preserve_linkage_and_allow_empty_blocks() {
        let previous = IndexBlock {
            height: 7,
            hash: vec![7; 48],
            previous_hash: None,
            tx_root: vec![1; 32],
            weave_size: u128::MAX,
        };
        let state = ImportState {
            start_height: 7,
            imported_through: Some(7),
            checkpoint: Checkpoint {
                height: 8,
                hash: vec![8; 48],
            },
            source: "http://localhost:1984".to_owned(),
        };
        let mut next = IndexBlock {
            height: 8,
            hash: state.checkpoint.hash.clone(),
            previous_hash: Some(previous.hash.clone()),
            tx_root: Vec::new(),
            weave_size: u128::MAX,
        };
        validate_batch(&[next.clone()], &state, Some(&previous)).unwrap();
        next.weave_size -= 1;
        assert!(validate_batch(&[next.clone()], &state, Some(&previous)).is_err());
        next.weave_size = u128::MAX;
        next.previous_hash = None;
        assert!(validate_batch(&[next.clone()], &state, Some(&previous)).is_err());
        next.previous_hash = Some(previous.hash.clone());
        next.hash[0] ^= 1;
        assert!(validate_batch(&[next], &state, Some(&previous)).is_err());

        let mut state = state;
        state.checkpoint = Checkpoint {
            height: previous.height,
            hash: previous.hash.clone(),
        };
        let tip: Vec<_> = (8..=58)
            .map(|height| IndexBlock {
                height,
                hash: vec![height as u8; 48],
                previous_hash: Some(vec![height as u8 - 1; 48]),
                tx_root: Vec::new(),
                weave_size: u128::MAX,
            })
            .collect();
        validate_batch(&tip[..50], &state, Some(&previous)).unwrap();
        assert!(validate_batch(&tip, &state, Some(&previous)).is_err());
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially"]
    async fn cache_descriptor_limits_and_recency() -> Result<()> {
        let store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        let database: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires dedicated test database"
        );
        store.client.batch_execute("BEGIN").await?;
        let result = async {
            let row = store.client.query_one(
                "SELECT c.height,c.block_hash FROM public.canonical_blocks c
                 JOIN public.block_index_state s ON s.singleton
                 WHERE c.height>s.start_height AND c.height<=s.imported_through ORDER BY c.height LIMIT 1", &[],
            ).await?;
            let height = u64::try_from(row.get::<_, i64>(0))?;
            let hash: Vec<u8> = row.get(1);
            let ids = [[0xd1; 32], [0xd2; 32], [0xd3; 32], [0xd4; 32]];
            for (index, id) in ids[..3].iter().enumerate() {
                ensure!(store.cache_content(id, height, &hash, "123456", None, (2, 16)).await?);
                store.client.execute("UPDATE public.cache_objects SET last_access=$2 WHERE id=$1",
                    &[&id.as_slice(), &(index as i64)]).await?;
            }
            ensure!(store.cached_content(&ids[0]).await?.is_none(), "descriptor entry limit was exceeded");
            store.touch_cache_objects(&[ids[1]]).await?;
            ensure!(store.cache_content(&ids[3], height, &hash, "123456", None, (2, 16)).await?);
            ensure!(store.cached_content(&ids[1]).await?.is_some(), "recent descriptor was evicted");
            ensure!(store.cached_content(&ids[2]).await?.is_none(), "old descriptor survived pressure");
            ensure!(!store.cache_content(&ids[0], height, &hash, "123456789", None, (2, 8)).await?,
                "oversized descriptor was admitted");
            store.trim_cache_objects((2, 5)).await?;
            ensure!(store.cached_content(&ids[1]).await?.is_none()
                && store.cached_content(&ids[3]).await?.is_none(), "descriptor byte limit was exceeded");
            ensure!(!store.cache_content(&ids[0], height, &hash, "123456", None, (0, 16)).await?);
            Ok::<_, anyhow::Error>(())
        }.await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test with an empty descriptor cache; run serially"]
    async fn concurrent_cache_descriptors_obey_global_budget() -> Result<()> {
        use futures_util::{StreamExt, TryStreamExt};
        let url = std::env::var("DATABASE_URL")?;
        let store = BlockStore::connect(&url).await?;
        let row = store
            .client
            .query_one(
                "SELECT current_database(),(SELECT count(*) FROM public.cache_objects)",
                &[],
            )
            .await?;
        ensure!(
            row.get::<_, String>(0) == "ar_io_rust_test" && row.get::<_, i64>(1) == 0,
            "requires dedicated test database with an empty descriptor cache"
        );
        let row = store.client.query_one(
            "SELECT c.height,c.block_hash FROM public.canonical_blocks c
             JOIN public.block_index_state s ON s.singleton
             WHERE c.height>s.start_height AND c.height<=s.imported_through ORDER BY c.height LIMIT 1", &[],
        ).await?;
        let height = u64::try_from(row.get::<_, i64>(0))?;
        let hash: Vec<u8> = row.get(1);
        let ids: Vec<Vec<u8>> = (0..12).map(|index| vec![0xb0 + index; 32]).collect();
        futures_util::stream::iter(ids.iter().cloned())
            .map(|id| {
                let url = &url;
                let hash = &hash;
                async move {
                    let writer = BlockStore::connect(url).await?;
                    ensure!(
                        writer
                            .cache_content(
                                &id.try_into().unwrap(),
                                height,
                                hash,
                                "123456",
                                None,
                                (3, 18)
                            )
                            .await?
                    );
                    Ok::<_, anyhow::Error>(())
                }
            })
            .buffer_unordered(4)
            .try_collect::<Vec<_>>()
            .await?;
        let row = store.client.query_one(
            "SELECT count(*),coalesce(sum(octet_length(metadata)),0)::bigint FROM public.cache_objects", &[],
        ).await?;
        ensure!(
            row.get::<_, i64>(0) == 3 && row.get::<_, i64>(1) == 18,
            "concurrent publications exceeded the descriptor budget"
        );
        store
            .client
            .execute("DELETE FROM public.cache_objects WHERE id=ANY($1)", &[&ids])
            .await?;
        Ok(())
    }

    #[test]
    fn unencrypted_connections_cannot_escape_loopback() {
        for url in [
            "host=192.0.2.1 dbname=ar_io_rust_test",
            "host=localhost hostaddr=192.0.2.1 dbname=ar_io_rust_test",
            "host=example.org hostaddr=127.0.0.1 dbname=ar_io_rust_test",
        ] {
            assert!(local_config(url).is_err());
        }
        let config = local_config("host=localhost dbname=ar_io_rust_test").unwrap();
        assert_eq!(config.get_hostaddrs(), &[IpAddr::from([127, 0, 0, 1])]);
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; run serially"]
    async fn chunk_cache_resumes_and_preserves_placement_proofs() -> Result<()> {
        use crate::{BlockGeometry, Config, Content, Gateway, Geometry};
        use axum::{Router, extract::Path, http::StatusCode};
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let store = Arc::new(BlockStore::connect(&std::env::var("DATABASE_URL")?).await?);
        let name: String = store
            .client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            name == "ar_io_rust_test",
            "requires dedicated test database"
        );
        store.require_content_cache().await?;
        store
            .client
            .batch_execute("BEGIN; SET LOCAL plan_cache_mode=force_generic_plan")
            .await?;
        let result = async {
            let tail = store.client.query_one(
                "SELECT c.height,b.hash,b.weave_size::text FROM public.block_index_state s
                 JOIN public.canonical_blocks c ON c.height=s.imported_through
                 JOIN public.blocks b ON b.hash=c.block_hash WHERE s.singleton FOR UPDATE OF s",
                &[],
            ).await?;
            let height = tail.get::<_, i64>(0) + 1;
            let previous_hash: Vec<u8> = tail.get(1);
            let previous: u128 = tail.get::<_, String>(2).parse()?;
            let size = crate::MAX_CHUNK_SIZE as usize;
            let note = |value: usize| {
                let mut note = [0; 32];
                note[16..].copy_from_slice(&(value as u128).to_be_bytes());
                note
            };
            let payloads = [vec![b'A'; size], vec![b'B'; size]];
            let hashes = payloads.each_ref().map(|bytes| crate::sha256(&[bytes]));
            let leaves = [crate::hash_leaf(&hashes[0], &note(size)), crate::hash_leaf(&hashes[1], &note(2 * size))];
            let data_root = crate::hash_branch(&leaves[0], &leaves[1], &note(size));
            let tx_leaves = [crate::hash_leaf(&data_root, &note(2 * size)), crate::hash_leaf(&data_root, &note(4 * size))];
            let tx_root = crate::hash_branch(&tx_leaves[0], &tx_leaves[1], &note(2 * size));
            let block_hash = [0xf7; 48];
            store.client.execute(
                "INSERT INTO public.blocks(height,hash,previous_hash,tx_root,weave_size)
                 VALUES($1,$2,$3,$4,$5::text::numeric)", &[
                    &height, &block_hash.as_slice(), &previous_hash, &tx_root.as_slice(),
                    &(previous + (4 * size) as u128).to_string(),
                ],
            ).await?;
            store.client.execute("INSERT INTO public.canonical_blocks(height,block_hash) VALUES($1,$2)",
                &[&height, &block_hash.as_slice()]).await?;
            store.client.execute(
                "UPDATE public.block_index_state SET imported_through=$1,
                 checkpoint_height=greatest(checkpoint_height,$1) WHERE singleton", &[&height],
            ).await?;
            let bodies: Vec<_> = (0..4).map(|index| {
                let tx = index / 2;
                let part = index % 2;
                let data_path = [leaves[0].as_slice(), leaves[1].as_slice(), &note(size),
                    hashes[part].as_slice(), &note((part + 1) * size)].concat();
                let tx_path = [tx_leaves[0].as_slice(), tx_leaves[1].as_slice(), &note(2 * size),
                    data_root.as_slice(), &note((tx + 1) * 2 * size)].concat();
                serde_json::json!({
                    "chunk": URL_SAFE_NO_PAD.encode(&payloads[part]),
                    "data_path": URL_SAFE_NO_PAD.encode(data_path),
                    "tx_path": URL_SAFE_NO_PAD.encode(tx_path),
                })
            }).collect();
            let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)]);
            let fail = Arc::new(AtomicUsize::new(1));
            let release = Arc::new(tokio::sync::Notify::new());
            let app = Router::new().route("/chunk/{offset}", axum::routing::get({
                let counts = counts.clone();
                let fail = fail.clone();
                let release = release.clone();
                move |Path(offset): Path<String>| {
                    let index = ((offset.parse::<u128>().unwrap() - previous - 1) / size as u128) as usize;
                    let body = bodies.get(index).cloned();
                    let counts = counts.clone();
                    let fail = fail.clone();
                    let release = release.clone();
                    async move {
                        counts[index].fetch_add(1, Ordering::SeqCst);
                        if index == 0 && fail.load(Ordering::SeqCst) != 0 {
                            release.notified().await;
                            return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!({})));
                        }
                        (StatusCode::OK, axum::Json(body.unwrap()))
                    }
                }
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let base = format!("http://{}", listener.local_addr()?);
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            }));
            let config = Config::new(&base, &base, vec![base.clone()], Duration::from_secs(12), 1, usize::MAX)?;
            let directory = tempfile::tempdir()?;
            let cache = crate::disk_cache::DiskCache::new(directory.path().into(), 0, 8 * size).await?;
            let fresh = || {
                let mut gateway = Gateway::new(config.clone()).unwrap();
                gateway.block_store = Some(store.clone());
                gateway.disk_cache = Some(cache.clone());
                gateway
            };
            let geometry = Geometry { tx_root, data_root, previous_weave_size: previous,
                block_weave_size: previous + (4 * size) as u128,
                first_offset: previous + 1, end_offset: previous + (2 * size) as u128,
                data_size: (2 * size) as u128 };
            let block = BlockGeometry { tx_root, previous_weave_size: previous, block_weave_size: geometry.block_weave_size };
            let gateway = fresh();
            let stream = Content::streamed(crate::streaming::ChunkSource::new(&gateway, geometry), 2 * size);
            let mut first = Box::pin(stream.hashes());
            std::future::poll_fn(|cx| {
                assert!(first.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            }).await;
            timeout(Duration::from_secs(5), async {
                while store.cached_chunk(previous + size as u128 + 1, block).await?.is_none() {
                    tokio::task::yield_now().await;
                }
                Ok::<_, anyhow::Error>(())
            }).await??;
            release.notify_one();
            ensure!(first.await.is_err(), "failed chunk was accepted");
            drop(stream);
            drop(gateway);
            let reused_count = counts[1].load(Ordering::SeqCst);
            fail.store(0, Ordering::SeqCst);
            let gateway = fresh();
            let stream = Content::streamed(crate::streaming::ChunkSource::new(&gateway, geometry), 2 * size);
            ensure!(stream.hashes().await?.0 == crate::sha256(&[&payloads[0], &payloads[1]]));
            ensure!(counts[1].load(Ordering::SeqCst) == reused_count, "retry fetched a committed chunk again");
            {
                let encoded = [payloads[0].as_slice(), payloads[1].as_slice()].concat();
                let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded)?;
                let decoded_content = Content::decoded_base64(Arc::new(crate::json_bundle::Base64Data {
                    encoded: stream.clone(), checkpoints: Arc::new(vec![(0, 0)]), len: decoded.len(),
                }));
                for (index, bytes, expected) in [(0, stream.clone(), encoded), (1, decoded_content, decoded)] {
                    let digest = crate::sha256(&[&expected]);
                    let id = URL_SAFE_NO_PAD.encode([0xe0 + index; 32]);
                    let mut verified = crate::VerifiedData {
                        bytes, cache_hit: false, id: id.clone(), block_height: height as u64,
                        block_hash: Some(block_hash), stable_anchor: false,
                        content_type: "application/octet-stream".to_owned(), content_encoding: None,
                        content_length: expected.len(), etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(digest)),
                        sha256: crate::hex(&digest), indexing_root: None,
                    };
                    gateway.save_content_cache(&mut verified, None).await?;
                    let restored_gateway = fresh();
                    let (mut restored, _) = restored_gateway.load_content_cache(&id).await?.context("content metadata missing")?;
                    ensure!(restored.cache_hit, "complete chunk coverage reported a miss");
                    ensure!(!restored.stable_anchor);
                    ensure!(restored_gateway.current_anchor(&mut restored).await?);
                    ensure!(restored.stable_anchor, "stable cached content was not promoted");
                    if index == 0 {
                        store.forget_cached_chunk(&hashes[1], previous + size as u128 + 1).await?;
                        let (partial, _) = restored_gateway.load_content_cache(&id).await?.unwrap();
                        ensure!(!partial.cache_hit, "descriptor reported a hit after chunk eviction");
                        ensure!(partial.bytes.read_all(expected.len()).await?.as_ref() == expected);
                    }
                    ensure!(restored.bytes.read_all(expected.len()).await?.as_ref() == expected);
                    ensure!(!crate::disk_cache::blob_path(directory.path(), digest).exists(),
                        "chunk-backed content stored a duplicate complete payload");
                }
            }
            let (_, placement) = store.block_pair(height as u64).await?.unwrap();
            for (part, host) in [(0, "first.example"), (1, "second.example")] {
                let offset = previous + (part * size) as u128 + 1;
                let row = store.cached_chunk(offset, block).await?.unwrap();
                let proof = crate::verify_chunk_proof(crate::Chunk {
                    chunk: payloads[part].clone().into(),
                    data_path: row.data_path.into(), tx_path: row.tx_path.into(),
                    packing: crate::packing::Packing::Unpacked,
                }, offset, &block, None)?;
                store.cache_chunk(&placement, &proof, host).await?;
            }
            for (offset, expected) in [
                (previous, None),
                (previous + 1, Some(hashes[0])),
                (previous + size as u128, Some(hashes[0])),
                (previous + size as u128 + 1, Some(hashes[1])),
                (previous + (2 * size) as u128, Some(hashes[1])),
                (previous + (2 * size) as u128 + 1, None),
            ] {
                ensure!(store.cached_chunk(offset, block).await?.map(|chunk| chunk.hash) == expected,
                    "cached chunk boundary mismatch at {offset}");
            }
            for mismatch in [
                BlockGeometry { tx_root: [0; 32], ..block },
                BlockGeometry { block_weave_size: block.block_weave_size + 1, ..block },
                BlockGeometry { previous_weave_size: previous + 1, ..block },
            ] {
                ensure!(store.cached_chunk(previous + 1, mismatch).await?.is_none(),
                    "cached chunk accepted mismatched block geometry");
            }
            let a = gateway.retrieve_chunk(previous + 1).await?.context("first chunk missing")?;
            let other = gateway.retrieve_chunk(previous + size as u128 + 1).await?.unwrap();
            ensure!(a.0.source_host == "first.example" && other.0.source_host == "second.example",
                "cached chunk source was incorrectly shared by transaction");
            drop(other);
            let b = gateway.retrieve_chunk(previous + (2 * size) as u128 + 1).await?.context("second placement missing")?;
            ensure!(a.0.chunk == b.0.chunk && a.0.tx_path != b.0.tx_path, "shared bytes lost placement-specific proofs");
            ensure!(counts[2].load(Ordering::SeqCst) == 1, "byte presence incorrectly supplied another placement");
            let count: i64 = store.client.query_one(
                "SELECT count(*) FROM public.cache_blobs WHERE hash=ANY($1)",
                &[&hashes.iter().map(|hash| hash.to_vec()).collect::<Vec<_>>()],
            ).await?.get(0);
            ensure!(count == 2, "identical chunk bytes were stored twice");
            drop(a);
            drop(b);
            drop(stream);
            drop(gateway);

            let before = counts[1].load(Ordering::SeqCst);
            std::fs::write(crate::disk_cache::blob_path(directory.path(), hashes[1]), b"corrupt")?;
            let gateway = fresh();
            let recovered = gateway.retrieve_chunk(previous + size as u128 + 1).await?.context("corrupt chunk not repaired")?;
            ensure!(recovered.0.bytes.read_all(size).await?.as_ref() == payloads[1]);
            ensure!(counts[1].load(Ordering::SeqCst) > before, "corrupt bytes were reused");
            drop(recovered);
            drop(gateway);

            store.client.execute("DELETE FROM public.cache_chunks WHERE block_hash=$1 AND start_offset=$2::text::numeric",
                &[&block_hash.as_slice(), &(previous + (3 * size) as u128 + 1).to_string()]).await?;
            let gateway = fresh();
            crate::BACKGROUND_CPU.scope((), gateway.retrieve_chunk(previous + (3 * size) as u128 + 1)).await?
                .context("background retrieval failed")?;
            ensure!(store.cached_chunk(previous + (3 * size) as u128 + 1, block).await?.is_none(),
                "background-only retrieval populated the cache");
            drop(gateway);
            let object_id = [0xf5; 32];
            ensure!(store.cache_content(&object_id, height as u64, &block_hash, "{}", None, (1024, 1_048_576)).await?);
            let stale = [0xf6; 48];
            store.client.execute(
                "INSERT INTO public.blocks(height,hash,previous_hash,tx_root,weave_size)
                 VALUES($1,$2,$3,$4,$5::text::numeric)", &[
                    &height,&stale.as_slice(),&previous_hash,&tx_root.as_slice(),
                    &geometry.block_weave_size.to_string(),
                ],
            ).await?;
            store.client.execute("UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                &[&(height-1)]).await?;
            store.client.execute("DELETE FROM public.canonical_blocks WHERE height=$1", &[&height]).await?;
            store.client.execute("INSERT INTO public.canonical_blocks(height,block_hash) VALUES($1,$2)",
                &[&height,&stale.as_slice()]).await?;
            store.client.execute("UPDATE public.block_index_state SET imported_through=$1 WHERE singleton", &[&height]).await?;
            ensure!(store.cached_chunk(previous + 1, block).await?.is_none(), "stale placement survived a fork");
            ensure!(store.cached_content(&object_id).await?.is_none(), "stale object metadata survived a fork");
            ensure!(store.cache_content(&object_id, height as u64, &stale, "{}", None, (1024, 1_048_576)).await?,
                "new canonical placement could not replace old cache metadata");
            let gateway = fresh();
            gateway.retrieve_chunk(previous + 1).await?.context("new placement could not be cached")?;
            ensure!(store.cached_chunk(previous + 1, block).await?.is_some(), "new placement mapping was not published");
            drop(gateway);
            drop(cache);
            let reopened = crate::disk_cache::DiskCache::new(directory.path().into(), 0, 8 * size).await?;
            let mut restarted = Gateway::new(config.clone())?;
            restarted.block_store = Some(store.clone());
            restarted.disk_cache = Some(reopened);
            let before = counts[0].load(Ordering::SeqCst);
            let cached = restarted.retrieve_chunk(previous + 1).await?.context("restart lost the cached chunk")?;
            ensure!(cached.1 && cached.0.bytes.read_all(size).await?.as_ref() == payloads[0]);
            ensure!(counts[0].load(Ordering::SeqCst) == before, "restart fetched cached bytes");
            let port = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = port.local_addr()?;
            drop(port);
            let resolver = crate::server::ServerConfig::new(
                &address.to_string(), "cache.test", &base,
                &bs58::encode([1; 32]).into_string(), &bs58::encode([2; 32]).into_string(), 8,
            )?;
            let _http = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
                crate::server::serve(restarted, resolver),
            ));
            timeout(Duration::from_secs(5), async {
                while tokio::net::TcpStream::connect(address).await.is_err() {
                    tokio::task::yield_now().await;
                }
            }).await?;
            let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build()?;
            let response = client.get(format!("http://{address}/chunk/{}/data", previous + 1)).send().await?;
            ensure!(response.status() == StatusCode::OK && response.headers()["x-cache"] == "HIT");
            ensure!(response.headers()["x-arweave-chunk-tx-path"] == cached.0.tx_path);
            ensure!(response.bytes().await?.as_ref() == payloads[0], "HTTP cache hit returned wrong bytes");
            ensure!(counts[0].load(Ordering::SeqCst) == before, "HTTP cache hit fetched upstream");
            println!("HTTP chunk-cache smoke: verified payload and tx_path, HIT, zero upstream requests");
            Ok::<_, anyhow::Error>(())
        }.await;
        store.client.batch_execute("ROLLBACK").await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires schema 28 in ar_io_rust_test; all changes roll back"]
    async fn append_only_objects_ingest_avoids_object_updates_and_preserves_totals() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        transaction
            .batch_execute("SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'")
            .await?;
        transaction
            .batch_execute(
                "CREATE FUNCTION public.append_only_update_guard() RETURNS trigger
                 LANGUAGE plpgsql AS $$
                 BEGIN
                     RAISE EXCEPTION 'public.objects update detected';
                 END $$;
                 CREATE TRIGGER append_only_update_guard BEFORE UPDATE ON public.objects
                 FOR EACH ROW EXECUTE FUNCTION public.append_only_update_guard();",
            )
            .await
            .context("installing object update guard")?;
        let base: i64 = transaction
            .query_one(
                "SELECT coalesce(max(height),0)+1000 FROM public.canonical_blocks",
                &[],
            )
            .await?
            .get(0);
        let hash: Vec<u8> = {
            let mut hash = crate::sha256(&[b"append-only-ingest", &base.to_be_bytes()]).to_vec();
            hash.extend_from_slice(&[0; 16]);
            hash
        };
        transaction
            .execute(
                "INSERT INTO public.blocks(height,hash,tx_root,weave_size)
                 VALUES($1,$2,$3,100000)",
                &[&base, &hash, &vec![0u8; 32]],
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO public.canonical_blocks(height,block_hash) VALUES($1,$2)",
                &[&base, &hash],
            )
            .await?;
        transaction
            .execute(
                "UPDATE public.block_index_state
                 SET imported_through=$1, checkpoint_height=greatest(checkpoint_height,$1)
                 WHERE singleton",
                &[&base],
            )
            .await?;
        let before_bundles: serde_json::Value = serde_json::from_str(
            transaction
                .query_one(BlockStore::BUNDLE_TOTALS, &[])
                .await?
                .get(0),
        )?;
        let before_status: serde_json::Value = serde_json::from_str(
            transaction
                .query_one(BlockStore::STATUS_PROGRESS, &[])
                .await?
                .get(0),
        )?;
        let make_object =
            |label: &[u8], kind: i16, data_size: u128, tags: Vec<(Vec<u8>, Vec<u8>)>| {
                ObjectMetadata {
                    id: crate::sha256(&[b"append-only-object", label]).to_vec(),
                    kind,
                    signature: vec![1],
                    anchor: vec![1],
                    owner_address: crate::sha256(&[b"append-only-owner", label]).to_vec(),
                    owner_public_key: vec![2],
                    target: Vec::new(),
                    data_size,
                    content_type: Some("application/octet-stream".to_owned()),
                    content_encoding: None,
                    signature_type: 1,
                    format: None,
                    quantity: None,
                    reward: None,
                    denomination: None,
                    data_root: None,
                    tags,
                }
            };
        let root = make_object(
            b"root",
            0,
            1000,
            vec![
                (b"Bundle-Format".to_vec(), b"binary".to_vec()),
                (b"Bundle-Version".to_vec(), b"2.0.0".to_vec()),
                (b"Extra".to_vec(), b"root".to_vec()),
            ],
        );
        let pending = make_object(b"pending", 0, 10, Vec::new());
        let block = IndexBlock {
            height: u64::try_from(base)?,
            hash: hash.clone(),
            previous_hash: None,
            tx_root: vec![0; 32],
            weave_size: 100000,
        };
        let transaction_ids = vec![root.id.clone(), pending.id.clone()];
        BlockStore::write_block_metadata(&transaction, &block, 77, &transaction_ids).await?;
        let pending_count: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.pending_block_transactions WHERE block_hash=$1",
                &[&hash],
            )
            .await?
            .get(0);
        ensure!(
            pending_count == 2,
            "block metadata did not stage pending transactions"
        );
        let staged_ids: Vec<&[u8]> = vec![root.id.as_slice(), pending.id.as_slice()];
        let staged_objects: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.objects WHERE id=ANY($1::bytea[])",
                &[&staged_ids],
            )
            .await?
            .get(0);
        ensure!(
            staged_objects == 0,
            "block metadata inserted incomplete objects"
        );

        BlockStore::write_objects(&transaction, std::slice::from_ref(&root)).await?;
        let root_row = transaction
            .query_one(
                "SELECT key, metadata_complete, is_bundle FROM public.objects WHERE id=$1",
                &[&root.id],
            )
            .await?;
        let root_key: i64 = root_row.get(0);
        ensure!(
            root_row.get::<_, bool>(1) && root_row.get::<_, bool>(2),
            "completed bundle root was not complete and flagged as a bundle"
        );
        let root_membership = transaction
            .query(
                "SELECT object_key, position FROM public.block_transactions WHERE block_hash=$1",
                &[&hash],
            )
            .await?;
        ensure!(
            root_membership.len() == 1
                && root_membership[0].get::<_, i64>(0) == root_key
                && root_membership[0].get::<_, i32>(1) == 0,
            "completed transaction did not move into block transactions"
        );
        let placement = transaction
            .query_one(
                "SELECT block_height, position, kind, owner_filter IS NOT NULL, recipient_filter
                 FROM public.canonical_placements WHERE object_key=$1",
                &[&root_key],
            )
            .await?;
        ensure!(
            placement.get::<_, i64>(0) == base
                && placement.get::<_, i32>(1) == 0
                && placement.get::<_, i16>(2) == 0
                && placement.get::<_, bool>(3)
                && placement.get::<_, Option<i64>>(4).is_none(),
            "completed transaction placement or filters differ"
        );
        let pending_count: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.pending_block_transactions WHERE block_hash=$1",
                &[&hash],
            )
            .await?
            .get(0);
        ensure!(
            pending_count == 1,
            "completed transaction left pending staging behind"
        );

        BlockStore::write_objects(&transaction, std::slice::from_ref(&pending)).await?;
        let pending_count: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.pending_block_transactions WHERE block_hash=$1",
                &[&hash],
            )
            .await?
            .get(0);
        ensure!(
            pending_count == 0,
            "all pending transactions were not completed"
        );
        let membership_count: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.block_transactions WHERE block_hash=$1",
                &[&hash],
            )
            .await?
            .get(0);
        ensure!(
            membership_count == 2,
            "block membership does not match the header count"
        );

        let nested = make_object(
            b"nested",
            1,
            1000,
            vec![
                (b"bundle-format".to_vec(), b"json".to_vec()),
                (b"bundle-version".to_vec(), b"1.0.0".to_vec()),
            ],
        );
        let leaf = make_object(b"leaf", 1, 200, vec![(b"Type".to_vec(), b"leaf".to_vec())]);
        BlockStore::write_objects(&transaction, &[nested.clone(), leaf.clone()]).await?;
        let bundle_ids: Vec<&[u8]> = vec![nested.id.as_slice(), leaf.id.as_slice()];
        let rows = transaction
            .query(
                "SELECT id, key, is_bundle, metadata_complete FROM public.objects
                 WHERE id=ANY($1::bytea[]) ORDER BY id",
                &[&bundle_ids],
            )
            .await?;
        let mut written_objects = WrittenObjects::new();
        let mut nested_key = None;
        let mut leaf_key = None;
        for row in rows {
            let id: Vec<u8> = row.get(0);
            let key: i64 = row.get(1);
            ensure!(
                row.get::<_, bool>(3),
                "bundle item metadata was not complete"
            );
            let expected = id == nested.id;
            ensure!(
                row.get::<_, bool>(2) == expected,
                "bundle item is_bundle differs from tag semantics"
            );
            if expected {
                nested_key = Some(key);
            } else {
                leaf_key = Some(key);
            }
            written_objects.insert(id, WrittenObject { key, is_new: true });
        }
        let nested_key = nested_key.context("missing nested bundle object")?;
        let leaf_key = leaf_key.context("missing leaf bundle object")?;
        let root_position: i32 = placement.get(1);
        let locations = [
            BundleLocation {
                id: nested.id.clone(),
                parent_id: root.id.clone(),
                path: vec![96],
                item_offset: 96,
                item_size: 500,
                data_offset: 1,
                json: false,
            },
            BundleLocation {
                id: leaf.id.clone(),
                parent_id: nested.id.clone(),
                path: vec![96, 100],
                item_offset: 100,
                item_size: 200,
                data_offset: 1,
                json: true,
            },
        ];
        {
            let mut statements = WriteStatements::default();
            let mut sql = statements.on(&transaction);
            let location_refs: Vec<&BundleLocation> = locations.iter().collect();
            BlockStore::write_occurrences(
                &mut sql,
                &root.id,
                root_key,
                base,
                root_position,
                false,
                &written_objects,
                &location_refs,
            )
            .await?;
        }
        let placed: Vec<(i64, i16, bool)> = transaction
            .query(
                "SELECT p.object_key, p.kind, o.is_bundle FROM public.canonical_placements p
                 JOIN public.objects o ON o.key=p.object_key
                 WHERE p.object_key=ANY($1::bigint[]) ORDER BY p.object_key",
                &[&vec![nested_key, leaf_key]],
            )
            .await?
            .iter()
            .map(|row| Ok((row.get(0), row.get(1), row.get(2))))
            .collect::<Result<_>>()?;
        ensure!(placed.len() == 2, "bundle items did not get placements");
        ensure!(
            placed
                .iter()
                .any(|&(key, kind, flag)| key == nested_key && kind == 1 && flag)
                && placed
                    .iter()
                    .any(|&(key, kind, flag)| key == leaf_key && kind == 1 && !flag),
            "nested bundle placement flags differ"
        );

        let after_bundles: serde_json::Value = serde_json::from_str(
            transaction
                .query_one(BlockStore::BUNDLE_TOTALS, &[])
                .await?
                .get(0),
        )?;
        let after_status: serde_json::Value = serde_json::from_str(
            transaction
                .query_one(BlockStore::STATUS_PROGRESS, &[])
                .await?
                .get(0),
        )?;
        ensure!(
            after_status["transactions"]["complete"].as_u64().unwrap()
                == before_status["transactions"]["complete"].as_u64().unwrap() + 2
                && after_status["transactions"]["pending"].as_u64()
                    == before_status["transactions"]["pending"].as_u64()
                && after_status["bundles"]["items"].as_u64().unwrap()
                    == before_status["bundles"]["items"].as_u64().unwrap() + 2,
            "incremental status totals changed"
        );
        ensure!(
            after_bundles["discovered_roots"].as_u64().unwrap()
                == before_bundles["discovered_roots"].as_u64().unwrap() + 1
                && after_bundles["discovered_bytes"]
                    .as_str()
                    .unwrap()
                    .parse::<u128>()?
                    == before_bundles["discovered_bytes"]
                        .as_str()
                        .unwrap()
                        .parse::<u128>()?
                        + 1000
                && after_bundles["nested_bundles"].as_u64().unwrap()
                    == before_bundles["nested_bundles"].as_u64().unwrap() + 1,
            "incremental bundle totals changed"
        );

        let reorg_height = base + 1;
        let reorg_hash: Vec<u8> = {
            let mut hash =
                crate::sha256(&[b"append-only-reorg", &reorg_height.to_be_bytes()]).to_vec();
            hash.extend_from_slice(&[0; 16]);
            hash
        };
        transaction
            .execute(
                "INSERT INTO public.blocks(height,hash,tx_root,weave_size)
                 VALUES($1,$2,$3,200000)",
                &[&reorg_height, &reorg_hash, &vec![0u8; 32]],
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO public.canonical_blocks(height,block_hash) VALUES($1,$2)",
                &[&reorg_height, &reorg_hash],
            )
            .await?;
        transaction
            .execute(
                "UPDATE public.block_index_state SET imported_through=$1,
                 checkpoint_height=greatest(checkpoint_height,$1) WHERE singleton",
                &[&reorg_height],
            )
            .await?;
        let reorg_block = IndexBlock {
            height: u64::try_from(reorg_height)?,
            hash: reorg_hash.clone(),
            previous_hash: None,
            tx_root: vec![0; 32],
            weave_size: 200000,
        };
        let reorg_pending = make_object(b"reorg-pending", 0, 10, Vec::new());
        BlockStore::write_block_metadata(
            &transaction,
            &reorg_block,
            78,
            std::slice::from_ref(&reorg_pending.id),
        )
        .await?;
        let staged: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.pending_block_transactions WHERE block_hash=$1",
                &[&reorg_hash],
            )
            .await?
            .get(0);
        ensure!(staged == 1, "reorg fixture was not staged");
        transaction
            .execute(
                "UPDATE public.block_index_state SET imported_through=$1 WHERE singleton",
                &[&base],
            )
            .await?;
        transaction
            .execute(
                "DELETE FROM public.canonical_blocks WHERE height=$1",
                &[&reorg_height],
            )
            .await?;
        let remaining: i64 = transaction
            .query_one(
                "SELECT count(*) FROM public.pending_block_transactions WHERE block_hash=$1",
                &[&reorg_hash],
            )
            .await?
            .get(0);
        ensure!(
            remaining == 0,
            "rewind did not cascade pending staging rows"
        );
        transaction.rollback().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires schema 28 in ar_io_rust_test; all changes roll back"]
    async fn append_only_objects_migration_moves_incomplete_stubs() -> Result<()> {
        let mut store = BlockStore::connect(&std::env::var("DATABASE_URL")?).await?;
        ensure!(
            store
                .client
                .query_one("SELECT current_database()", &[])
                .await?
                .get::<_, String>(0)
                == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let transaction = store.client.transaction().await?;
        transaction
            .batch_execute("SET LOCAL statement_timeout='15s'; SET LOCAL lock_timeout='2s'")
            .await?;
        let complete_row = transaction
            .query_opt(
                "SELECT key, xmin::text FROM public.objects WHERE metadata_complete
                 ORDER BY key LIMIT 1",
                &[],
            )
            .await?;
        transaction
            .batch_execute(
                "DROP TABLE public.pending_block_transactions;
                 CREATE INDEX objects_pending_status
                     ON public.objects(kind,key) INCLUDE(id) WHERE NOT metadata_complete;
                 DELETE FROM public.ar_io_schema_migrations WHERE version=28;",
            )
            .await?;
        let base: i64 = transaction
            .query_one(
                "SELECT coalesce(max(height),0)+1000 FROM public.canonical_blocks",
                &[],
            )
            .await?
            .get(0);
        let mut hash = crate::sha256(&[b"migration-028", &base.to_be_bytes()]).to_vec();
        hash.extend_from_slice(&[7; 16]);
        transaction
            .execute(
                "INSERT INTO public.blocks(height,hash,tx_root,weave_size,timestamp)
                 VALUES($1,$2,$3,0,1)",
                &[&base, &hash, &vec![0u8; 32]],
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO public.canonical_blocks(height,block_hash,metadata_complete)
                 VALUES($1,$2,true)",
                &[&base, &hash],
            )
            .await?;
        let stub_id = crate::sha256(&[b"migration-028-stub", &base.to_be_bytes()]).to_vec();
        let stub_key: i64 = transaction
            .query_one(
                "INSERT INTO public.objects(id,kind) VALUES($1,0) RETURNING key",
                &[&stub_id],
            )
            .await?
            .get(0);
        transaction
            .execute(
                "INSERT INTO public.block_transactions(block_hash,position,object_key)
                 VALUES($1,0,$2)",
                &[&hash, &stub_key],
            )
            .await?;
        transaction
            .execute(
                "INSERT INTO public.canonical_placements(object_key,block_height,position,kind,id)
                 VALUES($1,$2,0,0,$3)",
                &[&stub_key, &base, &stub_id],
            )
            .await?;
        transaction
            .batch_execute(include_str!("../migrations/028_append_only_objects.sql"))
            .await
            .context("migration 028 failed on incomplete stubs")?;
        let pending = transaction
            .query_opt(
                "SELECT block_hash, block_height, position, id
                 FROM public.pending_block_transactions
                 WHERE block_hash=$1 AND position=0",
                &[&hash],
            )
            .await?
            .context("incomplete stub membership was not moved to pending staging")?;
        ensure!(
            pending.get::<_, i64>(1) == base
                && pending.get::<_, i32>(2) == 0
                && pending.get::<_, Vec<u8>>(3) == stub_id,
            "pending staging row differs"
        );
        let remaining: i64 = transaction
            .query_one(
                "SELECT (SELECT count(*) FROM public.objects WHERE id=$1)
                      + (SELECT count(*) FROM public.block_transactions WHERE block_hash=$2)
                      + (SELECT count(*) FROM public.canonical_placements WHERE object_key=$3)",
                &[&stub_id, &hash, &stub_key],
            )
            .await?
            .get(0);
        ensure!(remaining == 0, "incomplete stub rows were not removed");
        let dropped: bool = transaction
            .query_one(
                "SELECT to_regclass('public.objects_pending_status') IS NULL",
                &[],
            )
            .await?
            .get(0);
        ensure!(dropped, "objects_pending_status index was not dropped");
        let recorded: bool = transaction
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM public.ar_io_schema_migrations
                 WHERE version=28 AND name='028_append_only_objects')",
                &[],
            )
            .await?
            .get(0);
        ensure!(recorded, "migration was not recorded");
        if let Some(row) = complete_row {
            let key: i64 = row.get(0);
            let xmin: String = row.get(1);
            let after = transaction
                .query_opt(
                    "SELECT xmin::text FROM public.objects WHERE key=$1",
                    &[&key],
                )
                .await?
                .context("complete object row was removed")?;
            ensure!(
                after.get::<_, String>(0) == xmin,
                "complete object row was rewritten"
            );
        }
        transaction.rollback().await?;
        Ok(())
    }
}
