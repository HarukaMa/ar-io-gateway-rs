pub mod background;
mod bundle_inspection;
pub mod content;
pub mod database;
pub mod diagnostics;
mod disk_cache;
mod historical;
pub mod index_filter;
mod index_publication;
pub mod indexer;
mod json_bundle;
pub mod observer;
mod packing;
mod peers;
mod profiling;
pub mod server;
mod shared;
mod streaming;
pub mod tag_index;
mod transactions;

use profiling::{Stage, measure};

tokio::task_local! {
    static HTTP_CACHE_LOOKUP: ();
}

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Write as _,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use axum::body::Bytes;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use content::{Content, SpoolBudget};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use futures_util::{StreamExt, stream::FuturesUnordered};
use k256::ecdsa::{
    RecoveryId, Signature as Secp256k1Signature, VerifyingKey as Secp256k1VerifyingKey,
    signature::hazmat::PrehashVerifier,
};
use reqwest::{Client, RequestBuilder, Url, header::HeaderValue};
use rsa::BigUint;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256, Sha384};
use sha3::Keccak256;
use transactions::{verify_rsa_pss, verify_transaction};

const CONSENSUS_DEPTH: u64 = 50;
const FORK_2_5_HEIGHT: u64 = 812_970;
const FORK_2_6_HEIGHT: u64 = 1_132_210;
const FORK_2_7_HEIGHT: u64 = 1_275_480;
const FORK_2_8_HEIGHT: u64 = 1_547_120;
const FORK_2_9_HEIGHT: u64 = 1_602_350;
const HASH_SIZE: usize = 32;
const NOTE_SIZE: usize = 32;
const BRANCH_SIZE: usize = HASH_SIZE * 2 + NOTE_SIZE;
const LEAF_SIZE: usize = HASH_SIZE + NOTE_SIZE;
const MAX_CHUNK_SIZE: u128 = 256 * 1024;
const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_GRAPHQL_SOURCES: usize = 4;
const MAX_DISCOVERY_LOCATIONS: usize = 2;
const MAX_DISCOVERY_PATHS: usize = 64;
const MAX_DISCOVERY_PARK: Duration = Duration::from_secs(600);
const NOT_FOUND_TTL: Duration = Duration::from_secs(60);
// Short so an ID becomes servable soon after a parked source returns.
const UNCONFIRMED_NOT_FOUND_TTL: Duration = Duration::from_secs(30);
const MAX_NOT_FOUND_ENTRIES: usize = 65_536;
const MAX_PROOF_BYTES: usize = 64 * 1024;
const MAX_BLOCK_INDEX_BYTES: usize = 256 * 99;
const MAX_BLOCK_TRANSACTIONS: usize = 1000;
const MAX_BLOCK_TRANSACTION_BYTES: usize = 64 * 1024 * 1024;
const BUNDLE_ENTRY_SIZE: usize = 64;
const MAX_DATA_ITEM_TAGS: usize = 128;
const MAX_DATA_ITEM_TAG_NAME_BYTES: usize = 1024;
const MAX_DATA_ITEM_TAG_VALUE_BYTES: usize = 3072;
// Each tag can occupy its own Avro block, with four ten-byte lengths.
const MAX_DATA_ITEM_TAG_BYTES: usize =
    MAX_DATA_ITEM_TAGS * (MAX_DATA_ITEM_TAG_NAME_BYTES + MAX_DATA_ITEM_TAG_VALUE_BYTES + 40) + 10;
// Type 6 has the largest signature/owner; flags and lengths are bounded.
const MAX_DATA_ITEM_FIXED_HEADER_BYTES: usize = 2 + 2_052 + 1_025 + 2 * 33 + 16;
const MAX_DATA_ITEM_HEADER_BYTES: usize =
    MAX_DATA_ITEM_FIXED_HEADER_BYTES + MAX_DATA_ITEM_TAG_BYTES;
const MAX_BUNDLE_DEPTH: usize = 32;
const STRICT_DATA_SPLIT_THRESHOLD: u128 = 30_607_159_107_830;
const MERKLE_REBASE_SUPPORT_THRESHOLD: u128 = 151_066_495_197_430;

#[derive(Clone, Debug)]
pub struct Config {
    pub trusted_node_url: String,
    pub archive_url: String,
    pub chunk_sources: Vec<String>,
    /// Full GraphQL endpoint URLs used only for untrusted location hints.
    pub graphql_sources: Vec<String>,
    pub request_timeout: Duration,
    pub max_peer_attempts: usize,
    pub max_data_size: usize,
    pub max_memory_data_size: usize,
    pub max_spool_bytes: usize,
    /// Concurrent bundle downloads, configured by AR_IO_INDEX_DOWNLOADS.
    pub index_downloads: usize,
    /// Concurrent bundle metadata commits, configured by AR_IO_INDEX_WRITERS.
    pub index_writers: usize,
    /// Maximum items per bundle commit, configured by AR_IO_BUNDLE_BATCH_SIZE.
    pub bundle_batch_size: usize,
    /// Inclusive background bundle scan floor, configured by AR_IO_BUNDLE_START_HEIGHT.
    pub index_bundle_start_height: u64,
    /// Active and queued bundle bytes, configured by AR_IO_INDEX_MAX_BYTES.
    /// The serving worker reserves half for HTTP-discovered bundle handoffs.
    pub index_max_bytes: usize,
    /// Follow the trusted chain from genesis when AR_IO_INDEX_CHAIN is enabled.
    pub index_chain: bool,
    /// Which verified bundle items are written to the index, from ANS104_INDEX_FILTER.
    pub index_filter: index_filter::IndexFilter,
    pub retrieval_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub stream_timeout: Duration,
    pub cache_max_entries: usize,
    pub cache_max_bytes: usize,
}

impl Config {
    pub fn new(
        trusted_node_url: impl Into<String>,
        archive_url: impl Into<String>,
        chunk_sources: Vec<String>,
        request_timeout: Duration,
        max_peer_attempts: usize,
        max_data_size: usize,
    ) -> Result<Self> {
        let trusted_node_url = normalize_base_url(&trusted_node_url.into())?;
        let archive_url = normalize_base_url(&archive_url.into())?;
        let chunk_sources = chunk_sources
            .into_iter()
            .map(|source| normalize_base_url(&source))
            .collect::<Result<Vec<_>>>()?;

        ensure!(
            !chunk_sources.is_empty(),
            "at least one chunk source is required"
        );
        ensure!(max_peer_attempts > 0, "max peer attempts must be positive");
        ensure!(max_data_size > 0, "maximum data size must be positive");
        ensure!(
            !request_timeout.is_zero(),
            "request timeout must be positive"
        );

        Ok(Self {
            trusted_node_url,
            graphql_sources: vec![endpoint(&archive_url, "graphql")],
            archive_url,
            chunk_sources,
            request_timeout,
            max_peer_attempts,
            max_data_size,
            max_memory_data_size: max_data_size.min(64 * 1024 * 1024),
            max_spool_bytes: 4 * 1024 * 1024 * 1024,
            index_downloads: 32,
            index_writers: 4,
            bundle_batch_size: 256,
            index_bundle_start_height: 0,
            index_max_bytes: 8 * 1024 * 1024 * 1024,
            index_chain: false,
            index_filter: index_filter::IndexFilter::default(),
            retrieval_timeout: Duration::from_secs(30 * 60),
            stream_idle_timeout: Duration::from_secs(30),
            stream_timeout: Duration::from_secs(30 * 60),
            cache_max_entries: 1024,
            cache_max_bytes: 512 * 1024 * 1024,
        })
    }

    fn retrieval_from_env(trusted_node: &str) -> Result<Self> {
        use std::env;

        let archive =
            env::var("ARWEAVE_ARCHIVE_URL").unwrap_or_else(|_| "https://arweave.net".to_owned());
        let sources = env::var("ARWEAVE_CHUNK_SOURCES")
            .unwrap_or_else(|_| "https://arweave.net,https://tip-4.arweave.xyz".to_owned())
            .split(',')
            .filter(|source| !source.is_empty())
            .map(str::to_owned)
            .collect();
        let timeout = env::var("ARWEAVE_REQUEST_TIMEOUT_SECS")
            .unwrap_or_else(|_| "10".to_owned())
            .parse()
            .context("invalid ARWEAVE_REQUEST_TIMEOUT_SECS")?;
        let max_attempts = env::var("ARWEAVE_MAX_PEER_ATTEMPTS")
            .unwrap_or_else(|_| "3".to_owned())
            .parse()
            .context("invalid ARWEAVE_MAX_PEER_ATTEMPTS")?;
        let mut config = Config::new(
            trusted_node,
            archive,
            sources,
            Duration::from_secs(timeout),
            max_attempts,
            usize::MAX,
        )?;
        config.graphql_sources = env::var("ARWEAVE_GRAPHQL_URLS")
            .unwrap_or_else(|_| {
                format!(
                    "{}/graphql,https://turbo-gateway.com/graphql",
                    config.archive_url
                )
            })
            .split(',')
            .map(str::trim)
            .filter(|source| !source.is_empty())
            .map(str::to_owned)
            .collect();
        config.max_memory_data_size = env::var("ARWEAVE_MAX_MEMORY_DATA_SIZE_BYTES")
            .unwrap_or_else(|_| config.max_memory_data_size.to_string())
            .parse()
            .context("invalid ARWEAVE_MAX_MEMORY_DATA_SIZE_BYTES")?;
        config.max_spool_bytes = env::var("ARWEAVE_MAX_SPOOL_BYTES")
            .unwrap_or_else(|_| config.max_spool_bytes.to_string())
            .parse()
            .context("invalid ARWEAVE_MAX_SPOOL_BYTES")?;
        Ok(config)
    }

    pub fn from_env() -> Result<Self> {
        use std::env;

        let trusted_node =
            env::var("ARWEAVE_NODE_URL").unwrap_or_else(|_| "http://127.0.0.1:1984".to_owned());
        let mut config = Self::retrieval_from_env(&trusted_node)?;
        config.index_downloads = env::var("AR_IO_INDEX_DOWNLOADS")
            .unwrap_or_else(|_| config.index_downloads.to_string())
            .parse()
            .context("invalid AR_IO_INDEX_DOWNLOADS")?;
        config.index_writers = env::var("AR_IO_INDEX_WRITERS")
            .unwrap_or_else(|_| config.index_writers.to_string())
            .parse()
            .context("invalid AR_IO_INDEX_WRITERS")?;
        config.bundle_batch_size = env::var("AR_IO_BUNDLE_BATCH_SIZE")
            .unwrap_or_else(|_| config.bundle_batch_size.to_string())
            .parse()
            .context("invalid AR_IO_BUNDLE_BATCH_SIZE")?;
        config.index_max_bytes = env::var("AR_IO_INDEX_MAX_BYTES")
            .unwrap_or_else(|_| config.index_max_bytes.to_string())
            .parse()
            .context("invalid AR_IO_INDEX_MAX_BYTES")?;
        config.retrieval_timeout = Duration::from_secs(
            env::var("ARWEAVE_RETRIEVAL_TIMEOUT_SECS")
                .unwrap_or_else(|_| config.retrieval_timeout.as_secs().to_string())
                .parse()
                .context("invalid ARWEAVE_RETRIEVAL_TIMEOUT_SECS")?,
        );
        config.stream_idle_timeout = Duration::from_secs(
            env::var("AR_IO_STREAM_IDLE_TIMEOUT_SECS")
                .unwrap_or_else(|_| config.stream_idle_timeout.as_secs().to_string())
                .parse()
                .context("invalid AR_IO_STREAM_IDLE_TIMEOUT_SECS")?,
        );
        config.stream_timeout = Duration::from_secs(
            env::var("AR_IO_STREAM_TIMEOUT_SECS")
                .unwrap_or_else(|_| config.stream_timeout.as_secs().to_string())
                .parse()
                .context("invalid AR_IO_STREAM_TIMEOUT_SECS")?,
        );
        config.cache_max_entries = env::var("AR_IO_CACHE_MAX_ENTRIES")
            .unwrap_or_else(|_| config.cache_max_entries.to_string())
            .parse()
            .context("invalid AR_IO_CACHE_MAX_ENTRIES")?;
        config.cache_max_bytes = env::var("AR_IO_CACHE_MAX_BYTES")
            .unwrap_or_else(|_| config.cache_max_bytes.to_string())
            .parse()
            .context("invalid AR_IO_CACHE_MAX_BYTES")?;
        Ok(config)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedData {
    #[serde(skip_serializing)]
    pub bytes: Content,
    #[serde(skip_serializing)]
    pub cache_hit: bool,
    pub id: String,
    pub block_height: u64,
    #[serde(skip_serializing)]
    block_hash: Option<[u8; 48]>,
    #[serde(skip_serializing)]
    stable_anchor: bool,
    pub content_type: String,
    pub content_encoding: Option<String>,
    pub content_length: usize,
    pub etag: String,
    pub sha256: String,
    #[serde(skip_serializing)]
    indexing_root: Option<IndexingRoot>,
}

#[derive(Debug)]
pub(crate) struct VerifiedRoot {
    data: VerifiedData,
    tags: Vec<Tag>,
    facts: Option<indexer::RootFacts>,
}

#[derive(Clone, Debug)]
enum IndexingRoot {
    Complete(Arc<VerifiedRoot>),
    Partial(Arc<AuthenticatedRoot>),
}

#[derive(Debug)]
pub(crate) struct AuthenticatedRoot {
    id: String,
    bytes: Content,
    block_height: u64,
    block_hash: [u8; 48],
    stable_anchor: bool,
    tags: Vec<Tag>,
    content_encoding: Option<String>,
    facts: Option<indexer::RootFacts>,
}

impl AuthenticatedRoot {
    fn metadata_bytes(&self) -> usize {
        self.tags.iter().fold(
            std::mem::size_of::<Self>()
                .saturating_add(self.id.capacity())
                .saturating_add(self.content_encoding.as_ref().map_or(0, String::capacity))
                .saturating_add(self.tags.capacity() * std::mem::size_of::<Tag>())
                .saturating_add(self.facts.as_ref().map_or(0, |facts| facts.heap_bytes())),
            |bytes, tag| {
                bytes
                    .saturating_add(tag.name.capacity())
                    .saturating_add(tag.value.capacity())
            },
        )
    }
}

impl VerifiedRoot {
    fn verified(self: &Arc<Self>) -> VerifiedData {
        let mut data = self.data.clone();
        data.indexing_root = Some(IndexingRoot::Complete(Arc::clone(self)));
        data
    }

    fn metadata_bytes(&self) -> usize {
        self.tags.iter().fold(
            std::mem::size_of::<Self>()
                .saturating_add(self.data.string_bytes())
                .saturating_add(self.tags.capacity() * std::mem::size_of::<Tag>())
                .saturating_add(self.facts.as_ref().map_or(0, |facts| facts.heap_bytes())),
            |bytes, tag| {
                bytes
                    .saturating_add(tag.name.capacity())
                    .saturating_add(tag.value.capacity())
            },
        )
    }

    fn retained_bytes(&self) -> usize {
        let bytes = if self.data.bytes.is_stream() {
            self.data.bytes.resident_len()
        } else {
            self.data.bytes.persistent_blob().map_or_else(
                || self.data.bytes.len().max(self.data.bytes.resident_len()),
                |(_, size, _)| size,
            )
        };
        self.metadata_bytes().saturating_add(bytes)
    }
}

impl VerifiedData {
    fn string_bytes(&self) -> usize {
        self.id
            .capacity()
            .saturating_add(self.content_type.capacity())
            .saturating_add(self.content_encoding.as_ref().map_or(0, String::capacity))
            .saturating_add(self.etag.capacity())
            .saturating_add(self.sha256.capacity())
    }

    fn cache_bytes(&self) -> usize {
        self.string_bytes()
            .saturating_add(match &self.indexing_root {
                Some(IndexingRoot::Complete(root)) => root.retained_bytes(),
                Some(IndexingRoot::Partial(root)) => self
                    .bytes
                    .resident_len()
                    .saturating_add(root.metadata_bytes())
                    .saturating_add(root.bytes.resident_len()),
                None => self.bytes.resident_len(),
            })
    }
}

tokio::task_local! {
    static BACKGROUND_CPU: ();
}

fn retrieval_deadline<F: Future>(
    duration: Duration,
    future: F,
) -> impl Future<Output = std::result::Result<F::Output, tokio::time::error::Elapsed>> {
    if BACKGROUND_CPU.try_with(|()| ()).is_ok() || shared::has_parent() {
        futures_util::future::Either::Left(futures_util::FutureExt::map(future, Ok))
    } else {
        futures_util::future::Either::Right(tokio::time::timeout(duration, future))
    }
}

async fn cpu_work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static HTTP_JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    static BACKGROUND_JOBS: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(background::CPU_JOBS);
    let jobs = if BACKGROUND_CPU.try_with(|()| ()).is_ok() {
        &BACKGROUND_JOBS
    } else {
        &HTTP_JOBS
    };
    let permit = profiling::measure(profiling::Stage::CpuAdmission, async {
        jobs.acquire().await.context("CPU work admission closed")
    })
    .await
    .context(Unavailable)?;
    let profile = profiling::current();
    let dispatch = profiling::start(profiling::Stage::CpuDispatch);
    tokio::task::spawn_blocking(move || {
        if let Some(timer) = dispatch {
            timer.finish(true, 0);
        }
        let _permit = permit;
        let timer = profiling::start_for(&profile, profiling::Stage::CpuExecution);
        let result = work();
        if let Some(timer) = timer {
            timer.finish(result.is_ok(), 0);
        }
        result
    })
    .await
    .context("CPU verification task failed")
    .context(Unavailable)?
}

#[derive(Serialize, Deserialize)]
struct CachedContent {
    id: String,
    block_height: u64,
    content_type: String,
    content_encoding: Option<String>,
    length: usize,
    digest: [u8; 32],
    tags: Option<Vec<Tag>>,
    #[serde(default)]
    stream: Option<content::CachedStream>,
}

#[derive(Debug)]
pub struct VerifiedChunk {
    pub bytes: Content,
    pub chunk: String,
    pub data_path: String,
    pub tx_path: String,
    pub data_root: String,
    pub data_size: u128,
    pub start_offset: u128,
    pub relative_start_offset: u128,
    pub read_offset: u128,
    pub tx_start_offset: u128,
    pub source_host: String,
}

impl VerifiedChunk {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.bytes.resident_len()
            + self.chunk.capacity()
            + self.data_path.capacity()
            + self.tx_path.capacity()
            + self.data_root.capacity()
            + self.source_host.capacity()
    }
}

type ChunkResponse = Option<(Arc<VerifiedChunk>, bool)>;

#[derive(Default)]
struct ChunkCache {
    entries: HashMap<u128, (Arc<VerifiedChunk>, BlockGeometry, u64, Instant, [u8; 32])>,
    inflight: shared::Flights<u128, std::result::Result<ChunkResponse, RetrievalFailure>>,
    bytes: usize,
}

const CHUNK_DEADLINE: Duration = Duration::from_secs(20);
const CHUNK_PEER_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(crate) struct ContentNotFound;

impl std::fmt::Display for ContentNotFound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("content not found")
    }
}

impl std::error::Error for ContentNotFound {}

/// No source located the ID, but a parked discovery source never answered.
#[derive(Debug)]
pub(crate) struct UnconfirmedNotFound;

impl std::fmt::Display for UnconfirmedNotFound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("content not found by the available discovery sources")
    }
}

impl std::error::Error for UnconfirmedNotFound {}

#[derive(Debug)]
struct SourceRateLimited;

impl std::fmt::Display for SourceRateLimited {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("discovery source is rate limited")
    }
}

impl std::error::Error for SourceRateLimited {}

#[derive(Debug)]
pub(crate) struct AttemptFailures {
    context: &'static str,
    errors: Vec<anyhow::Error>,
}

impl std::fmt::Display for AttemptFailures {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:", self.context)?;
        for error in &self.errors {
            write!(formatter, " {error:#};")?;
        }
        Ok(())
    }
}

impl std::error::Error for AttemptFailures {}

/// Marks a failure that says nothing about bundle bytes (a read or CPU pool
/// failure). Indexing retries these instead of treating an item as invalid.
#[derive(Debug)]
pub(crate) struct Unavailable;

impl std::fmt::Display for Unavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("bundle content unavailable")
    }
}

/// A signature type this build cannot verify. Its items are not proven invalid.
#[derive(Debug)]
pub(crate) struct UnsupportedSignatureType(u16);

impl std::fmt::Display for UnsupportedSignatureType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "unsupported ANS-104 signature type {}", self.0)
    }
}

impl std::error::Error for UnsupportedSignatureType {}

/// Failures that do not prove bundle bytes invalid, so indexing keeps the bundle pending.
pub(crate) fn keeps_bundle_pending(error: &anyhow::Error) -> bool {
    error.is::<Unavailable>() || error.is::<UnsupportedSignatureType>()
}

#[derive(Clone)]
enum RetrievalFailure {
    NotFound,
    Unconfirmed,
    Other(Arc<anyhow::Error>),
}

#[derive(Debug)]
struct SharedFailure(Arc<anyhow::Error>);

impl std::fmt::Display for SharedFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for SharedFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref().as_ref())
    }
}

#[derive(Default)]
struct ContentCache {
    entries: HashMap<String, (VerifiedData, u128)>,
    inflight: shared::Flights<String, std::result::Result<VerifiedData, RetrievalFailure>>,
    bytes: usize,
    clock: u128,
}

impl ContentCache {
    fn get(&mut self, id: &str) -> Option<VerifiedData> {
        let (data, accessed) = self.entries.get_mut(id)?;
        self.clock += 1;
        *accessed = self.clock;
        let mut data = data.clone();
        data.cache_hit = true;
        Some(data)
    }

    fn insert(&mut self, data: VerifiedData, max_entries: usize, max_bytes: usize) {
        self.insert_bounded(data, max_entries, max_bytes, false);
    }

    fn insert_reference(&mut self, data: VerifiedData, max_entries: usize, max_bytes: usize) {
        self.insert_bounded(data, max_entries, max_bytes, true);
    }

    fn insert_bounded(
        &mut self,
        data: VerifiedData,
        max_entries: usize,
        max_bytes: usize,
        streams: bool,
    ) {
        let size = data.cache_bytes();
        if max_entries == 0 || max_bytes == 0 || size > max_bytes {
            return;
        }
        if !data.bytes.is_memory() && !(streams && data.bytes.is_stream()) {
            return;
        }
        if let Some((old, _)) = self.entries.remove(&data.id) {
            self.bytes -= old.cache_bytes();
        }
        // ponytail: bounded O(n) eviction, use an ordered LRU if insertion throughput demands it.
        while self.entries.len() >= max_entries || self.bytes > max_bytes - size {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, (_, accessed))| *accessed)
                .map(|(id, _)| id.clone())
                .unwrap();
            self.bytes -= self.entries.remove(&victim).unwrap().0.cache_bytes();
        }
        self.clock += 1;
        self.bytes += size;
        self.entries.insert(data.id.clone(), (data, self.clock));
    }
}

#[derive(Default, PartialEq, Serialize)]
struct CacheOutcomes {
    memory_hits: u64,
    disk_hits: u64,
    publication_ok: u64,
    publication_skipped: u64,
    publication_errors: u64,
}

#[derive(Clone, Default)]
struct HttpCacheCounters(Arc<parking_lot::Mutex<CacheOutcomes>>);

impl HttpCacheCounters {
    fn record(&self, update: impl FnOnce(&mut CacheOutcomes)) {
        if HTTP_CACHE_LOOKUP.try_with(|_| ()).is_ok() {
            update(&mut self.0.lock());
        }
    }

    fn publish(
        &self,
        publication: impl Future<Output = Result<bool>> + Send + 'static,
    ) -> tokio::task::JoinHandle<Result<()>> {
        // Capture the caller's scope; publication can outlive its waiter.
        let counters = HTTP_CACHE_LOOKUP.try_with(|_| self.clone()).ok();
        tokio::spawn(async move {
            let result = publication.await;
            if let Some(counters) = counters {
                let mut stats = counters.0.lock();
                match &result {
                    Ok(true) => stats.publication_ok += 1,
                    Ok(false) => stats.publication_skipped += 1,
                    Err(_) => stats.publication_errors += 1,
                }
            }
            result.map(|_| ())
        })
    }
}

#[derive(Default, PartialEq, Serialize)]
struct DbRoundTrips {
    samples: u64,
    total_us: u64,
    max_us: u64,
    errors: u64,
}

#[derive(Default)]
struct HttpDbStats {
    serve_read: parking_lot::Mutex<DbRoundTrips>,
    publication: parking_lot::Mutex<DbRoundTrips>,
    chunk_tx_id: parking_lot::Mutex<DbRoundTrips>,
    chunk_tx_id_busy: AtomicUsize,
}

// A queueing proxy, not pure wait time: includes transport and scheduling.
// Each connection has at most one outstanding probe, even during a stall.
async fn sample_round_trips(
    store: Option<&database::BlockStore>,
    samples: &parking_lot::Mutex<DbRoundTrips>,
) {
    let Some(store) = store else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let start = Instant::now();
        let result = store.round_trip().await;
        let us = start.elapsed().as_micros() as u64;
        let mut stats = samples.lock();
        if result.is_ok() {
            stats.samples += 1;
            stats.total_us += us;
            stats.max_us = stats.max_us.max(us);
        } else {
            stats.errors += 1;
        }
    }
}

/// Discovery traffic since the last summary, including requests the old path would have sent.
#[derive(Default)]
struct DiscoveryStats {
    graphql_sent: AtomicUsize,
    parked_skips: AtomicUsize,
    l1_skips: AtomicUsize,
    negative_cache_hits: AtomicUsize,
}

#[derive(Clone)]
pub struct Gateway {
    config: Config,
    client: Client,
    offsets_client: Client,
    cache: Arc<Mutex<ContentCache>>,
    reference_cache: Arc<Mutex<ContentCache>>,
    content_cache_stats: HttpCacheCounters,
    chunk_cache_stats: HttpCacheCounters,
    peers: Arc<peers::PeerState>,
    block_store: Option<Arc<database::BlockStore>>,
    policy_store: Option<Arc<database::BlockStore>>,
    publication_store: Option<Arc<database::BlockStore>>,
    chunk_tx_store: Option<Arc<database::BlockStore>>,
    chunk_tx_slot: Arc<tokio::sync::Semaphore>,
    http_db_stats: Arc<HttpDbStats>,
    spool_budget: Arc<SpoolBudget>,
    disk_cache: Option<disk_cache::DiskCache>,
    direct_cache: Arc<Mutex<ContentCache>>,
    bundle_indexer: Option<background::BundleSubmitter>,
    bundle_writers: Arc<tokio::sync::Semaphore>,
    chunk_cache: Arc<Mutex<ChunkCache>>,
    manifest_cache: Arc<parking_lot::Mutex<server::ManifestCache>>,
    chunk_flights: shared::Flights<
        (u128, BlockGeometry),
        std::result::Result<Option<ChunkFetch>, RetrievalFailure>,
    >,
    // Expiry instants. Discovery sources come from config, so the parked map stays tiny.
    parked_sources: Arc<Mutex<HashMap<String, Instant>>>,
    // Expiry and whether discovery confirmed the absence.
    not_found: Arc<Mutex<HashMap<String, (Instant, bool)>>>,
    discovery_stats: Arc<DiscoveryStats>,
}

impl Gateway {
    pub(crate) fn take_http_cache_stats(&self) -> Option<serde_json::Value> {
        let content = std::mem::take(&mut *self.content_cache_stats.0.lock());
        let chunk = std::mem::take(&mut *self.chunk_cache_stats.0.lock());
        let db = &self.http_db_stats;
        let serve_read = std::mem::take(&mut *db.serve_read.lock());
        let publication = std::mem::take(&mut *db.publication.lock());
        let chunk_tx_id = std::mem::take(&mut *db.chunk_tx_id.lock());
        let busy = db.chunk_tx_id_busy.swap(0, Ordering::Relaxed);
        if content == CacheOutcomes::default()
            && chunk == CacheOutcomes::default()
            && serve_read == DbRoundTrips::default()
            && publication == DbRoundTrips::default()
            && chunk_tx_id == DbRoundTrips::default()
            && busy == 0
        {
            return None;
        }
        Some(serde_json::json!({
            "content": content, "chunk": chunk,
            "db_round_trip": {
                "serve_read": serve_read, "publication": publication, "chunk_tx_id": chunk_tx_id,
            },
            "chunk_tx_id_busy": busy,
        }))
    }

    pub fn new(mut config: Config) -> Result<Self> {
        ensure!(
            config.max_data_size > 0,
            "maximum data size must be positive"
        );
        ensure!(
            config.max_memory_data_size > 0 && config.max_spool_bytes > 0,
            "memory and temporary storage limits must be positive"
        );
        ensure!(
            (1..=256).contains(&config.index_downloads) && config.index_max_bytes > 0,
            "index downloads must be between 1 and 256 and the byte budget must be positive"
        );
        ensure!(
            (1..=background::INDEX_WORKERS).contains(&config.index_writers),
            "index writers must be between 1 and {}",
            background::INDEX_WORKERS
        );
        ensure!(
            (1..=database::MAX_BUNDLE_BATCH_SIZE).contains(&config.bundle_batch_size),
            "bundle batch size must be between 1 and {}",
            database::MAX_BUNDLE_BATCH_SIZE
        );
        ensure!(
            config.index_bundle_start_height <= i64::MAX as u64,
            "bundle start height exceeds database height range"
        );
        ensure!(
            !config.retrieval_timeout.is_zero()
                && !config.stream_idle_timeout.is_zero()
                && !config.stream_timeout.is_zero(),
            "retrieval and stream timeouts must be positive"
        );
        for source in &mut config.graphql_sources {
            *source = normalize_base_url(source.trim())?;
        }
        config.graphql_sources.sort();
        config.graphql_sources.dedup();
        ensure!(
            (1..=MAX_GRAPHQL_SOURCES).contains(&config.graphql_sources.len()),
            "between one and four GraphQL sources are required"
        );
        let client = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .context("failed to build HTTP client")?;
        let offsets_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.request_timeout.min(Duration::from_secs(3)))
            .build()
            .context("failed to build offsets client")?;
        let peers = Arc::new(peers::PeerState::new(&config.trusted_node_url)?);
        Ok(Self {
            spool_budget: Arc::new(SpoolBudget::new(config.max_spool_bytes)),
            bundle_writers: Arc::new(tokio::sync::Semaphore::new(config.index_writers)),
            config,
            client,
            offsets_client,
            cache: Arc::new(Mutex::new(ContentCache::default())),
            reference_cache: Arc::new(Mutex::new(ContentCache::default())),
            content_cache_stats: Default::default(),
            chunk_cache_stats: Default::default(),
            chunk_cache: Arc::new(Mutex::new(ChunkCache::default())),
            manifest_cache: Default::default(),
            chunk_flights: Default::default(),
            peers,
            block_store: None,
            policy_store: None,
            publication_store: None,
            chunk_tx_store: None,
            chunk_tx_slot: Arc::new(tokio::sync::Semaphore::new(1)),
            http_db_stats: Default::default(),
            disk_cache: None,
            direct_cache: Arc::new(Mutex::new(ContentCache::default())),
            bundle_indexer: None,
            parked_sources: Default::default(),
            not_found: Default::default(),
            discovery_stats: Default::default(),
        })
    }

    pub async fn with_database(mut self, url: &str) -> Result<Self> {
        let mut store = database::BlockStore::connect(url).await?;
        if self.config.index_chain && store.state().await?.is_none() {
            indexer::import_range(&self, &mut store, 0, 0).await?;
        }
        let state = store
            .state()
            .await?
            .context("block index has not been initialized")?;
        ensure!(
            state.source == self.config.trusted_node_url,
            "block index belongs to a different trusted node"
        );
        self.policy_store = Some(Arc::new(store.reconnect().await?));
        self.block_store = Some(Arc::new(store));
        Ok(self)
    }

    pub(crate) async fn with_serving_connections(mut self) -> Result<Self> {
        if let Some(store) = &self.block_store {
            self.chunk_tx_store = Some(Arc::new(store.offset_reader().await?));
            if self.disk_cache.is_some() {
                self.publication_store = Some(Arc::new(store.reconnect().await?));
            }
        }
        Ok(self)
    }

    async fn sample_db_round_trips(&self) {
        let stats = &self.http_db_stats;
        tokio::join!(
            sample_round_trips(self.block_store.as_deref(), &stats.serve_read),
            sample_round_trips(self.publication_store.as_deref(), &stats.publication),
            sample_round_trips(self.chunk_tx_store.as_deref(), &stats.chunk_tx_id),
        );
    }

    fn cache_publisher(&self) -> Option<&Arc<database::BlockStore>> {
        // Non-serving gateways keep publication on their own connection.
        self.publication_store
            .as_ref()
            .or(self.block_store.as_ref())
    }

    pub(crate) async fn blocking_reason(
        &self,
        target: &str,
        hash: Option<&str>,
    ) -> Result<Option<String>> {
        let Some(store) = self.policy_store.as_ref().or(self.block_store.as_ref()) else {
            return Ok(None);
        };
        let name;
        let (kind, value) = if decode_fixed::<32>(target, "data ID").is_ok() {
            ("id", target)
        } else {
            name = target.to_ascii_lowercase();
            ("name", name.as_str())
        };
        store.blocking_reason(kind, value, hash).await
    }

    pub(crate) async fn ensure_allowed(&self, target: &str, hash: Option<&str>) -> Result<()> {
        ensure!(
            self.blocking_reason(target, hash).await?.is_none(),
            "Content is blocked"
        );
        Ok(())
    }

    pub async fn with_disk_cache(mut self, path: PathBuf, min_free_bytes: u64) -> Result<Self> {
        let store = self
            .block_store
            .as_ref()
            .context("persistent caching requires DATABASE_URL and an initialized block index")?;
        store.require_content_cache().await?;
        self.disk_cache = Some(
            disk_cache::DiskCache::new(path, min_free_bytes, self.config.max_spool_bytes).await?,
        );
        Ok(self)
    }

    pub async fn cleanup_content_cache(&mut self) -> Result<u64> {
        let store = self
            .block_store
            .as_ref()
            .context("cache cleanup requires an initialized database")?;
        let cache = self
            .disk_cache
            .as_mut()
            .context("cache cleanup requires AR_IO_DISK_CACHE_DIR")?;
        cache.cleanup(store).await
    }

    async fn maintain_content_cache(&self) {
        let (Some(cache), Some(publisher)) = (&self.disk_cache, self.cache_publisher()) else {
            return;
        };
        let mut cursor = disk_cache::EvictionCursor::default();
        let mut connection = None;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if connection.is_none() {
                match publisher.cache_maintenance_connection().await {
                    Ok(store) => connection = Some(store),
                    Err(error) => {
                        eprintln!("Cache maintenance connection failed: {error:#}");
                        continue;
                    }
                }
            }
            loop {
                match cache
                    .reclaim(publisher, connection.as_ref().unwrap(), &mut cursor)
                    .await
                {
                    Ok(true) => tokio::task::yield_now().await,
                    Ok(false) => break,
                    Err(error) => {
                        eprintln!("Cache eviction failed: {error:#}");
                        connection = None;
                        break;
                    }
                }
            }
            if let Some(store) = &connection {
                if let Err(error) = store
                    .trim_cache_objects((
                        self.config.cache_max_entries,
                        self.config.cache_max_bytes,
                    ))
                    .await
                {
                    eprintln!("Cache descriptor eviction failed: {error:#}");
                }
            }
        }
    }

    pub async fn with_bundle_indexing(
        mut self,
        database_url: &str,
        index_bundles: bool,
    ) -> Result<(Self, background::BundleWorker)> {
        ensure!(
            self.block_store.is_some() && (self.config.index_chain || index_bundles),
            "background indexing requires an initialized database and an enabled indexing mode"
        );
        let (submitter, worker) = background::start(
            self.config.clone(),
            self.disk_cache.clone(),
            database_url.to_owned(),
            Arc::clone(&self.direct_cache),
            Arc::clone(&self.peers),
            index_bundles,
        )
        .await?;
        self.bundle_indexer = Some(submitter);
        Ok((self, worker))
    }

    async fn load_content_cache(
        &self,
        id: &str,
    ) -> Result<Option<(VerifiedData, Option<Vec<Tag>>)>> {
        let (Some(cache), Some(store)) = (&self.disk_cache, &self.block_store) else {
            return Ok(None);
        };
        let result = async {
            let key = decode_fixed::<32>(id, "data ID")?;
            store.profile_round_trip().await;
            let Some((metadata, block_hash)) =
                measure(Stage::Descriptor, store.cached_content(&key)).await?
            else {
                return Ok(None);
            };
            let entry: CachedContent =
                serde_json::from_str(&metadata).context("invalid authenticated cache metadata")?;
            ensure!(entry.id == id, "cached content identity mismatch");
            ensure!(
                entry.length <= self.config.max_data_size,
                "cached content exceeds size limit"
            );
            let digest = entry.digest;
            let mut cache_hit = true;
            let bytes = if let Some(stream) = entry.stream {
                let (geometry, offset, len) = stream.backing_range();
                let start = geometry
                    .first_offset
                    .checked_add(offset as u128)
                    .context("cached range offset overflow")?;
                let end = start
                    .checked_add(len as u128)
                    .context("cached range end overflow")?;
                cache_hit = measure(
                    Stage::RangeCoverage,
                    store.cached_range_complete(&block_hash, geometry.first_offset, start, end),
                )
                .await?;
                Content::from_cached_stream(stream, self)?
            } else {
                let Some(blob) =
                    measure(Stage::DiskRead, cache.load(entry.digest, entry.length)).await?
                else {
                    return Ok(None);
                };
                cache.touch(entry.digest);
                blob
            };
            ensure!(
                bytes.len() == entry.length,
                "cached content length mismatch"
            );
            cache.touch_object(key);
            Ok(Some((
                VerifiedData {
                    bytes,
                    id: entry.id,
                    block_height: entry.block_height,
                    block_hash: Some(
                        block_hash
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("invalid cached block hash"))?,
                    ),
                    stable_anchor: false,
                    content_type: entry.content_type,
                    content_encoding: entry.content_encoding,
                    content_length: entry.length,
                    etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(digest)),
                    cache_hit,
                    sha256: hex(&digest),
                    indexing_root: None,
                },
                entry.tags,
            )))
        }
        .await;
        cache.record_lookup(HTTP_CACHE_LOOKUP.try_with(|_| ()).is_ok(), &result);
        // Stream descriptors and range coverage don't establish a verified byte hit.
        if let Ok(Some((data, _))) = &result
            && data.bytes.is_materialized()
        {
            self.content_cache_stats
                .record(|stats| stats.disk_hits += 1);
        }
        result
    }

    async fn save_content_cache(
        &self,
        data: &mut VerifiedData,
        tags: Option<Vec<Tag>>,
    ) -> Result<()> {
        if !shared::cache_requested() {
            return Ok(());
        }
        let (Some(cache), Some(store)) = (&self.disk_cache, self.cache_publisher()) else {
            return Ok(());
        };
        let stream = data.bytes.cached_stream();
        if stream.is_none() && !data.bytes.is_memory() {
            return Ok(());
        }
        let digest = decode_fixed::<32>(data.etag.trim_matches('"'), "verified content digest")?;
        let entry = CachedContent {
            id: data.id.clone(),
            block_height: data.block_height,
            content_type: data.content_type.clone(),
            content_encoding: data.content_encoding.clone(),
            length: data.content_length,
            digest,
            tags,
            stream,
        };
        let metadata = serde_json::to_string(&entry)?;
        ensure!(
            metadata.len() <= MAX_JSON_BYTES,
            "cached content descriptor exceeds limit"
        );
        let permit = cache.admission().await?;
        let cache = cache.clone();
        let store = Arc::clone(store);
        let bytes = data.bytes.clone();
        let block_hash = data
            .block_hash
            .context("verified content has no block hash")?;
        let limits = (self.config.cache_max_entries, self.config.cache_max_bytes);
        self.content_cache_stats
            .publish(async move {
                let _permit = permit;
                let Some(_publication) = cache.publication_guard() else {
                    return Ok(false);
                };
                let inline = entry.stream.is_none();
                if inline {
                    if cache.store(&bytes, digest).await?.is_none() {
                        return Ok(false);
                    }
                    store.register_cache_blob(&digest, bytes.len()).await?;
                }
                store
                    .cache_content(
                        &decode_fixed::<32>(&entry.id, "data ID")?,
                        entry.block_height,
                        &block_hash,
                        &metadata,
                        inline.then_some(digest.as_slice()),
                        limits,
                    )
                    .await
            })
            .await
            .context("cache metadata publication task failed")?
    }

    pub async fn retrieve(&self, id: &str) -> Result<VerifiedData> {
        decode_fixed::<32>(id, "data ID")?;
        if let Some(&(expiry, confirmed)) = self.not_found.lock().unwrap().get(id)
            && expiry > Instant::now()
        {
            self.discovery_stats
                .negative_cache_hits
                .fetch_add(1, Ordering::Relaxed);
            return Err(if confirmed {
                ContentNotFound.into()
            } else {
                UnconfirmedNotFound.into()
            });
        }
        let worker = self.clone();
        let key = id.to_owned();
        // Keep the retrieval state machine off the Windows HTTP thread's stack.
        let data = Box::pin(self.retrieve_cached(&self.cache, id, true, async move {
            let id = key.as_str();
            if let Some((mut data, tags)) = worker.load_content_cache(id).await? {
                if let Some(tags) = tags {
                    data = Arc::new(VerifiedRoot {
                        data,
                        tags,
                        facts: None,
                    })
                    .verified();
                }
                return Ok(data);
            }
            match worker.retrieve_discovered(id).await {
                Ok(Some(data)) => Ok(data),
                Ok(None) => worker.retrieve_direct(id).await,
                Err(discovery_error) => match worker.retrieve_direct(id).await {
                    Ok(data) => Ok(data),
                    Err(error) if error.is::<ContentNotFound>() => {
                        if worker.discovery_only_parked(&discovery_error) {
                            eprintln!("unconfirmed not found for {id}: {discovery_error:#}");
                            Err(UnconfirmedNotFound.into())
                        } else {
                            Err(discovery_error)
                        }
                    }
                    Err(error) => Err(error),
                },
            }
        }))
        .await
        .inspect_err(|error| {
            if error.is::<ContentNotFound>() {
                self.remember_not_found(id, true);
            } else if error.is::<UnconfirmedNotFound>() {
                self.remember_not_found(id, false);
            }
        })?;
        // Node's L1 content source returns 404 when there are no data chunks.
        if data.content_length == 0
            && matches!(&data.indexing_root, Some(IndexingRoot::Complete(root)) if root.data.id == data.id)
        {
            return Err(ContentNotFound.into());
        }
        if let (Some(indexer), Some(root)) = (&self.bundle_indexer, &data.indexing_root) {
            match root {
                IndexingRoot::Complete(root) => indexer.submit(root),
                IndexingRoot::Partial(root) => indexer.submit_partial(root),
            }
        }
        Ok(data)
    }

    // Reference retrieval for observers: proof-backed streams stay unmaterialized so
    // sampled reads verify only the chunks they touch. Manifests and inline content keep
    // the full verification path.
    pub(crate) async fn retrieve_reference(&self, id: &str) -> Result<VerifiedData> {
        decode_fixed::<32>(id, "data ID")?;
        if let Some(&(expiry, confirmed)) = self.not_found.lock().unwrap().get(id)
            && expiry > Instant::now()
        {
            self.discovery_stats
                .negative_cache_hits
                .fetch_add(1, Ordering::Relaxed);
            return Err(if confirmed {
                ContentNotFound.into()
            } else {
                UnconfirmedNotFound.into()
            });
        }
        if let Some(mut data) = { self.cache.lock().unwrap().get(id) } {
            if self.current_anchor(&mut data).await? {
                return Ok(data);
            }
            let mut state = self.cache.lock().unwrap();
            if let Some((old, _)) = state.entries.remove(id) {
                state.bytes -= old.cache_bytes();
            }
        }
        let worker = self.clone();
        let key = id.to_owned();
        let data = Box::pin(self.retrieve_cached_inner(
            &self.reference_cache,
            id,
            true,
            true,
            async move {
                let id = key.as_str();
                match worker.retrieve_discovered(id).await {
                    Ok(Some(data)) => Ok(data),
                    Ok(None) => worker.fetch_reference(id).await,
                    Err(discovery_error) => match worker.fetch_reference(id).await {
                        Ok(data) => Ok(data),
                        Err(error) if error.is::<ContentNotFound>() => {
                            if worker.discovery_only_parked(&discovery_error) {
                                eprintln!("unconfirmed not found for {id}: {discovery_error:#}");
                                Err(UnconfirmedNotFound.into())
                            } else {
                                Err(discovery_error)
                            }
                        }
                        Err(error) => Err(error),
                    },
                }
            },
        ))
        .await
        .inspect_err(|error| {
            if error.is::<ContentNotFound>() {
                self.remember_not_found(id, true);
            } else if error.is::<UnconfirmedNotFound>() {
                self.remember_not_found(id, false);
            }
        })?;
        if data.content_length == 0 && data.indexing_root.is_none() {
            return Err(ContentNotFound.into());
        }
        if let (Some(indexer), Some(root)) = (&self.bundle_indexer, &data.indexing_root) {
            match root {
                IndexingRoot::Complete(root) => indexer.submit(root),
                IndexingRoot::Partial(root) => indexer.submit_partial(root),
            }
        }
        Ok(data)
    }

    pub(crate) fn log_discovery_stats(&self) {
        let stats = &self.discovery_stats;
        let counts = [
            &stats.graphql_sent,
            &stats.parked_skips,
            &stats.l1_skips,
            &stats.negative_cache_hits,
        ]
        .map(|count| count.swap(0, Ordering::Relaxed));
        if counts.iter().any(|count| *count > 0) {
            let [sent, parked, l1, negative] = counts;
            eprintln!(
                "discovery stats: graphql_sent={sent} parked_skips={parked} l1_skips={l1} negative_cache_hits={negative} sources={}",
                self.config.graphql_sources.len()
            );
        }
    }

    // Only rate-limit parking failed, and at least one source still answered.
    fn discovery_only_parked(&self, error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<AttemptFailures>()
            .is_some_and(|failures| {
                failures.errors.len() < self.config.graphql_sources.len()
                    && failures
                        .errors
                        .iter()
                        .all(|error| error.is::<SourceRateLimited>())
            })
    }

    fn remember_not_found(&self, id: &str, confirmed: bool) {
        let now = Instant::now();
        let mut entries = self.not_found.lock().unwrap();
        if entries.len() >= MAX_NOT_FOUND_ENTRIES {
            entries.retain(|_, (expiry, _)| *expiry > now);
            if entries.len() >= MAX_NOT_FOUND_ENTRIES {
                return;
            }
        }
        let ttl = if confirmed {
            NOT_FOUND_TTL
        } else {
            UNCONFIRMED_NOT_FOUND_TTL
        };
        entries.insert(id.to_owned(), (now + ttl, confirmed));
    }

    // Also promotes `stable_anchor` once the block is stable canonical.
    async fn current_anchor(&self, data: &mut VerifiedData) -> Result<bool> {
        if data.stable_anchor {
            return Ok(true);
        }
        let expected = data
            .block_hash
            .context("verified content lacks a block hash")?;
        if let Some(store) = &self.block_store
            && let Some(hash) = measure(
                Stage::Anchor,
                store.stable_canonical_hash(data.block_height),
            )
            .await?
        {
            data.stable_anchor = hash.as_slice() == expected;
            return Ok(data.stable_anchor);
        }
        Ok(self
            .trusted_block_index(data.block_height, data.block_height)
            .await?
            .and_then(|entries| entries.into_iter().next())
            .is_some_and(|entry| entry.hash == URL_SAFE_NO_PAD.encode(expected)))
    }

    fn retrieve_cached<'a>(
        &'a self,
        cache: &'a Arc<Mutex<ContentCache>>,
        id: &'a str,
        cache_result: bool,
        retrieve: impl Future<Output = Result<VerifiedData>> + Send + 'static,
    ) -> futures_util::future::BoxFuture<'a, Result<VerifiedData>> {
        self.retrieve_cached_inner(cache, id, cache_result, false, retrieve)
    }

    fn retrieve_cached_inner<'a>(
        &'a self,
        cache: &'a Arc<Mutex<ContentCache>>,
        id: &'a str,
        cache_result: bool,
        cache_streams: bool,
        retrieve: impl Future<Output = Result<VerifiedData>> + Send + 'static,
    ) -> futures_util::future::BoxFuture<'a, Result<VerifiedData>> {
        let retrieve: futures_util::future::BoxFuture<'static, _> = Box::pin(retrieve);
        Box::pin(async move {
            let cached = { cache.lock().unwrap().get(id) };
            if let Some(mut data) = cached {
                if self.current_anchor(&mut data).await? {
                    if let Some(cache) = &self.disk_cache {
                        cache.touch_object(decode_fixed::<32>(&data.id, "data ID")?);
                        if data.bytes.is_memory() {
                            cache.touch(decode_fixed::<32>(
                                data.etag.trim_matches('"'),
                                "verified content digest",
                            )?);
                        }
                    }
                    self.content_cache_stats
                        .record(|stats| stats.memory_hits += 1);
                    return Ok(data);
                }
                let mut state = cache.lock().unwrap();
                if let Some((old, _)) = state.entries.remove(id) {
                    state.bytes -= old.cache_bytes();
                }
            }
            let flights = cache.lock().unwrap().inflight.clone();
            let gateway = self.clone();
            let cache = Arc::clone(cache);
            let result = shared::run(&flights, id.to_owned(), async move {
                let result = async {
                    let mut data = retrieve.await?;
                    ensure!(
                        gateway.current_anchor(&mut data).await?,
                        "content block changed during retrieval"
                    );
                    if cache_result {
                        let mut state = cache.lock().unwrap();
                        if cache_streams {
                            state.insert_reference(
                                data.clone(),
                                gateway.config.cache_max_entries,
                                gateway.config.cache_max_bytes,
                            );
                        } else {
                            state.insert(
                                data.clone(),
                                gateway.config.cache_max_entries,
                                gateway.config.cache_max_bytes,
                            );
                        }
                    }
                    Ok(data)
                }
                .await;
                result.map_err(RetrievalFailure::from)
            });
            let mut data = retrieval_deadline(self.config.retrieval_timeout, result)
                .await
                .context("verified retrieval timed out")?
                .map_err(anyhow::Error::from)?;
            ensure!(
                self.current_anchor(&mut data).await?,
                "coalesced content block changed"
            );
            Ok(data)
        })
    }

    pub async fn retrieve_direct(&self, id: &str) -> Result<VerifiedData> {
        let root = retrieval_deadline(
            self.config.retrieval_timeout,
            self.retrieve_direct_with_tags(id),
        )
        .await
        .context("verified retrieval timed out")??;
        Ok(root.verified())
    }

    pub async fn retrieve_bundled(&self, id: &str) -> Result<VerifiedData> {
        retrieval_deadline(self.config.retrieval_timeout, async {
            decode_fixed::<32>(id, "data item ID")?;
            if let Some((mut data, None)) = self.load_content_cache(id).await? {
                ensure!(
                    self.current_anchor(&mut data).await?,
                    "cached content block changed"
                );
                return Ok(data);
            }
            self.retrieve_discovered(id)
                .await?
                .context("discovery returned an unbundled transaction")
        })
        .await
        .context("verified bundle retrieval timed out")?
    }

    pub async fn retrieve_chunk(&self, offset: u128) -> Result<ChunkResponse> {
        let flights = self.chunk_cache.lock().unwrap().inflight.clone();
        let gateway = self.clone();
        tokio::time::timeout(
            self.config.request_timeout.min(Duration::from_secs(60)),
            shared::run(&flights, offset, async move {
                gateway
                    .retrieve_cached_chunk(offset)
                    .await
                    .map_err(RetrievalFailure::from)
            }),
        )
        .await
        .context("chunk retrieval timed out")?
        .map_err(anyhow::Error::from)
    }

    async fn retrieve_cached_chunk(&self, offset: u128) -> Result<ChunkResponse> {
        let cached = {
            let mut cache = self.chunk_cache.lock().unwrap();
            cache
                .entries
                .get_mut(&offset)
                .map(|(chunk, geometry, height, used, hash)| {
                    *used = Instant::now();
                    (Arc::clone(chunk), *geometry, *height, *hash)
                })
        };
        if let Some((chunk, geometry, height, hash)) = cached {
            if self.chunk_anchor_matches(geometry, height).await? {
                if let Some(cache) = &self.disk_cache {
                    cache.touch(hash);
                }
                self.chunk_cache_stats
                    .record(|stats| stats.memory_hits += 1);
                return Ok(Some((chunk, true)));
            }
            let mut cache = self.chunk_cache.lock().unwrap();
            if let Some((old, ..)) = cache.entries.remove(&offset) {
                cache.bytes -= old.retained_bytes();
            }
        }
        let nearby = {
            let cache = self.chunk_cache.lock().unwrap();
            cache
                .entries
                .values()
                .find(|(_, geometry, _, _, _)| {
                    offset > geometry.previous_weave_size && offset <= geometry.block_weave_size
                })
                .map(|(_, geometry, height, _, _)| (*geometry, *height))
        };
        let anchor = match nearby {
            Some((geometry, height)) if self.chunk_anchor_matches(geometry, height).await? => {
                Some((geometry, height))
            }
            _ => self.trusted_chunk_anchor(offset).await?,
        };
        let Some((geometry, height)) = anchor else {
            return Ok(None);
        };
        let Some((chunk, disk_hit, hash)) = self.retrieve_chunk_inner(offset, geometry).await?
        else {
            return Ok(None);
        };
        ensure!(
            self.chunk_anchor_matches(geometry, height).await?,
            "chunk block changed during retrieval"
        );
        let chunk = Arc::new(chunk);
        let size = chunk.retained_bytes();
        let max_bytes = self.config.cache_max_bytes.min(64 * 1024 * 1024);
        let max_entries = self.config.cache_max_entries.min(256);
        if max_entries > 0 && size <= max_bytes {
            let mut cache = self.chunk_cache.lock().unwrap();
            while cache.entries.len() >= max_entries || cache.bytes > max_bytes - size {
                let victim = *cache
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, _, _, used, _))| *used)
                    .unwrap()
                    .0;
                cache.bytes -= cache.entries.remove(&victim).unwrap().0.retained_bytes();
            }
            cache.entries.insert(
                offset,
                (Arc::clone(&chunk), geometry, height, Instant::now(), hash),
            );
            cache.bytes += size;
        }
        Ok(Some((chunk, disk_hit)))
    }

    async fn chunk_anchor_matches(&self, geometry: BlockGeometry, height: u64) -> Result<bool> {
        if let Some(store) = &self.block_store
            && let Some((previous, block)) = store.block_pair(height).await?
        {
            return Ok(block.tx_root.as_slice() == geometry.tx_root
                && block.weave_size == geometry.block_weave_size
                && previous.weave_size == geometry.previous_weave_size);
        }
        let entries = self
            .trusted_block_index(height.saturating_sub(1), height)
            .await?
            .context("trusted chunk anchor is unavailable")?;
        let block = entries.last().context("trusted chunk anchor is empty")?;
        Ok(
            decode_fixed::<32>(&block.tx_root, "block tx_root")? == geometry.tx_root
                && block.weave_size == geometry.block_weave_size
                && (if height == 0 {
                    0
                } else {
                    entries[0].weave_size
                }) == geometry.previous_weave_size,
        )
    }

    async fn retrieve_chunk_inner(
        &self,
        offset: u128,
        geometry: BlockGeometry,
    ) -> Result<Option<(VerifiedChunk, bool, [u8; 32])>> {
        let Some(fetched) = self.fetch_verified_chunk(offset, geometry).await? else {
            return Ok(None);
        };
        let proof = &fetched.proof;
        Ok(Some((
            VerifiedChunk {
                data_root: URL_SAFE_NO_PAD.encode(proof.transaction.data_root),
                data_size: proof.transaction.size,
                relative_start_offset: proof.data.start,
                tx_start_offset: proof.first_offset,
                chunk: URL_SAFE_NO_PAD.encode(&proof.bytes),
                data_path: URL_SAFE_NO_PAD.encode(&proof.data_path),
                tx_path: URL_SAFE_NO_PAD.encode(&proof.tx_path),
                bytes: proof.bytes.clone().into(),
                start_offset: proof
                    .first_offset
                    .checked_add(proof.data.start)
                    .context("chunk offset overflow")?,
                read_offset: proof
                    .relative_offset
                    .checked_sub(proof.data.start)
                    .context("chunk offset underflow")?,
                source_host: fetched.source_host,
            },
            fetched.cache_hit,
            proof.data.data_hash,
        )))
    }

    async fn fetch_verified_chunk(
        &self,
        offset: u128,
        geometry: BlockGeometry,
    ) -> Result<Option<ChunkFetch>> {
        let flights = self
            .disk_cache
            .as_ref()
            .map(|cache| cache.flights())
            .unwrap_or(&self.chunk_flights);
        let gateway = self.clone();
        // The peer budget lives in `hedged_requests`, which excludes admission waits.
        shared::run(flights, (offset, geometry), async move {
            gateway
                .fetch_verified_chunk_inner(offset, geometry)
                .await
                .map_err(RetrievalFailure::from)
        })
        .await
        .map_err(anyhow::Error::from)
    }

    async fn fetch_verified_chunk_inner(
        &self,
        offset: u128,
        geometry: BlockGeometry,
    ) -> Result<Option<ChunkFetch>> {
        // Only reads on behalf of HTTP requests consult the chunk cache. Background indexing
        // almost never finds its chunk there and would pay for a database lookup per chunk.
        if shared::cache_requested()
            && let (Some(cache), Some(store)) = (&self.disk_cache, &self.block_store)
        {
            let cached =
                tokio::time::timeout(self.config.request_timeout.min(CHUNK_DEADLINE), async {
                    let Some(_publication) = cache.publication_guard() else {
                        return Ok(None);
                    };
                    while let Some(entry) =
                        measure(Stage::ChunkLookup, store.cached_chunk(offset, geometry)).await?
                    {
                        let candidate = async {
                            let Some(bytes) = measure(
                                Stage::DiskRead,
                                cache.load_chunk_bytes(
                                    entry.hash,
                                    usize::try_from(entry.end - entry.start)?,
                                ),
                            )
                            .await?
                            else {
                                return Ok(None);
                            };
                            let chunk = Chunk {
                                chunk: bytes,
                                data_path: entry.data_path.clone().into(),
                                tx_path: entry.tx_path.clone().into(),
                                packing: packing::Packing::Unpacked,
                            };
                            let proof = measure(
                                Stage::ChunkProof,
                                cpu_work(move || {
                                    verify_chunk_proof(chunk, offset, &geometry, None)
                                }),
                            )
                            .await?;
                            ensure!(
                                proof.first_offset.checked_add(proof.data.start)
                                    == Some(entry.start)
                                    && proof.first_offset.checked_add(proof.data.end)
                                        == Some(entry.end)
                                    && proof.data.data_hash == entry.hash,
                                "cached chunk interval mismatch"
                            );
                            Ok::<_, anyhow::Error>(Some(proof))
                        }
                        .await;
                        if let Ok(Some(proof)) = candidate {
                            cache.touch(entry.hash);
                            return Ok(Some(ChunkFetch {
                                proof: Arc::new(proof),
                                source_host: entry.source_host,
                                cache_hit: true,
                            }));
                        }
                        self.publication_store
                            .as_ref()
                            .unwrap_or(store)
                            .forget_cached_chunk(&entry.hash, entry.start)
                            .await?;
                    }
                    Ok::<_, anyhow::Error>(None)
                })
                .await
                .unwrap_or_else(|elapsed| {
                    Err(anyhow::Error::from(elapsed).context("chunk cache lookup timed out"))
                });
            cache.record_lookup(shared::cache_requested(), &cached);
            match cached {
                Ok(Some(chunk)) => {
                    self.chunk_cache_stats.record(|stats| stats.disk_hits += 1);
                    return Ok(Some(chunk));
                }
                Err(error) => eprintln!("chunk cache lookup failed: {error:#}"),
                _ => {}
            }
        }
        let peer_timeout = self.chunk_peer_timeout();
        let budget = self.config.request_timeout.min(CHUNK_DEADLINE);
        let deadline = tokio::time::Instant::now() + budget;
        // The first packed response that misses its bounded unpacking wait leaves its hedge
        // slot and keeps waiting here until the chunk deadline, so packed-only chunks survive.
        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
        let parked_tx = Mutex::new(Some(parked_tx));
        let parked = &parked_tx;
        let request = |source: String| async move {
            let started = Instant::now();
            let attempt = diagnostics::ChunkAttempt::new(offset, &source);
            let (chunk, headers, body) = self
                .fetch_chunk(&source, offset)
                .await
                .inspect_err(|error| attempt.failed(error))?;
            attempt.downloaded(chunk.packing, chunk.chunk.len());
            let cancellation = (chunk.packing != packing::Packing::Unpacked)
                .then(tokio_util::sync::CancellationToken::new);
            let _cancelled = cancellation
                .as_ref()
                .map(|token| token.clone().drop_guard());
            let job = match cancellation {
                // The unpacking lane is shared. Waiting past the peer deadline would let
                // parked packed responses hold every hedge slot until the chunk budget ends.
                Some(token) => match tokio::time::timeout(
                    peer_timeout.saturating_sub(started.elapsed()),
                    packing::Job::acquire(token),
                )
                .await
                {
                    Ok(job) => Some(job.inspect_err(|error| attempt.failed(error))?),
                    Err(elapsed) => {
                        let error = anyhow::Error::from(elapsed)
                            .context("replica unpacking admission timed out");
                        let sender = parked.lock().unwrap().take();
                        match sender {
                            Some(sender) => {
                                let _ = sender.send((source, chunk, headers, body, attempt));
                            }
                            None => attempt.failed(&error),
                        }
                        return Err(error);
                    }
                },
                None => None,
            };
            attempt.verifying();
            let proof =
                cpu_work(move || verify_chunk_proof(chunk, offset, &geometry, job.as_ref()))
                    .await
                    .inspect_err(|error| attempt.failed(error))?;
            attempt.verified(proof.bytes.len());
            Ok::<_, anyhow::Error>((proof, headers, body, attempt))
        };
        let fetches = peers::hedged_requests(
            &self.peers,
            offset,
            &self.config.chunk_sources,
            &request,
            budget,
        );
        tokio::pin!(fetches);
        let fallback = async {
            let (source, chunk, headers, body, attempt) = parked_rx.await.ok()?;
            let result = async {
                let token = tokio_util::sync::CancellationToken::new();
                let _cancelled = token.clone().drop_guard();
                let job = tokio::time::timeout_at(deadline, packing::Job::acquire(token))
                    .await
                    .context("replica unpacking admission timed out")??;
                attempt.verifying();
                cpu_work(move || verify_chunk_proof(chunk, offset, &geometry, Some(&job))).await
            }
            .await;
            Some((
                source,
                match result {
                    Ok(proof) => {
                        attempt.verified(proof.bytes.len());
                        Ok((proof, headers, body, attempt))
                    }
                    Err(error) => {
                        attempt.failed(&error);
                        Err(error)
                    }
                },
            ))
        };
        tokio::pin!(fallback);
        let mut invalid = Vec::new();
        let (mut fetching, mut fallback_pending) = (true, true);
        while fetching || fallback_pending {
            let (source, result) = tokio::select! {
                item = fetches.next(), if fetching => match item {
                    Some(item) => item,
                    None => {
                        fetching = false;
                        // Once every request is done, nothing else can be parked.
                        fallback_pending &= parked_tx.lock().unwrap().is_none();
                        continue;
                    }
                },
                item = &mut fallback, if fallback_pending => {
                    fallback_pending = false;
                    match item {
                        Some(item) => item,
                        None => continue,
                    }
                }
            };
            match result {
                Ok((proof, headers, body, attempt)) => {
                    self.peers
                        .record_chunk_result(&source, Some((headers, body, proof.bytes.len())));
                    let fetched = ChunkFetch {
                        proof: Arc::new(proof),
                        source_host: Url::parse(&source)?
                            .host_str()
                            .context("chunk source has no host")?
                            .to_owned(),
                        cache_hit: false,
                    };
                    attempt.selected();
                    if shared::cache_requested() {
                        if let Err(error) = self.publish_chunk(&fetched, offset, geometry).await {
                            eprintln!("chunk cache admission failed: {error:#}");
                        }
                    }
                    return Ok(Some(fetched));
                }
                Err(error) => {
                    self.peers.record_chunk_result(&source, None);
                    if error
                        .downcast_ref::<reqwest::Error>()
                        .is_none_or(|error| error.status() != Some(reqwest::StatusCode::NOT_FOUND))
                    {
                        invalid.push(error.context(source));
                    }
                }
            }
        }
        if invalid.is_empty() {
            Ok(None)
        } else {
            Err(AttemptFailures {
                context: "all chunk candidates failed",
                errors: invalid,
            }
            .into())
        }
    }

    async fn publish_chunk(
        &self,
        fetched: &ChunkFetch,
        offset: u128,
        geometry: BlockGeometry,
    ) -> Result<()> {
        let (Some(cache), Some(store)) = (&self.disk_cache, self.cache_publisher()) else {
            return Ok(());
        };
        let permit = cache.admission().await?;
        let cache = cache.clone();
        let store = Arc::clone(store);
        let fetched = fetched.clone();
        self.chunk_cache_stats
            .publish(async move {
                let _permit = permit;
                let Some(_publication) = cache.publication_guard() else {
                    return Ok(false);
                };
                let Some((previous, block)) = store.block_for_offset(offset).await? else {
                    return Ok(false);
                };
                ensure!(
                    block.tx_root.as_slice() == geometry.tx_root
                        && block.weave_size == geometry.block_weave_size
                        && previous.weave_size == geometry.previous_weave_size,
                    "cache chunk anchor changed"
                );
                let proof = fetched.proof;
                let bytes = Content::from(proof.bytes.clone());
                if cache.store(&bytes, proof.data.data_hash).await?.is_none() {
                    return Ok(false);
                }
                store
                    .register_cache_blob(&proof.data.data_hash, proof.bytes.len())
                    .await?;
                store
                    .cache_chunk(&block, &proof, &fetched.source_host)
                    .await?;
                // The chunk API reports successful completion, not rows inserted.
                Ok(true)
            })
            .await
            .context("chunk cache publication task failed")?
    }

    pub(crate) async fn chunk_tx_id(
        &self,
        offset: u128,
        chunk: &VerifiedChunk,
    ) -> Result<Option<String>> {
        let Some(store) = &self.chunk_tx_store else {
            return Ok(None);
        };
        let Ok(slot) = Arc::clone(&self.chunk_tx_slot).try_acquire_owned() else {
            self.http_db_stats
                .chunk_tx_id_busy
                .fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        let data_root = decode_fixed::<32>(&chunk.data_root, "chunk data_root")?;
        let size = chunk.data_size;
        let store = Arc::clone(store);
        // Dropping the waiter does not cancel SQL. Keep the slot until it finishes.
        let lookup = tokio::spawn(async move {
            let _slot = slot;
            let Some((_, block)) = store.block_for_offset(offset).await? else {
                return Ok(None);
            };
            Ok(store
                .chunk_transaction_id(&block.hash, &data_root, size)
                .await?
                .map(|id| URL_SAFE_NO_PAD.encode(id)))
        });
        tokio::time::timeout(Duration::from_secs(1), lookup)
            .await
            .context("chunk tx id lookup timed out")??
    }

    async fn trusted_chunk_anchor(&self, offset: u128) -> Result<Option<(BlockGeometry, u64)>> {
        if offset == 0 {
            return Ok(None);
        }
        if let Some(store) = &self.block_store
            && let Some((previous, block)) = store.block_for_offset(offset).await?
        {
            ensure!(
                offset > previous.weave_size && offset <= block.weave_size,
                "stored block index returned inconsistent offset geometry"
            );
            return Ok(Some((
                BlockGeometry {
                    tx_root: block
                        .tx_root
                        .as_slice()
                        .try_into()
                        .context("invalid stored tx_root")?,
                    block_weave_size: block.weave_size,
                    previous_weave_size: previous.weave_size,
                },
                block.height,
            )));
        }
        let info: NodeInfo = self.get_json(&self.config.trusted_node_url, "info").await?;
        let Some(stable_height) = info.height.checked_sub(CONSENSUS_DEPTH) else {
            return Ok(None);
        };
        let tip = self
            .trusted_block_index(stable_height, stable_height)
            .await?
            .context("trusted stable chunk anchor is unavailable")?;
        let tip_weave_size = tip[0].weave_size;
        if offset > tip_weave_size {
            return Ok(None);
        }

        let mut low = 0;
        let mut high = stable_height;
        while low < high {
            let height = low + (high - low) / 2;
            let entry = self
                .trusted_block_index(height, height)
                .await?
                .context("trusted chunk search anchor is unavailable")?;
            let weave_size = entry[0].weave_size;
            if offset <= weave_size {
                high = height;
            } else {
                low = height + 1;
            }
        }

        let (start, block_index) = if low == 0 { (0, 0) } else { (low - 1, 1) };
        let entries = self
            .trusted_block_index(start, low)
            .await?
            .context("trusted chunk anchor is unavailable")?;
        let block = &entries[block_index];
        let block_weave_size = block.weave_size;
        let previous_weave_size = if low == 0 { 0 } else { entries[0].weave_size };
        ensure!(
            offset > previous_weave_size && offset <= block_weave_size,
            "trusted block index returned inconsistent offset geometry"
        );

        Ok(Some((
            BlockGeometry {
                tx_root: decode_fixed(&block.tx_root, "block tx_root")?,
                block_weave_size,
                previous_weave_size,
            },
            low,
        )))
    }

    async fn trusted_block_index(
        &self,
        start: u64,
        end: u64,
    ) -> Result<Option<Vec<TrustedBlockIndexEntry>>> {
        let expected = end
            .checked_sub(start)
            .and_then(|n| n.checked_add(1))
            .context("invalid block index range")?;
        ensure!(expected <= 256, "block index range exceeds 256 entries");
        let byte_limit = expected as usize * 99;
        let mut response = match self
            .client
            .get(endpoint(
                &self.config.trusted_node_url,
                &format!("block_index2/{start}/{end}"),
            ))
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return Ok(None),
        };
        if !response.status().is_success() {
            return Ok(None);
        }
        if let Some(length) = response.content_length() {
            ensure!(
                length <= byte_limit.min(MAX_BLOCK_INDEX_BYTES) as u64,
                "trusted block index response exceeds size limit"
            );
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("failed to read block index")?
        {
            ensure!(
                body.len().saturating_add(chunk.len()) <= byte_limit,
                "trusted block index response exceeds size limit"
            );
            body.extend_from_slice(&chunk);
        }
        let entries = decode_block_index(&body)?;
        let expected = expected as usize;
        ensure!(
            entries.len() == expected,
            "trusted block index returned incomplete geometry"
        );
        Ok(Some(entries))
    }

    async fn retrieve_bundled_with_hint(&self, id: &str, hint: BundleHint) -> Result<VerifiedData> {
        let expected_id = decode_fixed::<32>(id, "data item ID")?;
        let (parent_id, size) = match &hint {
            BundleHint::Indexed(indexed) => {
                (URL_SAFE_NO_PAD.encode(&indexed.root_id), indexed.data_size)
            }
            BundleHint::External {
                parent_id,
                data_size,
                ..
            } => (
                parent_id.clone(),
                parse_u128(data_size, "discovered data item size")?,
            ),
        };
        let hinted_size = checked_data_size(size, self.config.max_data_size)?;
        let source = match &hint {
            BundleHint::External { source, .. } => Some(source),
            BundleHint::Indexed(_) => None,
        };
        let mut pending = VecDeque::from([(parent_id, Vec::new(), false)]);
        let mut offset_hints = HashMap::new();
        let mut scheduled = 1;
        let mut failures = Vec::new();
        while let Some((parent_id, ancestors, root_only)) = pending.pop_front() {
            let attempt = async {
                let parent = decode_fixed::<32>(&parent_id, "bundle parent ID")?;
                ensure!(
                    parent != expected_id && !ancestors.iter().any(|(id, _)| *id == parent),
                    "cyclic bundle ancestry"
                );
                let parent_root =
                    if let Some((data, Some(tags))) = self.load_content_cache(&parent_id).await? {
                        IndexingRoot::Complete(Arc::new(VerifiedRoot {
                            data,
                            tags,
                            facts: None,
                        }))
                    } else {
                        match self.authenticate_root(&parent_id).await {
                            Ok(root) => IndexingRoot::Partial(Arc::new(root)),
                            Err(error) if error.is::<ContentNotFound>() => {
                                let Some(source) = source.filter(|_| !root_only) else {
                                    bail!("bundle parent transaction {parent_id} was not found");
                                };
                                let mut hints = self.discover_from(&parent_id, source).await?;
                                // An offsets response names only the outer L1. Never follow it
                                // through another item or trust byte ranges from the provider.
                                let root_only = hints.is_empty();
                                if root_only
                                    && ancestors.len() + 1 < MAX_BUNDLE_DEPTH
                                    && scheduled < MAX_DISCOVERY_PATHS
                                {
                                    if let std::collections::hash_map::Entry::Vacant(entry) =
                                        offset_hints.entry(parent)
                                    {
                                        entry.insert(self.offsets_root(&parent_id, source).await);
                                    }
                                    if let Some(candidate) = &offset_hints[&parent] {
                                        hints.push(BundleHint::External {
                                            parent_id: candidate.root_tx_id.clone(),
                                            data_size: candidate.data_size.to_string(),
                                            source: source.clone(),
                                        });
                                    }
                                }
                                ensure!(
                                    !hints.is_empty(),
                                    "bundle parent transaction {parent_id} was not found"
                                );
                                ensure!(
                                    ancestors.len() + 1 < MAX_BUNDLE_DEPTH,
                                    "nested bundle exceeds maximum depth {MAX_BUNDLE_DEPTH}"
                                );
                                diagnostics::bundle_parent_fallback(&parent_id);
                                for next in hints {
                                    let BundleHint::External {
                                        parent_id: next_parent,
                                        data_size,
                                        ..
                                    } = next
                                    else {
                                        unreachable!("external discovery returned an indexed path");
                                    };
                                    ensure!(
                                        scheduled < MAX_DISCOVERY_PATHS,
                                        "bundle discovery path limit exceeded"
                                    );
                                    let mut path = ancestors.clone();
                                    path.push((
                                        parent,
                                        parse_u128(&data_size, "discovered ancestor size")?,
                                    ));
                                    pending.push_back((next_parent, path, root_only));
                                    scheduled += 1;
                                }
                                return Ok(None);
                            }
                            Err(error) => return Err(error),
                        }
                    };
                let (parent_bytes, block_height, block_hash, cache_hit, tags, stable_anchor) =
                    match &parent_root {
                        IndexingRoot::Complete(root) => (
                            &root.data.bytes,
                            root.data.block_height,
                            root.data.block_hash,
                            root.data.cache_hit,
                            &root.tags,
                            root.data.stable_anchor,
                        ),
                        IndexingRoot::Partial(root) => (
                            &root.bytes,
                            root.block_height,
                            Some(root.block_hash),
                            false,
                            &root.tags,
                            root.stable_anchor,
                        ),
                    };
                let format = require_bundle_tags(tags)?;
                let item = match &hint {
                    BundleHint::Indexed(indexed) => {
                        verify_indexed_bundle(
                            parent_bytes.clone(),
                            format,
                            &expected_id,
                            indexed,
                            Some(self),
                        )
                        .await?
                    }
                    BundleHint::External { .. } => {
                        let mut bytes = parent_bytes.clone();
                        let mut format = format;
                        let mut item_parent = parent;
                        for (ancestor_id, size) in ancestors.iter().rev() {
                            let (ancestor, _) = diagnostics::in_bundle(
                                &item_parent,
                                verify_bundle_item(bytes, format, ancestor_id, None, None),
                            )
                            .await?;
                            if ancestor.data.len() as u128 != *size {
                                return Err(diagnostics::size_mismatch(
                                    "discovered ancestor size does not match verified payload",
                                    ancestor_id,
                                    *size,
                                    ancestor.data.len() as u128,
                                )
                                .into());
                            }
                            format = ancestor
                                .bundle_format()
                                .context("discovered ancestor is not a supported bundle")?;
                            bytes = ancestor.data;
                            item_parent = *ancestor_id;
                        }
                        diagnostics::in_bundle(
                            &item_parent,
                            verify_bundle_item(bytes, format, &expected_id, None, Some(self)),
                        )
                        .await?
                        .0
                    }
                };
                if item.data.len() != hinted_size {
                    return Err(diagnostics::size_mismatch(
                        "discovered data item size does not match verified payload",
                        &expected_id,
                        hinted_size as u128,
                        item.data.len() as u128,
                    )
                    .into());
                }

                let content_encoding =
                    response_content_encoding(item.text_tag(b"Content-Encoding"))?;
                let bytes = item.data;
                let body_hash = item.body_hash;
                let mut data = VerifiedData {
                    content_length: bytes.len(),
                    bytes,
                    cache_hit,
                    id: id.to_owned(),
                    block_height,
                    block_hash,
                    stable_anchor,
                    content_type: item_content_type(&item.tags)?,
                    content_encoding,
                    etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(body_hash)),
                    sha256: hex(&body_hash),
                    indexing_root: Some(parent_root),
                };
                if let Err(error) = self.save_content_cache(&mut data, None).await {
                    eprintln!("content cache admission failed: {error:#}");
                }
                ensure!(
                    self.current_anchor(&mut data).await?,
                    "bundle block changed during retrieval"
                );
                Ok(Some(data))
            }
            .await;
            match attempt {
                Ok(Some(data)) => return Ok(data),
                Ok(None) => {}
                Err(error) => failures.push(error),
            }
        }
        Err(AttemptFailures {
            context: "all discovered bundle paths failed",
            errors: failures,
        }
        .into())
    }

    async fn retrieve_discovered(&self, id: &str) -> Result<Option<VerifiedData>> {
        if let Some(store) = &self.block_store {
            let item_id = decode_fixed::<32>(id, "data ID")?;
            if let Some(indexed) =
                diagnostics::check("indexed_bundle_lookup", id, store.bundle_location(&item_id))
                    .await?
            {
                for location in &indexed.locations {
                    diagnostics::indexed_location(&location.id, &location.parent_id);
                }
                return self
                    .retrieve_bundled_with_hint(id, BundleHint::Indexed(indexed))
                    .await
                    .map(Some);
            }
            // Indexed L1 transactions have no parent bundle to discover.
            if diagnostics::check(
                "indexed_transaction_lookup",
                id,
                Box::pin(store.transaction_placement(&item_id)),
            )
            .await?
            .is_some()
            {
                self.discovery_stats
                    .l1_skips
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        }
        let mut seen = HashSet::new();
        let mut discoveries = FuturesUnordered::new();
        for source in &self.config.graphql_sources {
            discoveries.push(self.discover_from(id, source));
        }
        let mut candidates = FuturesUnordered::new();
        let mut failures = Vec::new();
        while !discoveries.is_empty() || !candidates.is_empty() {
            tokio::select! {
                Some(result) = discoveries.next(), if !discoveries.is_empty() => {
                    match result {
                        Ok(hints) => {
                            for hint in hints {
                                if let BundleHint::External { parent_id, data_size, source } = &hint
                                    && !seen.insert((parent_id.clone(), data_size.clone(), source.clone()))
                                {
                                    continue;
                                }
                                candidates.push(self.retrieve_bundled_with_hint(id, hint));
                            }
                        }
                        Err(error) => failures.push(error),
                    }
                }
                Some(result) = candidates.next(), if !candidates.is_empty() => {
                    match result {
                        Ok(data) => return Ok(Some(data)),
                        Err(error) => failures.push(error),
                    }
                }
            }
        }
        if !failures.is_empty() {
            return Err(AttemptFailures {
                context: "bundle discovery failed",
                errors: failures,
            }
            .into());
        }
        Ok(None)
    }

    fn check_discovery_source(&self, source: &str) -> Result<()> {
        if self
            .parked_sources
            .lock()
            .unwrap()
            .get(source)
            .is_some_and(|expiry| *expiry > Instant::now())
        {
            self.discovery_stats
                .parked_skips
                .fetch_add(1, Ordering::Relaxed);
            return Err(SourceRateLimited.into());
        }
        Ok(())
    }

    fn check_discovery_rate_limit(&self, source: &str, response: &reqwest::Response) -> Result<()> {
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let park = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()?.trim().parse().ok())
                .map_or(Duration::from_secs(60), Duration::from_secs)
                .clamp(Duration::from_secs(1), MAX_DISCOVERY_PARK);
            eprintln!(
                "parked discovery source for {}s after HTTP 429",
                park.as_secs()
            );
            let until = Instant::now() + park;
            self.parked_sources
                .lock()
                .unwrap()
                .entry(source.to_owned())
                .and_modify(|expiry| *expiry = (*expiry).max(until))
                .or_insert(until);
            return Err(SourceRateLimited.into());
        }
        Ok(())
    }

    async fn offsets_root(&self, id: &str, source: &str) -> Option<OffsetsRoot> {
        const LIMIT: usize = 4096;
        self.check_discovery_source(source).ok()?;
        // Use only the configured origin, not GraphQL credentials, query or path.
        let origin = Url::parse(source).ok()?.origin().ascii_serialization();
        let response = self
            .offsets_client
            .get(format!("{origin}/ar-io/offsets/{id}"))
            .send()
            .await
            .ok()?;
        self.check_discovery_rate_limit(source, &response).ok()?;
        if !response.status().is_success() {
            return None;
        }
        let hint: OffsetsRoot =
            read_json_response_with_limit(response, LIMIT, &AtomicUsize::new(LIMIT), None)
                .await
                .ok()?;
        decode_fixed::<32>(&hint.root_tx_id, "offsets root ID").ok()?;
        (hint.root_tx_id != id && hint.data_size > 0).then_some(hint)
    }

    async fn discover_from(&self, id: &str, source: &str) -> Result<Vec<BundleHint>> {
        diagnostics::check("bundle_discovery", id, async {
        self.check_discovery_source(source)?;
        self.discovery_stats.graphql_sent.fetch_add(1, Ordering::Relaxed);
        let response = self
            .client
            .post(source)
            .json(&serde_json::json!({
                "query": "query($ids: [ID!]!, $limit: Int!) { transactions(ids: $ids, first: $limit) { edges { node { id bundledIn { id } data { size } } } } }",
                "variables": { "ids": [id], "limit": MAX_DISCOVERY_LOCATIONS }
            }))
            .send()
            .await
            .context("HTTP request failed")
            .context("failed to discover data location")?;
        self.check_discovery_rate_limit(source, &response)?;
        let response: GraphQlResponse = read_json_response(
            response
                .error_for_status()
                .context("HTTP source rejected request")
                .context("failed to discover data location")?,
        )
        .await
        .context("failed to discover data location")?;
        let edges = response.data.transactions.edges;
        ensure!(edges.len() <= MAX_DISCOVERY_LOCATIONS, "discovery response exceeds location limit");
        let mut hints = Vec::with_capacity(edges.len());
        let mut seen = HashSet::new();
        for edge in edges {
            let node = edge.node;
            if node.id != id {
                return Err(diagnostics::wrong_item(id, &node.id).into());
            }
            decode_fixed::<32>(&node.id, "discovered data item ID")?;
            // arweave.net reports L1 transactions with an empty parent ID instead of null.
            let Some(parent) = node.bundled_in.filter(|parent| !parent.id.is_empty()) else {
                continue;
            };
            let parent_id = parent.id;
            decode_fixed::<32>(&parent_id, "discovered parent ID")
                .context("discovery returned an invalid parent bundle ID")?;
            ensure!(parent_id != id, "data item cannot be its own parent");
            let size = parse_u128(&node.data.size, "discovered data item size")?;
            if !seen.insert((parent_id.clone(), size)) {
                continue;
            }
            diagnostics::location(id, &parent_id, source);
            hints.push(BundleHint::External {
                parent_id,
                data_size: size.to_string(),
                source: source.to_owned(),
            });
        }
        Ok(hints)
        }).await
    }

    pub async fn refresh_peers(&self) -> Result<()> {
        self.peers.refresh_arweave().await
    }

    async fn retrieve_direct_with_tags(&self, id: &str) -> Result<Arc<VerifiedRoot>> {
        let worker = self.clone();
        let key = id.to_owned();
        let data = Box::pin(
            self.retrieve_cached(&self.direct_cache, id, false, async move {
                let id = key.as_str();
                let root = if let Some((data, Some(tags))) = worker.load_content_cache(id).await? {
                    VerifiedRoot {
                        data,
                        tags,
                        facts: None,
                    }
                } else {
                    let started = Instant::now();
                    let (mut data, tags, facts) = worker.fetch_direct_with_tags(id).await?;
                    if facts.is_some() {
                        eprintln!(
                            "verified bundle root {id}: retrieval_ms={}",
                            started.elapsed().as_millis()
                        );
                    }
                    if let Err(error) = worker
                        .save_content_cache(&mut data, Some(tags.clone()))
                        .await
                    {
                        eprintln!("content cache admission failed: {error:#}");
                    }
                    VerifiedRoot { data, tags, facts }
                };
                Ok(Arc::new(root).verified())
            }),
        )
        .await?;
        let Some(IndexingRoot::Complete(root)) = data.indexing_root else {
            bail!("direct retrieval lacks complete root metadata");
        };
        ensure!(
            root.data.bytes.len() <= self.config.max_data_size,
            "shared root exceeds size limit"
        );
        if let Some(indexer) = &self.bundle_indexer {
            indexer.submit(&root);
        }
        Ok(root)
    }

    async fn fetch_reference(&self, id: &str) -> Result<VerifiedData> {
        let root = self.authenticate_root(id).await?;
        checked_data_size(root.bytes.len() as u128, self.config.max_data_size)?;
        let content_type = content_type(&root.tags)?;
        if root.bytes.is_stream() && !crate::server::is_manifest_content_type(&content_type) {
            return Ok(VerifiedData {
                content_length: root.bytes.len(),
                bytes: root.bytes,
                cache_hit: false,
                id: root.id,
                block_height: root.block_height,
                block_hash: Some(root.block_hash),
                stable_anchor: root.stable_anchor,
                content_type,
                content_encoding: root.content_encoding,
                etag: String::new(),
                sha256: String::new(),
                indexing_root: None,
            });
        }
        let (bytes, body_hash) = diagnostics::check(
            "content_proofs_and_hash",
            id,
            root.bytes.materialize(
                self.config.max_memory_data_size,
                Arc::clone(&self.spool_budget),
            ),
        )
        .await?;
        Ok(VerifiedData {
            content_length: bytes.len(),
            bytes,
            cache_hit: false,
            id: root.id,
            block_height: root.block_height,
            block_hash: Some(root.block_hash),
            stable_anchor: root.stable_anchor,
            content_type,
            content_encoding: root.content_encoding,
            etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(body_hash)),
            sha256: hex(&body_hash),
            indexing_root: None,
        })
    }

    async fn fetch_direct_with_tags(
        &self,
        id: &str,
    ) -> Result<(VerifiedData, Vec<Tag>, Option<indexer::RootFacts>)> {
        let root = self.authenticate_root(id).await?;
        checked_data_size(root.bytes.len() as u128, self.config.max_data_size)?;
        let (bytes, body_hash) = diagnostics::check(
            "content_proofs_and_hash",
            id,
            root.bytes.materialize(
                self.config.max_memory_data_size,
                Arc::clone(&self.spool_budget),
            ),
        )
        .await?;
        Ok((
            VerifiedData {
                content_length: bytes.len(),
                bytes,
                cache_hit: false,
                id: root.id,
                block_height: root.block_height,
                block_hash: Some(root.block_hash),
                stable_anchor: root.stable_anchor,
                content_type: content_type(&root.tags)?,
                content_encoding: root.content_encoding,
                etag: format!("\"{}\"", URL_SAFE_NO_PAD.encode(body_hash)),
                sha256: hex(&body_hash),
                indexing_root: None,
            },
            root.tags,
            root.facts,
        ))
    }

    async fn authenticate_root(&self, id: &str) -> Result<AuthenticatedRoot> {
        // Boxed: this state machine is large enough to overflow the Windows main thread stack.
        Box::pin(diagnostics::check(
            "transaction_authentication",
            id,
            async {
                let item_id = decode_fixed::<32>(id, "transaction ID")?;
                let placement = match &self.block_store {
                    Some(store) => {
                        diagnostics::check(
                            "indexed_transaction_lookup",
                            id,
                            Box::pin(store.transaction_placement(&item_id)),
                        )
                        .await?
                    }
                    None => None,
                };

                let status = if let Some((block_height, block_hash)) = &placement {
                    TxStatus {
                        block_height: *block_height,
                        block_indep_hash: URL_SAFE_NO_PAD.encode(block_hash),
                    }
                } else {
                    diagnostics::check("transaction_status", id, async {
                        let status_url =
                            endpoint(&self.config.archive_url, &format!("tx/{id}/status"));
                        let response = self
                            .client
                            .get(&status_url)
                            .send()
                            .await
                            .context("failed to fetch transaction status")?;
                        if response.status() == reqwest::StatusCode::NOT_FOUND
                            && response.url().as_str() == status_url
                        {
                            return Err(ContentNotFound.into());
                        }
                        read_json_response(
                            response
                                .error_for_status()
                                .context("transaction status source rejected request")?,
                        )
                        .await
                    })
                    .await?
                };
                decode_fixed::<48>(&status.block_indep_hash, "status block hash")?;

                let indexed = diagnostics::check("indexed_block_anchor", id, async {
                    Ok(match &self.block_store {
                        Some(store)
                            if store
                                .stable_canonical_hash(status.block_height)
                                .await?
                                .is_some() =>
                        {
                            store.block_pair(status.block_height).await?
                        }
                        _ => None,
                    })
                })
                .await?;
                let stable_anchor;
                let entries: Vec<BlockIndexEntry> = if let Some((previous, block)) = indexed {
                    stable_anchor = true;
                    [block, previous]
                        .into_iter()
                        .map(|entry| BlockIndexEntry {
                            hash: URL_SAFE_NO_PAD.encode(&entry.hash),
                            tx_root: URL_SAFE_NO_PAD.encode(&entry.tx_root),
                            weave_size: entry.weave_size.to_string(),
                        })
                        .collect()
                } else {
                    let info: NodeInfo = self
                        .get_json(&self.config.trusted_node_url, "info")
                        .await
                        .context("failed to fetch trusted node height")?;
                    ensure!(
                        info.height >= status.block_height,
                        "transaction block is above the trusted node tip"
                    );
                    stable_anchor = info.height - status.block_height >= CONSENSUS_DEPTH;
                    let index_path = format!(
                        "block_index/{}/{}",
                        status.block_height.saturating_sub(1),
                        status.block_height
                    );
                    self.request_json(
                        self.client
                            .get(endpoint(&self.config.trusted_node_url, &index_path))
                            .header("x-block-format", "1"),
                    )
                    .await
                    .context("failed to fetch trusted block index")?
                };
                ensure!(
                    entries.len() == if status.block_height == 0 { 1 } else { 2 },
                    "trusted block index returned incomplete geometry"
                );
                let block = &entries[0];
                let previous_block = entries.get(1);
                ensure!(
                    block.hash == status.block_indep_hash,
                    "archival status does not match the trusted block index"
                );
                let remaining = AtomicUsize::new(usize::MAX);
                let (mut header, (transaction, mut verified)) = tokio::try_join!(
                    diagnostics::check(
                        "block_authentication",
                        id,
                        self.authenticate_block(block, status.block_height, Some(id)),
                    ),
                    diagnostics::check(
                        "transaction_signature",
                        id,
                        self.fetch_transaction(id, status.block_height, &remaining),
                    ),
                )?;
                let root_metadata = (self.bundle_indexer.is_some()
                    && require_bundle_tags(&transaction.tags).is_ok())
                .then(|| verified.metadata.clone());
                let data_size = verified.metadata.data_size;
                let content_encoding =
                    response_content_encoding(verified.metadata.content_encoding.take())?;
                if transaction.format == 1 && transaction.denomination == 0 {
                    let previous_size = previous_block
                        .map(|previous| {
                            parse_u128(&previous.weave_size, "previous block weave size")
                        })
                        .transpose()?
                        .unwrap_or(0);
                    ensure!(
                        parse_u128(&block.weave_size, "block weave size")?
                            .checked_sub(previous_size)
                            == Some(parse_u128(&header.block_size, "block size")?),
                        "block size does not match trusted weave geometry"
                    );
                    if let Some(previous) = previous_block {
                        ensure!(
                            header.previous_block == previous.hash,
                            "block predecessor does not match trusted index"
                        );
                    }
                    // Legacy signatures bind concatenated fields, not the data boundary.
                    // Authenticate the ID-to-payload association before returning inline bytes.
                    (header, _) = self
                        .verify_block_transactions(
                            header,
                            vec![verified.metadata],
                            usize::MAX - remaining.load(Ordering::Relaxed),
                            None,
                        )
                        .await?;
                }
                let facts = root_metadata
                    .map(|object| {
                        Ok::<_, anyhow::Error>(indexer::RootFacts {
                            block_hash: decode_fixed::<48>(&block.hash, "bundle block hash")?,
                            timestamp: header.timestamp,
                            transaction_ids: header
                                .txs
                                .iter()
                                .map(|id| {
                                    decode_fixed::<32>(id, "block transaction ID")
                                        .map(|id| id.to_vec())
                                })
                                .collect::<Result<_>>()?,
                            object,
                        })
                    })
                    .transpose()?;
                if let Some(bytes) = verified.inline_data {
                    return Ok(AuthenticatedRoot {
                        id: id.to_owned(),
                        bytes: bytes.into(),
                        block_height: status.block_height,
                        block_hash: decode_fixed::<48>(&block.hash, "verified block hash")?,
                        stable_anchor,
                        tags: transaction.tags,
                        content_encoding,
                        facts,
                    });
                }

                let block_weave_size = parse_u128(&block.weave_size, "block weave size")?;
                let previous_weave_size = previous_block
                    .map(|previous| parse_u128(&previous.weave_size, "previous block weave size"))
                    .transpose()?
                    .unwrap_or(0);
                ensure!(
                    block_weave_size > previous_weave_size,
                    "invalid block weave geometry"
                );
                let indexed_end = match (&self.block_store, &placement) {
                    (Some(store), Some((block_height, block_hash))) => {
                        diagnostics::check("indexed_transaction_offset", id, async {
                            // Fall back to the archive when the block is only partly indexed.
                            let Some(sizes) = Box::pin(store.block_transaction_sizes(block_hash))
                                .await?
                                .filter(|sizes| sizes.len() == header.txs.len())
                            else {
                                return Ok(None);
                            };
                            transactions::transaction_end_offset(*block_height, sizes, &item_id)
                        })
                        .await?
                    }
                    _ => None,
                };
                let end_offset = if let Some((indexed_size, relative_end)) = indexed_end {
                    ensure!(
                        indexed_size == data_size,
                        "transaction size and indexed size differ"
                    );
                    previous_weave_size
                        .checked_add(relative_end)
                        .context("transaction offset overflow")?
                } else {
                    let offset: TxOffset = self
                        .get_json(&self.config.archive_url, &format!("tx/{id}/offset"))
                        .await
                        .context("failed to fetch transaction offset")?;
                    ensure!(
                        parse_u128(&offset.size, "offset data size")? == data_size,
                        "transaction size and offset size differ"
                    );
                    parse_u128(&offset.offset, "transaction end offset")?
                };
                let first_offset = end_offset
                    .checked_sub(data_size - 1)
                    .context("transaction offset underflow")?;
                ensure!(
                    first_offset > previous_weave_size,
                    "transaction starts before its block"
                );
                ensure!(
                    end_offset <= block_weave_size,
                    "transaction ends after its block"
                );

                let geometry = Geometry {
                    tx_root: decode_fixed(&block.tx_root, "block tx_root")?,
                    data_root: decode_fixed(&transaction.data_root, "transaction data root")?,
                    block_weave_size,
                    previous_weave_size,
                    first_offset,
                    end_offset,
                    data_size,
                };

                let expected_len =
                    usize::try_from(data_size).context("parent size exceeds addressable range")?;
                Ok(AuthenticatedRoot {
                    id: id.to_owned(),
                    bytes: Content::streamed(
                        streaming::ChunkSource::new(self, geometry),
                        expected_len,
                    ),
                    block_height: status.block_height,
                    block_hash: decode_fixed::<48>(&block.hash, "verified block hash")?,
                    stable_anchor,
                    tags: transaction.tags,
                    content_encoding,
                    facts,
                })
            },
        ))
        .await
    }

    async fn verified_block(&self, block: &database::IndexBlock) -> Result<BlockHeader> {
        let entry = BlockIndexEntry {
            hash: URL_SAFE_NO_PAD.encode(&block.hash),
            tx_root: URL_SAFE_NO_PAD.encode(&block.tx_root),
            weave_size: block.weave_size.to_string(),
        };
        let header = self.authenticate_block(&entry, block.height, None).await?;
        if let Some(previous) = &block.previous_hash {
            ensure!(
                decode_b64(&header.previous_block, "previous block")? == *previous,
                "block predecessor does not match trusted index"
            );
        }
        Ok(header)
    }

    async fn fetch_transaction(
        &self,
        id: &str,
        height: u64,
        remaining_bytes: &AtomicUsize,
    ) -> Result<(Transaction, transactions::VerifiedTransaction)> {
        decode_fixed::<32>(id, "transaction ID")?;
        let limit = self
            .config
            .max_data_size
            .min(self.config.max_memory_data_size)
            .checked_mul(4)
            .and_then(|size| size.checked_div(3))
            .and_then(|size| size.checked_add(MAX_JSON_BYTES))
            .context("transaction response limit overflow")?;
        let mut failures = Vec::new();
        for (source, trusted) in [
            (&self.config.trusted_node_url, true),
            (&self.config.archive_url, false),
        ] {
            if !trusted && source == &self.config.trusted_node_url {
                continue;
            }
            let origin = profiling::start_origin(source);
            let result = async {
                let transaction = profiling::measure(profiling::Stage::TransactionFetch, async {
                    let response =
                        profiling::measure(profiling::Stage::TransactionHeaders, async {
                            Ok(self
                                .client
                                .get(endpoint(source, &format!("tx/{id}")))
                                .send()
                                .await?
                                .error_for_status()?)
                        })
                        .await?;
                    if trusted {
                        ensure!(
                            response.url().origin() == Url::parse(source)?.origin(),
                            "trusted transaction source redirected outside its origin"
                        );
                    }
                    let body = profiling::start(profiling::Stage::TransactionBody);
                    let value = read_json_response_with_limit(
                        response,
                        limit,
                        remaining_bytes,
                        body.as_ref(),
                    )
                    .await;
                    if let Some(body) = body {
                        body.finish(value.is_ok(), 0);
                    }
                    let value = value?;
                    transactions::decode_transaction(value)
                })
                .await?;
                ensure!(
                    trusted || !transaction.owner.is_empty(),
                    "ECDSA transactions require trusted node metadata"
                );
                let expected_id = id.to_owned();
                let (mut transaction, verified) = cpu_work(move || {
                    let verified = verify_transaction(&transaction, &expected_id, height)?;
                    Ok((transaction, verified))
                })
                .await?;
                ensure!(
                    verified
                        .inline_data
                        .as_ref()
                        .is_none_or(|data| data.len() <= self.config.max_data_size),
                    "transaction exceeds configured size limit"
                );
                transaction.data = String::new();
                Ok::<_, anyhow::Error>((transaction, verified))
            }
            .await;
            if let Some(origin) = origin {
                origin.finish(result.is_ok(), 0);
            }
            match result {
                Ok(verified) => return Ok(verified),
                Err(error) => failures.push(error.context(source.to_owned())),
            }
        }
        Err(AttemptFailures {
            context: "transaction metadata unavailable",
            errors: failures,
        }
        .into())
    }

    async fn verify_block_transactions(
        &self,
        block: BlockHeader,
        mut objects: Vec<database::ObjectMetadata>,
        fetched_bytes: usize,
        admission: Option<(&tokio::sync::Semaphore, &AtomicUsize)>,
    ) -> Result<(BlockHeader, Vec<database::ObjectMetadata>)> {
        ensure!(
            block.txs.len() <= MAX_BLOCK_TRANSACTIONS,
            "block transaction count exceeds verification limit"
        );
        let remaining = AtomicUsize::new(
            MAX_BLOCK_TRANSACTION_BYTES
                .checked_sub(fetched_bytes)
                .context("block transactions exceed aggregate response limit")?,
        );
        let remaining = admission.map_or(&remaining, |(_, remaining)| remaining);
        let known: HashSet<_> = objects
            .iter()
            .map(|object| URL_SAFE_NO_PAD.encode(&object.id))
            .collect();
        ensure!(
            known.len() == objects.len() && known.iter().all(|id| block.txs.contains(id)),
            "transaction ID is absent from authenticated block or duplicated"
        );
        objects.reserve(block.txs.len().saturating_sub(objects.len()));
        {
            let mut pending = block.txs.iter();
            let mut fetches = FuturesUnordered::new();
            loop {
                while fetches.len() < 32 {
                    let Some(id) = pending.next() else { break };
                    if !known.contains(id) {
                        fetches.push(async move {
                            let _permit = match admission {
                                Some((slots, _)) => Some(
                                    profiling::measure(
                                        profiling::Stage::TransactionAdmission,
                                        async {
                                            slots
                                                .acquire()
                                                .await
                                                .context("metadata fetch admission closed")
                                        },
                                    )
                                    .await?,
                                ),
                                None => None,
                            };
                            self.fetch_transaction(id, block.height, remaining).await
                        });
                    }
                }
                let Some(result) = fetches.next().await else {
                    break;
                };
                let (_, verified) = result?;
                objects.push(verified.metadata);
            }
        }
        cpu_work(move || {
            transactions::verify_block_data_root(&block, &mut objects)?;
            Ok((block, objects))
        })
        .await
    }

    async fn authenticate_block(
        &self,
        entry: &BlockIndexEntry,
        height: u64,
        transaction_id: Option<&str>,
    ) -> Result<BlockHeader> {
        let path = format!("block/hash/{}", entry.hash);
        let mut failures = Vec::new();

        match self
            .fetch_and_authenticate_block(
                self.client
                    .get(endpoint(&self.config.trusted_node_url, &path)),
                entry,
                height,
                transaction_id,
            )
            .await
        {
            Ok(block) => return Ok(block),
            Err(error) => failures.push(error.context(self.config.trusted_node_url.clone())),
        }

        let mut attempted = HashSet::new();
        let discovered = self.peers.candidates(
            None,
            self.config.max_peer_attempts,
            &self.config.chunk_sources,
        );
        for source in std::iter::once(&self.config.archive_url)
            .chain(self.config.chunk_sources.iter())
            .chain(discovered.iter())
        {
            if source == &self.config.trusted_node_url || attempted.contains(source.as_str()) {
                continue;
            }
            if attempted.len() >= self.config.max_peer_attempts {
                break;
            }
            if attempted.len()
                >= self.config.max_peer_attempts - usize::from(!discovered.is_empty())
                && !discovered.iter().any(|peer| peer == source)
            {
                continue;
            }
            attempted.insert(source.as_str());

            match self
                .fetch_and_authenticate_block(
                    self.source_request(source, &path, &discovered),
                    entry,
                    height,
                    transaction_id,
                )
                .await
            {
                Ok(block) => {
                    self.peers.record_result(source, true);
                    return Ok(block);
                }
                Err(error) => {
                    self.peers.record_result(source, false);
                    failures.push(error.context(source.clone()));
                }
            }
        }

        Err(AttemptFailures {
            context: "all bounded block header attempts failed",
            errors: failures,
        }
        .into())
    }

    async fn fetch_and_authenticate_block(
        &self,
        request: RequestBuilder,
        entry: &BlockIndexEntry,
        height: u64,
        transaction_id: Option<&str>,
    ) -> Result<BlockHeader> {
        let value = diagnostics::check(
            "block_header_fetch",
            &entry.hash,
            self.request_json(request),
        )
        .await?;
        let mut block = historical::decode_header(value)?;
        ensure!(
            block.height == height && block.indep_hash == entry.hash,
            "block header identifier mismatch"
        );
        if height < 422_250 {
            block = historical::verify_legacy_header(block, entry.clone(), &self.client).await?;
            if let Some(transaction_id) = transaction_id {
                ensure!(
                    block.txs.iter().any(|id| id == transaction_id),
                    "transaction ID is absent from authenticated block"
                );
            }
        } else {
            let entry = entry.clone();
            let transaction_id = transaction_id.map(str::to_owned);
            block = cpu_work(move || {
                verify_block_header(&block, &entry, height, transaction_id.as_deref())?;
                Ok(block)
            })
            .await?;
        }
        Ok(block)
    }

    fn source_request(&self, source: &str, path: &str, discovered: &[String]) -> RequestBuilder {
        let url = endpoint(source, path);
        if discovered.iter().any(|peer| peer == source) {
            self.peers.get(url)
        } else {
            self.client.get(url)
        }
    }

    fn chunk_peer_timeout(&self) -> Duration {
        (self.config.request_timeout / 4).min(CHUNK_PEER_DEADLINE)
    }

    async fn fetch_chunk(&self, source: &str, offset: u128) -> Result<(Chunk, Duration, Duration)> {
        let started = Instant::now();
        let (response, binary) = profiling::measure(
            profiling::Stage::ChunkHeaders,
            chunk_request(
                &self.client,
                &self.peers,
                &self.config.chunk_sources,
                source,
                offset,
                self.chunk_peer_timeout(),
            ),
        )
        .await?;
        let headers = started.elapsed();
        let started = Instant::now();
        let chunk = read_chunk_response(response, binary).await?;
        Ok((chunk, headers, started.elapsed()))
    }

    async fn get_json<T: DeserializeOwned>(&self, base: &str, path: &str) -> Result<T> {
        self.request_json(self.client.get(endpoint(base, path)))
            .await
    }

    async fn request_json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let response = request
            .send()
            .await
            .context("HTTP request failed")?
            .error_for_status()
            .context("HTTP source rejected request")?;
        read_json_response(response).await
    }

    async fn request_optional_json<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
    ) -> Result<Option<T>> {
        let response = match request.send().await {
            Ok(response) => response,
            Err(_) => return Ok(None),
        };
        if !response.status().is_success() {
            return Ok(None);
        }
        Ok(Some(read_json_response(response).await?))
    }
}

async fn read_json_response<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let remaining = AtomicUsize::new(MAX_JSON_BYTES);
    read_json_response_with_limit(response, MAX_JSON_BYTES, &remaining, None).await
}

async fn chunk_request(
    client: &Client,
    peers: &peers::PeerState,
    configured: &[String],
    source: &str,
    offset: u128,
    timeout: Duration,
) -> Result<(reqwest::Response, bool)> {
    let configured = configured
        .iter()
        .any(|url| url.trim_end_matches('/') == source.trim_end_matches('/'));
    let request = |binary, packing| {
        let path = format!("{}/{offset}", if binary { "chunk2" } else { "chunk" });
        let request = if configured {
            client.get(endpoint(source, &path))
        } else {
            peers.get(endpoint(source, &path))
        };
        request
            .header("x-packing", packing)
            .header("accept-encoding", if binary { "identity" } else { "gzip" })
    };
    let started = Instant::now();
    let mut binary = !configured;
    let mut response = request(binary, "unpacked").timeout(timeout).send().await?;
    if binary && response.status() == reqwest::StatusCode::NOT_FOUND {
        drop(response);
        let remaining = timeout.saturating_sub(started.elapsed());
        ensure!(!remaining.is_zero(), "chunk peer deadline exceeded");
        binary = false;
        response = request(binary, "unpacked")
            .timeout(remaining)
            .send()
            .await?;
    }
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        drop(response);
        let remaining = timeout.saturating_sub(started.elapsed());
        ensure!(!remaining.is_zero(), "chunk peer deadline exceeded");
        binary = false;
        response = request(binary, "any").timeout(remaining).send().await?;
    }
    Ok((response.error_for_status()?, binary))
}

const MAX_BINARY_CHUNK_BYTES: usize =
    MAX_CHUNK_SIZE as usize + 2 * MAX_PROOF_BYTES + 3 * 3 + 1 + packing::MAX_PACKING_LEN;

async fn read_chunk_response(response: reqwest::Response, binary: bool) -> Result<Chunk> {
    let timer = profiling::start(profiling::Stage::ChunkBody);
    let result = async {
        let mut encodings = response.headers().get_all("content-encoding").iter();
        let gzip = match encodings.next() {
            None => false,
            Some(value) if value.as_bytes().eq_ignore_ascii_case(b"identity") => false,
            Some(value) if value.as_bytes().eq_ignore_ascii_case(b"gzip") => true,
            _ => bail!("unsupported chunk content encoding"),
        };
        ensure!(
            encodings.next().is_none(),
            "multiple chunk content encodings"
        );
        let limit = if binary {
            MAX_BINARY_CHUNK_BYTES
        } else {
            MAX_JSON_BYTES
        };
        let remaining = AtomicUsize::new(limit);
        let body =
            read_response_body_with_limit(response, limit, &remaining, timer.as_ref()).await?;
        cpu_work(move || {
            let body = if gzip {
                use std::io::Read;
                let decoder = flate2::bufread::MultiGzDecoder::new(body.as_slice());
                let mut decoded = Vec::new();
                decoder
                    .take(limit as u64 + 1)
                    .read_to_end(&mut decoded)
                    .context("invalid gzip chunk response")?;
                ensure!(
                    decoded.len() <= limit,
                    "decoded chunk response exceeds size limit"
                );
                decoded
            } else {
                body
            };
            if binary {
                decode_binary_chunk(body.into())
            } else {
                serde_json::from_slice(&body).context("source returned malformed chunk JSON")
            }
        })
        .await
    }
    .await;
    if let Some(timer) = timer {
        timer.finish(result.is_ok(), 0);
    }
    result
}

fn decode_binary_chunk(body: Bytes) -> Result<Chunk> {
    let mut cursor = 0;
    let mut field = |width: usize, limit: usize| -> Result<Bytes> {
        let length = take(&body, &mut cursor, width, "binary chunk field length")?
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        ensure!(length <= limit, "binary chunk field exceeds size limit");
        let bytes = take(&body, &mut cursor, length, "binary chunk field")?;
        Ok(body.slice_ref(bytes))
    };
    let chunk = field(3, MAX_CHUNK_SIZE as usize)?;
    let tx_path = field(3, MAX_PROOF_BYTES)?;
    let data_path = field(3, MAX_PROOF_BYTES)?;
    let packing = field(1, packing::MAX_PACKING_LEN)?;
    let packing = packing::Packing::parse(
        std::str::from_utf8(&packing).context("invalid chunk packing encoding")?,
    )?;
    ensure!(
        cursor == body.len(),
        "binary chunk response has trailing bytes"
    );
    let (data_path, tx_path) = if packing == packing::Packing::Unpacked {
        (data_path, tx_path)
    } else {
        (
            Bytes::copy_from_slice(&data_path),
            Bytes::copy_from_slice(&tx_path),
        )
    };
    // Cached payloads must not retain the response's proof buffers or spare capacity.
    Ok(Chunk {
        chunk: Bytes::copy_from_slice(&chunk),
        data_path,
        tx_path,
        packing,
    })
}

async fn read_json_response_with_limit<T: DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
    remaining_bytes: &AtomicUsize,
    timer: Option<&profiling::Timer>,
) -> Result<T> {
    let body = read_response_body_with_limit(response, limit, remaining_bytes, timer).await?;
    serde_json::from_slice(&body).context("source returned malformed JSON")
}

async fn read_response_body_with_limit(
    mut response: reqwest::Response,
    limit: usize,
    remaining_bytes: &AtomicUsize,
    timer: Option<&profiling::Timer>,
) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length() {
        ensure!(
            length <= limit.min(remaining_bytes.load(Ordering::Relaxed)) as u64,
            "HTTP response exceeds size limit"
        );
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("failed to read HTTP body")? {
        if let Some(timer) = timer {
            timer.add_bytes(chunk.len() as u64);
        }
        let remaining = remaining_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                Some(remaining.saturating_sub(chunk.len()))
            })
            .unwrap();
        ensure!(
            chunk.len() <= remaining && body.len().saturating_add(chunk.len()) <= limit,
            "HTTP response exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
struct NodeInfo {
    height: u64,
}

#[derive(Deserialize)]
struct TxStatus {
    block_height: u64,
    block_indep_hash: String,
}

fn decode_block_index(bytes: &[u8]) -> Result<Vec<TrustedBlockIndexEntry>> {
    let mut cursor = 0;
    let mut entries = Vec::new();
    while cursor < bytes.len() {
        let hash = URL_SAFE_NO_PAD.encode(take(bytes, &mut cursor, 48, "block hash")?);
        let weave_size_length =
            u16::from_be_bytes(take(bytes, &mut cursor, 2, "weave size length")?.try_into()?)
                as usize;
        ensure!(weave_size_length <= 16, "block weave size exceeds u128");
        let weave_size_bytes = take(bytes, &mut cursor, weave_size_length, "block weave size")?;
        let mut encoded_weave_size = [0; 16];
        encoded_weave_size[16 - weave_size_length..].copy_from_slice(weave_size_bytes);
        let weave_size = u128::from_be_bytes(encoded_weave_size);
        let tx_root_length = take(bytes, &mut cursor, 1, "tx_root length")?[0] as usize;
        ensure!(
            matches!(tx_root_length, 0 | 32),
            "invalid block tx_root length"
        );
        let tx_root =
            URL_SAFE_NO_PAD.encode(take(bytes, &mut cursor, tx_root_length, "block tx_root")?);
        entries.push(TrustedBlockIndexEntry {
            hash,
            tx_root,
            weave_size,
        });
    }
    Ok(entries)
}

struct TrustedBlockIndexEntry {
    hash: String,
    tx_root: String,
    weave_size: u128,
}

#[derive(Clone, Deserialize)]
struct BlockIndexEntry {
    tx_root: String,
    weave_size: String,
    hash: String,
}
#[derive(Deserialize, Default)]
struct BlockHeader {
    indep_hash: String,
    height: u64,
    previous_block: String,
    timestamp: u64,
    nonce: String,
    last_retarget: u64,
    diff: String,
    cumulative_diff: String,
    reward_pool: String,
    wallet_list: String,
    #[serde(skip)]
    legacy_wallets: Option<Vec<historical::LegacyWallet>>,
    #[serde(default)]
    hash_list: Vec<String>,
    hash_list_merkle: String,
    hash: String,
    block_size: String,
    weave_size: String,
    tx_root: String,
    reward_addr: String,
    tags: Vec<serde_json::Value>,
    txs: Vec<String>,
    packing_2_5_threshold: String,
    strict_data_split_threshold: String,
    usd_to_ar_rate: [String; 2],
    scheduled_usd_to_ar_rate: [String; 2],
    poa: BlockPoa,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    reward: String,
    #[serde(default)]
    recall_byte: String,
    #[serde(default)]
    recall_byte2: String,
    #[serde(default)]
    hash_preimage: String,
    #[serde(default)]
    reward_key: String,
    #[serde(default)]
    partition_number: u64,
    #[serde(default)]
    nonce_limiter_info: NonceLimiterInfo,
    #[serde(default)]
    previous_solution_hash: String,
    #[serde(default)]
    price_per_gib_minute: String,
    #[serde(default)]
    scheduled_price_per_gib_minute: String,
    #[serde(default)]
    reward_history_hash: String,
    #[serde(default)]
    block_time_history_hash: String,
    #[serde(default)]
    debt_supply: String,
    #[serde(default)]
    kryder_plus_rate_multiplier: String,
    #[serde(default)]
    kryder_plus_rate_multiplier_latch: String,
    #[serde(default)]
    denomination: String,
    #[serde(default)]
    redenomination_height: u64,
    #[serde(default)]
    double_signing_proof: serde_json::Value,
    #[serde(default)]
    previous_cumulative_diff: String,
    #[serde(default)]
    merkle_rebase_support_threshold: String,
    #[serde(default)]
    poa2: BlockPoa,
    #[serde(default)]
    chunk_hash: String,
    #[serde(default)]
    chunk2_hash: String,
    #[serde(default)]
    packing_difficulty: u8,
    #[serde(default)]
    unpacked_chunk_hash: String,
    #[serde(default)]
    unpacked_chunk2_hash: String,
    #[serde(default)]
    replica_format: u8,
}

#[derive(Deserialize, Default)]
struct BlockPoa {
    #[serde(default)]
    option: String,
    #[serde(default)]
    tx_path: String,
    #[serde(default)]
    data_path: String,
    #[serde(default)]
    chunk: String,
}

#[derive(Deserialize, Default)]
struct NonceLimiterInfo {
    #[serde(default)]
    output: String,
    #[serde(default)]
    global_step_number: u64,
    #[serde(default)]
    seed: String,
    #[serde(default)]
    next_seed: String,
    #[serde(default)]
    zone_upper_bound: u64,
    #[serde(default)]
    next_zone_upper_bound: u64,
    #[serde(default)]
    prev_output: String,
    #[serde(default)]
    checkpoints: Vec<String>,
    #[serde(default)]
    last_step_checkpoints: Vec<String>,
    #[serde(default)]
    vdf_difficulty: String,
    #[serde(default)]
    next_vdf_difficulty: String,
}

fn verify_block_header(
    block: &BlockHeader,
    entry: &BlockIndexEntry,
    height: u64,
    transaction_id: Option<&str>,
) -> Result<()> {
    ensure!(block.height == height, "block header height mismatch");
    let expected_hash = decode_fixed::<48>(&entry.hash, "trusted block hash")?;
    ensure!(
        decode_fixed::<48>(&block.indep_hash, "block indep_hash")? == expected_hash,
        "block header identifier mismatch"
    );
    ensure!(
        block_indep_hash(block)? == expected_hash,
        "block indep_hash verification failed"
    );
    if height >= 422_250 {
        let tx_root = decode_b64(&block.tx_root, "block tx_root")?;
        ensure!(
            matches!(tx_root.len(), 0 | 32)
                && tx_root == decode_b64(&entry.tx_root, "trusted block tx_root")?,
            "block tx_root does not match trusted index"
        );
    }
    ensure!(
        parse_u128(&block.weave_size, "block weave size")?
            == parse_u128(&entry.weave_size, "trusted block weave size")?,
        "block weave size does not match trusted index"
    );
    if let Some(transaction_id) = transaction_id {
        ensure!(
            block.txs.iter().any(|id| id == transaction_id),
            "transaction ID is absent from authenticated block"
        );
    }
    Ok(())
}

fn block_indep_hash(block: &BlockHeader) -> Result<[u8; 48]> {
    if block.height >= FORK_2_6_HEIGHT {
        let signed_hash = post_2_6_signed_hash(block)?;
        let signature = decode_b64(&block.signature, "block signature")?;
        Ok(sha384(&[&signed_hash, &signature]))
    } else if block.height >= FORK_2_5_HEIGHT {
        pre_2_6_indep_hash(block)
    } else {
        historical::indep_hash(block)
    }
}

fn pre_2_6_indep_hash(block: &BlockHeader) -> Result<[u8; 48]> {
    let core = [
        deep_hash_decimal(&block.height.to_string(), "block height")?,
        deep_hash_blob(&decode_b64(&block.previous_block, "previous block")?),
        deep_hash_blob(&decode_b64(&block.tx_root, "block tx_root")?),
        deep_hash_b64_list(&block.txs, "block transaction ID")?,
        deep_hash_decimal(&block.block_size, "block size")?,
        deep_hash_decimal(&block.weave_size, "block weave size")?,
        deep_hash_blob(&reward_address(&block.reward_addr, false)?),
        deep_hash_list(
            &block
                .tags
                .iter()
                .map(|tag| {
                    Ok(deep_hash_blob(&decode_b64(
                        tag.as_str().context("invalid block tag")?,
                        "block tag",
                    )?))
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    ];
    let mut base = Vec::with_capacity(14);
    for (value, label) in [
        (&block.usd_to_ar_rate[0], "USD rate dividend"),
        (&block.usd_to_ar_rate[1], "USD rate divisor"),
        (
            &block.scheduled_usd_to_ar_rate[0],
            "scheduled USD rate dividend",
        ),
        (
            &block.scheduled_usd_to_ar_rate[1],
            "scheduled USD rate divisor",
        ),
        (&block.packing_2_5_threshold, "packing threshold"),
        (
            &block.strict_data_split_threshold,
            "strict data split threshold",
        ),
    ] {
        base.push(deep_hash_decimal(value, label)?);
    }
    base.extend_from_slice(&core);
    let base_hash = deep_hash_list(&base);
    let data_segment = deep_hash_list(&[
        deep_hash_blob(&base_hash),
        deep_hash_decimal(&block.timestamp.to_string(), "block timestamp")?,
        deep_hash_decimal(&block.last_retarget.to_string(), "last retarget")?,
        deep_hash_decimal(&block.diff, "block difficulty")?,
        deep_hash_decimal(&block.cumulative_diff, "cumulative difficulty")?,
        deep_hash_decimal(&block.reward_pool, "reward pool")?,
        deep_hash_blob(&decode_b64(&block.wallet_list, "wallet list")?),
        deep_hash_blob(&decode_b64(&block.hash_list_merkle, "hash_list_merkle")?),
    ]);
    let poa = deep_hash_list(&[
        deep_hash_decimal(&block.poa.option, "proof option")?,
        deep_hash_blob(&decode_b64(&block.poa.tx_path, "block tx_path")?),
        deep_hash_blob(&decode_b64(&block.poa.data_path, "block data_path")?),
        deep_hash_blob(&decode_b64(&block.poa.chunk, "block chunk")?),
    ]);

    Ok(deep_hash_list(&[
        deep_hash_blob(&data_segment),
        deep_hash_blob(&decode_b64(&block.hash, "block hash")?),
        deep_hash_blob(&decode_b64(&block.nonce, "block nonce")?),
        poa,
    ]))
}

fn post_2_6_signed_hash(block: &BlockHeader) -> Result<[u8; 32]> {
    let nonce = decode_b64(&block.nonce, "block nonce")?;
    ensure!(!nonce.is_empty(), "block nonce is empty");
    let nonce_start = nonce
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(nonce.len() - 1);
    let nonce = &nonce[nonce_start..];
    let nonce_info = &block.nonce_limiter_info;
    let mut segment = Vec::new();

    append_b64(&mut segment, &block.previous_block, 1, "previous block")?;
    append_u64(&mut segment, block.timestamp, 1)?;
    append_bytes(&mut segment, nonce, 2)?;
    append_u64(&mut segment, block.height, 1)?;
    append_decimal(&mut segment, &block.diff, 2, "block difficulty")?;
    append_decimal(
        &mut segment,
        &block.cumulative_diff,
        2,
        "cumulative difficulty",
    )?;
    append_u64(&mut segment, block.last_retarget, 1)?;
    append_b64(&mut segment, &block.hash, 1, "block hash")?;
    append_decimal(&mut segment, &block.block_size, 2, "block size")?;
    append_decimal(&mut segment, &block.weave_size, 2, "block weave size")?;
    append_bytes(&mut segment, &reward_address(&block.reward_addr, true)?, 1)?;
    append_b64(&mut segment, &block.tx_root, 1, "block tx_root")?;
    append_b64(&mut segment, &block.wallet_list, 1, "wallet list")?;
    append_b64(&mut segment, &block.hash_list_merkle, 1, "hash_list_merkle")?;
    append_decimal(&mut segment, &block.reward_pool, 1, "reward pool")?;
    append_decimal(
        &mut segment,
        &block.packing_2_5_threshold,
        1,
        "packing threshold",
    )?;
    append_decimal(
        &mut segment,
        &block.strict_data_split_threshold,
        1,
        "strict data split threshold",
    )?;
    append_decimal(
        &mut segment,
        &block.usd_to_ar_rate[0],
        1,
        "USD rate dividend",
    )?;
    append_decimal(
        &mut segment,
        &block.usd_to_ar_rate[1],
        1,
        "USD rate divisor",
    )?;
    append_decimal(
        &mut segment,
        &block.scheduled_usd_to_ar_rate[0],
        1,
        "scheduled USD rate dividend",
    )?;
    append_decimal(
        &mut segment,
        &block.scheduled_usd_to_ar_rate[1],
        1,
        "scheduled USD rate divisor",
    )?;
    append_size(&mut segment, block.tags.len(), 2)?;
    for tag in block.tags.iter().rev() {
        append_b64(
            &mut segment,
            tag.as_str().context("invalid block tag")?,
            2,
            "block tag",
        )?;
    }
    append_b64_list(&mut segment, &block.txs, 2, 1, "block transaction ID")?;
    append_decimal(&mut segment, &block.reward, 1, "block reward")?;
    append_decimal(&mut segment, &block.recall_byte, 2, "recall byte")?;
    append_b64(&mut segment, &block.hash_preimage, 1, "hash preimage")?;
    append_optional_decimal(&mut segment, &block.recall_byte2, 2, "second recall byte")?;
    append_b64(&mut segment, &block.reward_key, 2, "reward key")?;
    append_u64(&mut segment, block.partition_number, 1)?;
    append_fixed_b64(&mut segment, &nonce_info.output, 32, "VDF output")?;
    append_fixed_u64(&mut segment, nonce_info.global_step_number, 8)?;
    append_fixed_b64(&mut segment, &nonce_info.seed, 48, "VDF seed")?;
    append_fixed_b64(&mut segment, &nonce_info.next_seed, 48, "next VDF seed")?;
    append_fixed_u64(&mut segment, nonce_info.zone_upper_bound, 32)?;
    append_fixed_u64(&mut segment, nonce_info.next_zone_upper_bound, 32)?;
    append_b64(
        &mut segment,
        &nonce_info.prev_output,
        1,
        "previous VDF output",
    )?;
    append_hashes(&mut segment, &nonce_info.checkpoints, "VDF checkpoint")?;
    append_hashes(
        &mut segment,
        &nonce_info.last_step_checkpoints,
        "last VDF checkpoint",
    )?;
    append_b64(
        &mut segment,
        &block.previous_solution_hash,
        1,
        "previous solution hash",
    )?;
    append_decimal(
        &mut segment,
        &block.price_per_gib_minute,
        1,
        "price per GiB minute",
    )?;
    append_decimal(
        &mut segment,
        &block.scheduled_price_per_gib_minute,
        1,
        "scheduled price per GiB minute",
    )?;
    append_fixed_b64(
        &mut segment,
        &block.reward_history_hash,
        32,
        "reward history hash",
    )?;
    append_decimal(&mut segment, &block.debt_supply, 1, "debt supply")?;
    append_fixed_decimal(
        &mut segment,
        &block.kryder_plus_rate_multiplier,
        3,
        "Kryder+ rate multiplier",
    )?;
    append_fixed_decimal(
        &mut segment,
        &block.kryder_plus_rate_multiplier_latch,
        1,
        "Kryder+ rate multiplier latch",
    )?;
    append_fixed_decimal(&mut segment, &block.denomination, 3, "denomination")?;
    append_u64(&mut segment, block.redenomination_height, 1)?;
    append_double_signing_proof(&mut segment, &block.double_signing_proof, block.height)?;
    append_decimal(
        &mut segment,
        &block.previous_cumulative_diff,
        2,
        "previous cumulative difficulty",
    )?;

    if block.height >= FORK_2_7_HEIGHT {
        append_decimal(
            &mut segment,
            &block.merkle_rebase_support_threshold,
            2,
            "Merkle rebase threshold",
        )?;
        append_b64(&mut segment, &block.poa.data_path, 3, "block data_path")?;
        append_b64(&mut segment, &block.poa.tx_path, 3, "block tx_path")?;
        append_b64(
            &mut segment,
            &block.poa2.data_path,
            3,
            "second block data_path",
        )?;
        append_b64(&mut segment, &block.poa2.tx_path, 3, "second block tx_path")?;
        append_fixed_b64(&mut segment, &block.chunk_hash, 32, "chunk hash")?;
        append_optional_b64(&mut segment, &block.chunk2_hash, 1, "second chunk hash")?;
        append_fixed_b64(
            &mut segment,
            &block.block_time_history_hash,
            32,
            "block time history hash",
        )?;
        append_decimal(
            &mut segment,
            &nonce_info.vdf_difficulty,
            1,
            "VDF difficulty",
        )?;
        append_decimal(
            &mut segment,
            &nonce_info.next_vdf_difficulty,
            1,
            "next VDF difficulty",
        )?;
    }
    if block.height >= FORK_2_8_HEIGHT {
        segment.push(block.packing_difficulty);
        append_optional_b64(
            &mut segment,
            &block.unpacked_chunk_hash,
            1,
            "unpacked chunk hash",
        )?;
        append_optional_b64(
            &mut segment,
            &block.unpacked_chunk2_hash,
            1,
            "second unpacked chunk hash",
        )?;
    }
    if block.height >= FORK_2_9_HEIGHT {
        segment.push(block.replica_format);
    }

    Ok(sha256(&[&segment]))
}

fn append_size(output: &mut Vec<u8>, value: usize, bytes: usize) -> Result<()> {
    ensure!(
        bytes > 0 && bytes <= size_of::<u128>(),
        "invalid size prefix width"
    );
    let max = 1u128.checked_shl((bytes * 8) as u32).unwrap_or(u128::MAX);
    ensure!((value as u128) < max, "encoded size exceeds prefix width");
    let encoded = (value as u128).to_be_bytes();
    let prefix = &encoded[size_of::<u128>() - bytes..];
    output.extend_from_slice(prefix);
    Ok(())
}

fn append_bytes(output: &mut Vec<u8>, value: &[u8], size_bytes: usize) -> Result<()> {
    let max = 1u128
        .checked_shl((size_bytes * 8) as u32)
        .unwrap_or(u128::MAX);
    ensure!((value.len() as u128) < max, "value exceeds size prefix");
    append_size(output, value.len(), size_bytes)?;
    output.extend_from_slice(value);
    Ok(())
}

fn append_b64(output: &mut Vec<u8>, value: &str, size_bytes: usize, label: &str) -> Result<()> {
    append_bytes(output, &decode_b64(value, label)?, size_bytes)
}

fn append_optional_b64(
    output: &mut Vec<u8>,
    value: &str,
    size_bytes: usize,
    label: &str,
) -> Result<()> {
    if value.is_empty() {
        append_bytes(output, &[], size_bytes)
    } else {
        append_b64(output, value, size_bytes, label)
    }
}

fn append_decimal(output: &mut Vec<u8>, value: &str, size_bytes: usize, label: &str) -> Result<()> {
    let mut encoded = parse_biguint(value, label)?.to_bytes_be();
    if encoded.is_empty() {
        encoded.push(0);
    }
    append_bytes(output, &encoded, size_bytes)
}

fn append_optional_decimal(
    output: &mut Vec<u8>,
    value: &str,
    size_bytes: usize,
    label: &str,
) -> Result<()> {
    if value.is_empty() {
        append_bytes(output, &[], size_bytes)
    } else {
        append_decimal(output, value, size_bytes, label)
    }
}

fn append_u64(output: &mut Vec<u8>, value: u64, size_bytes: usize) -> Result<()> {
    append_decimal(output, &value.to_string(), size_bytes, "integer")
}

fn append_fixed_decimal(
    output: &mut Vec<u8>,
    value: &str,
    bytes: usize,
    label: &str,
) -> Result<()> {
    let encoded = parse_biguint(value, label)?.to_bytes_be();
    ensure!(encoded.len() <= bytes, "{label} exceeds fixed width");
    output.resize(output.len() + bytes - encoded.len(), 0);
    output.extend_from_slice(&encoded);
    Ok(())
}

fn append_fixed_u64(output: &mut Vec<u8>, value: u64, bytes: usize) -> Result<()> {
    append_fixed_decimal(output, &value.to_string(), bytes, "integer")
}

fn append_fixed_b64(output: &mut Vec<u8>, value: &str, bytes: usize, label: &str) -> Result<()> {
    let decoded = decode_b64(value, label)?;
    ensure!(decoded.len() == bytes, "invalid {label} length");
    output.extend_from_slice(&decoded);
    Ok(())
}

fn append_b64_list(
    output: &mut Vec<u8>,
    values: &[String],
    list_size_bytes: usize,
    element_size_bytes: usize,
    label: &str,
) -> Result<()> {
    append_size(output, values.len(), list_size_bytes)?;
    for value in values.iter().rev() {
        append_b64(output, value, element_size_bytes, label)?;
    }
    Ok(())
}

fn append_hashes(output: &mut Vec<u8>, values: &[String], label: &str) -> Result<()> {
    append_size(output, values.len(), 2)?;
    for value in values {
        append_fixed_b64(output, value, 32, label)?;
    }
    Ok(())
}

fn append_double_signing_proof(
    output: &mut Vec<u8>,
    proof: &serde_json::Value,
    height: u64,
) -> Result<()> {
    if proof.is_null() || proof.as_object().is_some_and(|fields| fields.is_empty()) {
        output.push(0);
        return Ok(());
    }
    let field = |name: &str| {
        proof
            .get(name)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("invalid double-signing proof field {name}"))
    };
    let key = decode_b64(field("pub_key")?, "double-signing public key")?;
    let length_prefixed = height >= FORK_2_9_HEIGHT;
    let signature_size = match key.len() {
        512 => 512,
        33 if length_prefixed => 65,
        _ => bail!("invalid double-signing public key length"),
    };
    output.push(1);
    if length_prefixed {
        append_bytes(output, &key, 2)?;
    } else {
        output.extend_from_slice(&key);
    }
    for (signature, difficulty, previous_difficulty, preimage) in [
        ("sig1", "cdiff1", "prev_cdiff1", "preimage1"),
        ("sig2", "cdiff2", "prev_cdiff2", "preimage2"),
    ] {
        let signature = decode_b64(field(signature)?, "double-signing signature")?;
        ensure!(
            signature.len() == signature_size,
            "invalid double-signing signature length"
        );
        if length_prefixed {
            append_bytes(output, &signature, 2)?;
        } else {
            output.extend_from_slice(&signature);
        }
        append_decimal(output, field(difficulty)?, 2, difficulty)?;
        append_decimal(output, field(previous_difficulty)?, 2, previous_difficulty)?;
        append_fixed_b64(output, field(preimage)?, 64, preimage)?;
    }
    Ok(())
}

fn reward_address(value: &str, post_2_6: bool) -> Result<Vec<u8>> {
    if value == "unclaimed" {
        Ok(if post_2_6 {
            Vec::new()
        } else {
            b"unclaimed".to_vec()
        })
    } else {
        decode_b64(value, "reward address")
    }
}

fn parse_biguint(value: &str, label: &str) -> Result<BigUint> {
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid {label}: {value}"
    );
    BigUint::parse_bytes(value.as_bytes(), 10).with_context(|| format!("invalid {label}: {value}"))
}

fn deep_hash_decimal(value: &str, label: &str) -> Result<[u8; 48]> {
    Ok(deep_hash_blob(
        parse_biguint(value, label)?.to_str_radix(10).as_bytes(),
    ))
}

fn deep_hash_b64_list(values: &[String], label: &str) -> Result<[u8; 48]> {
    let hashes = values
        .iter()
        .map(|value| Ok(deep_hash_blob(&decode_b64(value, label)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(deep_hash_list(&hashes))
}

fn checked_data_size(data_size: u128, maximum: usize) -> Result<usize> {
    if data_size > maximum as u128 {
        return Err(diagnostics::size_limit(data_size, maximum).into());
    }
    usize::try_from(data_size).context("transaction is too large")
}

#[derive(Deserialize)]
struct TxOffset {
    size: String,
    offset: String,
}

#[derive(Deserialize)]
struct Transaction {
    format: u8,
    id: String,
    last_tx: String,
    owner: String,
    tags: Vec<Tag>,
    target: String,
    quantity: String,
    #[serde(default)]
    data_size: String,
    #[serde(default)]
    data_root: String,
    reward: String,
    signature: String,
    #[serde(default)]
    data: String,
    #[serde(default)]
    denomination: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Tag {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OffsetsRoot {
    root_tx_id: String,
    data_size: u64,
}

#[derive(Deserialize)]
struct GraphQlResponse {
    data: GraphQlData,
}

#[derive(Deserialize)]
struct GraphQlData {
    transactions: GraphQlTransactions,
}

#[derive(Deserialize)]
struct GraphQlTransactions {
    edges: Vec<GraphQlEdge>,
}

#[derive(Deserialize)]
struct GraphQlEdge {
    node: GraphQlNode,
}

#[derive(Deserialize)]
struct GraphQlNode {
    id: String,
    #[serde(rename = "bundledIn")]
    bundled_in: Option<GraphQlBundledIn>,
    data: GraphQlNodeData,
}

#[derive(Deserialize)]
struct GraphQlBundledIn {
    id: String,
}

#[derive(Deserialize)]
struct GraphQlNodeData {
    size: String,
}

enum BundleHint {
    Indexed(database::IndexedBundle),
    External {
        parent_id: String,
        data_size: String,
        source: String,
    },
}

#[derive(Deserialize)]
struct Chunk {
    #[serde(deserialize_with = "deserialize_chunk_bytes")]
    chunk: Bytes,
    #[serde(deserialize_with = "deserialize_chunk_bytes")]
    data_path: Bytes,
    #[serde(deserialize_with = "deserialize_chunk_bytes")]
    tx_path: Bytes,
    #[serde(default)]
    packing: packing::Packing,
}

fn deserialize_chunk_bytes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Bytes, D::Error> {
    let encoded = String::deserialize(deserializer)?;
    decode_b64(&encoded, "chunk field")
        .map(Bytes::from)
        .map_err(serde::de::Error::custom)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Geometry {
    tx_root: [u8; 32],
    data_root: [u8; 32],
    block_weave_size: u128,
    previous_weave_size: u128,
    first_offset: u128,
    end_offset: u128,
    data_size: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BlockGeometry {
    tx_root: [u8; 32],
    block_weave_size: u128,
    previous_weave_size: u128,
}

struct ProvenChunk {
    bytes: Bytes,
    data_path: Bytes,
    tx_path: Bytes,
    transaction: TxPath,
    data: DataPath,
    relative_offset: u128,
    first_offset: u128,
}

#[derive(Clone)]
pub(crate) struct ChunkFetch {
    proof: Arc<ProvenChunk>,
    source_host: String,
    cache_hit: bool,
}

impl From<anyhow::Error> for RetrievalFailure {
    fn from(error: anyhow::Error) -> Self {
        if error.is::<ContentNotFound>() {
            Self::NotFound
        } else if error.is::<UnconfirmedNotFound>() {
            Self::Unconfirmed
        } else {
            Self::Other(Arc::new(error))
        }
    }
}

impl From<RetrievalFailure> for anyhow::Error {
    fn from(error: RetrievalFailure) -> Self {
        match error {
            RetrievalFailure::NotFound => ContentNotFound.into(),
            RetrievalFailure::Unconfirmed => UnconfirmedNotFound.into(),
            RetrievalFailure::Other(error) => anyhow::Error::new(SharedFailure(error)),
        }
    }
}

#[cfg(test)]
fn verify_chunk_range(
    chunk: Chunk,
    absolute_offset: u128,
    relative_offset: u128,
    geometry: &Geometry,
) -> Result<ProvenChunk> {
    let proof = verify_chunk_proof(
        chunk,
        absolute_offset,
        &BlockGeometry {
            tx_root: geometry.tx_root,
            block_weave_size: geometry.block_weave_size,
            previous_weave_size: geometry.previous_weave_size,
        },
        None,
    )?;
    check_chunk_geometry(&proof, relative_offset, geometry)?;
    Ok(proof)
}

fn check_chunk_geometry(
    proof: &ProvenChunk,
    relative_offset: u128,
    geometry: &Geometry,
) -> Result<()> {
    ensure!(
        proof.transaction.data_root == geometry.data_root,
        "tx_path data root mismatch"
    );
    ensure!(
        proof.transaction.end_offset == geometry.end_offset,
        "tx_path end offset mismatch"
    );
    ensure!(
        proof.transaction.size == geometry.data_size,
        "tx_path transaction size mismatch"
    );
    ensure!(
        proof.first_offset == geometry.first_offset,
        "tx_path start offset mismatch"
    );
    ensure!(
        proof.relative_offset == relative_offset,
        "tx_path relative offset mismatch"
    );
    Ok(())
}

fn verify_chunk_proof(
    chunk: Chunk,
    absolute_offset: u128,
    geometry: &BlockGeometry,
    job: Option<&packing::Job>,
) -> Result<ProvenChunk> {
    let Chunk {
        chunk: bytes,
        data_path: data_path_bytes,
        tx_path: tx_path_bytes,
        packing,
    } = chunk;
    ensure!(
        bytes.len() <= MAX_CHUNK_SIZE as usize,
        "chunk exceeds protocol limit"
    );
    ensure!(
        data_path_bytes.len() <= MAX_PROOF_BYTES,
        "data_path exceeds size limit"
    );
    ensure!(
        tx_path_bytes.len() <= MAX_PROOF_BYTES,
        "tx_path exceeds size limit"
    );

    let transaction = validate_tx_path(
        &geometry.tx_root,
        absolute_offset,
        geometry.block_weave_size,
        geometry.previous_weave_size,
        &tx_path_bytes,
    )?;
    let first_offset = transaction
        .start_bound
        .checked_add(1)
        .context("transaction start offset overflow")?;
    let relative_offset = absolute_offset
        .checked_sub(first_offset)
        .context("requested offset precedes transaction")?;
    let data = validate_data_path(
        &transaction.data_root,
        transaction.size,
        relative_offset,
        absolute_offset,
        &data_path_bytes,
    )?;
    ensure!(
        data.start <= relative_offset && relative_offset < data.end,
        "data_path does not contain requested offset"
    );
    ensure!(
        data.end <= transaction.size,
        "data_path ends after transaction"
    );
    let proven_size = usize::try_from(data.end - data.start).context("chunk size overflow")?;
    let bytes = match packing {
        packing::Packing::Unpacked => bytes,
        packing::Packing::Replica29(address) => {
            let absolute_end = first_offset
                .checked_add(data.end - 1)
                .context("replica chunk end offset overflow")?;
            packing::unpack(
                &bytes,
                &address,
                absolute_end,
                proven_size,
                job.context("replica unpacking not admitted")?,
            )?
        }
    };
    ensure!(
        bytes.len() == proven_size,
        "chunk length does not match data_path"
    );
    ensure!(
        sha256(&[&bytes]) == data.data_hash,
        "chunk hash does not match data_path"
    );

    Ok(ProvenChunk {
        bytes,
        data_path: data_path_bytes,
        tx_path: tx_path_bytes,
        transaction,
        data,
        relative_offset,
        first_offset,
    })
}

fn content_type(tags: &[Tag]) -> Result<String> {
    for tag in tags {
        if decode_b64(&tag.name, "tag name")?.eq_ignore_ascii_case(b"Content-Type") {
            let value = decode_b64(&tag.value, "Content-Type tag")?;
            let value = HeaderValue::from_bytes(&value)
                .context("invalid Content-Type tag")?
                .to_str()
                .context("non-ASCII Content-Type tag")?
                .to_owned();
            return Ok(value);
        }
    }
    Ok("application/octet-stream".to_owned())
}

fn response_content_type(value: String) -> String {
    let mut parts = value.split(';');
    let media_type = parts.next().unwrap_or_default();
    let has_charset = parts.any(|parameter| {
        parameter
            .split_once('=')
            .is_some_and(|(name, _)| name.trim() == "charset")
    });

    if !has_charset
        && (media_type.starts_with("text/") || media_type.starts_with("application/javascript"))
    {
        format!("{value}; charset=utf-8")
    } else {
        value
    }
}

fn response_content_encoding(value: Option<String>) -> Result<Option<String>> {
    if let Some(value) = &value {
        HeaderValue::from_bytes(value.as_bytes())
            .context("invalid Content-Encoding tag")?
            .to_str()
            .context("non-ASCII Content-Encoding tag")?;
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BundleFormat {
    Binary,
    Json,
}

impl BundleFormat {
    fn from_pairs<'a>(tags: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<Self> {
        let (mut binary, mut json, mut v1, mut v2) = (false, false, false, false);
        for (name, value) in tags {
            if name.eq_ignore_ascii_case(b"Bundle-Format") {
                binary |= value == b"binary";
                json |= value == b"json";
            } else if name.eq_ignore_ascii_case(b"Bundle-Version") {
                v1 |= value == b"1.0.0";
                v2 |= value == b"2.0.0";
            }
        }
        match (binary && v2, json && v1) {
            (true, false) => Ok(Self::Binary),
            (false, true) => Ok(Self::Json),
            _ => bail!("unsupported or ambiguous bundle format/version"),
        }
    }
}

fn require_bundle_tags(tags: &[Tag]) -> Result<BundleFormat> {
    let decoded = tags
        .iter()
        .map(|tag| {
            Ok((
                decode_b64(&tag.name, "tag name")?,
                decode_b64(&tag.value, "tag value")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    BundleFormat::from_pairs(
        decoded
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice())),
    )
}

struct VerifiedItem {
    data: content::Content,
    data_offset: usize,
    item_size: usize,
    body_hash: [u8; 32],
    signature_type: u16,
    signature: axum::body::Bytes,
    owner: axum::body::Bytes,
    target: axum::body::Bytes,
    anchor: axum::body::Bytes,
    tags: Vec<ItemTag>,
}

impl VerifiedItem {
    fn id(&self, header_id: &[u8; 32]) -> [u8; 32] {
        if self.signature.is_empty() {
            *header_id
        } else {
            sha256(&[&self.signature])
        }
    }

    fn text_tag(&self, name: &[u8]) -> Option<String> {
        transactions::optional_text_tag(
            self.tags
                .iter()
                .map(|tag| (tag.name.as_ref(), tag.value.as_ref())),
            name,
        )
    }

    fn bundle_format(&self) -> Option<BundleFormat> {
        BundleFormat::from_pairs(
            self.tags
                .iter()
                .map(|tag| (tag.name.as_ref(), tag.value.as_ref())),
        )
        .ok()
    }

    fn metadata(&self, id: &[u8; 32]) -> database::ObjectMetadata {
        let tags = self
            .tags
            .iter()
            .map(|tag| (tag.name.to_vec(), tag.value.to_vec()))
            .collect::<Vec<_>>();
        database::ObjectMetadata {
            id: id.to_vec(),
            kind: 1,
            signature: self.signature.to_vec(),
            anchor: self.anchor.to_vec(),
            owner_address: if self.owner.is_empty() {
                Vec::new()
            } else {
                sha256(&[&self.owner]).to_vec()
            },
            owner_public_key: self.owner.to_vec(),
            target: self.target.to_vec(),
            data_size: self.data.len() as u128,
            content_type: self.text_tag(b"Content-Type"),
            content_encoding: self.text_tag(b"Content-Encoding"),
            signature_type: self.signature_type as i16,
            format: None,
            quantity: None,
            reward: None,
            denomination: None,
            data_root: None,
            tags,
        }
    }
}

struct ItemTag {
    name: axum::body::Bytes,
    value: axum::body::Bytes,
}

enum BundleEntry {
    Binary {
        id: [u8; 32],
        bytes: content::Content,
        offset: usize,
    },
    Json(json_bundle::JsonEntry),
}

impl BundleEntry {
    fn id(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Binary { id, .. } => Some(id),
            Self::Json(entry) => entry.id.as_ref(),
        }
    }

    fn offset(&self) -> usize {
        match self {
            Self::Binary { offset, .. } => *offset,
            Self::Json(entry) => entry.offset,
        }
    }

    fn is_json(&self) -> bool {
        matches!(self, Self::Json(_))
    }
    async fn matches_signature_id(&self, expected_id: &[u8; 32]) -> Result<bool> {
        let Self::Binary { bytes, .. } = self else {
            return Ok(false);
        };
        if bytes.len() < 2 {
            return Ok(false);
        }
        let prefix = bytes.read_at(0, bytes.len().min(514)).await?;
        let signature_type = u16::from_le_bytes(prefix[..2].try_into()?);
        let Ok((signature_size, _)) = data_item_signature_sizes(signature_type) else {
            return Ok(false);
        };
        if bytes.len() < 2 + signature_size {
            return Ok(false);
        }
        let signature = if 2 + signature_size <= prefix.len() {
            prefix.slice(2..2 + signature_size)
        } else {
            bytes.read_at(2, signature_size).await?
        };
        Ok(sha256(&[&signature]) == *expected_id)
    }

    async fn verify(self, materialize: Option<&Gateway>) -> Result<Option<VerifiedItem>> {
        match self {
            Self::Binary { id, mut bytes, .. } => {
                if let Some(gateway) = materialize {
                    ensure!(
                        bytes.len()
                            <= gateway
                                .config
                                .max_data_size
                                .saturating_add(MAX_DATA_ITEM_HEADER_BYTES),
                        "data item exceeds configured data size limit"
                    );
                    if bytes.len() <= gateway.config.max_memory_data_size
                        || bytes.len() <= gateway.config.max_spool_bytes
                    {
                        bytes = bytes
                            .materialize(
                                gateway.config.max_memory_data_size,
                                Arc::clone(&gateway.spool_budget),
                            )
                            .await?
                            .0;
                    }
                }
                Ok(Some(verify_data_item(bytes, &id).await?))
            }
            Self::Json(entry) => {
                if let Some(gateway) = materialize {
                    ensure!(
                        entry.size
                            <= gateway
                                .config
                                .max_data_size
                                .saturating_mul(8)
                                .saturating_add(MAX_JSON_BYTES),
                        "JSON item exceeds configured data size limit"
                    );
                }
                let Some(mut item) = entry.verify().await? else {
                    return Ok(None);
                };
                if let Some(gateway) = materialize {
                    checked_data_size(item.data.len() as u128, gateway.config.max_data_size)?;
                    if item.data.len() <= gateway.config.max_memory_data_size
                        || item.data.len() <= gateway.config.max_spool_bytes
                    {
                        item.data = item
                            .data
                            .materialize(
                                gateway.config.max_memory_data_size,
                                Arc::clone(&gateway.spool_budget),
                            )
                            .await?
                            .0;
                    }
                }
                Ok(Some(item))
            }
        }
    }
}

enum BundleItems {
    Binary(BinaryBundleItems),
    Json(json_bundle::JsonBundle),
}

impl BundleItems {
    async fn new(bundle: content::Content, format: BundleFormat) -> Result<Self> {
        match format {
            BundleFormat::Binary => Ok(Self::Binary(BinaryBundleItems::new(bundle).await?)),
            BundleFormat::Json => Ok(Self::Json(json_bundle::JsonBundle::new(bundle).await?)),
        }
    }

    async fn checked(bundle: content::Content, format: BundleFormat) -> Result<Self> {
        let mut framing = Self::new(bundle.clone(), format).await?;
        let mut count = 0;
        while framing.next().await?.is_some() {
            count += 1;
            if count % 256 == 0 {
                tokio::task::yield_now().await;
            }
        }
        Self::new(bundle, format).await
    }

    async fn next(&mut self) -> Result<Option<BundleEntry>> {
        match self {
            Self::Binary(items) => items.next().await,
            Self::Json(items) => Ok(items.next().await?.map(BundleEntry::Json)),
        }
    }
}

struct BinaryBundleItems {
    bundle: content::Content,
    remaining: usize,
    cursor: usize,
    item_start: usize,
    table: axum::body::Bytes,
}

impl BinaryBundleItems {
    async fn new(bundle: content::Content) -> Result<Self> {
        ensure!(bundle.len() >= 32, "Could not read bundle header");
        let header = bundle
            .read_at(0, 32)
            .await
            .context(Unavailable)
            .context("Could not read bundle header")?;
        let count = read_u256_usize(&header, "bundle item count")?;
        let cursor = 32;
        ensure!(
            count <= (bundle.len() - cursor) / BUNDLE_ENTRY_SIZE,
            "bundle item table exceeds parent bounds"
        );
        let item_start = cursor + count * BUNDLE_ENTRY_SIZE;
        ensure!(
            count != 0 || item_start == bundle.len(),
            "empty bundle contains trailing data"
        );
        Ok(Self {
            bundle,
            remaining: count,
            cursor,
            item_start,
            table: axum::body::Bytes::new(),
        })
    }

    async fn next(&mut self) -> Result<Option<BundleEntry>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        if self.table.is_empty() {
            self.table = self
                .bundle
                .read_at(self.cursor, self.remaining.min(256) * BUNDLE_ENTRY_SIZE)
                .await
                .context(Unavailable)?;
        }
        let header = self.table.split_to(BUNDLE_ENTRY_SIZE);
        self.cursor += BUNDLE_ENTRY_SIZE;
        let size = read_u256_usize(&header[..32], "bundle item size")?;
        ensure!(size > 0, "bundle contains an empty item");
        let id = header[32..]
            .try_into()
            .context("invalid bundle item ID length")?;
        let end = self
            .item_start
            .checked_add(size)
            .context("bundle item offset overflow")?;
        ensure!(
            end <= self.bundle.len(),
            "bundle item exceeds parent bounds"
        );
        self.remaining -= 1;
        if self.remaining == 0 {
            ensure!(
                end == self.bundle.len(),
                "bundle item sizes do not consume the parent"
            );
        }
        let entry = BundleEntry::Binary {
            id,
            bytes: self.bundle.slice(self.item_start..end)?,
            offset: self.item_start,
        };
        self.item_start = end;
        Ok(Some(entry))
    }
}

async fn verify_bundle_item(
    bundle: content::Content,
    format: BundleFormat,
    expected_id: &[u8; 32],
    expected_offset: Option<u128>,
    materialize: Option<&Gateway>,
) -> Result<(VerifiedItem, usize)> {
    diagnostics::check_item(expected_id, async {
        // Check the bundle table first so ordinary lookups never read unrelated item headers.
        for signature_lookup in [false, true] {
            if signature_lookup && (format != BundleFormat::Binary || expected_offset.is_some()) {
                break;
            }
            let mut entries = BundleItems::new(bundle.clone(), format).await?;
            let mut found = None;
            let mut scanned = 0;
            while let Some(entry) = entries.next().await? {
                let offset = entry.offset();
                if found.is_none()
                    && expected_offset.is_none_or(|expected| expected == offset as u128)
                    && (expected_offset.is_some()
                        || if signature_lookup {
                            entry.matches_signature_id(expected_id).await?
                        } else {
                            entry.id() == Some(expected_id)
                        })
                {
                    let header_id = entry.id().copied();
                    // Invalid JSON occurrences do not hide a later valid copy of the same ID.
                    if let Some(item) = entry.verify(materialize).await? {
                        ensure!(
                            header_id.is_some_and(|id| item.id(&id) == *expected_id),
                            "bundle item signed identity does not match requested ID"
                        );
                        found = Some((item, offset));
                    }
                }
                scanned += 1;
                if scanned % 256 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            if let Some(found) = found {
                return Ok(found);
            }
        }
        bail!("valid data item is absent from verified parent at the expected offset")
    })
    .await
}

async fn verify_indexed_bundle(
    root: content::Content,
    mut format: BundleFormat,
    expected_id: &[u8; 32],
    indexed: &database::IndexedBundle,
    materialize: Option<&Gateway>,
) -> Result<VerifiedItem> {
    ensure!(
        indexed.root_id.len() == 32 && (1..=MAX_BUNDLE_DEPTH).contains(&indexed.locations.len()),
        "invalid indexed bundle path"
    );
    let mut parent = root;
    let mut parent_id = indexed.root_id.as_slice();
    let mut path = Vec::with_capacity(indexed.locations.len());
    for (depth, location) in indexed.locations.iter().enumerate() {
        ensure!(
            location.parent_id == parent_id && location.json == (format == BundleFormat::Json),
            "indexed bundle parent or format does not match authenticated path"
        );
        let id = location
            .id
            .as_slice()
            .try_into()
            .context("invalid indexed item ID")?;
        let (item, offset) = diagnostics::in_bundle(
            parent_id,
            verify_bundle_item(
                parent,
                format,
                id,
                Some(location.item_offset),
                materialize.filter(|_| depth + 1 == indexed.locations.len()),
            ),
        )
        .await?;
        path.push(offset as u128);
        ensure!(
            location.path == path
                && location.data_offset == item.data_offset as u128
                && location.item_size == item.item_size as u128,
            "indexed bundle path, offsets or size do not match authenticated item"
        );
        if depth + 1 == indexed.locations.len() {
            ensure!(id == expected_id, "indexed path ends at a different item");
            ensure!(
                item.data.len() as u128 == indexed.data_size,
                "indexed data size does not match authenticated payload"
            );
            return Ok(item);
        }
        format = item
            .bundle_format()
            .context("indexed ancestor is not a supported bundle")?;
        parent = item.data;
        parent_id = &location.id;
        tokio::task::yield_now().await;
    }
    bail!("indexed bundle path is empty")
}

fn data_item_signature_sizes(signature_type: u16) -> Result<(usize, usize)> {
    match signature_type {
        1 => Ok((512, 512)),
        2 => Ok((64, 32)),
        3 => Ok((65, 65)),
        4 | 5 => Ok((64, 32)),
        6 => Ok((2_052, 1_025)),
        7 => Ok((65, 42)),
        _ => Err(UnsupportedSignatureType(signature_type).into()),
    }
}

fn data_item_signature_payload(
    signature_type: u16,
    owner: &[u8],
    target: &[u8],
    anchor: &[u8],
    raw_tags: &[u8],
    data_hash: [u8; 48],
) -> [u8; 48] {
    let signature_type = signature_type.to_string();
    deep_hash_list(&[
        deep_hash_blob(b"dataitem"),
        deep_hash_blob(b"1"),
        deep_hash_blob(signature_type.as_bytes()),
        deep_hash_blob(owner),
        deep_hash_blob(target),
        deep_hash_blob(anchor),
        deep_hash_blob(raw_tags),
        data_hash,
    ])
}

/// A binary data item's header fields, parsed but not yet verified.
struct DataItemHeader {
    legacy: bool,
    unsigned: bool,
    signature_type: u16,
    signature: axum::body::Bytes,
    owner: axum::body::Bytes,
    target: axum::body::Bytes,
    anchor: axum::body::Bytes,
    raw_tags: axum::body::Bytes,
    tags: Vec<ItemTag>,
    data_offset: usize,
}

impl DataItemHeader {
    /// The owner address the index stores for this item. Unsigned AO items have none.
    fn owner_address(&self) -> Option<[u8; 32]> {
        (!self.unsigned).then(|| sha256(&[&self.owner]))
    }
}

async fn read_data_item_header(
    item: &content::Content,
    expected_id: &[u8; 32],
) -> Result<DataItemHeader> {
    let header = item
        .read_at(0, item.len().min(MAX_DATA_ITEM_FIXED_HEADER_BYTES))
        .await
        .context(Unavailable)?;
    // Early binary items omit the type prefix. The signature hash selects
    // their layout even when the first signature bytes resemble a modern type.
    let legacy = header
        .get(..512)
        .is_some_and(|signature| sha256(&[signature]) == *expected_id);
    let mut cursor = 0;
    let signature_type = if legacy {
        1
    } else {
        read_le_u16(&header, &mut cursor, "data item signature type")?
    };
    let (signature_size, owner_size) = data_item_signature_sizes(signature_type)?;
    let signature = take(&header, &mut cursor, signature_size, "data item signature")?;
    let owner = take(&header, &mut cursor, owner_size, "data item owner")?;
    let unsigned = !legacy
        && signature_type == 1
        && signature.iter().all(|byte| *byte == 0)
        && owner.iter().all(|byte| *byte == 0);
    let target = read_optional_32(&header, &mut cursor, "data item target")?;
    let anchor = read_optional_32(&header, &mut cursor, "data item anchor")?;
    let tag_count = usize::try_from(read_le_u64(&header, &mut cursor, "data item tag count")?)
        .context("data item tag count is too large")?;
    ensure!(
        tag_count <= MAX_DATA_ITEM_TAGS,
        "data item tag count exceeds limit"
    );
    let tag_bytes_len = usize::try_from(read_le_u64(
        &header,
        &mut cursor,
        "data item tag byte length",
    )?)
    .context("data item tag byte length is too large")?;
    ensure!(
        tag_bytes_len <= MAX_DATA_ITEM_TAG_BYTES,
        "data item tag bytes exceed limit"
    );
    let tags_end = cursor
        .checked_add(tag_bytes_len)
        .context("data item tag offset overflow")?;
    ensure!(tags_end <= item.len(), "data item tags are truncated");
    let raw_tags = if tags_end <= header.len() {
        header.slice(cursor..tags_end)
    } else {
        item.read_at(cursor, tag_bytes_len)
            .await
            .context(Unavailable)?
    };
    let tags = parse_avro_tags(&raw_tags, tag_count)?;
    Ok(DataItemHeader {
        legacy,
        unsigned,
        signature_type,
        signature: header.slice_ref(signature),
        owner: header.slice_ref(owner),
        target: header.slice_ref(target),
        anchor: header.slice_ref(anchor),
        raw_tags,
        tags,
        data_offset: tags_end,
    })
}

async fn verify_data_item(item: content::Content, expected_id: &[u8; 32]) -> Result<VerifiedItem> {
    let header = read_data_item_header(&item, expected_id).await?;
    verify_data_item_header(item, header, expected_id).await
}

async fn verify_data_item_header(
    item: content::Content,
    header: DataItemHeader,
    expected_id: &[u8; 32],
) -> Result<VerifiedItem> {
    let DataItemHeader {
        legacy,
        unsigned,
        signature_type,
        signature,
        owner,
        target,
        anchor,
        raw_tags,
        tags,
        data_offset: cursor,
    } = header;
    let item_size = item.len();
    let raw_tags = raw_tags.as_ref();
    let data = item.slice(cursor..item.len())?;

    let signed_identity = sha256(&[&signature]) == *expected_id;
    let content_identity = unsigned || (!legacy && !signed_identity);
    let (body_hash, body_sha384) = data.hashes().await.context(Unavailable)?;
    let data_hash = sha384(&[
        &sha384(&[format!("blob{}", data.len()).as_bytes()]),
        &body_sha384,
    ]);
    let payload = if legacy {
        deep_hash_list(&[
            deep_hash_blob(b"dataitem"),
            deep_hash_blob(b"1"),
            deep_hash_blob(&owner),
            deep_hash_blob(&target),
            deep_hash_blob(&anchor),
            deep_hash_blob(raw_tags),
            data_hash,
        ])
    } else {
        data_item_signature_payload(
            signature_type,
            &owner,
            &target,
            &anchor,
            raw_tags,
            data_hash,
        )
    };
    if content_identity {
        let identity_payload = if unsigned {
            payload
        } else {
            data_item_signature_payload(
                signature_type,
                &[0; 512],
                &target,
                &anchor,
                raw_tags,
                data_hash,
            )
        };
        ensure!(
            sha256(&[&identity_payload]) == *expected_id,
            "data item content ID does not match its content"
        );
    }
    let (signature_bytes, owner_bytes) = if unsigned {
        // AO unsigned IDs commit to the preimage. They carry no signer metadata.
        (Bytes::new(), Bytes::new())
    } else {
        cpu_work(move || {
            verify_data_item_signature(signature_type, &owner, &signature, &payload)?;
            Ok((signature, owner))
        })
        .await?
    };

    Ok(VerifiedItem {
        data,
        data_offset: cursor,
        item_size,
        body_hash,
        signature_type,
        signature: signature_bytes,
        owner: owner_bytes,
        target,
        anchor,
        tags,
    })
}

fn item_content_type(tags: &[ItemTag]) -> Result<String> {
    for tag in tags {
        if tag.name.as_ref().eq_ignore_ascii_case(b"Content-Type") {
            let value = HeaderValue::from_bytes(&tag.value)
                .context("invalid Content-Type tag")?
                .to_str()
                .context("non-ASCII Content-Type tag")?
                .to_owned();
            return Ok(value);
        }
    }
    Ok("application/octet-stream".to_owned())
}

fn parse_avro_tags(bytes: &axum::body::Bytes, expected_count: usize) -> Result<Vec<ItemTag>> {
    if expected_count == 0 && (bytes.is_empty() || bytes.as_ref() == [0, 0]) {
        return Ok(Vec::new());
    }
    let mut cursor = 0;
    let mut tags = Vec::with_capacity(expected_count);
    loop {
        // arbundles reads past the end as zero, so signers can omit the closing block count.
        if cursor == bytes.len() {
            break;
        }
        let block_count = read_avro_long(bytes, &mut cursor)?;
        if block_count == 0 {
            break;
        }
        let count = block_count
            .checked_abs()
            .context("Avro tag block count overflow")?;
        let count = usize::try_from(count).context("Avro tag block count is too large")?;
        ensure!(
            tags.len().saturating_add(count) <= expected_count,
            "Avro tag count exceeds declared count"
        );
        let block_end = if block_count < 0 {
            let block_size = read_avro_long(bytes, &mut cursor)?;
            ensure!(block_size >= 0, "Avro tag block size is negative");
            let block_size =
                usize::try_from(block_size).context("Avro tag block size is too large")?;
            Some(
                cursor
                    .checked_add(block_size)
                    .context("Avro tag block size overflow")?,
            )
        } else {
            None
        };

        for _ in 0..count {
            let name_len = read_avro_length(bytes, &mut cursor, "Avro tag name")?;
            ensure!(
                name_len <= MAX_DATA_ITEM_TAG_NAME_BYTES,
                "data item tag name exceeds limit"
            );
            let name = take(bytes, &mut cursor, name_len, "Avro tag name")?;
            let value_len = read_avro_length(bytes, &mut cursor, "Avro tag value")?;
            ensure!(
                value_len <= MAX_DATA_ITEM_TAG_VALUE_BYTES,
                "data item tag value exceeds limit"
            );
            let value = take(bytes, &mut cursor, value_len, "Avro tag value")?;
            tags.push(ItemTag {
                name: bytes.slice_ref(name),
                value: bytes.slice_ref(value),
            });
        }
        if let Some(block_end) = block_end {
            ensure!(cursor == block_end, "Avro tag block size mismatch");
        }
    }
    ensure!(
        cursor == bytes.len(),
        "Avro tag bytes contain trailing data"
    );
    ensure!(
        tags.len() == expected_count,
        "Avro tag count does not match declared count"
    );
    Ok(tags)
}

fn read_avro_length(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<usize> {
    let length = read_avro_long(bytes, cursor)?;
    ensure!(length >= 0, "{label} length is negative");
    usize::try_from(length).with_context(|| format!("{label} length is too large"))
}

fn read_avro_long(bytes: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut encoded = 0u64;
    for index in 0..10 {
        let byte = take(bytes, cursor, 1, "Avro long")?[0];
        if index == 9 {
            ensure!(byte <= 1, "Avro long overflows i64");
        }
        encoded |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(((encoded >> 1) as i64) ^ -((encoded & 1) as i64));
        }
    }
    bail!("Avro long is malformed")
}

fn read_optional_32<'a>(bytes: &'a [u8], cursor: &mut usize, label: &str) -> Result<&'a [u8]> {
    match take(bytes, cursor, 1, label)?[0] {
        0 => Ok(&[]),
        1 => take(bytes, cursor, 32, label),
        _ => bail!("{label} flag is invalid"),
    }
}

fn read_le_u16(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u16> {
    Ok(u16::from_le_bytes(
        take(bytes, cursor, 2, label)?.try_into().unwrap(),
    ))
}

fn read_le_u64(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u64> {
    Ok(u64::from_le_bytes(
        take(bytes, cursor, 8, label)?.try_into().unwrap(),
    ))
}

fn read_u256_usize(bytes: &[u8], label: &str) -> Result<usize> {
    ensure!(bytes.len() == 32, "{label} has the wrong width");
    ensure!(
        bytes[8..].iter().all(|byte| *byte == 0),
        "{label} exceeds u64"
    );
    usize::try_from(u64::from_le_bytes(bytes[..8].try_into().unwrap()))
        .with_context(|| format!("{label} exceeds usize"))
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize, label: &str) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .with_context(|| format!("{label} offset overflow"))?;
    let value = bytes
        .get(*cursor..end)
        .with_context(|| format!("{label} is truncated"))?;
    *cursor = end;
    Ok(value)
}

fn verify_data_item_signature(
    signature_type: u16,
    owner: &[u8],
    signature: &[u8],
    payload: &[u8],
) -> Result<()> {
    match signature_type {
        1 => verify_rsa_pss(owner, signature, payload, "data item"),
        2 => verify_ed25519(owner, signature, payload),
        3 => verify_ethereum(owner, signature, payload),
        4 => verify_ed25519(owner, signature, hex(payload).as_bytes()),
        5 => verify_ed25519(
            owner,
            signature,
            format!("APTOS\nmessage: {}\nnonce: bundlr", hex(payload)).as_bytes(),
        ),
        6 => verify_aptos_multisignature(owner, signature, payload),
        7 => verify_typed_ethereum(owner, signature, payload),
        _ => Err(UnsupportedSignatureType(signature_type).into()),
    }
}

fn verify_ed25519(owner: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    let owner: &[u8; 32] = owner
        .try_into()
        .context("invalid Ed25519 data item owner length")?;
    let signature =
        Ed25519Signature::try_from(signature).context("invalid Ed25519 signature length")?;
    let key = Ed25519VerifyingKey::from_bytes(owner).context("invalid Ed25519 data item owner")?;
    key.verify_strict(message, &signature)
        .context("data item signature verification failed")
}

fn verify_ethereum(owner: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    ensure!(signature.len() == 65, "invalid Ethereum signature length");
    let key = Secp256k1VerifyingKey::from_sec1_bytes(owner)
        .context("invalid Ethereum data item owner")?;
    let signature = Secp256k1Signature::try_from(&signature[..64])
        .context("invalid Ethereum data item signature")?;
    key.verify_prehash(&ethereum_message_hash(message), &signature)
        .context("data item signature verification failed")
}

fn ethereum_message_hash(message: &[u8]) -> [u8; 32] {
    let length = message.len().to_string();
    keccak256(&[
        b"\x19Ethereum Signed Message:\n",
        length.as_bytes(),
        message,
    ])
}

fn verify_aptos_multisignature(owner: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    ensure!(owner.len() == 1_025, "invalid Aptos multisig owner length");
    ensure!(
        signature.len() == 2_052,
        "invalid Aptos multisig signature length"
    );
    let threshold = usize::from(owner[1_024]);
    ensure!(
        (1..=32).contains(&threshold),
        "invalid Aptos multisig threshold"
    );
    let bitmap = &signature[2_048..];
    let signature_count = bitmap.iter().map(|byte| byte.count_ones()).sum::<u32>() as usize;
    ensure!(
        signature_count >= threshold,
        "Aptos multisig threshold is not met"
    );

    for index in 0..32 {
        if bitmap[index / 8] & (0x80 >> (index % 8)) != 0 {
            verify_ed25519(
                &owner[index * 32..(index + 1) * 32],
                &signature[index * 64..(index + 1) * 64],
                message,
            )?;
        }
    }
    Ok(())
}

fn verify_typed_ethereum(owner: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    ensure!(
        signature.len() == 65,
        "invalid typed Ethereum signature length"
    );
    let address = ethereum_address_from_owner(owner)?;
    let recovery_id = match signature[64] {
        value @ 0..=1 => value,
        value @ 27..=28 => value - 27,
        _ => bail!("invalid typed Ethereum recovery ID"),
    };
    let signature = Secp256k1Signature::try_from(&signature[..64])
        .context("invalid typed Ethereum data item signature")?;
    let key = Secp256k1VerifyingKey::recover_from_prehash(
        &typed_ethereum_message_hash(message, &address),
        &signature,
        RecoveryId::try_from(recovery_id).context("invalid typed Ethereum recovery ID")?,
    )
    .context("typed Ethereum data item signature recovery failed")?;
    let public_key = key.to_sec1_point(false);
    let recovered = keccak256(&[&public_key.as_bytes()[1..]]);
    ensure!(
        recovered[12..] == address,
        "data item signature verification failed"
    );
    Ok(())
}

fn typed_ethereum_message_hash(message: &[u8], address: &[u8; 20]) -> [u8; 32] {
    let domain_type = keccak256(&[b"EIP712Domain(string name,string version)"]);
    let domain_name = keccak256(&[b"Bundlr"]);
    let domain_version = keccak256(&[b"1"]);
    let domain = keccak256(&[&domain_type, &domain_name, &domain_version]);
    let message_type = keccak256(&[b"Bundlr(bytes Transaction hash,address address)"]);
    let transaction_hash = keccak256(&[message]);
    let mut encoded_address = [0; 32];
    encoded_address[12..].copy_from_slice(address);
    let value = keccak256(&[&message_type, &transaction_hash, &encoded_address]);
    keccak256(&[b"\x19\x01", &domain, &value])
}

fn ethereum_address_from_owner(owner: &[u8]) -> Result<[u8; 20]> {
    ensure!(
        owner.len() == 42 && owner[..2].eq_ignore_ascii_case(b"0x"),
        "invalid typed Ethereum data item owner"
    );
    let mut address = [0; 20];
    for (byte, encoded) in address.iter_mut().zip(owner[2..].chunks_exact(2)) {
        *byte = decode_hex_nibble(encoded[0])
            .and_then(|high| decode_hex_nibble(encoded[1]).map(|low| high << 4 | low))
            .context("invalid typed Ethereum data item owner")?;
    }
    Ok(address)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak256::default();
    for part in parts {
        sha3::Digest::update(&mut hasher, part);
    }
    sha3::Digest::finalize(hasher).into()
}

struct TxPath {
    data_root: [u8; 32],
    start_bound: u128,
    end_offset: u128,
    size: u128,
}

fn validate_tx_path(
    tx_root: &[u8; 32],
    absolute_offset: u128,
    block_weave_size: u128,
    previous_weave_size: u128,
    path: &[u8],
) -> Result<TxPath> {
    ensure!(path.len() >= LEAF_SIZE, "tx_path is too short");
    ensure!(
        (path.len() - LEAF_SIZE).is_multiple_of(BRANCH_SIZE),
        "tx_path length is malformed"
    );
    ensure!(block_weave_size > previous_weave_size, "invalid block size");
    ensure!(
        absolute_offset > previous_weave_size && absolute_offset <= block_weave_size,
        "requested offset is outside block"
    );

    let block_size = block_weave_size - previous_weave_size;
    let target = absolute_offset - previous_weave_size - 1;
    let mut left_bound = 0u128;
    let mut right_bound = block_size;
    let mut current_hash = *tx_root;
    let mut cursor = 0usize;

    while path.len() - cursor > LEAF_SIZE {
        ensure!(
            cursor + BRANCH_SIZE <= path.len(),
            "truncated tx_path branch"
        );
        let left: [u8; 32] = path[cursor..cursor + HASH_SIZE].try_into().unwrap();
        let right: [u8; 32] = path[cursor + HASH_SIZE..cursor + HASH_SIZE * 2]
            .try_into()
            .unwrap();
        let note = &path[cursor + HASH_SIZE * 2..cursor + BRANCH_SIZE];
        ensure!(
            hash_branch(&left, &right, note) == current_hash,
            "invalid tx_path branch"
        );
        let offset = note_to_u128(note)?;
        cursor += BRANCH_SIZE;

        if target < offset {
            current_hash = left;
            right_bound = right_bound.min(offset);
        } else {
            current_hash = right;
            left_bound = left_bound.max(offset);
        }
    }

    ensure!(cursor + LEAF_SIZE == path.len(), "truncated tx_path leaf");
    let data_root: [u8; 32] = path[cursor..cursor + HASH_SIZE].try_into().unwrap();
    let note = &path[cursor + HASH_SIZE..cursor + LEAF_SIZE];
    ensure!(
        hash_leaf(&data_root, note) == current_hash,
        "invalid tx_path leaf"
    );
    let relative_end = note_to_u128(note)?;
    ensure!(
        relative_end > left_bound,
        "tx_path has an empty transaction"
    );
    ensure!(
        relative_end <= right_bound,
        "tx_path end exceeds its branch"
    );

    Ok(TxPath {
        data_root,
        start_bound: previous_weave_size + left_bound,
        end_offset: previous_weave_size + relative_end,
        size: relative_end - left_bound,
    })
}

#[derive(Clone, Copy)]
enum SplitCheck {
    None,
    Strict,
    Relaxed,
}

#[derive(Clone, Copy)]
struct DataContext {
    data_size: u128,
    is_rightmost: Option<bool>,
    left_shift: u128,
    check_borders: bool,
    check_split: SplitCheck,
    allow_rebase: bool,
    rebase_depth: u8,
}

struct DataPath {
    start: u128,
    end: u128,
    data_hash: [u8; 32],
}

fn validate_data_path(
    data_root: &[u8; 32],
    data_size: u128,
    relative_offset: u128,
    absolute_offset: u128,
    path: &[u8],
) -> Result<DataPath> {
    ensure!(data_size > 0, "data_path has zero data size");
    ensure!(
        relative_offset < data_size,
        "data_path offset is outside transaction"
    );
    ensure!(path.len() >= LEAF_SIZE, "data_path is too short");

    let (check_borders, check_split, allow_rebase) =
        if absolute_offset >= MERKLE_REBASE_SUPPORT_THRESHOLD {
            (true, SplitCheck::Relaxed, true)
        } else if absolute_offset >= STRICT_DATA_SPLIT_THRESHOLD {
            (true, SplitCheck::Strict, false)
        } else {
            (false, SplitCheck::None, false)
        };
    let context = DataContext {
        data_size,
        is_rightmost: None,
        left_shift: 0,
        check_borders,
        check_split,
        allow_rebase,
        rebase_depth: 0,
    };

    walk_rebased_data_path(
        Some(data_root),
        relative_offset,
        0,
        data_size,
        path,
        context,
    )
}

fn walk_rebased_data_path(
    root: Option<&[u8; 32]>,
    target: u128,
    left_bound: u128,
    right_bound: u128,
    path: &[u8],
    context: DataContext,
) -> Result<DataPath> {
    let rebased =
        context.allow_rebase && path.len() >= 128 && path[..32].iter().all(|byte| *byte == 0);
    if !rebased {
        return walk_data_path(
            root.context("missing data_path root")?,
            target,
            left_bound,
            right_bound,
            path,
            context,
        );
    }

    ensure!(
        context.rebase_depth < 64,
        "data_path rebasing depth exceeded"
    );
    let left: [u8; 32] = path[32..64].try_into().unwrap();
    let right: [u8; 32] = path[64..96].try_into().unwrap();
    let note = &path[96..128];
    if let Some(root) = root {
        ensure!(
            hash_branch(&left, &right, note) == *root,
            "invalid rebase branch"
        );
    }
    let boundary = note_to_u128(note)?;

    let (next_root, next_target, next_right, next_shift) = if target < boundary {
        let adjusted = right_bound.min(boundary);
        ensure!(adjusted >= left_bound, "invalid left rebase boundary");
        (
            left,
            target
                .checked_sub(left_bound)
                .context("rebase target underflow")?,
            adjusted - left_bound,
            context.left_shift + left_bound,
        )
    } else {
        let adjusted = left_bound.max(boundary);
        ensure!(right_bound >= adjusted, "invalid right rebase boundary");
        (
            right,
            target
                .checked_sub(adjusted)
                .context("rebase target underflow")?,
            right_bound - adjusted,
            context.left_shift + adjusted,
        )
    };
    let next_context = DataContext {
        left_shift: next_shift,
        is_rightmost: None,
        rebase_depth: context.rebase_depth + 1,
        ..context
    };

    walk_rebased_data_path(
        Some(&next_root),
        next_target,
        0,
        next_right,
        &path[128..],
        next_context,
    )
}

fn walk_data_path(
    root: &[u8; 32],
    target: u128,
    left_bound: u128,
    right_bound: u128,
    path: &[u8],
    context: DataContext,
) -> Result<DataPath> {
    ensure!(right_bound > 0, "data_path has empty bounds");
    let mut left = left_bound;
    let mut right = right_bound;
    let mut current_hash = *root;
    let mut cursor = 0usize;
    let mut is_rightmost = context.is_rightmost;

    while path.len() - cursor > LEAF_SIZE {
        ensure!(
            cursor + BRANCH_SIZE <= path.len(),
            "truncated data_path branch"
        );
        let left_hash: [u8; 32] = path[cursor..cursor + HASH_SIZE].try_into().unwrap();
        let right_hash: [u8; 32] = path[cursor + HASH_SIZE..cursor + HASH_SIZE * 2]
            .try_into()
            .unwrap();
        let note = &path[cursor + HASH_SIZE * 2..cursor + BRANCH_SIZE];
        ensure!(
            hash_branch(&left_hash, &right_hash, note) == current_hash,
            "invalid data_path branch"
        );
        let boundary = note_to_u128(note)?;
        cursor += BRANCH_SIZE;

        if target < boundary {
            current_hash = left_hash;
            right = right.min(boundary);
            is_rightmost = Some(false);
        } else {
            current_hash = right_hash;
            left = left.max(boundary);
            if is_rightmost.is_none() {
                is_rightmost = Some(true);
            }
        }
    }

    ensure!(cursor + LEAF_SIZE == path.len(), "truncated data_path leaf");
    let data_hash: [u8; 32] = path[cursor..cursor + HASH_SIZE].try_into().unwrap();
    let note = &path[cursor + HASH_SIZE..cursor + LEAF_SIZE];
    let leaf_end = note_to_u128(note)?;
    ensure!(
        hash_leaf(&data_hash, note) == current_hash,
        "invalid data_path leaf"
    );

    if context.check_borders {
        ensure!(
            leaf_end.saturating_sub(left) <= MAX_CHUNK_SIZE
                && right.saturating_sub(left) <= MAX_CHUNK_SIZE,
            "data_path violates chunk borders"
        );
    }
    validate_split(leaf_end, left, right, is_rightmost, context)?;

    let start = context.left_shift + left;
    let end = context.left_shift + right.min(leaf_end).max(left + 1);
    ensure!(end > start, "data_path made no forward progress");

    Ok(DataPath {
        start,
        end,
        data_hash,
    })
}

fn validate_split(
    end: u128,
    left: u128,
    right: u128,
    is_rightmost: Option<bool>,
    context: DataContext,
) -> Result<()> {
    match context.check_split {
        SplitCheck::None => Ok(()),
        SplitCheck::Strict => {
            ensure!(end >= left, "invalid strict split bounds");
            let size = end - left;
            let valid = if size == MAX_CHUNK_SIZE {
                left.is_multiple_of(MAX_CHUNK_SIZE)
            } else if end == context.data_size {
                let border = (right / MAX_CHUNK_SIZE) * MAX_CHUNK_SIZE;
                !right.is_multiple_of(MAX_CHUNK_SIZE) && left <= border
            } else {
                left.is_multiple_of(MAX_CHUNK_SIZE)
                    && context.data_size.saturating_sub(left) > MAX_CHUNK_SIZE
                    && context.data_size.saturating_sub(left) < MAX_CHUNK_SIZE * 2
            };
            ensure!(valid, "data_path violates strict data split");
            Ok(())
        }
        SplitCheck::Relaxed => {
            let shifted_left = context.left_shift + left;
            let shifted_end = context.left_shift + end;
            let valid = if is_rightmost == Some(true) {
                shifted_left.is_multiple_of(MAX_CHUNK_SIZE)
                    || (shifted_left / MAX_CHUNK_SIZE + 1 == shifted_end / MAX_CHUNK_SIZE
                        && !shifted_end.is_multiple_of(MAX_CHUNK_SIZE))
            } else {
                shifted_left.is_multiple_of(MAX_CHUNK_SIZE)
            };
            ensure!(valid, "data_path violates relaxed data split");
            Ok(())
        }
    }
}

fn deep_hash_blob(bytes: &[u8]) -> [u8; 48] {
    let tag = Sha384::digest(format!("blob{}", bytes.len()).as_bytes());
    let data = Sha384::digest(bytes);
    sha384(&[&tag, &data])
}

fn deep_hash_list(items: &[[u8; 48]]) -> [u8; 48] {
    let mut accumulator: [u8; 48] =
        Sha384::digest(format!("list{}", items.len()).as_bytes()).into();
    for item in items {
        accumulator = sha384(&[&accumulator, item]);
    }
    accumulator
}

fn hash_branch(left: &[u8; 32], right: &[u8; 32], note: &[u8]) -> [u8; 32] {
    let left = sha256(&[left]);
    let right = sha256(&[right]);
    let note = sha256(&[note]);
    sha256(&[&left, &right, &note])
}

fn hash_leaf(data_hash: &[u8], note: &[u8]) -> [u8; 32] {
    let data_hash = sha256(&[data_hash]);
    let note = sha256(&[note]);
    sha256(&[&data_hash, &note])
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn note_to_u128(note: &[u8]) -> Result<u128> {
    ensure!(note.len() == NOTE_SIZE, "invalid Merkle note length");
    ensure!(
        note[..NOTE_SIZE - size_of::<u128>()]
            .iter()
            .all(|byte| *byte == 0),
        "Merkle note exceeds u128"
    );
    Ok(u128::from_be_bytes(
        note[NOTE_SIZE - size_of::<u128>()..].try_into().unwrap(),
    ))
}

fn decode_b64(value: &str, label: &str) -> Result<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .with_context(|| format!("invalid base64url {label}"))?;
    ensure!(
        URL_SAFE_NO_PAD.encode(&decoded) == value,
        "non-canonical base64url {label}"
    );
    Ok(decoded)
}

fn decode_fixed<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    decode_b64(value, label)?
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow::anyhow!("invalid {label} length: {}", bytes.len()))
}

fn parse_u128(value: &str, label: &str) -> Result<u128> {
    value
        .parse()
        .with_context(|| format!("invalid {label}: {value}"))
}

fn normalize_base_url(value: &str) -> Result<String> {
    let value = value.trim_end_matches('/');
    let url = Url::parse(value).context("invalid source URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "source URL must use HTTP(S)"
    );
    Ok(value.to_owned())
}

fn endpoint(base: &str, path: &str) -> String {
    format!("{base}/{}", path.trim_start_matches('/'))
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
    use k256::ecdsa::SigningKey as Secp256k1SigningKey;

    #[test]
    fn verifies_empty_transactions_and_rejects_size_root_mismatches() {
        let mut transaction: Transaction =
            serde_json::from_str(include_str!("../tests/fixtures/empty-transaction.json")).unwrap();
        verify_transaction(&transaction, &transaction.id, 1_000_000).unwrap();
        transaction.data_root = URL_SAFE_NO_PAD.encode([1; 32]);
        assert!(verify_transaction(&transaction, &transaction.id, 1_000_000).is_err());
        transaction.data_root.clear();
        transaction.data_size = "1".to_owned();
        assert!(verify_transaction(&transaction, &transaction.id, 1_000_000).is_err());
    }

    #[tokio::test]
    async fn only_ecdsa_metadata_requires_the_trusted_source() {
        use axum::{Router, http::StatusCode, response::IntoResponse};
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/protocol-transactions.json"))
                .unwrap();
        for (name, requires_trusted) in [
            ("public-format1-height34", false),
            ("format2-ecdsa", true),
            ("format2-rsa-denomination", false),
        ] {
            let case = fixtures["transactions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == name)
                .unwrap();
            let header = case["transaction"].clone();
            let id = header["id"].as_str().unwrap().to_owned();
            let height = case["height"].as_u64().unwrap();
            let available = Arc::new(AtomicBool::new(true));
            let mut servers = Vec::new();
            let mut urls = Vec::new();
            for trusted in [true, false] {
                let available = Arc::clone(&available);
                let header = header.clone();
                let router = Router::new().fallback(move || {
                    let header = header.clone();
                    let available = Arc::clone(&available);
                    async move {
                        if trusted && !available.load(Ordering::SeqCst) {
                            StatusCode::NOT_FOUND.into_response()
                        } else {
                            header.to_string().into_response()
                        }
                    }
                });
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                urls.push(format!("http://{}", listener.local_addr().unwrap()));
                servers.push(tokio::spawn(async move {
                    axum::serve(listener, router).await.unwrap();
                }));
            }
            let gateway = Gateway::new(
                Config::new(
                    &urls[0],
                    &urls[1],
                    vec![urls[1].clone()],
                    Duration::from_secs(2),
                    1,
                    1024 * 1024,
                )
                .unwrap(),
            )
            .unwrap();
            let remaining = AtomicUsize::new(usize::MAX);
            let verified = gateway
                .fetch_transaction(&id, height, &remaining)
                .await
                .unwrap();
            assert_eq!(
                URL_SAFE_NO_PAD.encode(verified.1.metadata.owner_address),
                case["owner_address"]
            );
            available.store(false, Ordering::SeqCst);
            let fallback = gateway.fetch_transaction(&id, height, &remaining).await;
            assert_eq!(fallback.is_err(), requires_trusted, "{name}");
            for server in servers {
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn outbound_chunk_requests_share_a_global_limit() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&active);
        let observed = Arc::clone(&peak);
        let app = axum::Router::new().fallback(move || {
            let active = Arc::clone(&counted);
            let peak = Arc::clone(&observed);
            async move {
                let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(count, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                r#"{"chunk":"","data_path":"","tx_path":""}"#
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(
            Config::new(
                &base,
                &base,
                vec![base.clone()],
                Duration::from_secs(10),
                1,
                1024,
            )
            .unwrap(),
        )
        .unwrap();
        let gateway = &gateway;
        let results = futures_util::future::join_all((1..=128).map(|offset| async move {
            let request =
                |source: String| async move { gateway.fetch_chunk(&source, offset).await };
            let fetches = peers::hedged_requests(
                &gateway.peers,
                offset,
                &gateway.config.chunk_sources,
                &request,
                gateway.config.request_timeout.min(CHUNK_DEADLINE),
            );
            tokio::pin!(fetches);
            fetches.next().await.unwrap().1
        }))
        .await;
        for result in results {
            result.unwrap();
        }
        assert!((2..=peers::CHUNK_ORIGIN_LIMIT).contains(&peak.load(Ordering::SeqCst)));
        server.abort();
    }

    #[tokio::test]
    async fn parked_packed_responses_do_not_starve_unpacked_sources() {
        let payload = b"verified chunk bytes";
        let mut end = [0; 32];
        end[16..].copy_from_slice(&(payload.len() as u128).to_be_bytes());
        let hash = sha256(&[payload]);
        let data_root = hash_leaf(&hash, &end);
        let tx_root = hash_leaf(&data_root, &end);
        let valid = serde_json::to_vec(&serde_json::json!({
            "chunk": URL_SAFE_NO_PAD.encode(payload),
            "data_path": URL_SAFE_NO_PAD.encode([hash.as_slice(), end.as_slice()].concat()),
            "tx_path": URL_SAFE_NO_PAD.encode([data_root.as_slice(), end.as_slice()].concat()),
        }))
        .unwrap();
        let packed = serde_json::to_vec(&serde_json::json!({
            "chunk": "",
            "data_path": "",
            "tx_path": "",
            "packing": format!("replica_2_9_{}", URL_SAFE_NO_PAD.encode([0; 32])),
        }))
        .unwrap();
        let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&hits);
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let host = request.headers()["host"].to_str().unwrap()[..1].to_owned();
            let body = if host == "a" {
                valid.clone()
            } else {
                packed.clone()
            };
            recorded.lock().unwrap().push(host);
            async move { body }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // Only `a` serves unpacked bytes. The packed sources rank ahead of it.
        let sources: Vec<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|host| format!("http://{host}.example.com:{}", address.port()))
            .collect();
        let mut gateway = Gateway::new(
            Config::new(
                &sources[0],
                &sources[0],
                sources.clone(),
                Duration::from_secs(4),
                1,
                1024,
            )
            .unwrap(),
        )
        .unwrap();
        let mut client = reqwest::Client::builder().no_proxy();
        for host in ["a", "b", "c", "d"] {
            client = client.resolve(&format!("{host}.example.com"), address);
        }
        gateway.client = client.build().unwrap();
        // Ranking creates the stats that the results below update. It also steps past the
        // exploration probe, which would otherwise launch `a` first.
        gateway.peers.chunk_candidates(1001, &sources).unwrap();
        for source in &sources[1..] {
            let fast = Duration::from_millis(1);
            gateway
                .peers
                .record_chunk_result(source, Some((fast, fast, 262_144)));
        }
        let geometry = BlockGeometry {
            tx_root,
            block_weave_size: 1100,
            previous_weave_size: 1000,
        };
        let fetched = BACKGROUND_CPU
            .scope((), async {
                let _busy = packing::Job::acquire(tokio_util::sync::CancellationToken::new())
                    .await
                    .unwrap();
                gateway.fetch_verified_chunk_inner(1001, geometry).await
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.source_host, "a.example.com");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.last().map(String::as_str), Some("a"), "{hits:?}");
        for host in ["b", "c", "d"] {
            assert!(hits.iter().any(|hit| hit == host), "{hits:?}");
        }
        assert_eq!(fetched.proof.bytes.as_ref(), payload);
        server.abort();
    }

    #[tokio::test]
    async fn packed_only_chunks_wait_for_unpacking_until_the_chunk_deadline() {
        let packed = serde_json::to_vec(&serde_json::json!({
            "chunk": "",
            "data_path": "",
            "tx_path": "",
            "packing": format!("replica_2_9_{}", URL_SAFE_NO_PAD.encode([0; 32])),
        }))
        .unwrap();
        let app = axum::Router::new().fallback(move || {
            let body = packed.clone();
            async move { body }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sources: Vec<_> = ["a", "b", "c"]
            .iter()
            .map(|host| format!("http://{host}.example.com:{}", address.port()))
            .collect();
        let mut gateway = Gateway::new(
            Config::new(
                &sources[0],
                &sources[0],
                sources.clone(),
                Duration::from_secs(4),
                1,
                1024,
            )
            .unwrap(),
        )
        .unwrap();
        let mut client = reqwest::Client::builder().no_proxy();
        for host in ["a", "b", "c"] {
            client = client.resolve(&format!("{host}.example.com"), address);
        }
        gateway.client = client.build().unwrap();
        let geometry = BlockGeometry {
            tx_root: [0; 32],
            block_weave_size: 1100,
            previous_weave_size: 1000,
        };
        // The lane frees up after every peer deadline (1 s) but well inside the chunk deadline.
        let error = BACKGROUND_CPU
            .scope((), async {
                let busy = packing::Job::acquire(tokio_util::sync::CancellationToken::new())
                    .await
                    .unwrap();
                let release = async {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    drop(busy);
                };
                tokio::join!(release, gateway.fetch_verified_chunk_inner(1001, geometry)).1
            })
            .await
            .err()
            .unwrap();
        let failures = error.downcast_ref::<AttemptFailures>().unwrap();
        // The parked packed response got the unpacking lane and reached proof verification.
        assert!(
            failures
                .errors
                .iter()
                .any(|error| format!("{error:#}").ends_with("tx_path is too short")),
            "{error:#}"
        );
        server.abort();
    }

    pub(super) fn note(value: u128) -> [u8; 32] {
        let mut note = [0; 32];
        note[16..].copy_from_slice(&value.to_be_bytes());
        note
    }

    fn encode_data_item(
        signature_type: u16,
        signature: &[u8],
        owner: &[u8],
        data: &[u8],
        raw_tags: &[u8],
        tag_count: u64,
    ) -> Vec<u8> {
        let mut item = Vec::new();
        item.extend_from_slice(&signature_type.to_le_bytes());
        item.extend_from_slice(signature);
        item.extend_from_slice(owner);
        item.extend_from_slice(&[0, 0]);
        item.extend_from_slice(&tag_count.to_le_bytes());
        item.extend_from_slice(&(raw_tags.len() as u64).to_le_bytes());
        item.extend_from_slice(raw_tags);
        item.extend_from_slice(data);
        item
    }

    pub(super) fn signed_data_item(data: &[u8], tags: &[(&[u8], &[u8])]) -> (Vec<u8>, [u8; 32]) {
        let mut raw_tags = Vec::new();
        let write_length = |bytes: &mut Vec<u8>, length: usize| {
            let mut value = (length as u64) << 1;
            while value >= 0x80 {
                bytes.push(value as u8 | 0x80);
                value >>= 7;
            }
            bytes.push(value as u8);
        };
        if !tags.is_empty() {
            write_length(&mut raw_tags, tags.len());
            for (name, value) in tags {
                write_length(&mut raw_tags, name.len());
                raw_tags.extend_from_slice(name);
                write_length(&mut raw_tags, value.len());
                raw_tags.extend_from_slice(value);
            }
        }
        raw_tags.push(0);
        let key = Ed25519SigningKey::from_bytes(&[2; 32]);
        let owner = key.verifying_key().to_bytes();
        let payload =
            data_item_signature_payload(2, &owner, &[], &[], &raw_tags, deep_hash_blob(data));
        let signature = key.sign(&payload).to_bytes();
        (
            encode_data_item(2, &signature, &owner, data, &raw_tags, tags.len() as u64),
            sha256(&[&signature]),
        )
    }

    pub(super) fn encode_bundle(items: &[&[u8]]) -> Vec<u8> {
        let mut bundle = Vec::new();
        bundle.extend_from_slice(&(items.len() as u64).to_le_bytes());
        bundle.extend_from_slice(&[0; 24]);
        for item in items {
            bundle.extend_from_slice(&(item.len() as u64).to_le_bytes());
            bundle.extend_from_slice(&[0; 24]);
            let signature_type = u16::from_le_bytes(item[..2].try_into().unwrap());
            let (size, _) = data_item_signature_sizes(signature_type).unwrap();
            bundle.extend_from_slice(&sha256(&[&item[2..2 + size]]));
        }
        for item in items {
            bundle.extend_from_slice(item);
        }
        bundle
    }

    pub(super) async fn spooled_content(bytes: &[u8]) -> content::Content {
        let budget = Arc::new(content::SpoolBudget::new(bytes.len()));
        let mut writer = content::ContentWriter::new(bytes.len(), 1, budget)
            .await
            .unwrap();
        for chunk in bytes.chunks(64 * 1024) {
            writer.write(chunk).await.unwrap();
        }
        writer.finish().await.unwrap().0
    }

    #[tokio::test]
    async fn streamed_nested_items_verify_beyond_spool_and_payload_limits() {
        use std::sync::atomic::Ordering;
        let payload = vec![42; 128 * 1024];
        let (child, child_id) = signed_data_item(&payload, &[]);
        let inner = encode_bundle(&[&child]);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let (parent, parent_id) = signed_data_item(&inner, tags);
        let bytes = encode_bundle(&[&parent]);
        let (mut gateway, _, corrupt, server, requests) =
            retrieval_fixture(&bytes, tags, None).await;
        gateway.config.max_data_size = 1;
        gateway.config.max_memory_data_size = 1;
        gateway.config.max_spool_bytes = 1;
        gateway.spool_budget = Arc::new(SpoolBudget::new(1));
        let end = note(bytes.len() as u128);
        let data_root = hash_leaf(&sha256(&[&bytes]), &end);
        let geometry = Geometry {
            tx_root: hash_leaf(&data_root, &end),
            data_root,
            block_weave_size: bytes.len() as u128,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: bytes.len() as u128,
            data_size: bytes.len() as u128,
        };
        let content =
            Content::streamed(streaming::ChunkSource::new(&gateway, geometry), bytes.len());
        let (verified_parent, _) =
            verify_bundle_item(content, crate::BundleFormat::Binary, &parent_id, None, None)
                .await
                .unwrap();
        let (verified_child, _) = verify_bundle_item(
            verified_parent.data,
            crate::BundleFormat::Binary,
            &child_id,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            verified_child
                .data
                .read_all(payload.len())
                .await
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        corrupt.store(true, Ordering::SeqCst);
        let content =
            Content::streamed(streaming::ChunkSource::new(&gateway, geometry), bytes.len());
        assert!(
            verify_bundle_item(content, BundleFormat::Binary, &parent_id, None, None)
                .await
                .is_err()
        );
        server.abort();
    }

    pub(super) fn binary_chunk_fixture(chunk: &[u8], tx_path: &[u8], data_path: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for field in [chunk, tx_path, data_path] {
            body.extend_from_slice(&(field.len() as u32).to_be_bytes()[1..]);
            body.extend_from_slice(field);
        }
        body.push(8);
        body.extend_from_slice(b"unpacked");
        body
    }

    #[test]
    fn binary_chunk_framing_preserves_proofs_and_rejects_invalid_fields() {
        let payload = b"binary chunk";
        let end = note(payload.len() as u128);
        let hash = sha256(&[payload]);
        let root = hash_leaf(&hash, &end);
        let tx_path = [root.as_slice(), end.as_slice()].concat();
        let data_path = [hash.as_slice(), end.as_slice()].concat();
        let geometry = Geometry {
            tx_root: hash_leaf(&root, &end),
            data_root: root,
            block_weave_size: payload.len() as u128,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: payload.len() as u128,
            data_size: payload.len() as u128,
        };
        let binary = binary_chunk_fixture(payload, &tx_path, &data_path);
        let chunk = decode_binary_chunk(binary.clone().into()).unwrap();
        assert_eq!(
            verify_chunk_range(chunk, 1, 0, &geometry)
                .unwrap()
                .bytes
                .as_ref(),
            payload
        );

        let mut corrupt = binary.clone();
        corrupt[3] ^= 1;
        let chunk = decode_binary_chunk(corrupt.into()).unwrap();
        assert!(verify_chunk_range(chunk, 1, 0, &geometry).is_err());

        let mut trailing = binary.clone();
        trailing.push(0);
        let mut packed = binary.clone();
        *packed.last_mut().unwrap() = b'x';
        for invalid in [
            binary[..binary.len() - 1].to_vec(),
            trailing,
            packed,
            binary_chunk_fixture(&vec![0; MAX_CHUNK_SIZE as usize + 1], &tx_path, &data_path),
            binary_chunk_fixture(payload, &vec![0; MAX_PROOF_BYTES + 1], &data_path),
            binary_chunk_fixture(payload, &tx_path, &vec![0; MAX_PROOF_BYTES + 1]),
        ] {
            assert!(decode_binary_chunk(invalid.into()).is_err());
        }
    }

    #[tokio::test]
    async fn gzip_chunk_transport_bounds_decoding_and_counts_transferred_bytes() {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        let payload = vec![7; 64 * 1024];
        let end = note(payload.len() as u128);
        let hash = sha256(&[&payload]);
        let root = hash_leaf(&hash, &end);
        let json = serde_json::to_vec(&serde_json::json!({
            "chunk": URL_SAFE_NO_PAD.encode(&payload),
            "tx_path": URL_SAFE_NO_PAD.encode([root.as_slice(), end.as_slice()].concat()),
            "data_path": URL_SAFE_NO_PAD.encode([hash.as_slice(), end.as_slice()].concat()),
        }))
        .unwrap();
        let gzip = |bytes: &[u8]| {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        };
        let encoded = gzip(&json);
        let wire_bytes = encoded.len();
        let truncated = encoded[..encoded.len() - 1].to_vec();
        let mut oversized = vec![b' '; MAX_JSON_BYTES];
        oversized.extend_from_slice(&json);
        let replies = [encoded, truncated, gzip(&oversized)];
        let mode = Arc::new(AtomicUsize::new(0));
        let selected = Arc::clone(&mode);
        let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
            let valid_headers = headers.get("accept-encoding").is_some_and(|v| v == "gzip")
                && headers.get("x-packing").is_some_and(|v| v == "unpacked");
            let body = replies[selected.load(Ordering::Relaxed)].clone();
            async move {
                axum::http::Response::builder()
                    .status(if valid_headers { 200 } else { 400 })
                    .header("content-encoding", "gzip")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let gateway = Gateway::new(
            Config::new(
                &url,
                &url,
                vec![url.clone()],
                Duration::from_secs(5),
                1,
                payload.len(),
            )
            .unwrap(),
        )
        .unwrap();
        let geometry = Geometry {
            tx_root: hash_leaf(&root, &end),
            data_root: root,
            block_weave_size: payload.len() as u128,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: payload.len() as u128,
            data_size: payload.len() as u128,
        };
        let transferred = Arc::new(AtomicU64::new(0));
        let profile =
            profiling::Profile::new("gzip-chunk".to_owned(), Some(Arc::clone(&transferred)));
        profiling::scope(Some(profile), async {
            let (chunk, _, _) = gateway.fetch_chunk(&url, 1).await.unwrap();
            assert_eq!(
                verify_chunk_range(chunk, 1, 0, &geometry)
                    .unwrap()
                    .bytes
                    .as_ref(),
                payload
            );
            let bytes = streaming::ChunkSource::new(&gateway, geometry)
                .read_at(0, payload.len())
                .await
                .unwrap();
            assert_eq!(bytes.as_ref(), payload);
        })
        .await;
        assert_eq!(transferred.load(Ordering::Relaxed), 2 * wire_bytes as u64);
        for invalid in [1, 2] {
            mode.store(invalid, Ordering::Relaxed);
            assert!(gateway.fetch_chunk(&url, 1).await.is_err());
        }
    }

    fn tree(chunks: &[&[u8]], start: usize) -> ([u8; 32], Vec<Vec<u8>>) {
        if chunks.len() == 1 {
            let hash = sha256(&[chunks[0]]);
            let end = note((start + chunks[0].len()) as u128);
            return (
                hash_leaf(&hash, &end),
                vec![[hash.as_slice(), &end].concat()],
            );
        }
        let mid = chunks.len() / 2;
        let boundary = start + chunks[..mid].iter().map(|chunk| chunk.len()).sum::<usize>();
        let (left, left_paths) = tree(&chunks[..mid], start);
        let (right, right_paths) = tree(&chunks[mid..], boundary);
        let boundary = note(boundary as u128);
        let branch = [left.as_slice(), &right, &boundary].concat();
        let paths = left_paths
            .into_iter()
            .chain(right_paths)
            .map(|path| [branch.as_slice(), &path].concat())
            .collect();
        (hash_branch(&left, &right, &boundary), paths)
    }
    #[tokio::test]
    async fn streamed_read_ahead_overlaps_fetches_and_preserves_verification() {
        use axum::{Router, extract::Path, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct Requests {
            active: AtomicUsize,
            peak: AtomicUsize,
            fault: AtomicUsize,
            started: AtomicUsize,
            first_pair: tokio::sync::Notify,
        }
        let payload: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i / 8191) as u8).collect();
        let (item, id) = signed_data_item(&payload, &[]);
        let bytes = encode_bundle(&[&item]);
        // Uneven proof boundaries force read-ahead ranges to join multiple verified chunks.
        let chunks: Vec<_> = bytes.chunks(192 * 1024).collect();
        let (data_root, paths) = tree(&chunks, 0);
        let end = note(bytes.len() as u128);
        let tx_path = URL_SAFE_NO_PAD.encode([data_root.as_slice(), &end].concat());
        let replies: Vec<_> = chunks
            .iter()
            .zip(paths)
            .map(|(chunk, path)| {
                serde_json::json!({
                    "chunk": URL_SAFE_NO_PAD.encode(chunk),
                    "data_path": URL_SAFE_NO_PAD.encode(path),
                    "tx_path": tx_path,
                })
            })
            .collect();
        let requests = Arc::new(Requests::default());
        let observed = Arc::clone(&requests);
        let app = Router::new().route(
            "/chunk/{offset}",
            get(move |Path(offset): Path<usize>| {
                let index = (offset - 1) / (192 * 1024);
                let mut reply = replies[index].clone();
                let requests = Arc::clone(&observed);
                async move {
                    let active = requests.active.fetch_add(1, Ordering::SeqCst) + 1;
                    requests.peak.fetch_max(active, Ordering::SeqCst);
                    match requests.started.fetch_add(1, Ordering::SeqCst) {
                        0 => requests.first_pair.notified().await,
                        1 => requests.first_pair.notify_one(),
                        _ => {}
                    }
                    let fault = requests.fault.load(Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(if fault == 2 { 200 } else { 25 }))
                        .await;
                    requests.active.fetch_sub(1, Ordering::SeqCst);
                    if fault == 1 && index == 8 {
                        reply["chunk"] = serde_json::json!(URL_SAFE_NO_PAD.encode(b"corrupt"));
                    }
                    reply.to_string()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(
            Config::new(&url, &url, vec![url.clone()], Duration::from_secs(5), 1, 1).unwrap(),
        )
        .unwrap();
        let geometry = Geometry {
            tx_root: hash_leaf(&data_root, &end),
            data_root,
            block_weave_size: bytes.len() as u128,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: bytes.len() as u128,
            data_size: bytes.len() as u128,
        };
        let fresh =
            || Content::streamed(streaming::ChunkSource::new(&gateway, geometry), bytes.len());
        let hashes = tokio::time::timeout(Duration::from_secs(10), fresh().hashes())
            .await
            .expect("streamed hashing stalled")
            .unwrap();
        assert_eq!(hashes, (sha256(&[&bytes]), sha384(&[&bytes])));
        assert_eq!(
            requests.started.swap(0, Ordering::SeqCst),
            chunks.len(),
            "read-ahead fetched a proof chunk more than once"
        );
        let peak = requests.peak.load(Ordering::SeqCst);
        assert!((2..=8).contains(&peak), "peak in-flight requests: {peak}");
        requests.peak.store(0, Ordering::SeqCst);
        let hashes = tokio::time::timeout(
            Duration::from_secs(10),
            BACKGROUND_CPU.scope((), fresh().hashes()),
        )
        .await
        .expect("background read-ahead stalled")
        .unwrap();
        assert_eq!(hashes, (sha256(&[&bytes]), sha384(&[&bytes])));
        assert_eq!(
            requests.started.swap(0, Ordering::SeqCst),
            chunks.len(),
            "background read-ahead fetched a proof chunk more than once"
        );
        let peak = requests.peak.load(Ordering::SeqCst);
        assert!(
            (2..=64).contains(&peak),
            "background peak in-flight requests: {peak}"
        );
        let range = 137..bytes.len() - 83;
        let hashes = fresh()
            .slice(range.clone())
            .unwrap()
            .hashes()
            .await
            .unwrap();
        assert_eq!(
            hashes,
            (sha256(&[&bytes[range.clone()]]), sha384(&[&bytes[range]]))
        );
        assert_eq!(
            requests.started.load(Ordering::SeqCst),
            chunks.len(),
            "unaligned read-ahead fetched a proof chunk more than once"
        );
        let (verified, _) =
            verify_bundle_item(fresh(), crate::BundleFormat::Binary, &id, None, None)
                .await
                .unwrap();
        let mut reader = verified.data.reader().await.unwrap();
        let mut actual = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut actual)
            .await
            .unwrap();
        assert_eq!(actual, payload);
        requests.fault.store(1, Ordering::SeqCst);
        assert!(
            verify_bundle_item(fresh(), BundleFormat::Binary, &id, None, None)
                .await
                .is_err()
        );
        requests.fault.store(2, Ordering::SeqCst);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), fresh().hashes())
                .await
                .is_err()
        );
        server.abort();
    }

    pub(super) async fn retrieval_fixture(
        data: &[u8],
        tags: &[(&[u8], &[u8])],
        bundled_item: Option<(&str, usize)>,
    ) -> (
        Gateway,
        String,
        Arc<std::sync::atomic::AtomicBool>,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use axum::{Router, http::StatusCode, response::IntoResponse};
        use std::sync::atomic::{AtomicBool, Ordering};

        let height = FORK_2_9_HEIGHT + 1;
        let end = note(data.len() as u128);
        let chunks: Vec<_> = data.chunks(MAX_CHUNK_SIZE as usize).collect();
        let (data_root, paths) = if chunks.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let (root, paths) = tree(&chunks, 0);
            (root.to_vec(), paths)
        };
        let tag_hashes = tags
            .iter()
            .map(|(name, value)| deep_hash_list(&[deep_hash_blob(name), deep_hash_blob(value)]))
            .collect::<Vec<_>>();
        let digest = sha256(&[&deep_hash_list(&[
            deep_hash_blob(b"2"),
            deep_hash_blob(b""),
            deep_hash_blob(b"0"),
            deep_hash_blob(b"0"),
            deep_hash_blob(b""),
            deep_hash_list(&tag_hashes),
            deep_hash_blob(data.len().to_string().as_bytes()),
            deep_hash_blob(&data_root),
        ])]);
        let key = Secp256k1SigningKey::from_slice(&[3; 32]).unwrap();
        let (signature, recovery_id) = key.sign_prehash_recoverable(&digest);
        let mut signature = signature.to_bytes().to_vec();
        signature.push(recovery_id.to_byte());
        let id = URL_SAFE_NO_PAD.encode(sha256(&[&signature]));
        let transaction = serde_json::json!({
            "format": 2, "id": id, "last_tx": "", "owner": "", "target": "",
            "quantity": "0", "reward": "0", "data": "", "data_size": data.len().to_string(),
            "data_root": URL_SAFE_NO_PAD.encode(&data_root),
            "signature": URL_SAFE_NO_PAD.encode(signature),
            "tags": tags.iter().map(|(name, value)| serde_json::json!({
                "name": URL_SAFE_NO_PAD.encode(name), "value": URL_SAFE_NO_PAD.encode(value),
            })).collect::<Vec<_>>(),
        });
        let zero32 = URL_SAFE_NO_PAD.encode([0; 32]);
        let zero48 = URL_SAFE_NO_PAD.encode([0; 48]);
        let tx_root = if data.is_empty() {
            String::new()
        } else {
            URL_SAFE_NO_PAD.encode(hash_leaf(&data_root, &end))
        };
        let mut block = serde_json::json!({
            "height": height, "timestamp": 0, "last_retarget": 0, "nonce": "AA",
            "previous_block": zero48, "reward_addr": zero32, "tx_root": tx_root,
            "tags": [], "txs": [id], "block_size": data.len().to_string(),
            "weave_size": data.len().to_string(), "usd_to_ar_rate": ["1", "1"],
            "scheduled_usd_to_ar_rate": ["1", "1"], "poa": {},
            "reward_history_hash": zero32, "block_time_history_hash": zero32,
            "chunk_hash": zero32,
            "nonce_limiter_info": {
                "output": zero32, "seed": zero48, "next_seed": zero48,
                "vdf_difficulty": "0", "next_vdf_difficulty": "0",
            },
        });
        for field in ["indep_hash", "wallet_list", "hash_list_merkle", "hash"] {
            block[field] = serde_json::json!("");
        }
        for field in [
            "diff",
            "cumulative_diff",
            "reward_pool",
            "packing_2_5_threshold",
            "strict_data_split_threshold",
            "reward",
            "recall_byte",
            "price_per_gib_minute",
            "scheduled_price_per_gib_minute",
            "debt_supply",
            "kryder_plus_rate_multiplier",
            "kryder_plus_rate_multiplier_latch",
            "denomination",
            "previous_cumulative_diff",
            "merkle_rebase_support_threshold",
        ] {
            block[field] = serde_json::json!("0");
        }
        let hash = URL_SAFE_NO_PAD
            .encode(block_indep_hash(&historical::decode_header(block.clone()).unwrap()).unwrap());
        block["indep_hash"] = serde_json::json!(hash);
        let edges = match bundled_item {
            Some((item_id, size)) => serde_json::json!([{
                "node": {"id": item_id, "bundledIn": {"id": id}, "data": {"size": size.to_string()}},
            }]),
            None => serde_json::json!([]),
        };
        let mut responses = HashMap::new();
        responses.insert(
            "/graphql".to_owned(),
            serde_json::json!({
                "data": {"transactions": {"edges": edges}},
            })
            .to_string(),
        );
        responses.insert(
            "/info".to_owned(),
            serde_json::json!({
                "height": height + CONSENSUS_DEPTH,
            })
            .to_string(),
        );
        responses.insert(
            format!("/tx/{id}/status"),
            serde_json::json!({
                "block_height": height, "block_indep_hash": hash,
            })
            .to_string(),
        );
        responses.insert(
            format!("/block_index/{}/{}", height - 1, height),
            serde_json::json!([
                {"hash": hash, "tx_root": tx_root, "weave_size": data.len().to_string()},
                {"hash": zero48, "tx_root": "", "weave_size": "0"},
            ])
            .to_string(),
        );
        responses.insert(format!("/block/hash/{hash}"), block.to_string());
        responses.insert(format!("/tx/{id}"), transaction.to_string());
        responses.insert(
            format!("/tx/{id}/offset"),
            serde_json::json!({
                "size": data.len().to_string(), "offset": data.len().to_string(),
            })
            .to_string(),
        );
        let chunk_replies: Vec<_> = chunks
            .iter()
            .zip(paths)
            .map(|(chunk, path)| {
                serde_json::json!({
                    "chunk": URL_SAFE_NO_PAD.encode(chunk),
                    "data_path": URL_SAFE_NO_PAD.encode(path),
                    "tx_path": URL_SAFE_NO_PAD.encode([data_root.as_slice(), &end].concat()),
                })
                .to_string()
            })
            .collect();
        let corrupt_chunk = Arc::new(AtomicBool::new(false));
        let corrupt = corrupt_chunk.clone();
        let chunk_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&chunk_requests);
        let anchor_path = format!("/block_index2/{height}/{height}");
        let mut anchor = decode_b64(&hash, "fixture hash").unwrap();
        anchor.extend_from_slice(&16u16.to_be_bytes());
        anchor.extend_from_slice(&(data.len() as u128).to_be_bytes());
        let encoded_root = decode_b64(&tx_root, "fixture tx root").unwrap();
        anchor.push(encoded_root.len() as u8);
        anchor.extend_from_slice(&encoded_root);
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let offset = uri
                .path()
                .strip_prefix("/chunk/")
                .and_then(|offset| offset.parse::<usize>().ok());
            if offset.is_some() {
                counted.fetch_add(1, Ordering::Relaxed);
            }
            let response = offset
                .and_then(|offset| offset.checked_sub(1))
                .and_then(|offset| chunk_replies.get(offset / MAX_CHUNK_SIZE as usize))
                .or_else(|| responses.get(uri.path()))
                .cloned();
            let corrupt = offset.is_some() && corrupt.load(Ordering::SeqCst);
            let anchor = (uri.path() == anchor_path).then(|| anchor.clone());
            async move {
                if let Some(anchor) = anchor {
                    return anchor.into_response();
                }
                match response {
                    Some(body) if corrupt => {
                        let mut chunk: serde_json::Value = serde_json::from_str(&body).unwrap();
                        chunk["chunk"] = serde_json::json!(URL_SAFE_NO_PAD.encode(b"corrupt"));
                        chunk.to_string().into_response()
                    }
                    Some(body) => body.into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway::new(
            Config::new(
                &url,
                &url,
                vec![url.clone()],
                Duration::from_secs(5),
                1,
                16 * 1024,
            )
            .unwrap(),
        )
        .unwrap();
        let requested = bundled_item.map_or(id, |(id, _)| id.to_owned());
        (gateway, requested, corrupt_chunk, server, chunk_requests)
    }

    #[tokio::test]
    async fn root_metadata_requests_overlap_before_verified_content_is_returned() -> Result<()> {
        use axum::{Router, response::IntoResponse};
        use std::sync::atomic::{AtomicBool, Ordering};

        let payload = b"concurrent root authentication";
        let (fixture, id, _, server, _) = retrieval_fixture(payload, &[], None).await;
        let _fixture = tokio_util::task::AbortOnDropHandle::new(server);
        let source = fixture.config.trusted_node_url.clone();
        let client = fixture.client.clone();
        let transaction_path = format!("/tx/{id}");
        let rendezvous = Arc::new(tokio::sync::Barrier::new(2));
        let corrupt = Arc::new(AtomicBool::new(false));
        let corrupt_header = corrupt.clone();
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let client = client.clone();
            let url = endpoint(&source, uri.path().trim_start_matches('/'));
            let paired = uri.path().starts_with("/block/hash/") || uri.path() == transaction_path;
            let rendezvous = rendezvous.clone();
            let corrupt =
                corrupt_header.load(Ordering::Relaxed) && uri.path().starts_with("/block/hash/");
            async move {
                if paired {
                    rendezvous.wait().await;
                }
                let response = client.get(url).send().await.unwrap();
                let status = response.status();
                let body = response.bytes().await.unwrap();
                if corrupt {
                    let mut block: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    block["indep_hash"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0; 48]));
                    return (status, block.to_string()).into_response();
                }
                (status, body).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let _proxy = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let mut config = fixture.config.clone();
        config.trusted_node_url = url.clone();
        config.archive_url = url.clone();
        config.chunk_sources = vec![url];
        let gateway = Gateway::new(config)?;
        let data = tokio::time::timeout(Duration::from_secs(5), gateway.retrieve_direct(&id))
            .await
            .context("block and transaction requests did not overlap")??;
        ensure!(data.bytes.read_all(payload.len()).await?.as_ref() == payload);
        ensure!(data.sha256 == hex(&sha256(&[payload])));
        corrupt.store(true, Ordering::Relaxed);
        let rejected = tokio::time::timeout(Duration::from_secs(5), gateway.retrieve_direct(&id))
            .await
            .context("invalid block did not terminate retrieval")?;
        ensure!(
            rejected.is_err(),
            "valid transaction metadata bypassed block authentication"
        );
        Ok(())
    }

    #[tokio::test]
    async fn retrieval_beyond_spool_capacity_preserves_proofs_and_diagnostic_limits() {
        use std::sync::atomic::Ordering;

        let payload = vec![42; 3 * MAX_CHUNK_SIZE as usize + 17];
        let (item, item_id) = signed_data_item(&payload, &[]);
        let binary = encode_bundle(&[&item]);
        let json = include_bytes!("../tests/fixtures/json-bundle-434410.json");
        let fixture: serde_json::Value = serde_json::from_slice(json).unwrap();
        let json_item = &fixture["items"][0];
        let json_payload = decode_b64(json_item["data"].as_str().unwrap(), "fixture data").unwrap();
        let binary_tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let json_tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"json"), (b"Bundle-Version", b"1.0.0")];
        for (root, tags, item_id, expected) in [
            (payload.clone(), &[][..], None, payload.clone()),
            (
                binary,
                binary_tags,
                Some(URL_SAFE_NO_PAD.encode(item_id)),
                payload,
            ),
            (
                json.to_vec(),
                json_tags,
                Some(json_item["id"].as_str().unwrap().to_owned()),
                json_payload,
            ),
        ] {
            let (fixture, id, corrupt, server, _) = retrieval_fixture(
                &root,
                tags,
                item_id.as_deref().map(|id| (id, expected.len())),
            )
            .await;
            let _server = tokio_util::task::AbortOnDropHandle::new(server);
            let mut config = fixture.config.clone();
            config.max_data_size = usize::MAX;
            config.max_memory_data_size = 1;
            config.max_spool_bytes = 1;
            let gateway = Gateway::new(config.clone()).unwrap();
            let data = gateway.retrieve(&id).await.unwrap();
            assert_eq!(data.sha256, hex(&sha256(&[&expected])));
            assert_eq!(
                data.bytes.read_all(expected.len()).await.unwrap().as_ref(),
                expected.as_slice()
            );

            let mut bounded = config.clone();
            bounded.max_data_size = expected.len() - 1;
            let error = Gateway::new(bounded)
                .unwrap()
                .retrieve(&id)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("size limit"), "{error:#}");

            corrupt.store(true, Ordering::SeqCst);
            assert!(
                Gateway::new(config).unwrap().retrieve(&id).await.is_err(),
                "retrieval accepted a corrupt chunk without a spool"
            );
        }
    }

    #[tokio::test]
    async fn diagnostics_report_item_signature_failure_without_claiming_verified_content() {
        let payload = b"diagnostic signature boundary";
        let (mut item, item_id) = signed_data_item(payload, &[]);
        let id = URL_SAFE_NO_PAD.encode(item_id);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        for corrupt in [false, true] {
            if corrupt {
                *item.last_mut().unwrap() ^= 1;
            }
            let bundle = encode_bundle(&[&item]);
            let (fixture, _, _, server, _) =
                retrieval_fixture(&bundle, tags, Some((&id, payload.len()))).await;
            let _server = tokio_util::task::AbortOnDropHandle::new(server);
            let resolver = server::ServerConfig::new(
                "127.0.0.1:0",
                "example.com",
                &fixture.config.trusted_node_url,
                "2yCUx5edFvUrkibYaUa2ZXWyx9kuJkS8CwyzsgHPWdZZ",
                "2MWexMHfMhGJwMHv9Qm9YAVCqjUFUJwDJAysW4oCUGk5",
                1,
            )
            .unwrap();
            if corrupt {
                let public = diagnostics::diagnose_public(&fixture, &resolver, &id).await;
                assert_eq!(public["status"], "failed", "{public}");
                assert!(public["content"].is_null(), "{public}");
                let failure = public["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|step| step["stage"] == "bundle_item_verification" && step["id"] == id)
                    .unwrap();
                assert_eq!(
                    failure["error"], "data item signature verification failed",
                    "{public}"
                );
            }
            let report = diagnostics::diagnose(fixture.config, resolver, &id, None, None).await;
            let steps = report["steps"].as_array().unwrap();
            assert!(
                steps
                    .iter()
                    .any(|step| step["stage"] == "transaction_signature"
                        && step["status"] == "passed"),
                "{report}"
            );
            assert!(
                steps
                    .iter()
                    .any(|step| step["stage"] == "bundle_location" && step["id"] == id),
                "{report}"
            );
            let verification = steps
                .iter()
                .find(|step| step["stage"] == "bundle_item_verification" && step["id"] == id)
                .unwrap();
            if corrupt {
                assert_eq!(report["status"], "failed", "{report}");
                assert!(report["content"].is_null(), "{report}");
                assert_eq!(verification["status"], "failed", "{report}");
                assert!(
                    verification["error"]
                        .as_str()
                        .unwrap()
                        .contains("signature"),
                    "{report}"
                );
            } else {
                assert_eq!(report["status"], "passed", "{report}");
                assert_eq!(report["content"]["sha256"], hex(&sha256(&[payload])));
                assert_eq!(verification["status"], "passed", "{report}");
            }
        }
    }

    #[tokio::test]
    async fn recent_confirmed_content_revalidates_cached_block_after_reorg() -> Result<()> {
        use axum::{Router, response::IntoResponse};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let payload = b"recent confirmed content";
        let (mut gateway, id, _, fixture, _) = retrieval_fixture(payload, &[], None).await;
        let _fixture = tokio_util::task::AbortOnDropHandle::new(fixture);
        let height = FORK_2_9_HEIGHT + 1;
        let tip = Arc::new(AtomicU64::new(height - 1));
        let reorg = Arc::new(AtomicBool::new(false));
        let source = gateway.config.trusted_node_url.clone();
        let client = gateway.client.clone();
        let node_tip = Arc::clone(&tip);
        let node_reorg = Arc::clone(&reorg);
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let client = client.clone();
            let url = endpoint(&source, uri.path().trim_start_matches('/'));
            let height = node_tip.load(Ordering::SeqCst);
            let reorg = node_reorg.load(Ordering::SeqCst);
            async move {
                if uri.path() == "/info" {
                    return serde_json::json!({"height": height})
                        .to_string()
                        .into_response();
                }
                if reorg && uri.path().starts_with("/block_index2/") {
                    return vec![0u8; 51].into_response();
                }
                let response = client.get(url).send().await.unwrap();
                (response.status(), response.bytes().await.unwrap()).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        gateway.config.trusted_node_url = format!("http://{}", listener.local_addr()?);
        let _node = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        ensure!(
            gateway.retrieve(&id).await.is_err(),
            "accepted an archival claim ahead of the trusted node"
        );
        tip.store(height, Ordering::SeqCst);
        let data = gateway.retrieve(&id).await?;
        ensure!(data.bytes.read_all(payload.len()).await?.as_ref() == payload);
        ensure!(
            gateway.retrieve(&id).await?.cache_hit,
            "content was not cached"
        );
        reorg.store(true, Ordering::SeqCst);
        ensure!(
            gateway.retrieve(&id).await.is_err(),
            "served a cached orphaned block"
        );
        Ok(())
    }

    #[tokio::test]
    async fn partial_retrieval_skips_unrelated_payload_and_rejects_invalid_items() {
        use std::sync::atomic::Ordering;

        let payload = vec![7; 49_247];
        let (item, item_id) = signed_data_item(&payload, &[]);
        let (other, _) = signed_data_item(&vec![3; 3 * 1024 * 1024], &[]);
        let bundle = encode_bundle(&[&other, &item]);
        let id = URL_SAFE_NO_PAD.encode(item_id);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let (fixture, _, corrupt, server, requests) =
            retrieval_fixture(&bundle, tags, Some((&id, payload.len()))).await;
        let mut config = fixture.config.clone();
        config.max_data_size = payload.len();
        config.max_memory_data_size = 64 * 1024;
        let gateway = Gateway::new(config.clone()).unwrap();
        let data = gateway.retrieve(&id).await.unwrap();
        assert_eq!(data.sha256, hex(&sha256(&[&payload])));
        assert!(
            requests.load(Ordering::SeqCst) <= 3,
            "unrelated chunks were downloaded"
        );
        let Some(IndexingRoot::Partial(root)) = &data.indexing_root else {
            panic!("missing partial parent");
        };
        let fetched = requests.load(Ordering::SeqCst);
        assert!(gateway.retrieve_direct(&root.id).await.is_err());
        assert_eq!(
            requests.load(Ordering::SeqCst),
            fetched,
            "oversized direct root was downloaded"
        );
        corrupt.store(true, Ordering::SeqCst);
        assert!(Gateway::new(config).unwrap().retrieve(&id).await.is_err());
        server.abort();
        assert_eq!(
            data.bytes.read_all(payload.len()).await.unwrap().as_ref(),
            payload
        );
        assert_eq!(
            gateway
                .retrieve(&id)
                .await
                .unwrap()
                .bytes
                .read_all(payload.len())
                .await
                .unwrap()
                .as_ref(),
            payload
        );

        let (worker, _, _, worker_server, _) = retrieval_fixture(&bundle, tags, None).await;
        let Some(IndexingRoot::Partial(root)) = &data.indexing_root else {
            panic!("missing partial root handoff");
        };
        let rebound = root.bytes.with_gateway(&worker).await;
        assert_eq!(
            rebound.hashes().await.unwrap(),
            (sha256(&[&bundle]), sha384(&[&bundle]))
        );
        worker_server.abort();

        let mut invalid = encode_bundle(&[&item]);
        *invalid.last_mut().unwrap() ^= 1;
        let (fixture, _, _, server, _) =
            retrieval_fixture(&invalid, tags, Some((&id, payload.len()))).await;
        let mut config = fixture.config.clone();
        config.max_data_size = invalid.len();
        assert!(Gateway::new(config).unwrap().retrieve(&id).await.is_err());
        server.abort();
    }

    #[test]
    fn bundle_tag_names_ignore_ascii_case_without_changing_value_or_ambiguity_rules() {
        let binary: &[(&[u8], &[u8])] = &[
            (b"bundle-format", b"binary"),
            (b"BUNDLE-VERSION", b"2.0.0"),
            (b"Bundle-Format", b"binary"),
            (b"bundle-version", b"2.0.0"),
            (b"\xffBundle-Format", b"json"),
        ];
        assert_eq!(
            BundleFormat::from_pairs(binary.iter().copied()).unwrap(),
            BundleFormat::Binary
        );
        let json: &[(&[u8], &[u8])] = &[(b"BuNdLe-FoRmAt", b"json"), (b"bundle-version", b"1.0.0")];
        assert_eq!(
            BundleFormat::from_pairs(json.iter().copied()).unwrap(),
            BundleFormat::Json
        );
        assert!(BundleFormat::from_pairs(binary.iter().chain(json).copied()).is_err());
        let cross_pair: &[(&[u8], &[u8])] =
            &[(b"bundle-format", b"binary"), (b"bundle-version", b"1.0.0")];
        assert!(BundleFormat::from_pairs(cross_pair.iter().copied()).is_err());
        let changed_value: &[(&[u8], &[u8])] =
            &[(b"bundle-format", b"BINARY"), (b"bundle-version", b"2.0.0")];
        assert!(BundleFormat::from_pairs(changed_value.iter().copied()).is_err());
    }

    #[tokio::test]
    async fn external_nested_bundle_ancestry_requires_verified_layers() {
        use axum::{Router, body::Bytes};
        use std::sync::atomic::Ordering;

        let payload = b"verified nested discovery";
        let tags: &[(&[u8], &[u8])] =
            &[(b"bundle-format", b"binary"), (b"bundle-version", b"2.0.0")];
        let (leaf, leaf_id) = signed_data_item(payload, &[]);
        let inner_data = encode_bundle(&[&leaf]);
        let inner_size = inner_data.len();
        let (inner, inner_id) = signed_data_item(&inner_data, tags);
        let root = encode_bundle(&[&inner]);
        let leaf_id = URL_SAFE_NO_PAD.encode(leaf_id);
        let inner_id = URL_SAFE_NO_PAD.encode(inner_id);
        let (fixture, root_id, corrupt, server, _) = retrieval_fixture(&root, tags, None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let mut forged_inner = inner.clone();
        *forged_inner.last_mut().unwrap() ^= 1;
        let forged_root = encode_bundle(&[&forged_inner]);
        let (forged_fixture, forged_root_id, _, forged_server, _) =
            retrieval_fixture(&forged_root, tags, None).await;
        let _forged_server = tokio_util::task::AbortOnDropHandle::new(forged_server);
        let requested_id = leaf_id.clone();
        let nested_id = inner_id.clone();
        let app =
            Router::new().route("/ar-io/offsets/{id}", axum::routing::get(|| async {
                axum::http::StatusCode::NOT_FOUND
            })).fallback(move |uri: axum::http::Uri, body: Bytes| {
                let query: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let requested = query["variables"]["ids"][0].as_str().unwrap();
                let location = if requested == leaf_id {
                    Some((inner_id.clone(), payload.len()))
                } else if requested == inner_id && uri.path() != "/missing-parent" {
                    Some((
                        if uri.path() == "/cycle" {
                            leaf_id.clone()
                        } else if uri.path() == "/corrupt-parent" {
                            forged_root_id.clone()
                        } else {
                            root_id.clone()
                        },
                        inner_size + usize::from(uri.path() == "/wrong-size"),
                    ))
                } else {
                    None
                };
                let mut edges = location
                    .map(|(parent, size)| {
                        vec![serde_json::json!({
                            "node": {"id": requested, "bundledIn": {"id": parent},
                                "data": {"size": size.to_string()}}
                        })]
                    })
                    .unwrap_or_default();
                if uri.path() == "/multi" && !edges.is_empty() {
                    let alternate = if requested == leaf_id {
                        URL_SAFE_NO_PAD.encode([99; 32])
                    } else {
                        leaf_id.clone()
                    };
                    let size = edges[0]["node"]["data"]["size"].clone();
                    edges.insert(0, serde_json::json!({
                        "node": {"id": requested, "bundledIn": {"id": alternate}, "data": {"size": size}}
                    }));
                }
                async move {
                    serde_json::json!({"data": {"transactions": {"edges": edges}}}).to_string()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let _discovery = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let mut config = fixture.config.clone();
        config.max_data_size = root.len();
        for (path, expected_error) in [
            ("/cycle", "cyclic bundle ancestry"),
            ("/wrong-size", "discovered ancestor size"),
        ] {
            config.graphql_sources = vec![format!("{source}{path}")];
            let error = Gateway::new(config.clone())
                .unwrap()
                .retrieve_bundled(&requested_id)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(expected_error), "{error:#}");
        }
        config.graphql_sources = vec![format!("{source}/multi")];
        for bundled_only in [false, true] {
            let gateway = Gateway::new(config.clone()).unwrap();
            let result = if bundled_only {
                gateway.retrieve_bundled(&requested_id).await
            } else {
                gateway.retrieve(&requested_id).await
            }
            .unwrap();
            assert_eq!(
                result.bytes.read_all(payload.len()).await.unwrap().as_ref(),
                payload
            );
            assert_eq!(result.sha256, hex(&sha256(&[payload])));
        }
        let resolver = server::ServerConfig::new(
            "127.0.0.1:0",
            "example.com",
            &fixture.config.trusted_node_url,
            "2yCUx5edFvUrkibYaUa2ZXWyx9kuJkS8CwyzsgHPWdZZ",
            "2MWexMHfMhGJwMHv9Qm9YAVCqjUFUJwDJAysW4oCUGk5",
            1,
        )
        .unwrap();
        for (path, status, probe_status, message) in [
            (
                "/multi",
                "passed",
                "fallback",
                "No L1 transaction was found. Continuing through the discovered bundle parent.",
            ),
            (
                "/missing-parent",
                "failed",
                "not_found",
                "No L1 transaction was found for this ID.",
            ),
            (
                "/wrong-size",
                "failed",
                "fallback",
                "No L1 transaction was found. Continuing through the discovered bundle parent.",
            ),
        ] {
            let mut diagnostic_config = config.clone();
            diagnostic_config.graphql_sources = vec![format!("{source}{path}")];
            let gateway = Gateway::new(diagnostic_config).unwrap();
            let report = diagnostics::diagnose_public(&gateway, &resolver, &requested_id).await;
            assert_eq!(report["status"], status, "{report}");
            let probe = report["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| {
                    step["stage"] == "transaction_authentication" && step["id"] == nested_id
                })
                .unwrap();
            assert_eq!(probe["status"], probe_status, "{report}");
            assert_eq!(probe["message"], message, "{report}");
            assert_eq!(probe["error"], message, "{report}");
            assert!(!report.to_string().contains(&source), "{report}");
            if status == "passed" {
                assert_eq!(report["content"]["sha256"], hex(&sha256(&[payload])));
            } else {
                assert!(report["content"].is_null(), "{report}");
            }
            if path == "/wrong-size" {
                let retrieval = report["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|step| step["stage"] == "verified_retrieval")
                    .unwrap();
                let details = retrieval["details"].as_array().unwrap();
                assert!(
                    details
                        .iter()
                        .any(|detail| detail["label"] == "Reported payload size"
                            && detail["value"] == format!("{} bytes", inner_size + 1)),
                    "{report}"
                );
                assert!(
                    details
                        .iter()
                        .any(|detail| detail["label"] == "Verified payload size"
                            && detail["value"] == format!("{inner_size} bytes")),
                    "{report}"
                );
            }
        }
        let mut forged_config = forged_fixture.config.clone();
        forged_config.graphql_sources = vec![format!("{source}/corrupt-parent")];
        let error = Gateway::new(forged_config)
            .unwrap()
            .retrieve_bundled(&requested_id)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
        corrupt.store(true, Ordering::SeqCst);
        assert!(
            Gateway::new(config)
                .unwrap()
                .retrieve_bundled(&requested_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn offsets_only_hint_a_missing_direct_ancestor() {
        use axum::{
            Json, Router,
            http::StatusCode,
            routing::{get, post},
        };
        use serde_json::json;

        let payload = b"nested offsets fallback";
        let tags: &[(&[u8], &[u8])] =
            &[(b"bundle-format", b"binary"), (b"bundle-version", b"2.0.0")];
        let (leaf, leaf_id) = signed_data_item(payload, &[]);
        let inner_data = encode_bundle(&[&leaf]);
        let size = inner_data.len();
        let (mut inner, inner_id) = signed_data_item(&inner_data, tags);
        let root = encode_bundle(&[&inner]);
        let (fixture, root_id, corrupt, server, _) = retrieval_fixture(&root, tags, None).await;
        let _server = tokio_util::task::AbortOnDropHandle::new(server);
        let leaf_id = URL_SAFE_NO_PAD.encode(leaf_id);
        let inner_id = URL_SAFE_NO_PAD.encode(inner_id);
        let valid = json!({"rootTxId": root_id, "dataSize": size, "rootDataOffset": 999999});
        let reply = Arc::new(Mutex::new((StatusCode::OK, valid.to_string())));
        let response = reply.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let requested = leaf_id.clone();
        let parent = inner_id.clone();
        let app = Router::new()
            .route(
                "/graphql",
                post(move |Json(query): Json<serde_json::Value>| {
                    let id = &query["variables"]["ids"][0];
                    let edges = if id.as_str() == Some(requested.as_str()) {
                        vec![json!({"node": {"id": id, "bundledIn": {"id": parent},
                        "data": {"size": payload.len().to_string()}}})]
                    } else {
                        vec![]
                    };
                    async move { Json(json!({"data": {"transactions": {"edges": edges}}})) }
                }),
            )
            .route(
                &format!("/ar-io/offsets/{inner_id}"),
                get(
                    move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
                        count.fetch_add(1, Ordering::SeqCst);
                        assert!(uri.query().is_none() && !headers.contains_key("authorization"));
                        let (status, body) = response.lock().unwrap().clone();
                        async move { (status, [("location", "/redirect")], body) }
                    },
                ),
            )
            .route(
                "/redirect",
                get({
                    let valid = valid.clone();
                    move || async move { Json(valid) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!(
            "http://user:password@{}/graphql?key=test",
            listener.local_addr().unwrap()
        );
        let _discovery = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let mut config = fixture.config.clone();
        config.graphql_sources = vec![source];
        let gateway = Gateway::new(config.clone()).unwrap();
        let data = gateway.retrieve_bundled(&leaf_id).await.unwrap();
        assert_eq!(
            data.bytes.read_all(payload.len()).await.unwrap().as_ref(),
            payload
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        let wrong_leaf_size = BundleHint::External {
            parent_id: inner_id.clone(),
            data_size: (payload.len() + 1).to_string(),
            source: config.graphql_sources[0].clone(),
        };
        let error = Gateway::new(config.clone())
            .unwrap()
            .retrieve_bundled_with_hint(&leaf_id, wrong_leaf_size)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("discovered data item size"),
            "{error:#}"
        );

        for (status, body, message) in [
            (
                StatusCode::OK,
                json!({"rootTxId": root_id, "dataSize": size + 1}).to_string(),
                "discovered ancestor size",
            ),
            (
                StatusCode::OK,
                json!({"rootTxId": inner_id, "dataSize": size}).to_string(),
                "was not found",
            ),
            (
                StatusCode::OK,
                json!({"rootTxId": "invalid", "dataSize": size}).to_string(),
                "was not found",
            ),
            (
                StatusCode::OK,
                json!({"rootTxId": URL_SAFE_NO_PAD.encode([99; 32]), "dataSize": size}).to_string(),
                "was not found",
            ),
            (
                StatusCode::OK,
                format!("{valid}{}", " ".repeat(4096)),
                "was not found",
            ),
            (StatusCode::FOUND, String::new(), "was not found"),
        ] {
            *reply.lock().unwrap() = (status, body);
            let gateway = Gateway::new(config.clone()).unwrap();
            let error = gateway.retrieve_bundled(&leaf_id).await.unwrap_err();
            assert!(format!("{error:#}").contains(message), "{error:#}");
            assert_eq!(
                gateway.discovery_stats.graphql_sent.load(Ordering::Relaxed),
                2
            );
        }
        *reply.lock().unwrap() = (StatusCode::TOO_MANY_REQUESTS, String::new());
        let gateway = Gateway::new(config.clone()).unwrap();
        assert!(gateway.retrieve_bundled(&leaf_id).await.is_err());
        let before = requests.load(Ordering::SeqCst);
        let source = &config.graphql_sources[0];
        assert!(
            gateway
                .check_discovery_source(source)
                .unwrap_err()
                .is::<SourceRateLimited>()
        );
        assert!(gateway.offsets_root(&inner_id, source).await.is_none());
        assert_eq!(requests.load(Ordering::SeqCst), before);

        *reply.lock().unwrap() = (StatusCode::OK, valid.to_string());
        corrupt.store(true, Ordering::SeqCst);
        assert!(
            Gateway::new(config.clone())
                .unwrap()
                .retrieve_bundled(&leaf_id)
                .await
                .is_err()
        );

        *inner.last_mut().unwrap() ^= 1;
        let forged = encode_bundle(&[&inner]);
        let (fixture, forged_id, _, server, _) = retrieval_fixture(&forged, tags, None).await;
        let _forged_server = tokio_util::task::AbortOnDropHandle::new(server);
        let mut forged_config = fixture.config.clone();
        forged_config.graphql_sources = config.graphql_sources;
        *reply.lock().unwrap() = (
            StatusCode::OK,
            json!({"rootTxId": forged_id, "dataSize": size}).to_string(),
        );
        let error = Gateway::new(forged_config)
            .unwrap()
            .retrieve_bundled(&leaf_id)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
    }

    #[tokio::test]
    async fn branching_discovery_stops_at_the_path_budget() {
        use axum::{Router, body::Bytes, http::StatusCode, response::IntoResponse};
        let lookups = Arc::new(AtomicUsize::new(0));
        let count = lookups.clone();
        let app =
            Router::new().fallback(move |uri: axum::http::Uri, body: Bytes| {
                let count = count.clone();
                async move {
                    if uri.path().starts_with("/tx/") {
                        count.fetch_add(1, Ordering::SeqCst);
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    let query: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let requested = query["variables"]["ids"][0].as_str().unwrap();
                    let id = decode_fixed::<32>(requested, "test ID").unwrap();
                    let number = u64::from_be_bytes(id[..8].try_into().unwrap());
                    let edges: Vec<_> = (0..if number == 0 { 1 } else { 2 }).map(|branch| {
                    let mut parent = [0; 32];
                    parent[..8].copy_from_slice(&(number * 2 + branch + 1).to_be_bytes());
                    serde_json::json!({"node": {
                        "id": requested, "bundledIn": {"id": URL_SAFE_NO_PAD.encode(parent)},
                        "data": {"size": "1"}
                    }})
                }).collect();
                    serde_json::json!({"data": {"transactions": {"edges": edges}}})
                        .to_string()
                        .into_response()
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let config = Config::new(
            &source,
            &source,
            vec![source.clone()],
            Duration::from_secs(1),
            1,
            1024,
        )
        .unwrap();
        let error = Gateway::new(config)
            .unwrap()
            .retrieve_bundled(&URL_SAFE_NO_PAD.encode([0; 32]))
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("bundle discovery path limit exceeded"),
            "{error:#}"
        );
        assert_eq!(lookups.load(Ordering::SeqCst), MAX_DISCOVERY_PATHS);
    }

    #[tokio::test]
    async fn alternate_discovery_sources_require_verified_content() {
        use axum::{Router, response::IntoResponse};
        use std::sync::atomic::Ordering;

        let payload = b"verified through an alternate source";
        let (item, item_id) = signed_data_item(payload, &[]);
        let id = URL_SAFE_NO_PAD.encode(item_id);
        let bundle = encode_bundle(&[&item]);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let (fixture, parent_id, corrupt, server, _) = retrieval_fixture(&bundle, tags, None).await;
        let valid = serde_json::json!({
            "data": {"transactions": {"edges": [{
                "node": {"id": id, "bundledIn": {"id": parent_id},
                         "data": {"size": payload.len().to_string()}}
            }]}}
        });
        let mut valid = valid;
        let duplicate = valid["data"]["transactions"]["edges"][0].clone();
        valid["data"]["transactions"]["edges"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        let mut wrong = valid.clone();
        wrong["data"]["transactions"]["edges"][0]["node"]["data"]["size"] =
            serde_json::json!((payload.len() + 1).to_string());
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let wrong = wrong.to_string();
            let valid = valid.to_string();
            async move {
                match uri.path() {
                    "/stalled" => std::future::pending::<String>().await.into_response(),
                    "/wrong" => wrong.into_response(),
                    "/valid" => valid.into_response(),
                    _ => r#"{"data":{"transactions":{"edges":[]}}}"#.into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let sources = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = fixture.config.clone();
        config.request_timeout = Duration::from_secs(60);
        config.graphql_sources.extend([
            format!("{base}/stalled"),
            format!("{base}/wrong"),
            format!("{base}/valid"),
        ]);
        for bundled_only in [false, true] {
            let gateway = Gateway::new(config.clone()).unwrap();
            let data = tokio::time::timeout(Duration::from_secs(5), async {
                if bundled_only {
                    gateway.retrieve_bundled(&id).await
                } else {
                    gateway.retrieve(&id).await
                }
            })
            .await
            .expect("a stalled source blocked a verified result")
            .unwrap();
            assert_eq!(
                data.bytes.read_all(payload.len()).await.unwrap().as_ref(),
                payload
            );
        }

        let mut multiple_sizes = config.clone();
        multiple_sizes.graphql_sources = vec![format!("{base}/wrong")];
        let data = Gateway::new(multiple_sizes)
            .unwrap()
            .retrieve_bundled(&id)
            .await
            .unwrap();
        assert_eq!(data.sha256, hex(&sha256(&[payload])));

        config
            .graphql_sources
            .retain(|source| !source.ends_with("/stalled"));
        corrupt.store(true, Ordering::SeqCst);
        let error = Gateway::new(config)
            .unwrap()
            .retrieve(&id)
            .await
            .unwrap_err();
        assert!(!error.is::<ContentNotFound>(), "{error:#}");
        server.abort();

        let (direct, direct_id, _, direct_server, _) = retrieval_fixture(payload, &[], None).await;
        let mut config = direct.config.clone();
        config.graphql_sources = vec![format!("{base}/wrong")];
        let data = Gateway::new(config)
            .unwrap()
            .retrieve(&direct_id)
            .await
            .unwrap();
        assert_eq!(
            data.bytes.read_all(payload.len()).await.unwrap().as_ref(),
            payload
        );
        direct_server.abort();
        sources.abort();
    }

    #[tokio::test]
    async fn chunk_fallback_passes_stalled_and_missing_peers() {
        use axum::{Router, http::StatusCode, response::IntoResponse};

        let payload = b"verified after failed peers";
        let (fixture, id, _, fixture_server, _) = retrieval_fixture(payload, &[], None).await;
        let response = fixture
            .client
            .get(endpoint(&fixture.config.archive_url, "chunk/1"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let app = Router::new().fallback(move |uri: axum::http::Uri| {
            let response = response.clone();
            async move {
                if uri.path().starts_with("/z-stall/") {
                    std::future::pending::<()>().await;
                }
                if uri.path().starts_with("/3-valid/") {
                    response.into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = fixture.config.clone();
        config.request_timeout = Duration::from_secs(1);
        config.chunk_sources = ["z-stall", "0-missing", "1-missing", "2-missing", "3-valid"]
            .map(|path| format!("{base}/{path}"))
            .to_vec();
        let gateway = Gateway::new(config.clone()).unwrap();
        let data = gateway.retrieve(&id).await.unwrap();
        assert_eq!(
            data.bytes.read_all(payload.len()).await.unwrap().as_ref(),
            payload
        );

        let size = payload.len() as u128;
        let end = note(size);
        let data_root = hash_leaf(&sha256(&[payload]), &end);
        let geometry = Geometry {
            tx_root: hash_leaf(&data_root, &end),
            data_root,
            block_weave_size: size,
            previous_weave_size: 0,
            first_offset: 1,
            end_offset: size,
            data_size: size,
        };
        let gateway = Gateway::new(config).unwrap();
        let source = streaming::ChunkSource::new(&gateway, geometry);
        assert_eq!(
            source.read_at(0, payload.len()).await.unwrap().as_ref(),
            payload
        );
        server.abort();
        fixture_server.abort();
    }

    #[tokio::test]
    async fn concurrent_gateways_share_verified_root_without_disk_cache() {
        let (gateway, id, corrupt, server, requests) =
            retrieval_fixture(b"shared root", &[], None).await;
        let mut worker = Gateway::new(gateway.config.clone()).unwrap();
        worker.direct_cache = Arc::clone(&gateway.direct_cache);
        let (requested, scheduled) = tokio::join!(
            gateway.retrieve_direct_with_tags(&id),
            worker.retrieve_direct_with_tags(&id),
        );
        for root in [requested.unwrap(), scheduled.unwrap()] {
            assert_eq!(
                root.data.bytes.read_all(11).await.unwrap().as_ref(),
                b"shared root"
            );
        }
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 1);
        corrupt.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(gateway.retrieve_direct_with_tags(&id).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn preserves_verified_encoding_and_wire_bytes_through_retrieval() {
        use std::sync::atomic::Ordering;

        // gzip("encoded wire bytes"), including its unchanged trailer.
        const ENCODED: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 205, 75, 206, 79, 73, 77, 81, 40, 207, 44, 74,
            85, 72, 170, 44, 73, 45, 6, 0, 226, 42, 8, 216, 18, 0, 0, 0,
        ];
        let tags: &[(&[u8], &[u8])] = &[
            (b"cOnTeNt-TyPe", b"text/plain"),
            (b"Content-Encoding", b"\xff"),
            (b"content-encoding", b"gzip"),
            (b"Content-Encoding", b"br"),
        ];
        for bundled in [false, true] {
            let (item, item_id) = signed_data_item(ENCODED, tags);
            let item_id = URL_SAFE_NO_PAD.encode(item_id);
            let bundle = encode_bundle(&[&item]);
            let parent_tags: &[(&[u8], &[u8])] =
                &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
            let (gateway, id, corrupt_chunk, server, _) = if bundled {
                retrieval_fixture(&bundle, parent_tags, Some((&item_id, ENCODED.len()))).await
            } else {
                retrieval_fixture(ENCODED, tags, None).await
            };
            for cache_hit in [false, true] {
                let verified = gateway.retrieve(&id).await.unwrap();
                assert_eq!(verified.content_type, "text/plain");
                assert_eq!(verified.content_encoding.as_deref(), Some("gzip"));
                assert_eq!(
                    verified
                        .bytes
                        .read_all(ENCODED.len())
                        .await
                        .unwrap()
                        .as_ref(),
                    ENCODED
                );
                assert_eq!(verified.content_length, ENCODED.len());
                assert_eq!(verified.sha256, hex(&sha256(&[ENCODED])));
                assert_eq!(
                    verified.etag,
                    format!("\"{}\"", URL_SAFE_NO_PAD.encode(sha256(&[ENCODED])))
                );
                assert_eq!(verified.cache_hit, cache_hit);
            }
            corrupt_chunk.store(true, Ordering::SeqCst);
            let uncached = Gateway::new(gateway.config.clone()).unwrap();
            let (leader, follower) = tokio::join!(uncached.retrieve(&id), uncached.retrieve(&id));
            assert!(!leader.unwrap_err().is::<ContentNotFound>());
            assert!(!follower.unwrap_err().is::<ContentNotFound>());
            server.abort();
        }
        let (gateway, id, _, server, _) = retrieval_fixture(b"", tags, None).await;
        let verified = gateway.retrieve_direct(&id).await.unwrap();
        assert_eq!(verified.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(verified.content_length, 0);
        assert_eq!(verified.sha256, hex(&sha256(&[b""])));
        server.abort();
    }

    #[tokio::test]
    async fn rejects_empty_l1_content_but_serves_empty_bundle_items() {
        let (gateway, id, _, server, _) = retrieval_fixture(b"", &[], None).await;
        for _ in 0..2 {
            assert!(
                gateway
                    .retrieve(&id)
                    .await
                    .unwrap_err()
                    .is::<ContentNotFound>()
            );
        }
        server.abort();

        let (item, item_id) = signed_data_item(b"", &[]);
        let item_id = URL_SAFE_NO_PAD.encode(item_id);
        let bundle = encode_bundle(&[&item]);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let (gateway, id, _, server, _) =
            retrieval_fixture(&bundle, tags, Some((&item_id, 0))).await;
        for _ in 0..2 {
            let data = gateway.retrieve(&id).await.unwrap();
            assert_eq!(data.content_length, 0);
            assert_eq!(data.sha256, hex(&sha256(&[b""])));
        }
        server.abort();
    }

    #[tokio::test]
    async fn rejects_signed_encoding_that_cannot_be_an_http_header() {
        let tags: &[(&[u8], &[u8])] = &[(b"Content-Encoding", b"gzip\r\nX-Injected: true")];
        let (gateway, id, _, server, _) = retrieval_fixture(b"wire bytes", tags, None).await;
        let error = gateway.retrieve(&id).await.unwrap_err();
        assert!(!error.is::<ContentNotFound>());
        server.abort();
    }

    #[tokio::test]
    async fn only_requested_transaction_absence_is_not_found_for_all_waiters() {
        use axum::{Router, http::StatusCode, response::IntoResponse};

        for failure in [
            "requested",
            "discovery-404",
            "malformed-discovery",
            "wrong-discovery",
            "malformed-status",
            "status-503",
            "missing-anchor",
            "missing-parent",
            "redirected-status",
        ] {
            let id = URL_SAFE_NO_PAD.encode([1; 32]);
            let parent = URL_SAFE_NO_PAD.encode([2; 32]);
            let edges = match failure {
                "missing-parent" => serde_json::json!([{
                    "node": {"id": id, "bundledIn": {"id": parent}, "data": {"size": "1"}},
                }]),
                "wrong-discovery" => serde_json::json!([{
                    "node": {"id": parent, "bundledIn": null, "data": {"size": "1"}},
                }]),
                _ => serde_json::json!([]),
            };
            let discovery = serde_json::json!({
                "data": {"transactions": {"edges": edges}},
            })
            .to_string();
            let status = serde_json::json!({
                "block_height": 1_000_000,
                "block_indep_hash": URL_SAFE_NO_PAD.encode([0; 48]),
            })
            .to_string();
            let app = Router::new().fallback(move |uri: axum::http::Uri| {
                let discovery = discovery.clone();
                let status = status.clone();
                async move {
                    if uri.path() == "/graphql" {
                        match failure {
                            "discovery-404" => StatusCode::NOT_FOUND.into_response(),
                            "malformed-discovery" => "{}".into_response(),
                            _ => discovery.into_response(),
                        }
                    } else if uri.path().starts_with("/tx/") && uri.path().ends_with("/status") {
                        match failure {
                            "requested" | "missing-parent" => StatusCode::NOT_FOUND.into_response(),
                            "malformed-status" => "{}".into_response(),
                            "status-503" => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            "redirected-status" => (
                                StatusCode::FOUND,
                                [(axum::http::header::LOCATION, "/dependency")],
                            )
                                .into_response(),
                            _ => status.into_response(),
                        }
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let gateway = Gateway::new(
                Config::new(
                    &url,
                    &url,
                    vec![url.clone()],
                    Duration::from_secs(2),
                    1,
                    1024,
                )
                .unwrap(),
            )
            .unwrap();
            let (leader, follower) = tokio::join!(gateway.retrieve(&id), gateway.retrieve(&id));
            for result in [leader, follower] {
                let error = result.unwrap_err();
                assert_eq!(
                    error.is::<ContentNotFound>(),
                    failure == "requested",
                    "{failure}: {error:#}",
                );
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn parked_discovery_source_yields_unconfirmed_not_found() {
        use axum::{Router, http::StatusCode, response::IntoResponse};

        let limited_hits = Arc::new(AtomicUsize::new(0));
        let answered_hits = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback({
            let limited_hits = limited_hits.clone();
            let answered_hits = answered_hits.clone();
            move |uri: axum::http::Uri, body: axum::body::Bytes| {
                let limited_hits = limited_hits.clone();
                let answered_hits = answered_hits.clone();
                async move {
                    match uri.path() {
                        "/limited/graphql" => {
                            limited_hits.fetch_add(1, Ordering::SeqCst);
                            (
                                StatusCode::TOO_MANY_REQUESTS,
                                [(axum::http::header::RETRY_AFTER, "30")],
                            )
                                .into_response()
                        }
                        // arweave.net's encoding of an L1 transaction with no parent.
                        "/graphql" => {
                            answered_hits.fetch_add(1, Ordering::SeqCst);
                            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let id = request["variables"]["ids"][0].clone();
                            serde_json::json!({"data": {"transactions": {"edges": [{
                                "node": {"id": id, "bundledIn": {"id": ""}, "data": {"size": "1"}},
                            }]}}})
                            .to_string()
                            .into_response()
                        }
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut config = Config::new(
            &url,
            &url,
            vec![url.clone()],
            Duration::from_secs(2),
            1,
            1024,
        )
        .unwrap();
        config.graphql_sources = vec![format!("{url}/graphql"), format!("{url}/limited/graphql")];
        let gateway = Gateway::new(config.clone()).unwrap();
        for byte in [1, 2] {
            let error = gateway
                .retrieve(&URL_SAFE_NO_PAD.encode([byte; 32]))
                .await
                .unwrap_err();
            assert!(error.is::<UnconfirmedNotFound>(), "{error:#}");
        }
        assert_eq!(
            limited_hits.load(Ordering::SeqCst),
            1,
            "parked source was queried again"
        );

        // A repeated unconfirmed miss is answered from the short negative cache.
        let error = gateway
            .retrieve(&URL_SAFE_NO_PAD.encode([1; 32]))
            .await
            .unwrap_err();
        assert!(error.is::<UnconfirmedNotFound>(), "{error:#}");
        assert_eq!(
            answered_hits.load(Ordering::SeqCst),
            2,
            "repeat miss queried discovery"
        );

        // Without an answering source the miss stays an upstream failure.
        config.graphql_sources = vec![format!("{url}/limited/graphql")];
        let error = Gateway::new(config)
            .unwrap()
            .retrieve(&URL_SAFE_NO_PAD.encode([3; 32]))
            .await
            .unwrap_err();
        assert!(
            !error.is::<UnconfirmedNotFound>() && !error.is::<ContentNotFound>(),
            "{error:#}"
        );
        server.abort();
    }

    async fn check_data_item(signature_type: u16, owner: &[u8], signature: &[u8], data: &[u8]) {
        let item = encode_data_item(signature_type, signature, owner, data, &[0], 0);
        let expected_id = sha256(&[signature]);
        for bytes in [item.clone().into(), spooled_content(&item).await] {
            let verified = verify_data_item(bytes, &expected_id).await.unwrap();
            assert_eq!(
                verified.data.read_all(data.len()).await.unwrap().as_ref(),
                data
            );
            assert_eq!(verified.body_hash, sha256(&[data]));
        }
        let content_id = sha256(&[&data_item_signature_payload(
            signature_type,
            &[0; 512],
            &[],
            &[],
            &[0],
            deep_hash_blob(data),
        )]);
        for bytes in [item.clone().into(), spooled_content(&item).await] {
            let verified = verify_data_item(bytes, &content_id).await.unwrap();
            assert_eq!(verified.id(&content_id), expected_id);
            assert_eq!(verified.owner.as_ref(), owner);
            assert_eq!(
                verified.data.read_all(data.len()).await.unwrap().as_ref(),
                data
            );
        }
        let mut bundle = encode_bundle(&[&item]);
        bundle[64..96].copy_from_slice(&content_id);
        for offset in [None, Some(96)] {
            let (verified, at) = verify_bundle_item(
                bundle.clone().into(),
                BundleFormat::Binary,
                &expected_id,
                offset,
                None,
            )
            .await
            .unwrap();
            assert_eq!(at, 96);
            assert_eq!(verified.body_hash, sha256(&[data]));
        }
        let (signature_size, _) = data_item_signature_sizes(signature_type).unwrap();
        for at in [2, 2 + signature_size, item.len() - 1] {
            let mut corrupt = item.clone();
            corrupt[at] ^= 1;
            assert!(verify_data_item(corrupt.into(), &content_id).await.is_err());
        }

        let mut wrong_signature = item.clone();
        wrong_signature[2] ^= 1;
        let wrong_id = sha256(&[&wrong_signature[2..2 + signature_size]]);
        assert!(
            verify_data_item(wrong_signature.into(), &wrong_id)
                .await
                .is_err()
        );

        let mut wrong_owner = item.clone();
        wrong_owner[2 + signature_size] ^= 1;
        assert!(
            verify_data_item(wrong_owner.into(), &expected_id)
                .await
                .is_err()
        );

        let mut wrong_data = item;
        *wrong_data.last_mut().unwrap() ^= 1;
        assert!(
            verify_data_item(wrong_data.into(), &expected_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verifies_items_with_zero_tag_bytes() {
        let data = b"untagged";
        let key = Ed25519SigningKey::from_bytes(&[2; 32]);
        let owner = key.verifying_key().to_bytes();
        let payload = data_item_signature_payload(2, &owner, &[], &[], &[], deep_hash_blob(data));
        let signature = key.sign(&payload).to_bytes();
        let id = sha256(&[&signature]);
        let bytes = encode_data_item(2, &signature, &owner, data, &[], 0);
        let item = verify_data_item(bytes.into(), &id).await.unwrap();
        assert_eq!(item.data.read_all(data.len()).await.unwrap().as_ref(), data);
        assert!(item.metadata(&id).tags.is_empty());
        let inconsistent = encode_data_item(2, &signature, &owner, data, &[], 1);
        assert!(verify_data_item(inconsistent.into(), &id).await.is_err());
    }

    #[tokio::test]
    async fn large_tag_sections_preserve_tags_and_enforce_individual_bounds() {
        let name = vec![b'n'; MAX_DATA_ITEM_TAG_NAME_BYTES];
        let value = vec![b'v'; MAX_DATA_ITEM_TAG_VALUE_BYTES];
        let tags = vec![(name.as_slice(), value.as_slice()); MAX_DATA_ITEM_TAGS];
        let data = b"large tag section";
        let (bytes, id) = signed_data_item(data, &tags);
        for source in [bytes.clone().into(), spooled_content(&bytes).await] {
            let item = verify_data_item(source, &id).await.unwrap();
            assert_eq!(item.data.read_all(data.len()).await.unwrap().as_ref(), data);
            assert_eq!(
                item.metadata(&id).tags,
                vec![(name.clone(), value.clone()); MAX_DATA_ITEM_TAGS]
            );
        }
        for (name_len, value_len, count, error) in [
            (
                MAX_DATA_ITEM_TAG_NAME_BYTES + 1,
                1,
                1,
                "data item tag name exceeds limit",
            ),
            (
                1,
                MAX_DATA_ITEM_TAG_VALUE_BYTES + 1,
                1,
                "data item tag value exceeds limit",
            ),
            (
                1,
                1,
                MAX_DATA_ITEM_TAGS + 1,
                "data item tag count exceeds limit",
            ),
        ] {
            let name = vec![b'n'; name_len];
            let value = vec![b'v'; value_len];
            let tags = vec![(name.as_slice(), value.as_slice()); count];
            let (bytes, id) = signed_data_item(data, &tags);
            assert_eq!(
                verify_data_item(bytes.into(), &id)
                    .await
                    .err()
                    .unwrap()
                    .to_string(),
                error
            );
        }
    }

    #[tokio::test]
    async fn retrieves_solana_ao_items_by_signature_id() {
        let data = b"Solana AO content";
        let key = Ed25519SigningKey::from_bytes(&[4; 32]);
        let owner = key.verifying_key().to_bytes();
        let payload = data_item_signature_payload(4, &owner, &[], &[], &[0], deep_hash_blob(data));
        let signature = key.sign(hex(&payload).as_bytes()).to_bytes();
        let signed_id = sha256(&[&signature]);
        let encoded_id = URL_SAFE_NO_PAD.encode(signed_id);
        let content_id = sha256(&[&data_item_signature_payload(
            4,
            &[0; 512],
            &[],
            &[],
            &[0],
            deep_hash_blob(data),
        )]);
        let item = encode_data_item(4, &signature, &owner, data, &[0], 0);
        let mut bundle = encode_bundle(&[&item]);
        bundle[64..96].copy_from_slice(&content_id);
        let tags: &[(&[u8], &[u8])] =
            &[(b"Bundle-Format", b"binary"), (b"Bundle-Version", b"2.0.0")];
        let (gateway, id, _, server, _) =
            retrieval_fixture(&bundle, tags, Some((&encoded_id, data.len()))).await;
        let retrieved = gateway.retrieve(&id).await.unwrap();
        assert_eq!(retrieved.id, encoded_id);
        assert_eq!(
            retrieved.bytes.read_all(data.len()).await.unwrap().as_ref(),
            data
        );
        server.abort();
    }

    #[tokio::test]
    async fn compatibility_signed_ao_child_uses_signature_identity() {
        let bytes = include_bytes!("../tests/fixtures/ao-signed-child.bin").to_vec();
        let header_id =
            decode_fixed::<32>("s_X7zqM3z-QVtSwsu573ExfCrEwpXS5xAmZ2ISk0keo", "header ID").unwrap();
        let signed_id =
            decode_fixed::<32>("IZpnPHwiTdWpLF3ZjJrIGXcIqSlcbeL2byJhvKqNXYQ", "signed ID").unwrap();
        let item = verify_data_item(bytes.clone().into(), &header_id)
            .await
            .unwrap();
        assert_eq!(
            hex(&item.body_hash),
            "966dcfa21f262c070ec7159abb86b213e0b3fb202d5839651c7c7a35aacfb7f0"
        );
        assert_eq!(sha256(&[&item.signature]), signed_id);
        assert!(!item.owner.is_empty());
        let mut bundle = encode_bundle(&[&bytes]);
        bundle[64..96].copy_from_slice(&header_id);
        let (retrieved, offset) = verify_bundle_item(
            bundle.clone().into(),
            BundleFormat::Binary,
            &signed_id,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(retrieved.body_hash, item.body_hash);
        assert_eq!(offset, 96);
        assert!(
            verify_bundle_item(
                bundle.clone().into(),
                BundleFormat::Binary,
                &[9; 32],
                Some(96),
                None,
            )
            .await
            .is_err()
        );
        for position in [2, 514, bytes.len() - 1] {
            let mut corrupt = bytes.clone();
            corrupt[position] ^= 1;
            assert!(verify_data_item(corrupt.into(), &header_id).await.is_err());
        }
        let mut wrong_header = header_id;
        wrong_header[0] ^= 1;
        let mut corrupt = bundle;
        corrupt[64..96].copy_from_slice(&wrong_header);
        assert!(
            verify_bundle_item(
                corrupt.into(),
                BundleFormat::Binary,
                &signed_id,
                Some(96),
                None,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn unindexed_signature_lookup_reaches_late_children() {
        let child = include_bytes!("../tests/fixtures/ao-signed-child.bin");
        let signed_id = sha256(&[&child[2..514]]);
        let header_id =
            decode_fixed::<32>("s_X7zqM3z-QVtSwsu573ExfCrEwpXS5xAmZ2ISk0keo", "header ID").unwrap();
        let (other, _) = signed_data_item(b"other", &[]);
        for preceding in [255, 256] {
            let mut items = vec![other.as_slice(); preceding];
            items.push(child);
            let mut bundle = encode_bundle(&items);
            let header_start = 64 + preceding * BUNDLE_ENTRY_SIZE;
            bundle[header_start..header_start + 32].copy_from_slice(&header_id);
            let offset = 32 + items.len() * BUNDLE_ENTRY_SIZE + preceding * other.len();
            let result = verify_bundle_item(
                bundle.clone().into(),
                BundleFormat::Binary,
                &signed_id,
                None,
                None,
            )
            .await;
            assert_eq!(result.unwrap().1, offset);
            assert_eq!(
                verify_bundle_item(
                    bundle.into(),
                    BundleFormat::Binary,
                    &signed_id,
                    Some(offset as u128),
                    None,
                )
                .await
                .unwrap()
                .1,
                offset
            );
        }
        let mut bundle = encode_bundle(&[child, child]);
        for header_start in [64, 128] {
            bundle[header_start..header_start + 32].copy_from_slice(&header_id);
        }
        assert!(
            format!(
                "{:#}",
                verify_bundle_item(bundle.into(), BundleFormat::Binary, &header_id, None, None,)
                    .await
                    .err()
                    .unwrap()
            )
            .contains("bundle item signed identity does not match requested ID")
        );
    }

    #[tokio::test]
    async fn compatibility_unsigned_ao_children_preserve_identity_without_a_signer() {
        let bytes = include_bytes!("../tests/fixtures/ao-unsigned-parent.bin");
        let parent_id =
            decode_fixed::<32>("z8dH98cY5MvVjBWm7DC6-NjuJOFMZxZeQjh_7hUuK54", "parent ID").unwrap();
        let parent = verify_data_item(bytes.to_vec().into(), &parent_id)
            .await
            .unwrap();
        let cases = [
            (
                "ZY3X3fBheZtdR9-kgnOMoyHP4QBiWE91DEC5SCOFGFg",
                160,
                1139,
                "5922d13b97c5896e661792eb978901dc89c7959254d390e02251e150a8e97b2a",
            ),
            (
                "a_mjp1YQSGLUwwLE3HuNAqhIlmsmZvjg-tteqNMAj64",
                1299,
                7075,
                "e548b5f35e4332ac3b5baf9f76a90d485326a63435613755864c4ce743e0d92b",
            ),
        ];
        for (encoded_id, offset, size, digest) in cases {
            let id = decode_fixed::<32>(encoded_id, "child ID").unwrap();
            let (item, _) = verify_bundle_item(
                parent.data.clone(),
                BundleFormat::Binary,
                &id,
                Some(offset as u128),
                None,
            )
            .await
            .unwrap();
            assert_eq!(hex(&item.body_hash), digest);
            let metadata = item.metadata(&id);
            assert!(metadata.owner_address.is_empty());
            assert!(metadata.owner_public_key.is_empty());
            assert!(metadata.signature.is_empty());
            let raw = parent.data.read_at(offset, size).await.unwrap();
            for position in [2, 514, raw.len() - 1] {
                let mut corrupt = raw.to_vec();
                corrupt[position] ^= 1;
                assert!(verify_data_item(corrupt.into(), &id).await.is_err());
            }
        }
        let mut forged_owner = parent.data.read_at(160, 1139).await.unwrap().to_vec();
        forged_owner[514] = 1;
        let forged_id = decode_fixed::<32>(
            "TAeaI2tWRDZMzziHy2v2Ed7U8sW9Fb5mwrqBD0DkcRg",
            "forged owner preimage ID",
        )
        .unwrap();
        assert!(
            verify_data_item(forged_owner.into(), &forged_id)
                .await
                .is_err()
        );
        let mut corrupt_parent = bytes.to_vec();
        *corrupt_parent.last_mut().unwrap() ^= 1;
        assert!(
            verify_data_item(corrupt_parent.into(), &parent_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn compatibility_double_zero_empty_tags_keep_signed_bytes() {
        let bytes = include_bytes!("../tests/fixtures/double-zero-tags.bin");
        let mut entries = BundleItems::checked(bytes.to_vec().into(), BundleFormat::Binary)
            .await
            .unwrap();
        while let Some(entry) = entries.next().await.unwrap() {
            let item = entry.verify(None).await.unwrap().unwrap();
            assert!(item.tags.is_empty());
            assert_eq!(
                hex(&item.body_hash),
                "31f9e5f6031a3f2fb398433473bc57ab05ec1074f38e530e98be16358e4f1c2b"
            );
        }
        assert!(parse_avro_tags(&Bytes::from_static(&[0, 0]), 1).is_err());
        assert!(parse_avro_tags(&Bytes::from_static(&[0, 1]), 0).is_err());
    }

    #[tokio::test]
    async fn compatibility_missing_tag_terminator_matches_arbundles() {
        let bytes = include_bytes!("../tests/fixtures/missing-tag-terminator.bin");
        let id =
            decode_fixed::<32>("abosG5_y9UGSxylr5i57vMJrh9deulYrIQRnovhj5xc", "item ID").unwrap();
        let item = verify_data_item(bytes.to_vec().into(), &id).await.unwrap();
        assert_eq!(item.tags.len(), 1);
        assert_eq!(item.tags[0].name.as_ref(), b"Content-Type");
        assert_eq!(item.tags[0].value.as_ref(), b"application/json");
        assert!(
            parse_avro_tags(
                &Bytes::from_static(b"\x02\x18Content-Type\x20application/js"),
                1
            )
            .is_err()
        );
        assert!(
            parse_avro_tags(
                &Bytes::from_static(b"\x02\x18Content-Type\x20application/json"),
                2
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn verified_item_metadata_preserves_raw_tags_and_derives_only_valid_text() {
        let tags: &[(&[u8], &[u8])] = &[
            (b"Content-Type", b"\xff"),
            (b"content-type", b"text/plain"),
            (b"Content-Encoding", b"\0gzip"),
            (b"content-encoding", b"gzip"),
            (b"\0\xff", b"\xff\0"),
        ];
        let (encoded, id) = signed_data_item(b"raw tag payload", tags);
        let verified = verify_data_item(encoded.into(), &id).await.unwrap();
        let metadata = verified.metadata(&id);
        assert_eq!(
            metadata.tags,
            tags.iter()
                .map(|(name, value)| (name.to_vec(), value.to_vec()))
                .collect::<Vec<_>>()
        );
        assert_eq!(metadata.content_type.as_deref(), Some("text/plain"));
        assert_eq!(metadata.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(metadata.owner_address, sha256(&[&verified.owner]));
    }

    fn recoverable_signature(key: &Secp256k1SigningKey, digest: &[u8; 32]) -> Vec<u8> {
        let (signature, recovery_id) = key.sign_prehash_recoverable(digest);
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery_id.to_byte() + 27);
        bytes
    }

    #[test]
    fn validates_leaf_paths_and_rejects_corruption() {
        let body = br#"{"hello":"arweave"}"#;
        let data_hash = sha256(&[body]);
        let end = note(body.len() as u128);
        let root = hash_leaf(&data_hash, &end);
        let mut path = Vec::from(data_hash);

        path.extend_from_slice(&end);

        let data = validate_data_path(
            &root,
            body.len() as u128,
            0,
            MERKLE_REBASE_SUPPORT_THRESHOLD,
            &path,
        )
        .unwrap();
        assert_eq!((data.start, data.end), (0, body.len() as u128));
        assert_eq!(data.data_hash, data_hash);

        path[0] ^= 1;
        assert!(validate_data_path(&root, body.len() as u128, 0, 0, &path).is_err());
    }
    #[test]
    fn decodes_binary_block_index() {
        let mut encoded = vec![7; 48];
        encoded.extend_from_slice(&2_u16.to_be_bytes());
        encoded.extend_from_slice(&1_145_u16.to_be_bytes());
        encoded.push(32);
        encoded.extend_from_slice(&[9; 32]);
        let entries = decode_block_index(&encoded).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].hash, URL_SAFE_NO_PAD.encode([7; 48]));
        assert_eq!(entries[0].weave_size, 1_145);
        assert_eq!(entries[0].tx_root, URL_SAFE_NO_PAD.encode([9; 32]));
        encoded.pop();
        assert!(decode_block_index(&encoded).is_err());
    }

    #[test]
    fn rejects_corrupt_chunk_proofs_and_geometry() {
        let body = br#"{"hello":"arweave"}"#;
        let data_hash = sha256(&[body]);
        let data_end = note(body.len() as u128);
        let data_root = hash_leaf(&data_hash, &data_end);
        let data_path = [data_hash.as_slice(), data_end.as_slice()].concat();
        let tx_end = note(body.len() as u128);
        let tx_root = hash_leaf(&data_root, &tx_end);
        let tx_path = [data_root.as_slice(), tx_end.as_slice()].concat();
        let chunk = || Chunk {
            chunk: Bytes::copy_from_slice(body),
            data_path: Bytes::copy_from_slice(&data_path),
            tx_path: Bytes::copy_from_slice(&tx_path),
            packing: packing::Packing::Unpacked,
        };
        let mut geometry = Geometry {
            tx_root,
            data_root,
            block_weave_size: 1_145,
            previous_weave_size: 1_000,
            first_offset: 1_001,
            end_offset: 1_019,
            data_size: body.len() as u128,
        };

        assert_eq!(
            verify_chunk_range(chunk(), 1_001, 0, &geometry)
                .unwrap()
                .bytes
                .as_ref(),
            body
        );
        let proof = verify_chunk_proof(
            chunk(),
            1_006,
            &BlockGeometry {
                tx_root,
                block_weave_size: 1_145,
                previous_weave_size: 1_000,
            },
            None,
        )
        .unwrap();
        assert_eq!(proof.relative_offset, 5);
        assert_eq!((proof.data.start, proof.data.end), (0, body.len() as u128));

        let mut corrupt_bytes = chunk();
        corrupt_bytes.chunk = Bytes::from_static(b"corrupt");
        assert!(verify_chunk_range(corrupt_bytes, 1_001, 0, &geometry).is_err());

        let mut incomplete_data_path = chunk();
        incomplete_data_path.data_path.truncate(data_path.len() - 1);
        assert!(verify_chunk_range(incomplete_data_path, 1_001, 0, &geometry).is_err());

        let mut incomplete_tx_path = chunk();
        incomplete_tx_path.tx_path.truncate(tx_path.len() - 1);
        assert!(verify_chunk_range(incomplete_tx_path, 1_001, 0, &geometry).is_err());

        geometry.data_root[0] ^= 1;
        assert!(verify_chunk_range(chunk(), 1_001, 0, &geometry).is_err());
        geometry.data_root[0] ^= 1;

        geometry.end_offset += 1;
        assert!(verify_chunk_range(chunk(), 1_001, 0, &geometry).is_err());
    }

    #[test]
    fn bounds_data_size() {
        assert_eq!(checked_data_size(145, 1024).unwrap(), 145);
        assert!(checked_data_size(1025, 1024).is_err());
    }

    #[test]
    fn authenticates_block_metadata_and_transaction_ids() {
        let transaction_id = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let tx_root = URL_SAFE_NO_PAD.encode([2u8; 32]);
        let mut block = BlockHeader {
            height: 1_000_000,
            previous_block: String::new(),
            timestamp: 1,
            nonce: URL_SAFE_NO_PAD.encode([1u8]),
            last_retarget: 1,
            diff: "1".to_owned(),
            cumulative_diff: "1".to_owned(),
            reward_pool: "0".to_owned(),
            wallet_list: String::new(),
            hash_list_merkle: String::new(),
            hash: String::new(),
            block_size: "1".to_owned(),
            weave_size: "1".to_owned(),
            tx_root: tx_root.clone(),
            reward_addr: "unclaimed".to_owned(),
            txs: vec![transaction_id.clone()],
            packing_2_5_threshold: "0".to_owned(),
            strict_data_split_threshold: "0".to_owned(),
            usd_to_ar_rate: ["1".to_owned(), "1".to_owned()],
            scheduled_usd_to_ar_rate: ["1".to_owned(), "1".to_owned()],
            poa: BlockPoa {
                option: "1".to_owned(),
                ..BlockPoa::default()
            },
            ..BlockHeader::default()
        };
        block.indep_hash = URL_SAFE_NO_PAD.encode(block_indep_hash(&block).unwrap());
        let mut entry = BlockIndexEntry {
            tx_root,
            weave_size: "1".to_owned(),
            hash: block.indep_hash.clone(),
        };

        verify_block_header(&block, &entry, block.height, Some(&transaction_id)).unwrap();
        let absent_id = URL_SAFE_NO_PAD.encode([4u8; 32]);
        assert!(verify_block_header(&block, &entry, block.height, Some(&absent_id)).is_err());

        block.tx_root.clear();
        entry.tx_root.clear();
        block.indep_hash = URL_SAFE_NO_PAD.encode(block_indep_hash(&block).unwrap());
        entry.hash = block.indep_hash.clone();
        verify_block_header(&block, &entry, block.height, Some(&transaction_id)).unwrap();

        block.txs[0] = absent_id;
        assert!(verify_block_header(&block, &entry, block.height, Some(&transaction_id)).is_err());
    }

    #[test]
    fn authenticates_block_with_double_signing_proof() {
        // Mainnet block 1374310, with PoA chunk bytes omitted from the fixture.
        let mut block = historical::decode_header(
            serde_json::from_str(include_str!(
                "../tests/fixtures/block-double-signing-1374310.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let entry = BlockIndexEntry {
            hash: "PuwNxxNZyU-5CEK7kwPjaPmQG8QKvk45-AcjS9NbGRuKAvBOWvEYC9dLoXgf03-a".into(),
            tx_root: block.tx_root.clone(),
            weave_size: block.weave_size.clone(),
        };
        verify_block_header(&block, &entry, 1_374_310, None).unwrap();
        block.double_signing_proof["cdiff1"] = serde_json::json!("1");
        assert!(verify_block_header(&block, &entry, 1_374_310, None).is_err());
    }

    #[test]
    fn double_signing_proof_encoding_respects_fork_2_9() {
        // ar_serialize:encode_double_signing_proof/2 canonical byte vectors.
        for (height, key_size, signature_size, expected) in [
            (
                FORK_2_9_HEIGHT - 1,
                512,
                512,
                "7fd9581012a97fa4a62773176e1a3fa663ecfda19dd4b4cebba1c8e9f8f22989",
            ),
            (
                FORK_2_9_HEIGHT,
                512,
                512,
                "8c0bf8cb1496e990b644f6aef6553f8ea7aca8948d3b36f165f047314752c7ca",
            ),
            (
                FORK_2_9_HEIGHT,
                33,
                65,
                "597ac72f299458c1f341d9cd464a628505e387382d20a758cc118069cf7327fc",
            ),
        ] {
            let proof = serde_json::json!({
                "pub_key": URL_SAFE_NO_PAD.encode(vec![1; key_size]),
                "sig1": URL_SAFE_NO_PAD.encode(vec![2; signature_size]),
                "cdiff1": "256", "prev_cdiff1": "255",
                "preimage1": URL_SAFE_NO_PAD.encode([4; 64]),
                "sig2": URL_SAFE_NO_PAD.encode(vec![3; signature_size]),
                "cdiff2": "65536", "prev_cdiff2": "65535",
                "preimage2": URL_SAFE_NO_PAD.encode([5; 64]),
            });
            let mut encoded = Vec::new();
            append_double_signing_proof(&mut encoded, &proof, height).unwrap();
            assert_eq!(hex(&sha256(&[&encoded])), expected);
            if key_size == 33 {
                assert!(append_double_signing_proof(&mut Vec::new(), &proof, height - 1).is_err());
            }
            for (field, value) in [
                ("sig2", serde_json::json!(URL_SAFE_NO_PAD.encode([3; 64]))),
                (
                    "preimage1",
                    serde_json::json!(URL_SAFE_NO_PAD.encode([4; 63])),
                ),
                ("prev_cdiff2", serde_json::Value::Null),
                ("cdiff1", serde_json::json!("-1")),
            ] {
                let mut malformed = proof.clone();
                malformed[field] = value;
                assert!(
                    append_double_signing_proof(&mut Vec::new(), &malformed, height).is_err(),
                    "{field}"
                );
            }
        }
        for proof in [serde_json::Value::Null, serde_json::json!({})] {
            let mut encoded = Vec::new();
            append_double_signing_proof(&mut encoded, &proof, FORK_2_9_HEIGHT).unwrap();
            assert_eq!(encoded, [0]);
        }
    }

    #[tokio::test]
    async fn verifies_all_supported_ans104_signature_types() {
        const DATA: &[u8] = b"ANS-104 signature parity";
        const RAW_TAGS: &[u8] = &[0];

        let ed25519 = Ed25519SigningKey::from_bytes(&[2; 32]);
        let ed25519_owner = ed25519.verifying_key().to_bytes();
        let payload = data_item_signature_payload(
            2,
            &ed25519_owner,
            &[],
            &[],
            RAW_TAGS,
            deep_hash_blob(DATA),
        );
        let signature = ed25519.sign(&payload).to_bytes();
        check_data_item(2, &ed25519_owner, &signature, DATA).await;

        let secp256k1 = Secp256k1SigningKey::from_slice(&[3; 32]).unwrap();
        let ethereum_owner = secp256k1
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let payload = data_item_signature_payload(
            3,
            &ethereum_owner,
            &[],
            &[],
            RAW_TAGS,
            deep_hash_blob(DATA),
        );
        let signature = recoverable_signature(&secp256k1, &ethereum_message_hash(&payload));
        check_data_item(3, &ethereum_owner, &signature, DATA).await;

        let payload = data_item_signature_payload(
            4,
            &ed25519_owner,
            &[],
            &[],
            RAW_TAGS,
            deep_hash_blob(DATA),
        );
        let signature = ed25519.sign(hex(&payload).as_bytes()).to_bytes();
        check_data_item(4, &ed25519_owner, &signature, DATA).await;

        let payload = data_item_signature_payload(
            5,
            &ed25519_owner,
            &[],
            &[],
            RAW_TAGS,
            deep_hash_blob(DATA),
        );
        let message = format!("APTOS\nmessage: {}\nnonce: bundlr", hex(&payload));
        let signature = ed25519.sign(message.as_bytes()).to_bytes();
        check_data_item(5, &ed25519_owner, &signature, DATA).await;

        let second_ed25519 = Ed25519SigningKey::from_bytes(&[4; 32]);
        let mut multisig_owner = vec![0; 1_025];
        multisig_owner[..32].copy_from_slice(&ed25519_owner);
        multisig_owner[32..64].copy_from_slice(&second_ed25519.verifying_key().to_bytes());
        multisig_owner[1_024] = 2;
        let payload = data_item_signature_payload(
            6,
            &multisig_owner,
            &[],
            &[],
            RAW_TAGS,
            deep_hash_blob(DATA),
        );
        let mut multisignature = vec![0; 2_052];
        multisignature[..64].copy_from_slice(&ed25519.sign(&payload).to_bytes());
        multisignature[64..128].copy_from_slice(&second_ed25519.sign(&payload).to_bytes());
        multisignature[2_048] = 0b1100_0000;
        check_data_item(6, &multisig_owner, &multisignature, DATA).await;
        multisignature[2_048] = 0b1000_0000;
        let insufficient = encode_data_item(6, &multisignature, &multisig_owner, DATA, &[0], 0);
        assert!(
            verify_data_item(insufficient.into(), &sha256(&[&multisignature]))
                .await
                .is_err(),
            "Aptos multisignature must meet its owner threshold"
        );

        // Fixed signature from @dha-team/arbundles TypedEthereumSigner.
        let typed_owner = b"0x3325a78425f17a7e487eb5666b2bfd93abb06c70";
        let signature = decode_b64(
            "g8UfJ2gQNlp92ERKDW2w4SKuif_K8bqzDmRSkX0gOUA7OYAxglorAxeVYNyIS7RIEzwqvLOnBHQzeUFoHs89-xw",
            "typed Ethereum fixture signature",
        )
        .unwrap();
        check_data_item(7, typed_owner, &signature, DATA).await;

        assert!(data_item_signature_sizes(8).is_err());
    }

    #[tokio::test]
    async fn verifies_legacy_binary_item_and_rejects_mutations() {
        let bundle = include_bytes!("../tests/fixtures/legacy-bundle-752520.bin");
        let id = decode_fixed::<32>(
            "eATXzsBk9otMqBAxps_afQpjWd0C7rbPV8sB85S2Uvg",
            "data item ID",
        )
        .unwrap();
        let item = &bundle[96..];
        for bytes in [item.to_vec().into(), spooled_content(item).await] {
            let verified = verify_data_item(bytes, &id).await.unwrap();
            assert_eq!(verified.data.read_all(4).await.unwrap().as_ref(), b"test");
            assert_eq!(verified.body_hash, sha256(&[b"test"]));
        }
        for offset in [0, 512, 1024, 1042] {
            let mut corrupt = item.to_vec();
            corrupt[offset] ^= 1;
            let corrupt_id = sha256(&[&corrupt[..512]]);
            assert!(verify_data_item(corrupt.into(), &corrupt_id).await.is_err());
        }
        assert!(
            verify_data_item(item[..1042].to_vec().into(), &id)
                .await
                .is_err()
        );
        let mut prefixed = vec![1, 0];
        prefixed.extend_from_slice(item);
        assert!(verify_data_item(prefixed.into(), &id).await.is_err());
        let modern = include_bytes!("../tests/fixtures/lolcchekc-item.bin");
        let modern_id = sha256(&[&modern[2..514]]);
        assert!(
            verify_data_item(modern[2..].to_vec().into(), &modern_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn legacy_binary_item_authenticates_tag_bytes() {
        let item = include_bytes!("../tests/fixtures/legacy-tagged-item-752923.bin");
        let id = decode_fixed::<32>(
            "-tlWxtdMmgp9B2MIY1AkBjmRkdVHERzVkbiVG5I370s",
            "data item ID",
        )
        .unwrap();
        let verified = verify_data_item(spooled_content(item).await, &id)
            .await
            .unwrap();
        assert_eq!(verified.tags[0].name.as_ref(), b"Content-Type");
        assert_eq!(verified.tags[0].value.as_ref(), b"text/plain");
        assert_eq!(
            hex(&verified.body_hash),
            "e963887bc1aff36d4066c783226da5a23757d7d5f288c90f6d0a38a0ba13bc97"
        );
        let mut corrupt = item.to_vec();
        let tag = corrupt
            .windows(b"text/plain".len())
            .position(|bytes| bytes == b"text/plain")
            .unwrap();
        corrupt[tag] = b'n';
        assert!(verify_data_item(corrupt.into(), &id).await.is_err());
    }

    #[tokio::test]
    async fn verifies_ans104_item_and_rejects_mutations() {
        const ID: &str = "3F_yldqW_zt6Ci_47w-7O76lPpegpu1rs7H2iyultVY";
        let item = include_bytes!("../tests/fixtures/lolcchekc-item.bin");
        let expected_id = decode_fixed::<32>(ID, "data item ID").unwrap();
        let verified = verify_data_item(spooled_content(item).await, &expected_id)
            .await
            .unwrap();
        assert_eq!(verified.data.len(), 2_982);
        assert_eq!(
            hex(&verified.body_hash),
            "4d02c735657b171d1a3d3bc9ddd7ee396cdf5232e11d6adb06826637c3b9070c"
        );
        assert_eq!(item_content_type(&verified.tags).unwrap(), "text/html");

        let mut bundle = Vec::with_capacity(32 + BUNDLE_ENTRY_SIZE + item.len());
        bundle.extend_from_slice(&1u64.to_le_bytes());
        bundle.extend_from_slice(&[0; 24]);
        bundle.extend_from_slice(&(item.len() as u64).to_le_bytes());
        bundle.extend_from_slice(&[0; 24]);
        bundle.extend_from_slice(&expected_id);
        bundle.extend_from_slice(item);
        assert_eq!(
            verify_bundle_item(
                bundle.clone().into(),
                BundleFormat::Binary,
                &expected_id,
                None,
                None
            )
            .await
            .unwrap()
            .0
            .data
            .read_all(2_982)
            .await
            .unwrap(),
            verified.data.read_all(2_982).await.unwrap()
        );

        let mut wrong_id = bundle.clone();
        wrong_id[64] ^= 1;
        assert!(
            verify_bundle_item(
                wrong_id.into(),
                BundleFormat::Binary,
                &expected_id,
                None,
                None
            )
            .await
            .is_err()
        );

        let mut wrong_size = bundle.clone();
        wrong_size[32] ^= 1;
        assert!(
            verify_bundle_item(
                wrong_size.into(),
                BundleFormat::Binary,
                &expected_id,
                None,
                None
            )
            .await
            .is_err()
        );

        let mut truncated = bundle;
        truncated.pop();
        assert!(
            verify_bundle_item(
                truncated.into(),
                BundleFormat::Binary,
                &expected_id,
                None,
                None
            )
            .await
            .is_err()
        );

        let (signature_size, _) = data_item_signature_sizes(1).unwrap();
        let mut wrong_signature = item.to_vec();
        wrong_signature[2] ^= 1;
        let wrong_signature_id = sha256(&[&wrong_signature[2..2 + signature_size]]);
        assert!(
            verify_data_item(wrong_signature.into(), &wrong_signature_id)
                .await
                .is_err()
        );

        let mut wrong_owner = item.to_vec();
        wrong_owner[2 + signature_size] ^= 1;
        assert!(
            verify_data_item(wrong_owner.into(), &expected_id)
                .await
                .is_err()
        );

        let mut wrong_payload = item.to_vec();
        let payload_start = item.len() - verified.data.len();
        wrong_payload[payload_start] ^= 1;
        assert!(
            verify_data_item(wrong_payload.into(), &expected_id)
                .await
                .is_err()
        );

        assert!(
            verify_data_item(item[..2 + signature_size].to_vec().into(), &expected_id)
                .await
                .is_err()
        );
    }

    #[test]
    fn validates_transaction_geometry_and_rejects_wrong_root() {
        let data_root = [7; 32];
        let end = note(145);
        let root = hash_leaf(&data_root, &end);
        let mut path = Vec::from(data_root);
        path.extend_from_slice(&end);

        let transaction = validate_tx_path(&root, 1_001, 1_145, 1_000, &path).unwrap();
        assert_eq!(transaction.data_root, data_root);
        assert_eq!(transaction.start_bound, 1_000);
        assert_eq!(transaction.end_offset, 1_145);
        assert_eq!(transaction.size, 145);

        assert!(validate_tx_path(&[0; 32], 1_001, 1_145, 1_000, &path).is_err());
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test"]
    async fn disk_lookup_stats_separate_http_and_background_tasks() -> Result<()> {
        let url = std::env::var("DATABASE_URL")?;
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let row = client
            .query_one(
                "SELECT current_database(), source FROM public.block_index_state WHERE singleton",
                &[],
            )
            .await?;
        ensure!(
            row.get::<_, String>(0) == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let mut base = gateway();
        base.config.trusted_node_url = row.get(1);
        let directory = tempfile::tempdir()?;
        let gateway = Arc::new(
            base.with_database(&url)
                .await?
                .with_disk_cache(directory.path().into(), 0)
                .await?,
        );
        let id = URL_SAFE_NO_PAD.encode(sha256(&[directory.path().to_string_lossy().as_bytes()]));
        let cache = gateway.disk_cache.as_ref().unwrap();
        ensure!(cache.stats()["http"]["hit_rate"].is_null());
        HTTP_CACHE_LOOKUP
            .scope((), async {
                tokio::task::yield_now().await;
                ensure!(gateway.load_content_cache(&id).await?.is_none());
                ensure!(gateway.load_content_cache("invalid").await.is_err());
                let worker = gateway.clone();
                tokio::spawn(async move {
                    ensure!(worker.load_content_cache(&id).await?.is_none());
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        let stats = cache.stats();
        ensure!(stats["http"]["lookups"] == 2);
        ensure!(stats["http"]["misses"] == 1);
        ensure!(stats["http"]["errors"] == 1);
        ensure!(stats["background"]["lookups"] == 1);
        ensure!(stats["background"]["misses"] == 1);
        ensure!(stats["background"]["errors"] == 0);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test"]
    async fn http_chunk_fetches_probe_the_cache_and_background_fetches_skip_it() -> Result<()> {
        let url = std::env::var("DATABASE_URL")?;
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let row = client
            .query_one(
                "SELECT current_database(), source FROM public.block_index_state WHERE singleton",
                &[],
            )
            .await?;
        ensure!(
            row.get::<_, String>(0) == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let payload = b"verified chunk bytes";
        let mut end = [0; 32];
        end[16..].copy_from_slice(&(payload.len() as u128).to_be_bytes());
        let hash = sha256(&[payload]);
        let data_root = hash_leaf(&hash, &end);
        let tx_root = hash_leaf(&data_root, &end);
        let chunk = serde_json::json!({
            "chunk": URL_SAFE_NO_PAD.encode(payload),
            "data_path": URL_SAFE_NO_PAD.encode([hash.as_slice(), end.as_slice()].concat()),
            "tx_path": URL_SAFE_NO_PAD.encode([data_root.as_slice(), end.as_slice()].concat()),
        })
        .to_string();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let app = axum::Router::new().fallback(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let chunk = chunk.clone();
            async move { chunk }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let source = format!("http://{}", listener.local_addr()?);
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let mut config = Config::new(
            &source,
            &source,
            vec![source.clone()],
            Duration::from_secs(4),
            1,
            1024,
        )?;
        config.trusted_node_url = row.get(1);
        let directory = tempfile::tempdir()?;
        let gateway = Gateway::new(config)?
            .with_database(&url)
            .await?
            .with_disk_cache(directory.path().into(), 0)
            .await?;
        let cache = gateway.disk_cache.as_ref().unwrap();
        // No indexed block has this root, so a lookup misses and nothing gets published.
        let geometry = BlockGeometry {
            tx_root,
            block_weave_size: 1100,
            previous_weave_size: 1000,
        };
        let fetch = || async {
            let fetched = gateway
                .fetch_verified_chunk(1001, geometry)
                .await?
                .context("chunk source returned no chunk")?;
            ensure!(
                !fetched.cache_hit && fetched.proof.bytes.as_ref() == payload,
                "chunk was not fetched and verified"
            );
            Ok::<_, anyhow::Error>(cache.stats())
        };
        // An HTTP read consults the cache before its source.
        let stats = fetch().await?;
        ensure!(stats["http"]["lookups"] == 1 && stats["http"]["misses"] == 1);
        ensure!(stats["background"]["lookups"] == 0);
        // Background indexing goes straight to the source.
        let stats = BACKGROUND_CPU.scope((), fetch()).await?;
        ensure!(
            stats["http"]["lookups"] == 1 && stats["background"]["lookups"] == 0,
            "background fetch probed the chunk cache"
        );
        ensure!(
            requests.load(Ordering::SeqCst) == 2,
            "a fetch did not reach the chunk source"
        );
        let profile = profiling::Profile::http("raw");
        profiling::scope(
            Some(profile.clone()),
            gateway.load_content_cache(&URL_SAFE_NO_PAD.encode(hash)),
        )
        .await?;
        profile.finish("complete");
        let snapshot = profile.snapshot("test");
        assert_eq!(snapshot["stages"]["db_round_trip"]["completed"], 1);
        assert_eq!(snapshot["stages"]["descriptor"]["completed"], 1);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires ar_io_rust_test; briefly locks cache_blobs"]
    async fn cache_startup_skips_sweep_and_cleanup_remains_exclusive() -> Result<()> {
        let url = std::env::var("DATABASE_URL")?;
        let (mut client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let database: String = client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        ensure!(
            database == "ar_io_rust_test",
            "requires the dedicated test database"
        );
        let source: String = client
            .query_one(
                "SELECT source FROM public.block_index_state WHERE singleton",
                &[],
            )
            .await?
            .get(0);
        let mut base = gateway();
        base.config.trusted_node_url = source;
        let base = base.with_database(&url).await?;
        let directory = tempfile::tempdir()?;
        let orphan = disk_cache::blob_path(directory.path(), [0xa7; 32]);
        let unrelated = directory.path().join("keep.txt");
        std::fs::create_dir_all(orphan.parent().unwrap())?;
        std::fs::write(&orphan, b"abandoned")?;
        std::fs::write(&unrelated, b"unrelated")?;
        let transaction = client.transaction().await?;
        transaction.batch_execute(
            "SET LOCAL lock_timeout='1s'; LOCK TABLE public.cache_blobs IN ACCESS EXCLUSIVE MODE"
        ).await?;
        let mut opened = tokio::time::timeout(
            Duration::from_secs(1),
            base.with_disk_cache(directory.path().to_path_buf(), 0),
        )
        .await
        .context("cache startup waited for orphan-reference queries")??;
        ensure!(
            orphan.exists() && unrelated.exists(),
            "startup removed cache files"
        );
        transaction.rollback().await?;
        ensure!(
            disk_cache::DiskCache::new(directory.path().to_path_buf(), 0, 1024)
                .await
                .is_err(),
            "cache startup did not retain its exclusive lock"
        );
        assert_eq!(opened.cleanup_content_cache().await?, 1);
        ensure!(!orphan.exists(), "explicit cleanup left the orphan");
        assert_eq!(std::fs::read(unrelated)?, b"unrelated");
        Ok(())
    }

    fn data(id: &str) -> VerifiedData {
        VerifiedData {
            bytes: b"hello".to_vec().into(),
            cache_hit: false,
            id: id.to_owned(),
            block_height: 1,
            block_hash: None,
            stable_anchor: true,
            content_type: "text/plain".to_owned(),
            content_encoding: None,
            content_length: 5,
            etag: String::new(),
            sha256: String::new(),
            indexing_root: None,
        }
    }

    pub(super) fn gateway() -> Gateway {
        let mut config = Config::new(
            "http://127.0.0.1:1",
            "http://127.0.0.1:1",
            vec!["http://127.0.0.1:1".to_owned()],
            Duration::from_millis(50),
            1,
            1024,
        )
        .unwrap();
        config.retrieval_timeout = Duration::from_millis(50);
        Gateway::new(config).unwrap()
    }

    #[test]
    fn bounds_cache_and_retains_recently_used_content() {
        for (entries, bytes) in [(2, 1024), (100, data("a").cache_bytes() * 2)] {
            let mut cache = ContentCache::default();
            cache.insert(data("a"), entries, bytes);
            cache.insert(data("b"), entries, bytes);
            assert!(cache.get("a").unwrap().cache_hit);
            cache.insert(data("c"), entries, bytes);
            assert!(cache.get("b").is_none());
            assert!(cache.get("a").is_some());
            assert!(cache.get("c").is_some());
            cache.insert(data("oversized"), entries, 4);
            assert!(cache.get("oversized").is_none());
        }
        let mut cache = ContentCache::default();
        let mut small_view = data("slice");
        small_view.bytes = Content::from(vec![0; 32]).slice(0..1).unwrap();
        small_view.content_length = 1;
        cache.insert(small_view, 2, 8);
        assert!(cache.get("slice").is_none());
    }

    #[tokio::test]
    async fn serving_without_database_skips_db_connections_and_reports_paths_separately()
    -> Result<()> {
        let gateway = gateway().with_serving_connections().await?;
        assert!(gateway.chunk_tx_store.is_none());
        assert!(gateway.cache_publisher().is_none());
        let db = &gateway.http_db_stats;
        db.serve_read.lock().samples = 3;
        db.publication.lock().max_us = 17;
        db.chunk_tx_id.lock().errors = 1;
        db.chunk_tx_id_busy.fetch_add(2, Ordering::Relaxed);
        let stats = gateway.clone().take_http_cache_stats().unwrap();
        assert_eq!(stats["db_round_trip"]["serve_read"]["samples"], 3);
        assert_eq!(stats["db_round_trip"]["publication"]["max_us"], 17);
        assert_eq!(stats["db_round_trip"]["chunk_tx_id"]["errors"], 1);
        assert_eq!(stats["chunk_tx_id_busy"], 2);
        assert!(gateway.take_http_cache_stats().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn http_cache_stats_count_publication_results_and_only_real_hits() -> Result<()> {
        let gateway = gateway();
        let read = || gateway.retrieve_cached(&gateway.cache, "a", true, async { Ok(data("a")) });
        assert!(!HTTP_CACHE_LOOKUP.scope((), read()).await?.cache_hit);
        assert!(read().await?.cache_hit);
        gateway
            .chunk_cache_stats
            .publish(async { Ok(true) })
            .await??;
        assert!(gateway.take_http_cache_stats().is_none());

        let publication = HTTP_CACHE_LOOKUP
            .scope((), async {
                gateway.content_cache_stats.publish(async { Ok(true) })
            })
            .await;
        publication.await??;
        HTTP_CACHE_LOOKUP
            .scope((), async {
                assert!(read().await?.cache_hit);
                gateway
                    .chunk_cache_stats
                    .publish(async { Ok(false) })
                    .await??;
                let failed = gateway
                    .chunk_cache_stats
                    .publish(async { bail!("write failed") });
                assert!(failed.await?.is_err());
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        let stats = gateway.clone().take_http_cache_stats().unwrap();
        assert_eq!(stats["content"]["memory_hits"], 1);
        assert_eq!(stats["content"]["disk_hits"], 0);
        assert_eq!(stats["content"]["publication_ok"], 1);
        assert_eq!(stats["chunk"]["publication_ok"], 0);
        assert_eq!(stats["chunk"]["publication_errors"], 1);
        assert_eq!(stats["chunk"]["publication_skipped"], 1);
        assert!(gateway.take_http_cache_stats().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn shares_cold_results_and_only_caches_success() {
        let mut gateway = gateway();
        for limit in [1024, 4] {
            gateway.config.cache_max_bytes = limit;
            let id = limit.to_string();
            let fetched_id = id.clone();
            let (leader, follower) = tokio::join!(
                gateway.retrieve_cached(&gateway.cache, &id, true, async move {
                    tokio::task::yield_now().await;
                    Ok(data(&fetched_id))
                }),
                gateway.retrieve_cached(&gateway.cache, &id, true, async {
                    panic!("duplicate retrieval")
                })
            );
            let leader = leader.unwrap();
            let follower = follower.unwrap();
            assert!(!leader.cache_hit && !follower.cache_hit);
            let fetched_id = id.clone();
            let next = gateway
                .retrieve_cached(
                    &gateway.cache,
                    &id,
                    true,
                    async move { Ok(data(&fetched_id)) },
                )
                .await
                .unwrap();
            assert_eq!(next.cache_hit, limit >= 5);
        }
        let (leader, follower) = tokio::join!(
            gateway.retrieve_cached(&gateway.cache, "failure", true, async {
                tokio::task::yield_now().await;
                bail!("bad proof")
            }),
            gateway.retrieve_cached(&gateway.cache, "failure", true, async {
                panic!("duplicate retrieval")
            })
        );
        assert!(leader.is_err() && follower.is_err());
        assert!(
            !gateway
                .retrieve_cached(&gateway.cache, "failure", true, async {
                    Ok(data("failure"))
                })
                .await
                .unwrap()
                .cache_hit
        );
    }

    #[tokio::test(start_paused = true)]
    async fn background_retrieval_outlives_http_deadline() {
        let gateway = Arc::new(gateway());
        let worker = Arc::clone(&gateway);
        let leader = tokio::spawn(BACKGROUND_CPU.scope((), async move {
            worker
                .retrieve_cached(&worker.cache, "long", true, async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(data("long"))
                })
                .await
        }));
        tokio::task::yield_now().await;
        let (background, http, leader) = tokio::join!(
            BACKGROUND_CPU.scope(
                (),
                gateway.retrieve_cached(&gateway.cache, "long", true, async {
                    panic!("duplicate retrieval")
                },)
            ),
            gateway.retrieve_cached(&gateway.cache, "long", true, async {
                panic!("duplicate retrieval")
            },),
            leader,
        );
        assert!(http.unwrap_err().to_string().contains("timed out"));
        assert_eq!(
            background.unwrap().bytes.read_all(5).await.unwrap(),
            b"hello"[..]
        );
        assert_eq!(
            leader.unwrap().unwrap().bytes.read_all(5).await.unwrap(),
            b"hello"[..]
        );
    }

    #[tokio::test]
    async fn cancellation_and_deadlines_release_followers() {
        let gateway = gateway();
        let mut leader = Box::pin(gateway.retrieve_cached(
            &gateway.cache,
            "cancel",
            true,
            std::future::pending(),
        ));
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(leader.as_mut().poll(cx).is_pending())
            })
            .await
        );
        let mut follower = Box::pin(gateway.retrieve_cached(
            &gateway.cache,
            "cancel",
            true,
            async { panic!("duplicate") },
        ));
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(follower.as_mut().poll(cx).is_pending())
            })
            .await
        );
        drop(leader);
        assert!(
            follower
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        assert!(
            !gateway
                .retrieve_cached(&gateway.cache, "cancel", true, async { Ok(data("cancel")) })
                .await
                .unwrap()
                .cache_hit
        );

        let mut leader = Box::pin(gateway.retrieve_cached(
            &gateway.cache,
            "timeout",
            true,
            std::future::pending(),
        ));
        std::future::poll_fn(|cx| {
            assert!(leader.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let follower = gateway
            .retrieve_cached(&gateway.cache, "timeout", true, async {
                panic!("duplicate")
            })
            .await;
        assert!(follower.unwrap_err().to_string().contains("timed out"));
        assert!(leader.await.unwrap_err().to_string().contains("timed out"));
        assert!(
            !gateway
                .retrieve_cached(&gateway.cache, "timeout", true, async {
                    Ok(data("timeout"))
                })
                .await
                .unwrap()
                .cache_hit
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cpu_jobs_leave_runtime_responsive_and_keep_permits_until_completion() -> Result<()> {
        let mut jobs = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..background::CPU_JOBS {
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            jobs.push(tokio::spawn(BACKGROUND_CPU.scope(
                (),
                cpu_work(move || {
                    let _ = started.send(());
                    wait.recv_timeout(Duration::from_secs(5))?;
                    Ok(())
                }),
            )));
            releases.push(release);
            ready.await?;
        }
        let http_result = tokio::time::timeout(Duration::from_secs(1), cpu_work(|| Ok(7))).await;
        let mut waiting = Box::pin(BACKGROUND_CPU.scope((), cpu_work(|| Ok(42))));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        jobs[0].abort();
        assert!(jobs.remove(0).await.unwrap_err().is_cancelled());
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        releases.remove(0).send(())?;
        assert_eq!(waiting.await?, 42);
        for release in releases {
            release.send(())?;
        }
        for job in jobs {
            job.await??;
        }
        assert_eq!(http_result??, 7);
        Ok(())
    }
}
